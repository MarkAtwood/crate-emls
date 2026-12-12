//! A sent message reports the generation of the ratchet key that protected
//! it, and a received application message the generation its sender used
//! (RFC 9420 §9.1, §16.9). Each sender's generations count up from 0 per
//! ratchet and epoch, so a receiver sees a gap where a message was lost.

extern crate alloc;

mod common;

use common::{Member, commit, deliver, ops, three};
use emls::Env;
use emls::group::{CommitOptions, Received, Sent};
use emls::messages::{Proposal, WireFormat};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Sends application data `data` from `member`, persisting the send, and
/// returns what sending reported.
fn send_app(env: &Env<'_>, rng: &mut TestRng, member: &mut Member, data: &[u8]) -> Sent {
    let unsigned = member
        .group
        .frame_application(env, data.to_vec(), Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent
}

/// Sends a Remove of `leaf` from `member` in `wire_format`, persisting the
/// send, and returns what sending reported.
fn send_remove(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    leaf: LeafIndex,
    wire_format: WireFormat,
) -> Sent {
    let unsigned = member
        .group
        .frame_proposal(env, Proposal::Remove(leaf), wire_format, Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent
}

/// Returns the generation of a received application message.
#[track_caller]
fn received_generation(received: &Received) -> Option<u32> {
    match received {
        Received::Application { generation, .. } => *generation,
        other => panic!("expected application data, got {other:?}"),
    }
}

/// Each member's application messages report generations 0, 1, 2 in the
/// order sent, on the sender's side and on the receiver's; the two
/// senders' ratchets count independently.
#[test]
fn generations_count_each_senders_application_messages() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(81);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    for expected in 0..3 {
        let sent = send_app(&env, rng, &mut alice, b"from alice");
        assert_eq!(sent.generation, Some(expected));
        let received = deliver(&env, &mut bob, &sent.message);
        assert_eq!(received_generation(&received), Some(expected));
    }
    let sent = send_app(&env, rng, &mut bob, b"from bob");
    assert_eq!(sent.generation, Some(0));
    let received = deliver(&env, &mut alice, &sent.message);
    assert!(matches!(
        received,
        Received::Application {
            sender: LeafIndex(1),
            generation: Some(0),
            ..
        }
    ));
}

/// A message the delivery service drops leaves a gap in the generations
/// the receiver sees; when it arrives later, out of order, it reports
/// the missing generation.
#[test]
fn a_lost_message_leaves_a_gap_in_the_generations() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(82);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let first = send_app(&env, rng, &mut alice, b"one");
    let delayed = send_app(&env, rng, &mut alice, b"two");
    let third = send_app(&env, rng, &mut alice, b"three");

    let seen: Vec<_> = [&first, &third]
        .iter()
        .map(|s| received_generation(&deliver(&env, &mut bob, &s.message)))
        .collect();
    assert_eq!(seen, [Some(0), Some(2)]);
    let late = deliver(&env, &mut bob, &delayed.message);
    assert!(matches!(
        late,
        Received::Application { generation: Some(1), ref data, .. } if data == b"two"
    ));
}

/// The generations restart at 0 in each epoch, and a message from a
/// retained past epoch reports the generation it was sent with there.
#[test]
fn a_late_message_reports_its_generation_in_its_epoch() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(83);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let sent_in = alice.group.state().epoch();
    let first = send_app(&env, rng, &mut alice, b"one");
    let late = send_app(&env, rng, &mut alice, b"two");
    deliver(&env, &mut carol, &first.message);
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    deliver(&env, &mut alice, &m);
    deliver(&env, &mut carol, &m);

    let next = send_app(&env, rng, &mut alice, b"three");
    assert_eq!(next.generation, Some(0));
    assert!(matches!(
        deliver(&env, &mut carol, &late.message),
        Received::Application { epoch, generation: Some(1), .. } if epoch == sent_in
    ));
}

/// A proposal sent as a PrivateMessage reports its generation in the
/// handshake ratchet, which counts apart from the application ratchet; one
/// sent as a PublicMessage uses no ratchet key and reports none.
#[test]
fn a_proposal_reports_its_handshake_generation_or_none() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(84);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    send_app(&env, rng, &mut alice, b"one");
    send_app(&env, rng, &mut alice, b"two");

    let private = send_remove(
        &env,
        rng,
        &mut alice,
        LeafIndex(2),
        WireFormat::PRIVATE_MESSAGE,
    );
    assert_eq!(private.generation, Some(0));
    let public = send_remove(
        &env,
        rng,
        &mut bob,
        LeafIndex(2),
        WireFormat::PUBLIC_MESSAGE,
    );
    assert_eq!(public.generation, None);
}
