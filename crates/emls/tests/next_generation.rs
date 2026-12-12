//! A member can read the generation its next application message will
//! use before framing it, so that the generation can go into the message's
//! authenticated data, which is fixed when the message is framed (a
//! defence against in-group forgery, IACR ePrint 2025/554).

extern crate alloc;

mod common;

use common::{Member, commit, deliver, ops, three};
use emls::Env;
use emls::group::{CommitOptions, Group, Received};
use emls::messages::{MlsMessage, Proposal, WireFormat};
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

/// Sends `data` from `member` with the generation it peeks first as the
/// authenticated data, and returns the message and the generation `send`
/// reported.
fn send_with_generation(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    data: &[u8],
) -> (MlsMessage, u32) {
    let generation = member.group.next_application_generation();
    let unsigned = member
        .group
        .frame_application(env, data.to_vec(), generation.to_be_bytes().to_vec())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    assert_eq!(
        sent.generation,
        Some(generation),
        "the message used the generation read before framing it"
    );
    (sent.message, generation)
}

/// The generation read before framing is the one the message uses, which
/// the receiver reports and finds in the authenticated data. Reading it
/// changes nothing; it counts up with each message sent, not with
/// messages received or handshake messages sent, survives a reload from
/// the stored parts, and starts again at 0 in a new epoch.
#[test]
fn the_next_generation_is_the_one_the_message_uses() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1120);
    let [mut alice, mut bob, mut carol] = three(&env, rng);

    assert_eq!(alice.group.next_application_generation(), 0);
    let before = common::copy(&env, &alice.group);
    assert_eq!(alice.group.next_application_generation(), 0);
    assert_eq!(
        alice.group, before,
        "reading the generation changes nothing"
    );

    for expected in 0..3 {
        let (m, generation) = send_with_generation(&env, rng, &mut alice, b"data");
        assert_eq!(generation, expected);
        match deliver(&env, &mut bob, &m) {
            Received::Application {
                generation: received,
                authenticated_data,
                ..
            } => {
                assert_eq!(received, Some(generation));
                assert_eq!(authenticated_data, generation.to_be_bytes());
            }
            other => panic!("expected application data, got {other:?}"),
        }
    }

    // Bob's messages and Alice's own handshake messages leave her
    // application ratchet where it was.
    let (m, _) = send_with_generation(&env, rng, &mut bob, b"reply");
    deliver(&env, &mut alice, &m);
    let unsigned = alice
        .group
        .frame_proposal(
            &env,
            Proposal::Remove(LeafIndex(2)),
            WireFormat::PRIVATE_MESSAGE,
            Vec::new(),
        )
        .expect("frames");
    let signature = ops()
        .sign(&alice.sig, &unsigned.request().content)
        .expect("signs");
    let sent = alice
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends");
    alice.persist(&sent.changes, env.registry);
    assert_eq!(alice.group.next_application_generation(), 3);

    let reloaded = Group::from_parts(
        alice.store.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("the store rebuilds");
    assert_eq!(reloaded.next_application_generation(), 3);

    deliver(&env, &mut bob, &sent.message);
    deliver(&env, &mut carol, &sent.message);
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    deliver(&env, &mut alice, &m);
    assert_eq!(alice.group.next_application_generation(), 0);
    assert_eq!(
        send_with_generation(&env, rng, &mut alice, b"new epoch").1,
        0
    );
}
