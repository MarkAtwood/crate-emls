//! A delivery service that fans a message out to every member sends the
//! sender its own copy too. The sender reports that copy as
//! `Received::OwnMessage` and changes nothing: the key that protected it
//! was consumed when it was sent (RFC 9420 §9.2), so there is nothing to
//! decrypt and nothing left to deliver. Another member's replay still
//! fails the same lookup, and is still refused.

extern crate alloc;

mod common;

use common::{Member, commit, deliver, ops, send_app, three};
use emls::group::{CommitOptions, NoPsks, Received};
use emls::messages::{MlsMessage, Proposal, WireFormat};
use emls::registry::Registry;
use emls::secret_tree::SecretTreeError;
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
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

/// Sends `proposal` from `member` as a PrivateMessage, which `propose`
/// does not: it sends PublicMessages.
fn propose_private(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    proposal: Proposal,
) -> MlsMessage {
    let unsigned = member
        .group
        .frame_proposal(env, proposal, WireFormat::PRIVATE_MESSAGE, Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent.message
}

/// The sender's own copy is reported as its own, writes nothing, and is
/// reported the same way every time it arrives; the other members still
/// read the message.
#[test]
fn an_own_application_message_comes_back_as_own_message() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(61);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let epoch = alice.group.state().epoch();
    let message = send_app(&env, rng, &mut alice, b"hello");

    let before = common::copy(&env, &alice.group);
    for _ in 0..2 {
        let (got, changes) = alice
            .group
            .process(&env, &message, &NoPsks)
            .expect("the member's own message");
        assert!(
            matches!(got, Received::OwnMessage { epoch: e, generation: 0, .. } if e == epoch),
            "not the member's own message: {got:?}"
        );
        assert!(
            changes.put.is_empty() && changes.erase.is_empty(),
            "an own message wrote {changes:?}"
        );
        assert_eq!(alice.group, before, "an own message changed the group");
    }

    for other in [&mut bob, &mut carol] {
        let got = deliver(&env, other, &message);
        assert!(
            matches!(&got, Received::Application { data, sender, .. }
                if data.as_slice() == b"hello" && *sender == LeafIndex(0)),
            "the other members read it: {got:?}"
        );
    }
}

/// An own message that comes back after the group has moved on is
/// reported as the member's own, for the epoch it was sent in.
#[test]
fn an_own_message_that_comes_back_late_is_own_too() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(62);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let sent_in = alice.group.state().epoch();
    let message = send_app(&env, rng, &mut alice, b"late");
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    deliver(&env, &mut alice, &m);
    deliver(&env, &mut carol, &m);
    assert!(alice.group.state().epoch() > sent_in);

    let before = common::copy(&env, &alice.group);
    let (got, changes) = alice
        .group
        .process(&env, &message, &NoPsks)
        .expect("the member's own late message");
    assert!(
        matches!(got, Received::OwnMessage { epoch: e, generation: 0, .. } if e == sent_in),
        "not the member's own late message: {got:?}"
    );
    assert!(changes.put.is_empty() && changes.erase.is_empty());
    assert_eq!(alice.group, before);
}

/// A replay of another member's message is still refused: the lookup
/// fails the same way, and only the sender data tells the two apart.
#[test]
fn another_members_replay_is_still_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(63);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let message = send_app(&env, rng, &mut bob, b"once");
    deliver(&env, &mut alice, &message);

    let before = common::copy(&env, &alice.group);
    assert_eq!(
        alice
            .group
            .process(&env, &message, &NoPsks)
            .expect_err("a replay"),
        Error::SecretTree(SecretTreeError::GenerationConsumed(0))
    );
    assert_eq!(alice.group, before);
}

/// Only application data is an own message. The echo of an own
/// handshake message that the member did not stage is refused as it was
/// before, so an own commit is never mistaken for a message to drop; the
/// echo of one the member did stage is still followed
/// (`restart::staged_commit_survives_restart`).
#[test]
fn an_own_handshake_echo_is_not_an_own_message() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(64);
    let [mut alice, _bob, _carol] = three(&env, rng);
    let message = propose_private(&env, rng, &mut alice, Proposal::Remove(LeafIndex(2)));

    let before = common::copy(&env, &alice.group);
    assert!(
        matches!(
            alice.group.process(&env, &message, &NoPsks),
            Err(Error::SecretTree(_))
        ),
        "an own proposal's echo is not an own message"
    );
    assert_eq!(alice.group, before);
}

/// An own message that comes back after the member has sent more than
/// the out-of-order tolerance is still its own: the lookup then reports
/// the generation as too old rather than consumed, and both mean the
/// member has used that key.
#[test]
fn an_own_message_past_the_tolerance_is_own_too() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(65);
    let [mut alice, _bob, _carol] = three(&env, rng);
    let epoch = alice.group.state().epoch();
    let first = send_app(&env, rng, &mut alice, b"first");
    for _ in 0..alice.group.state().policy().ratchet.out_of_order_tolerance + 1 {
        send_app(&env, rng, &mut alice, b"more");
    }

    let before = common::copy(&env, &alice.group);
    let (got, changes) = alice
        .group
        .process(&env, &first, &NoPsks)
        .expect("the member's own message");
    assert!(
        matches!(got, Received::OwnMessage { epoch: e, generation: 0, .. } if e == epoch),
        "not the member's own message: {got:?}"
    );
    assert!(changes.put.is_empty() && changes.erase.is_empty());
    assert_eq!(alice.group, before);
}

/// Following a commit sent from the member's own leaf takes a commit:
/// the member's own application message is refused there, not reported
/// as an own message.
#[test]
fn following_own_commits_refuses_an_own_application_message() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(66);
    let [mut alice, _bob, _carol] = three(&env, rng);
    let message = send_app(&env, rng, &mut alice, b"hello");

    let before = common::copy(&env, &alice.group);
    assert_eq!(
        alice
            .group
            .prepare_follow_own_commit(&env, &message, &NoPsks, None)
            .err()
            .map(|e| e.to_string()),
        Some(Error::Check(Check::WrongMessageType).to_string())
    );
    assert_eq!(alice.group, before);
}
