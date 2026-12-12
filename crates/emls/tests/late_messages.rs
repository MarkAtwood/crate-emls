//! Application data sent in a retained past epoch is decrypted after the
//! group has moved on (RFC 9420 §15.2), once: replays are refused. Late
//! handshake messages and messages from epochs past the retention policy
//! are refused, and a refused message changes nothing. A late message is
//! verified against the tree of the epoch it was sent in.

extern crate alloc;

mod common;

use common::{Member, commit, deliver, ops, send_app, three};
use emls::group::{CommitOptions, NoPsks, Received};
use emls::messages::{MlsMessage, Proposal, WireFormat};
use emls::registry::Registry;
use emls::state::PartKey;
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

/// Moves the group to a new epoch by a commit from `committer`, delivered
/// to `others`.
fn next_epoch(
    env: &Env<'_>,
    rng: &mut TestRng,
    committer: &mut Member,
    others: &mut [&mut Member],
) {
    let (m, _) = commit(env, rng, committer, CommitOptions::default());
    for o in others {
        deliver(env, o, &m);
    }
}

/// Asserts that `message` is refused at `member` with `check`, leaving the
/// group unchanged.
#[track_caller]
fn refused(env: &Env<'_>, member: &mut Member, message: &MlsMessage, check: Check) {
    let before = common::copy(env, &member.group);
    assert_eq!(
        member
            .group
            .process(env, message, &NoPsks)
            .expect_err("refused"),
        Error::Check(check)
    );
    assert_eq!(member.group, before);
}

/// A late application message is decrypted once, writing only the past
/// epoch's secret-tree parts; its replay is refused.
#[test]
fn late_application_message_is_decrypted_once() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(31);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let sent_in = alice.group.state().epoch();
    let late = send_app(&env, rng, &mut alice, b"late");
    next_epoch(&env, rng, &mut bob, &mut [&mut alice, &mut carol]);

    let (got, changes) = carol.group.process(&env, &late, &NoPsks).expect("decrypts");
    let Received::Application {
        guard, signature, ..
    } = &got
    else {
        panic!("not application data: {got:?}");
    };
    let (guard, signature) = (guard.clone(), signature.clone());
    assert!(
        guard.is_some(),
        "a late PrivateMessage reports its reuse guard"
    );
    let Received::Application {
        epoch: got_epoch,
        sender: got_sender,
        generation: got_generation,
        guard: got_guard,
        data: got_data,
        authenticated_data: got_authenticated_data,
        wire_format: got_wire_format,
        signature: got_signature,
        ..
    } = got
    else {
        panic!("not Received::Application")
    };
    assert_eq!(
        (
            got_epoch,
            got_sender,
            got_generation,
            got_guard,
            got_data,
            got_authenticated_data,
            got_wire_format,
            got_signature,
        ),
        (
            sent_in,
            LeafIndex(0),
            Some(0),
            guard,
            b"late".to_vec(),
            b"aad".to_vec(),
            emls::messages::WireFormat::PRIVATE_MESSAGE,
            signature,
        )
    );
    for k in changes.put.iter().map(|(k, _)| k).chain(&changes.erase) {
        assert!(
            *k == PartKey::Version
                || matches!(k, PartKey::SecretTreeNode(e, _) | PartKey::Ratchet(e, _, _) if *e == sent_in),
            "a late message wrote {k:?}"
        );
    }
    carol.persist(&changes, &registry);
    assert!(matches!(
        carol.group.process(&env, &late, &NoPsks),
        Err(Error::SecretTree(_))
    ));
}

/// Proposals and commits from a past epoch are refused even when they are
/// PrivateMessages the member could decrypt.
#[test]
fn late_handshake_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(32);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let unsigned = alice
        .group
        .frame_proposal(
            &env,
            Proposal::Remove(LeafIndex(2)),
            WireFormat::PRIVATE_MESSAGE,
            vec![],
        )
        .expect("frames");
    let signature =
        emls_crypto::SuiteOps::sign(ops(), &alice.sig, &unsigned.request().content).expect("signs");
    let sent = alice
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends");
    alice.persist(&sent.changes, &registry);
    next_epoch(&env, rng, &mut bob, &mut [&mut alice, &mut carol]);
    refused(&env, &mut carol, &sent.message, Check::PastEpoch);
}

/// Epochs beyond the retention policy (two past epochs by default) are
/// forgotten, with their keys.
#[test]
fn message_beyond_retention_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(33);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let late = send_app(&env, rng, &mut alice, b"too late");
    let sent_in = alice.group.state().epoch();
    for _ in 0..3 {
        next_epoch(&env, rng, &mut bob, &mut [&mut alice, &mut carol]);
    }
    assert!(!carol.store.contains_key(&PartKey::Epoch(sent_in)));
    refused(&env, &mut carol, &late, Check::PastEpoch);
}

/// A late message is verified with its sender's signature key in the
/// epoch it was sent in (RFC 9420 §6.1), not in the current tree: a
/// member's message sent before its removal is accepted and attributed to
/// its leaf in that epoch, although a newcomer now holds that leaf.
#[test]
fn late_message_is_verified_against_its_epoch() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(34);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let sent_in = alice.group.state().epoch();
    let late = send_app(&env, rng, &mut alice, b"bye");
    let (dave, _) = common::key_package(&env, rng, "dave");
    let (m, _) = commit(
        &env,
        rng,
        &mut bob,
        CommitOptions {
            proposals: vec![
                Proposal::Remove(LeafIndex(0)),
                Proposal::Add(Box::new(dave.key_package)),
            ],
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut carol, &m);
    assert_eq!(
        carol
            .group
            .state()
            .tree()
            .leaf(LeafIndex(0))
            .map(|l| &l.credential),
        Some(&common::credential("dave"))
    );
    assert!(matches!(
        deliver(&env, &mut carol, &late),
        Received::Application { epoch, sender: LeafIndex(0), data, .. }
            if epoch == sent_in && data == b"bye"
    ));
}

/// A late message is verified with its sender's key in its epoch however
/// many epochs the group has moved on since: here a member's message
/// arrives two epochs after its removal, when a newcomer holds its leaf.
#[test]
fn late_message_is_verified_against_its_epoch_two_epochs_on() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(35);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let sent_in = alice.group.state().epoch();
    let late = send_app(&env, rng, &mut alice, b"bye");
    let (dave, _) = common::key_package(&env, rng, "dave");
    let (m, _) = commit(
        &env,
        rng,
        &mut bob,
        CommitOptions {
            proposals: vec![
                Proposal::Remove(LeafIndex(0)),
                Proposal::Add(Box::new(dave.key_package)),
            ],
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut carol, &m);
    next_epoch(&env, rng, &mut bob, &mut [&mut carol]);
    assert_eq!(carol.group.state().epoch(), sent_in + 2);
    assert!(matches!(
        deliver(&env, &mut carol, &late),
        Received::Application { epoch, sender: LeafIndex(0), data, .. }
            if epoch == sent_in && data == b"bye"
    ));
}

/// The part that keeps an ended epoch for late messages names only the
/// signature keys that the commit changed, so it does not grow with the
/// group: after a commit that changes no member's key, it has the same
/// size in a group of 3 and in one of 11.
#[test]
fn an_ended_epoch_keeps_only_changed_signature_keys() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(36);
    let [mut alice, mut bob, _] = three(&env, rng);
    let ended_epoch_part = |rng: &mut TestRng, alice: &mut Member, bob: &mut Member| {
        let ending = alice.group.state().epoch();
        let (m, _) = commit(&env, rng, bob, CommitOptions::default());
        let (_, changes) = alice.group.process(&env, &m, &NoPsks).expect("processes");
        alice.persist(&changes, env.registry);
        changes
            .put
            .iter()
            .find(|(k, _)| *k == PartKey::Epoch(ending))
            .map(|(_, v)| v.len())
            .expect("the ended epoch is rewritten")
    };
    let small = ended_epoch_part(rng, &mut alice, &mut bob);
    let proposals = (0..8)
        .map(|i| {
            let (kp, _) = common::key_package(&env, rng, &format!("newcomer {i}"));
            Proposal::Add(Box::new(kp.key_package))
        })
        .collect();
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals,
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut bob, &m);
    assert_eq!(alice.group.state().tree().leaves().count(), 11);
    let large = ended_epoch_part(rng, &mut alice, &mut bob);
    assert_eq!(small, large);
}
