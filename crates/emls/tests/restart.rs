//! A member that staged its commit follows it after a restart: rebuilt
//! from its stored parts alone, it processes the echo of its own commit
//! and reaches the same epoch as everyone else. Without a staged record
//! the echo is refused and nothing changes. A competing commit erases the
//! record.

extern crate alloc;

mod common;

use common::{Member, agree, deliver, ops, three};
use emls::group::{CommitOptions, Group, NoPsks, Received};
use emls::messages::{MlsMessage, WireFormat};
use emls::registry::Registry;
use emls::state::PartKey;
use emls::step::{KeySigner, drive};
use emls::{Check, Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// Creates a commit from `member` with `options` and stages it, persisting
/// the record; the commit is not merged.
fn stage_commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    options: CommitOptions,
) -> MlsMessage {
    let step = member
        .group
        .commit(env, rng, options, &NoPsks)
        .expect("commit starts");
    let out = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
    .expect("commit completes");
    let changes = member.group.stage(&out.staged).expect("same epoch");
    assert!(
        changes
            .put
            .iter()
            .any(|(k, _)| *k == PartKey::UnmergedCommit)
    );
    member.persist(&changes, env.registry);
    out.message
}

/// Rebuilds `member`'s group from its store, as after a restart.
fn restart(env: &Env<'_>, member: &mut Member) {
    member.group = Group::from_parts(
        member.store.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("the store rebuilds");
}

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// A staged commit is followed after a restart, whether it was sent as a
/// PublicMessage or a PrivateMessage, and the record is then erased.
#[test]
fn staged_commit_survives_restart() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(21);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    for wire_format in [WireFormat::PUBLIC_MESSAGE, WireFormat::PRIVATE_MESSAGE] {
        let message = stage_commit(
            &env,
            rng,
            &mut bob,
            CommitOptions {
                wire_format,
                ..CommitOptions::default()
            },
        );
        restart(&env, &mut bob);
        let epoch = bob.group.state().epoch();
        assert!(
            matches!(deliver(&env, &mut bob, &message), Received::Commit { epoch: e, .. } if e == epoch + 1)
        );
        assert!(!bob.store.contains_key(&PartKey::UnmergedCommit));
        deliver(&env, &mut alice, &message);
        deliver(&env, &mut carol, &message);
        agree(&env, &[&alice, &bob, &carol]);
    }
}

/// The echo of an unstaged own commit is refused.
#[test]
fn unstaged_own_commit_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(22);
    let [_, bob, _] = three(&env, rng);
    let step = bob
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &bob.sig,
        },
    )
    .expect("completes");
    let mut group = common::copy(&env, &bob.group);
    assert_eq!(
        group
            .process(&env, &out.message, &NoPsks)
            .expect_err("not staged"),
        Error::Check(Check::OwnCommit)
    );
    assert_eq!(group, bob.group);
}

/// Every commit staged in an epoch is kept: when a member retries a
/// commit (say after a timeout) and the delivery service had accepted the
/// first, the echo of the first is followed after a restart, in either
/// wire format, and everyone agrees; also after more retries than the
/// default out-of-order tolerance of 5 keeps handshake keys for.
#[test]
fn a_retried_commit_does_not_hide_the_first() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(23);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    for wire_format in [WireFormat::PUBLIC_MESSAGE, WireFormat::PRIVATE_MESSAGE] {
        let options = || CommitOptions {
            wire_format,
            ..CommitOptions::default()
        };
        let first = stage_commit(&env, rng, &mut bob, options());
        for _ in 0..6 {
            let _retry = stage_commit(&env, rng, &mut bob, options());
        }
        restart(&env, &mut bob);
        deliver(&env, &mut bob, &first);
        assert!(!bob.store.contains_key(&PartKey::UnmergedCommit));
        deliver(&env, &mut alice, &first);
        deliver(&env, &mut carol, &first);
        agree(&env, &[&alice, &bob, &carol]);
    }
}

/// A member that staged a PrivateMessage commit and then sends a
/// PrivateMessage proposal encrypts the proposal under the next handshake
/// key: everyone else decrypts both, in either order of arrival, and the
/// group stays in agreement (RFC 9420 §9.1: no key and nonce encrypts two
/// messages).
#[test]
fn a_staged_private_commit_consumes_its_handshake_key() {
    use emls::messages::Proposal;
    use emls::tree::LeafIndex;

    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(25);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let commit = stage_commit(
        &env,
        rng,
        &mut bob,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    let unsigned = bob
        .group
        .frame_proposal(
            &env,
            Proposal::Remove(LeafIndex(2)),
            WireFormat::PRIVATE_MESSAGE,
            Vec::new(),
        )
        .expect("frames");
    let signature = emls::step::Signer::sign(
        &KeySigner {
            ops: ops(),
            key: &bob.sig,
        },
        &unsigned.request().content,
    )
    .expect("signs");
    let sent = bob
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends");
    bob.persist(&sent.changes, env.registry);

    deliver(&env, &mut alice, &sent.message);
    deliver(&env, &mut alice, &commit);
    deliver(&env, &mut carol, &commit);
    restart(&env, &mut bob);
    deliver(&env, &mut bob, &commit);
    agree(&env, &[&alice, &bob, &carol]);
}

/// When another member's commit is accepted instead, processing it erases
/// the staged record.
#[test]
fn competing_commit_erases_the_record() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(24);
    let [mut alice, mut bob, _] = three(&env, rng);
    let _lost = stage_commit(&env, rng, &mut bob, CommitOptions::default());
    let winner = stage_commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut alice, &winner);
    deliver(&env, &mut bob, &winner);
    assert!(!bob.store.contains_key(&PartKey::UnmergedCommit));
    agree(&env, &[&alice, &bob]);
}

/// The record that staging a PrivateMessage commit persists holds the
/// commit's secrets, not the commit: a commit that adds a member, and so
/// carries a KeyPackage besides its UpdatePath, stages the same bytes as
/// an empty one, and the record is the size of a few secrets.
#[test]
fn a_staged_private_commit_records_secrets_not_the_commit() {
    use common::key_package;
    use emls::messages::Proposal;
    use emls_codec::Encode;

    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(26);
    let [_, bob, _] = three(&env, rng);
    let (dave, _) = key_package(&env, rng, "dave");
    let staged = |options: CommitOptions, rng: &mut TestRng| {
        let mut group = common::copy(&env, &bob.group);
        let step = group
            .commit(
                &env,
                rng,
                CommitOptions {
                    wire_format: WireFormat::PRIVATE_MESSAGE,
                    force_path: true,
                    ..options
                },
                &NoPsks,
            )
            .expect("commit starts");
        let signer = KeySigner {
            ops: ops(),
            key: &bob.sig,
        };
        let out = drive(step, &env, rng, &signer).expect("commit completes");
        let changes = group.stage(&out.staged).expect("same epoch");
        let record = changes
            .put
            .iter()
            .find(|(k, _)| *k == PartKey::UnmergedCommit)
            .map(|(_, v)| v.len())
            .expect("staging writes the record");
        let written: usize = changes.put.iter().map(|(_, v)| v.len()).sum();
        (
            record,
            written,
            out.message.to_bytes().expect("encodes").len(),
        )
    };
    let (empty_record, empty_written, empty_message) = staged(CommitOptions::default(), rng);
    let (add_record, add_written, add_message) = staged(
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave.key_package))],
            ..CommitOptions::default()
        },
        rng,
    );
    assert!(add_message > empty_message, "{add_message} {empty_message}");
    assert_eq!(add_record, empty_record);
    assert_eq!(add_written, empty_written);
    // A confirmation tag, a path seed of two secrets, and a key and nonce.
    assert!(empty_record < 160, "{empty_record}");
}
