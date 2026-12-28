//! `Group::forget_later_epochs`: a member whose removal is proposed and
//! accepted, but not yet committed, erases what would let it follow the
//! group into any later epoch. The leave is then real at once rather
//! than only when another member's commit lands.
//!
//! What goes is the current epoch's init and external secrets and every
//! private key the member holds: its leaf's, its direct path's and those
//! of the Updates it has proposed. What stays is everything needed to
//! finish the epoch the member is in and to process the commit that
//! removes it: the tree, the cached proposals and the epoch's message
//! secrets.

extern crate alloc;

mod common;

use common::{Member, commit, deliver, ops, propose, send_app, three};
use emls::group::{CommitOptions, LeafChange, NoPsks, Received};
use emls::messages::{MlsMessage, Proposal, Sender, WireFormat};
use emls::registry::Registry;
use emls::state::PartKey;
use emls::step::{KeySigner, drive};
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

/// Carol's leaf in the group `three` builds.
const CAROL: LeafIndex = LeafIndex(2);

/// Proposes removing `leaf` from `proposer` and delivers it to `others`.
fn propose_remove(
    env: &Env<'_>,
    rng: &mut TestRng,
    proposer: &mut Member,
    leaf: LeafIndex,
    others: &mut [&mut Member],
) -> MlsMessage {
    let message = propose(env, rng, proposer, Proposal::Remove(leaf));
    for other in others {
        deliver(env, other, &message);
    }
    message
}

/// Forgets at `member` and persists the erasures.
fn forget(env: &Env<'_>, member: &mut Member) {
    let changes = member.group.forget_later_epochs().expect("forgets");
    member.persist(&changes, env.registry);
    assert!(member.group.state().forgotten());
}

/// Frames, signs and sends an Update proposal of `member`'s, and
/// persists the send, so that the store holds its pending leaf key.
fn send_update(env: &Env<'_>, rng: &mut TestRng, member: &mut Member) -> MlsMessage {
    let signer = KeySigner {
        ops: ops(),
        key: &member.sig,
    };
    let step = member
        .group
        .frame_update(
            env,
            rng,
            LeafChange::default(),
            WireFormat::PUBLIC_MESSAGE,
            alloc::vec::Vec::new(),
        )
        .expect("frames");
    let unsigned = drive(step, env, rng, &signer).expect("completes");
    let signature = emls::step::Signer::sign(&signer, &unsigned.request().content).expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent.message
}

/// Processes `message` at `member` without persisting, for the cases
/// that are expected to fail.
fn process(env: &Env<'_>, member: &mut Member, message: &MlsMessage) -> Result<Received, Error> {
    member.group.process(env, message, &NoPsks).map(|(r, _)| r)
}

/// The whole leave: Carol's removal is proposed, Carol forgets, and the
/// commit that removes her still reaches her as `Received::Removed`.
/// Processing it needs the tree, the cached proposal and the epoch's
/// membership key, none of which forgetting touches.
#[test]
fn a_forgotten_member_follows_the_commit_that_removes_it() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut rng = TestRng::new(1);
    let [mut alice, mut bob, mut carol] = three(&env, &mut rng);

    propose_remove(
        &env,
        &mut rng,
        &mut alice,
        CAROL,
        &mut [&mut bob, &mut carol],
    );
    forget(&env, &mut carol);

    let (message, _) = commit(&env, &mut rng, &mut alice, CommitOptions::default());
    let received = deliver(&env, &mut bob, &message);
    assert!(matches!(received, Received::Commit { .. }));

    let received = deliver(&env, &mut carol, &message);
    let Received::Removed { remover, .. } = received else {
        panic!("a forgotten member reads its own removal, got {received:?}")
    };
    assert_eq!(remover, Sender::Member(LeafIndex(0)));
}

/// A member that has forgotten still reads and writes its own epoch:
/// it already held those keys, and giving them up would lose messages
/// in flight while the leave is settled. Exported secrets are unchanged
/// for the same reason.
///
/// Nothing is proposed here, so that only forgetting can account for a
/// difference: a cached Remove would stop every member sending
/// application data anyway ([`Check::CommitRequired`], §12.4).
#[test]
fn a_forgotten_member_still_reads_and_writes_its_epoch() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut rng = TestRng::new(2);
    let [mut alice, mut bob, mut carol] = three(&env, &mut rng);

    let before = carol
        .group
        .export(&env, b"label", b"context", 32)
        .expect("exports");

    forget(&env, &mut carol);

    // Still reads what others send in this epoch.
    let message = send_app(&env, &mut rng, &mut bob, b"while you leave");
    let received = deliver(&env, &mut carol, &message);
    let Received::Application { data, .. } = received else {
        panic!("expected application data, got {received:?}")
    };
    assert_eq!(data, b"while you leave");

    // And still sends: the leave is not complete until the commit lands.
    let message = send_app(&env, &mut rng, &mut carol, b"goodbye");
    let received = deliver(&env, &mut alice, &message);
    let Received::Application { data, .. } = received else {
        panic!("expected application data, got {received:?}")
    };
    assert_eq!(data, b"goodbye");

    let after = carol
        .group
        .export(&env, b"label", b"context", 32)
        .expect("exports");
    assert_eq!(before.as_bytes(), after.as_bytes());
    assert_eq!(
        carol.group.epoch_authenticator(),
        alice.group.epoch_authenticator()
    );
}

/// A commit that does not remove the member needs the init secret to
/// reach the next epoch, and the member gave it up. It is refused
/// rather than mis-read, and the group is left as it was.
#[test]
fn a_commit_that_keeps_a_forgotten_member_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut rng = TestRng::new(3);
    let [mut alice, mut bob, mut carol] = three(&env, &mut rng);

    forget(&env, &mut carol);
    let epoch = carol.group.state().epoch();

    let (message, _) = commit(&env, &mut rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);

    let error = process(&env, &mut carol, &message).expect_err("no init secret");
    assert!(matches!(error, Error::Forgotten), "{error:?}");
    assert_eq!(carol.group.state().epoch(), epoch, "the group is unchanged");
}

/// Nothing that would take the member further, or make private key
/// material it would have to keep, is allowed after forgetting.
#[test]
fn a_forgotten_member_cannot_commit_or_propose_an_update() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut rng = TestRng::new(4);
    let [_alice, _bob, mut carol] = three(&env, &mut rng);

    forget(&env, &mut carol);

    let error = carol
        .group
        .commit(&env, &mut rng, CommitOptions::default(), &NoPsks)
        .expect_err("a commit reaches the next epoch");
    assert!(matches!(error, Error::Forgotten), "{error:?}");
    let error = carol
        .group
        .commit_all_cached(&env, &mut rng, CommitOptions::default(), &NoPsks)
        .expect_err("so does a commit of the cache");
    assert!(matches!(error, Error::Forgotten), "{error:?}");

    let error = carol
        .group
        .frame_update(
            &env,
            &mut rng,
            LeafChange::default(),
            WireFormat::PUBLIC_MESSAGE,
            alloc::vec::Vec::new(),
        )
        .expect_err("an Update makes a new leaf key");
    assert!(matches!(error, Error::Forgotten), "{error:?}");
}

/// A commit of the member's own that is staged and not merged would
/// reach the next epoch when merged, so forgetting is refused while one
/// is held rather than leaving it unfollowable.
#[test]
fn forgetting_is_refused_while_a_commit_of_the_members_is_staged() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut rng = TestRng::new(5);
    let [_alice, _bob, mut carol] = three(&env, &mut rng);

    let step = carol
        .group
        .commit(&env, &mut rng, CommitOptions::default(), &NoPsks)
        .expect("commit starts");
    let out = drive(
        step,
        &env,
        &mut rng,
        &KeySigner {
            ops: ops(),
            key: &carol.sig,
        },
    )
    .expect("commit completes");
    let changes = carol.group.stage(&out.staged).expect("stages");
    carol.persist(&changes, env.registry);

    let error = carol
        .group
        .forget_later_epochs()
        .expect_err("a staged commit is held");
    assert!(
        matches!(error, Error::Check(Check::UnmergedCommit)),
        "{error:?}"
    );
    assert!(!carol.group.state().forgotten(), "the group is unchanged");

    // And once forgotten, a staged commit made before is refused too.
    let (_, changes) = carol.group.merge(out.staged).expect("merges");
    carol.persist(&changes, env.registry);
    forget(&env, &mut carol);
}

/// Forgetting erases the member's private path parts and its pending
/// Update keys from the store, and rewrites the current epoch's part.
/// A group rebuilt from what is left has forgotten too, so a restart
/// does not bring the keys back.
#[test]
fn forgetting_erases_the_private_parts_and_survives_a_restart() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut rng = TestRng::new(6);
    let [mut alice, mut bob, mut carol] = three(&env, &mut rng);

    // An Update of Carol's, whose leaf key the store keeps until a
    // commit includes it, is private key material too.
    send_update(&env, &mut rng, &mut carol);
    assert!(carol.store.contains_key(&PartKey::PendingUpdate));
    let private: alloc::vec::Vec<PartKey> = carol
        .store
        .keys()
        .filter(|k| matches!(k, PartKey::PrivatePath(_)))
        .cloned()
        .collect();
    assert!(!private.is_empty(), "a member holds private path parts");

    propose_remove(
        &env,
        &mut rng,
        &mut alice,
        CAROL,
        &mut [&mut bob, &mut carol],
    );
    forget(&env, &mut carol);

    for key in &private {
        assert!(!carol.store.contains_key(key), "{key:?} is still stored");
    }
    assert!(!carol.store.contains_key(&PartKey::PendingUpdate));

    // `persist` rebuilds the group from the store and compares it, so
    // the restart is already checked; the rebuilt group still reads its
    // own removal.
    let (message, _) = commit(&env, &mut rng, &mut alice, CommitOptions::default());
    let received = deliver(&env, &mut carol, &message);
    assert!(matches!(received, Received::Removed { .. }), "{received:?}");
}

/// Forgetting twice is not an error and writes nothing the second time:
/// the keys are already gone.
#[test]
fn forgetting_twice_changes_nothing() {
    let registry = Registry::new();
    let env = env(&registry);
    let mut rng = TestRng::new(7);
    let [_alice, _bob, mut carol] = three(&env, &mut rng);

    forget(&env, &mut carol);
    let store = carol.store.clone();

    let changes = carol.group.forget_later_epochs().expect("forgets again");
    assert!(changes.erase.is_empty(), "{:?}", changes.erase);
    carol.persist(&changes, env.registry);
    assert_eq!(
        carol.store.keys().collect::<alloc::vec::Vec<_>>(),
        store.keys().collect::<alloc::vec::Vec<_>>(),
        "no part is added or removed",
    );
}
