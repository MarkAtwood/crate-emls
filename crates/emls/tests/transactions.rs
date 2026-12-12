//! The two-phase operations: a transaction that is dropped leaves the
//! group exactly as it was, and one that is applied changes the group as
//! its changes say, so persisting them rebuilds the group.
//!
//! - Every two-phase operation of a member (process, send, stage, merge)
//!   and of a hub (apply) leaves the group unchanged when its transaction
//!   is dropped, for application data, proposals and commits, sent as
//!   PrivateMessages so that each one consumes a ratchet key.
//! - Applied, each one's changes rebuild the group from the store.
//! - A commit that removes the member yields a transaction whose changes
//!   delete the group's parts, guarded by its version, and whose apply
//!   leaves the group as it was.
//! - Merging a commit already staged does not consume its handshake key a
//!   second time: the ratchet stays where later messages left it.

extern crate alloc;

mod common;

use common::{Member, group_info, ops, three};
use emls::group::{CommitOptions, NoPsks, Received};
use emls::hub::HubGroup;
use emls::messages::{Extensions, MlsMessage, Proposal, WireFormat};
use emls::registry::Registry;
use emls::secret_tree::RatchetKind;
use emls::state::{Changes, PartKey, Policy, Transaction};
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// Evaluates `$prepare`, a two-phase operation on `$group` (bound to
/// `$g` inside it), drops its transaction and asserts that the group is
/// unchanged; then evaluates it again and returns that transaction.
macro_rules! drop_then_prepare {
    ($group:expr, |$g:ident| $prepare:expr) => {{
        let before = $group.state().clone();
        {
            let $g = &mut $group;
            let dropped = $prepare.expect("the operation prepares");
            assert!(!dropped.changes().is_empty(), "the operation changes parts");
            drop(dropped);
        }
        assert_eq!(
            $group.state(),
            &before,
            "a dropped transaction changed the group"
        );
        let $g = &mut $group;
        $prepare.expect("the operation prepares again")
    }};
}

/// Applies `tx`, returning its result and the changes it made.
fn apply<O>(tx: Transaction<'_, O>) -> (O, Changes) {
    let changes = tx.changes().clone();
    (tx.apply(), changes)
}

/// Sends `proposal` from `member` as a PrivateMessage through the
/// two-phase form, checking it as [`drop_then_prepare`] does.
fn propose_privately(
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
    let tx = drop_then_prepare!(member.group, |g| g.prepare_send(
        env,
        rng,
        unsigned.clone(),
        signature.clone(),
        0
    ));
    let (out, changes) = apply(tx);
    member.persist(&changes, env.registry);
    assert!(
        out.proposal_ref.is_some(),
        "a sent proposal has a reference"
    );
    out.message
}

/// Receives `message` at `member` through the two-phase form.
fn receive(env: &Env<'_>, member: &mut Member, message: &MlsMessage) -> Received {
    let tx = drop_then_prepare!(member.group, |g| g.prepare_process(env, message, &NoPsks));
    let (received, changes) = apply(tx);
    member.persist(&changes, env.registry);
    received
}

/// The scenario described in the module documentation, for a member.
#[test]
fn member_transactions_apply_or_leave_the_group_unchanged() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(17);
    let [mut alice, mut bob, mut carol] = three(&env, rng);

    // Application data, sent and received.
    let unsigned = alice
        .group
        .frame_application(&env, b"hello".to_vec(), Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&alice.sig, &unsigned.request().content)
        .expect("signs");
    let tx = drop_then_prepare!(alice.group, |g| g.prepare_send(
        &env,
        rng,
        unsigned.clone(),
        signature.clone(),
        0
    ));
    let (sent, changes) = apply(tx);
    alice.persist(&changes, env.registry);
    assert!(sent.proposal_ref.is_none());
    let received = receive(&env, &mut bob, &sent.message);
    assert!(matches!(received, Received::Application { ref data, .. } if data == b"hello"));

    // Alice proposes to remove Carol; Bob caches it.
    let proposal = propose_privately(&env, rng, &mut alice, Proposal::Remove(LeafIndex(2)));
    assert!(matches!(
        receive(&env, &mut bob, &proposal),
        Received::Proposal { .. }
    ));
    assert!(matches!(
        receive(&env, &mut carol, &proposal),
        Received::Proposal { .. }
    ));

    // Bob commits it as a PrivateMessage, stages and merges it.
    let step = bob
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                wire_format: WireFormat::PRIVATE_MESSAGE,
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
    let signer = emls::step::KeySigner {
        ops: ops(),
        key: &bob.sig,
    };
    let out = emls::step::drive(step, &env, rng, &signer).expect("commit completes");
    let tx = drop_then_prepare!(bob.group, |g| g.prepare_stage(&out.staged));
    let ((), changes) = apply(tx);
    bob.persist(&changes, env.registry);
    let tx = drop_then_prepare!(bob.group, |g| g.prepare_merge(out.staged.clone()));
    let (merged, changes) = apply(tx);
    bob.persist(&changes, env.registry);
    assert!(matches!(merged, Received::Commit { epoch: 2, .. }));

    // Alice follows it; Carol, removed, gets a transaction whose changes
    // delete her group's parts if the store holds her copy's version, and
    // that leaves her group as it was.
    assert!(matches!(
        receive(&env, &mut alice, &out.message),
        Received::Commit { epoch: 2, .. }
    ));
    let before = common::copy(&env, &carol.group);
    let tx = carol
        .group
        .prepare_process(&env, &out.message, &NoPsks)
        .expect("processes");
    assert!(matches!(*tx.output(), Received::Removed { .. }));
    let deletion = tx.changes();
    assert!(deletion.replace && deletion.put.is_empty() && deletion.erase.is_empty());
    assert!(deletion.base_version.is_some());
    assert!(matches!(tx.apply(), Received::Removed { .. }));
    assert_eq!(carol.group, before);
    common::agree(&env, &[&alice, &bob]);
}

/// A hub's transaction for a proposal leaves its group unchanged when
/// dropped, and its changes rebuild the group when applied.
#[test]
fn hub_transactions_apply_or_leave_the_group_unchanged() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(19);
    let [mut alice, _bob, _carol] = three(&env, rng);
    let info = group_info(&env, &alice, true);
    let (mut hub, changes) =
        HubGroup::from_group_info(&env, &info, None, Policy::default()).expect("follows");
    let mut store = alloc::collections::BTreeMap::new();
    changes.apply_to(&mut store);

    let proposal = common::propose(&env, rng, &mut alice, Proposal::Remove(LeafIndex(2)));
    let staged = hub.validate(&env, &proposal, None).expect("validates");
    let tx = drop_then_prepare!(hub, |h| h.prepare_apply(staged.clone()));
    let ((), changes) = apply(tx);
    changes.apply_to(&mut store);
    let rebuilt = HubGroup::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
        .expect("the store rebuilds");
    assert_eq!(rebuilt, hub);
    assert_eq!(hub.state().proposals().len(), 1);
}

/// Merging a staged PrivateMessage commit after another handshake message
/// leaves the old epoch's handshake ratchet where that message left it:
/// staging consumed the commit's key, and merging does not consume it
/// again, which would roll the ratchet back to a key already used.
#[test]
fn merging_a_staged_commit_keeps_later_handshake_keys() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(23);
    let [mut alice, _bob, _carol] = three(&env, rng);
    let epoch = alice.group.state().epoch();
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                wire_format: WireFormat::PRIVATE_MESSAGE,
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
    let signer = emls::step::KeySigner {
        ops: ops(),
        key: &alice.sig,
    };
    let out = emls::step::drive(step, &env, rng, &signer).expect("commit completes");
    let changes = alice.group.stage(&out.staged).expect("stages");
    alice.persist(&changes, env.registry);
    let _ = propose_privately(&env, rng, &mut alice, Proposal::Remove(LeafIndex(2)));

    let handshake = PartKey::Ratchet(epoch, LeafIndex(0), RatchetKind::Handshake);
    let ratchet = |member: &Member| {
        member
            .group
            .state()
            .to_parts()
            .expect("encodes")
            .put
            .into_iter()
            .find(|(k, _)| *k == handshake)
            .map(|(_, v)| v)
            .expect("the sender's handshake ratchet is kept")
    };
    let before = ratchet(&alice);
    let (_, changes) = alice.group.merge(out.staged).expect("merges");
    alice.persist(&changes, env.registry);
    assert_eq!(alice.group.state().epoch(), epoch + 1);
    assert_eq!(ratchet(&alice), before);
}

/// A staged value belongs to the group it was made in. Two groups at the
/// same epoch: a commit Alice made in one is refused by the other with
/// [`Check::GroupId`] when staged or merged, and a commit a hub of the
/// first group validated is refused by a hub of the second when applied.
/// Each refusing group is unchanged.
#[test]
fn a_staged_value_is_refused_by_another_group() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(87);
    let one = common::create(&env, rng, b"group-one", "alice", Extensions::default());
    let mut two = common::create(&env, rng, b"group-two", "alice", Extensions::default());
    assert_eq!(one.group.state().epoch(), two.group.state().epoch());
    let (one_info, two_info) = (group_info(&env, &one, true), group_info(&env, &two, true));
    let (one_hub, _) =
        HubGroup::from_group_info(&env, &one_info, None, Policy::default()).expect("follows");
    let (mut two_hub, _) =
        HubGroup::from_group_info(&env, &two_info, None, Policy::default()).expect("follows");

    let step = one
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &one.sig,
        },
    )
    .expect("commit completes");

    let before = common::copy(&env, &two.group);
    assert_eq!(
        two.group.prepare_stage(&out.staged).map(|_| ()).err(),
        Some(Error::Check(Check::GroupId))
    );
    assert_eq!(
        two.group
            .prepare_merge(out.staged.clone())
            .map(|_| ())
            .err(),
        Some(Error::Check(Check::GroupId))
    );
    assert_eq!(two.group, before);

    let staged = one_hub
        .validate(&env, &out.message, None)
        .expect("the first group's hub accepts the commit");
    let before = two_hub.clone();
    assert_eq!(
        two_hub.prepare_apply(staged).map(|_| ()).err(),
        Some(Error::Check(Check::GroupId))
    );
    assert_eq!(two_hub, before);
}

/// Makes a commit from `member` as a PrivateMessage, without staging it.
fn private_commit(env: &Env<'_>, rng: &mut TestRng, member: &Member) -> emls::group::CommitOutput {
    let step = member
        .group
        .commit(
            env,
            rng,
            CommitOptions {
                wire_format: WireFormat::PRIVATE_MESSAGE,
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
    let signer = KeySigner {
        ops: ops(),
        key: &member.sig,
    };
    drive(step, env, rng, &signer).expect("commit completes")
}

/// `commit` takes the group by shared reference, so a member can send
/// while its commit is being signed. A commit's handshake key update is
/// applied when it is staged only if nothing it consumes was consumed in
/// between (RFC 9420 §9.1: a key and nonce are used once):
///
/// - In a fresh epoch the commit derives Alice's leaf secret. An
///   application message sent before staging derives it too, so staging
///   and merging are refused with [`Check::KeysUsed`] and Alice is
///   unchanged.
/// - Once her handshake ratchet exists (she staged another commit of the
///   epoch), an application message sent before staging touches only her
///   application ratchet: the commit stages and
///   merges, and her application ratchet is not rolled back, so Bob
///   accepts both application messages and the commit.
/// - A handshake message sent before staging consumes the commit's
///   handshake key, so staging is refused with [`Check::KeysUsed`].
#[test]
fn a_commit_is_not_staged_over_keys_used_since_it_was_made() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(88);
    let [mut alice, mut bob, _carol] = three(&env, rng);

    let out = private_commit(&env, rng, &alice);
    let _ = common::send_app(&env, rng, &mut alice, b"meanwhile");
    let before = common::copy(&env, &alice.group);
    assert_eq!(
        alice.group.prepare_stage(&out.staged).map(|_| ()).err(),
        Some(Error::Check(Check::KeysUsed))
    );
    assert_eq!(
        alice.group.prepare_merge(out.staged).map(|_| ()).err(),
        Some(Error::Check(Check::KeysUsed))
    );
    assert_eq!(alice.group, before);

    let earlier = private_commit(&env, rng, &alice);
    let changes = alice.group.stage(&earlier.staged).expect("stages");
    alice.persist(&changes, env.registry);
    let out = private_commit(&env, rng, &alice);
    let first = common::send_app(&env, rng, &mut alice, b"first");
    let changes = alice.group.stage(&out.staged).expect("stages");
    alice.persist(&changes, env.registry);
    let second = common::send_app(&env, rng, &mut alice, b"second");
    for message in [&first, &second] {
        assert!(matches!(
            receive(&env, &mut bob, message),
            Received::Application { .. }
        ));
    }
    let (_, changes) = alice.group.merge(out.staged).expect("merges");
    alice.persist(&changes, env.registry);
    assert!(matches!(
        receive(&env, &mut bob, &out.message),
        Received::Commit { .. }
    ));

    let earlier = private_commit(&env, rng, &alice);
    let changes = alice.group.stage(&earlier.staged).expect("stages");
    alice.persist(&changes, env.registry);
    let out = private_commit(&env, rng, &alice);
    let _ = propose_privately(&env, rng, &mut alice, Proposal::Remove(LeafIndex(2)));
    assert_eq!(
        alice.group.prepare_stage(&out.staged).map(|_| ()).err(),
        Some(Error::Check(Check::KeysUsed))
    );
}
