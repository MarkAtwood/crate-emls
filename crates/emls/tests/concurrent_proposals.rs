//! Members propose at the same time, and the proposals conflict: two
//! Removes of one member, two Adds of one KeyPackage. A default commit,
//! which includes every cached proposal, leaves out the ones that would
//! make the list invalid (RFC 9420 §12.2, §12.4) instead of failing, and
//! reports them; everyone follows the commit. Among conflicting
//! proposals it keeps those RFC 9420 prefers: a Remove over an Update, the
//! most recent Update of a leaf, and any other proposal over a ReInit.
//! The caller's own proposals follow the kept ones, and a cached proposal
//! that conflicts only with them is refused.

extern crate alloc;

mod common;

use common::{Member, SUITE, agree, commit, deliver, key_package, ops, propose, three};
use emls::group::{CachedProposalMode, CommitOptions, LeafChange, Received};
use emls::messages::{
    MlsMessage, PreSharedKeyId, Proposal, ProposalRef, ProtocolVersion, Psk, ReInit, WireFormat,
};
use emls::registry::Registry;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Env, group::NoPsks};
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

/// Sends `proposal` from `member`, returning the message and the
/// reference it is cached under.
fn propose_with_ref(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    proposal: Proposal,
) -> (MlsMessage, ProposalRef) {
    let unsigned = member
        .group
        .frame_proposal(env, proposal, WireFormat::PUBLIC_MESSAGE, Vec::new())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    (
        sent.message,
        sent.proposal_ref.expect("a proposal's reference"),
    )
}

/// Cached proposals are exposed in arrival order, not reference order:
/// the proposal Alice receives second, whose reference sorts first, is
/// second in arrival order and first in reference order.
#[test]
fn cached_proposals_are_listed_in_arrival_order() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(70);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let (bob_message, bob_ref) =
        propose_with_ref(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    let (carol_message, carol_ref) =
        propose_with_ref(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));

    // Deliver the larger reference first, so reference order and arrival
    // order are opposites.
    let (first_message, first_ref, second_message, second_ref) = if bob_ref > carol_ref {
        (bob_message, bob_ref, carol_message, carol_ref)
    } else {
        (carol_message, carol_ref, bob_message, bob_ref)
    };
    for message in [&first_message, &second_message] {
        assert!(matches!(
            deliver(&env, &mut alice, message),
            Received::Proposal { .. }
        ));
    }

    let arrived: Vec<_> = alice
        .group
        .state()
        .proposals_in_arrival_order()
        .map(|(reference, cached)| (reference.clone(), cached.arrival))
        .collect();
    assert_eq!(arrived, [(first_ref.clone(), 1), (second_ref.clone(), 2)]);
    let by_reference: Vec<_> = alice
        .group
        .state()
        .proposals()
        .map(|(reference, _)| reference.clone())
        .collect();
    assert_eq!(by_reference, [second_ref, first_ref]);
}

/// All-or-fail mode does not fall back to a largest valid subset: two
/// cached Removes of one member fail the whole Commit, where the default
/// mode keeps one and reports the other as skipped.
#[test]
fn all_or_error_mode_fails_on_conflicting_cached_proposals() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(71);
    let [mut alice, _bob, mut carol] = three(&env, rng);
    let _from_alice = propose(&env, rng, &mut alice, Proposal::Remove(LeafIndex(1)));
    let from_carol = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    deliver(&env, &mut alice, &from_carol);

    let refused = alice
        .group
        .commit_all_cached(&env, rng, CommitOptions::default(), &NoPsks)
        .map(drop);
    assert_eq!(
        refused,
        Err(emls::Error::Check(emls::error::Check::DuplicateLeafChange))
    );
}

/// All-or-error mode does not silently omit a cached PSK the committer
/// cannot resolve: the default skips it, all-or-error fails the Commit.
#[test]
fn all_or_error_mode_does_not_skip_an_unknown_psk() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(72);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let id = PreSharedKeyId::with_fresh_nonce(
        &env,
        rng,
        SUITE,
        Psk::External {
            psk_id: b"not in NoPsks".to_vec(),
        },
    )
    .expect("a PSK id");
    let proposal = propose(&env, rng, &mut bob, Proposal::Psk(id));
    deliver(&env, &mut alice, &proposal);

    let out = drive(
        alice
            .group
            .commit(&env, rng, CommitOptions::default(), &NoPsks)
            .expect("the default skips the PSK"),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("the default commits the rest");
    assert_eq!(out.skipped.len(), 1);

    let refused = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                cached_proposal_mode: CachedProposalMode::AllOrError,
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .map(drop);
    assert_eq!(
        refused,
        Err(emls::Error::Check(emls::error::Check::PskUnknown))
    );
}

/// Alice and Carol both propose removing Bob, and each sees the other's
/// proposal. Alice's default commit removes Bob once, leaves the other
/// Remove out and reports it, and Carol follows.
#[test]
fn two_removes_of_one_member() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(61);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let from_alice = propose(&env, rng, &mut alice, Proposal::Remove(LeafIndex(1)));
    let from_carol = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    deliver(&env, &mut alice, &from_carol);
    deliver(&env, &mut carol, &from_alice);
    deliver(&env, &mut bob, &from_alice);
    deliver(&env, &mut bob, &from_carol);

    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("a valid subset of the cached proposals");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("completes");
    assert_eq!(out.skipped.len(), 1);
    let _ = alice.group.stage(&out.staged).expect("stages");
    let _ = alice.group.merge(out.staged).expect("merges");
    assert!(matches!(
        deliver(&env, &mut carol, &out.message),
        Received::Commit { removed, .. } if removed == [LeafIndex(1)]
    ));
    assert!(matches!(
        bob.group.process(&env, &out.message, &NoPsks),
        Ok((Received::Removed { .. }, _))
    ));
    agree(&env, &[&alice, &carol]);
}

/// Alice and Carol both propose adding Dave with the same KeyPackage.
/// Carol's default commit adds Dave once and reports the other Add.
#[test]
fn two_adds_of_one_key_package() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(62);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let (dave, _) = key_package(&env, rng, "dave");
    let add = Proposal::Add(Box::new(dave.key_package));
    let from_alice = propose(&env, rng, &mut alice, add.clone());
    let from_carol = propose(&env, rng, &mut carol, add);
    for m in [&from_alice, &from_carol] {
        deliver(&env, &mut bob, m);
    }
    deliver(&env, &mut carol, &from_alice);
    deliver(&env, &mut alice, &from_carol);
    let (message, welcome) = commit(&env, rng, &mut carol, CommitOptions::default());
    assert!(welcome.is_some());
    assert!(matches!(
        deliver(&env, &mut alice, &message),
        Received::Commit { added, .. } if added.len() == 1
    ));
    deliver(&env, &mut bob, &message);
    agree(&env, &[&alice, &bob, &carol]);
}

/// Without conflicts every cached proposal is committed and nothing is
/// reported.
#[test]
fn compatible_proposals_are_all_committed() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(63);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let (dave, _) = key_package(&env, rng, "dave");
    let add = propose(
        &env,
        rng,
        &mut carol,
        Proposal::Add(Box::new(dave.key_package)),
    );
    let remove = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    deliver(&env, &mut alice, &add);
    deliver(&env, &mut alice, &remove);
    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("completes");
    assert!(out.skipped.is_empty());
    let _ = alice.group.merge(out.staged).expect("merges");
    deliver(&env, &mut bob, &add);
    assert!(matches!(
        deliver(&env, &mut bob, &out.message),
        Received::Commit { added, removed, .. } if added.len() == 1 && removed == [LeafIndex(2)]
    ));
    agree(&env, &[&alice, &bob]);
}

/// Signs and sends an Update of `member`'s leaf.
fn update(env: &Env<'_>, rng: &mut TestRng, member: &mut Member) -> MlsMessage {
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
            Vec::new(),
        )
        .expect("frames");
    let unsigned = drive(step, env, rng, &signer).expect("signs");
    let signature = emls::step::Signer::sign(&signer, &unsigned.request().content).expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent.message
}

/// Delivers `messages`, proposals, in order to a copy of `committer`,
/// persisting each, then has it make a default commit. Returns the
/// proposals' references in delivery order and the references the commit
/// left out.
fn commit_after(
    env: &Env<'_>,
    rng: &mut TestRng,
    committer: &Member,
    messages: &[&MlsMessage],
) -> (
    Vec<emls::messages::ProposalRef>,
    Vec<emls::messages::ProposalRef>,
) {
    let mut copy = Member {
        group: common::copy(env, &committer.group),
        sig: committer.sig.clone(),
        store: committer.store.clone(),
    };
    let references = messages
        .iter()
        .map(|m| match deliver(env, &mut copy, m) {
            Received::Proposal { reference, .. } => reference,
            other => panic!("a proposal, not {other:?}"),
        })
        .collect();
    let step = copy
        .group
        .commit(env, rng, CommitOptions::default(), &NoPsks)
        .expect("a valid subset of the cached proposals");
    let out = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &committer.sig,
        },
    )
    .expect("completes");
    (references, out.skipped)
}

/// RFC 9420 §12.2: of several Updates of one leaf the committer "SHOULD
/// prefer ... the most recent Update". Bob sends two Updates; whichever
/// Alice receives last is committed and the other left out, in both
/// delivery orders, so the choice does not follow the references' order;
/// receiving the earlier one again does not make it the more recent.
#[test]
fn the_most_recent_update_of_a_leaf_is_committed() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(64);
    let [alice, mut bob, _carol] = three(&env, rng);
    let first = update(&env, rng, &mut bob);
    let second = update(&env, rng, &mut bob);
    for order in [[&first, &second], [&second, &first]] {
        let (references, skipped) = commit_after(&env, rng, &alice, &order);
        assert_eq!(skipped, [references[0].clone()], "the earlier Update");
    }
    // A proposal delivered again keeps the time it first arrived.
    let (references, skipped) = commit_after(&env, rng, &alice, &[&first, &second, &first]);
    assert_eq!(skipped, [references[0].clone()], "the first Update, again");
}

/// RFC 9420 §12.2: the committer "SHOULD prefer any Remove received" over
/// an Update of the same leaf. Bob updates his leaf and Carol proposes
/// removing him; in either delivery order Alice commits the Remove.
#[test]
fn a_remove_is_preferred_to_an_update_of_its_leaf() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(65);
    let [alice, mut bob, mut carol] = three(&env, rng);
    let updated = update(&env, rng, &mut bob);
    let removed = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    for (order, update_at) in [([&updated, &removed], 0), ([&removed, &updated], 1)] {
        let (references, skipped) = commit_after(&env, rng, &alice, &order);
        assert_eq!(skipped, [references[update_at].clone()], "the Update");
    }
}

/// RFC 9420 §12.2: a committer that has received other proposals "SHOULD
/// prefer them over the ReInit proposal". Bob proposes a ReInit and Carol
/// an Add; in either delivery order Alice commits the Add and leaves the
/// ReInit for a later epoch.
#[test]
fn other_proposals_are_preferred_to_a_reinit() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(66);
    let [alice, mut bob, mut carol] = three(&env, rng);
    let reinit = propose(
        &env,
        rng,
        &mut bob,
        Proposal::ReInit(ReInit {
            group_id: b"reinit-later".to_vec(),
            version: ProtocolVersion::MLS10,
            cipher_suite: SUITE,
            extensions: emls::messages::Extensions::default(),
        }),
    );
    let (dave, _) = key_package(&env, rng, "dave");
    let add = propose(
        &env,
        rng,
        &mut carol,
        Proposal::Add(Box::new(dave.key_package)),
    );
    for (order, reinit_at) in [([&reinit, &add], 0), ([&add, &reinit], 1)] {
        let (references, skipped) = commit_after(&env, rng, &alice, &order);
        assert_eq!(skipped, [references[reinit_at].clone()], "the ReInit");
    }
}

/// A committer that falls back to a valid subset of its cached proposals
/// checks each proposal on its own once, not once per trial list. With
/// twelve cached Adds and two Removes of Bob, Alice's default commit
/// keeps the Adds and one Remove; it verifies a number of signatures
/// linear in the proposals (two per Add, at the first try, the fallback's
/// own check and the final list), where checking every candidate again
/// in each trial would verify a number quadratic in them.
#[test]
fn the_fallback_checks_each_proposal_once() {
    const ADDS: usize = 12;
    let registry = Registry::new();
    let crypto = common::counting::counting();
    let env = Env {
        crypto: &crypto,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(66);
    let [mut alice, _bob, mut carol] = three(&env, rng);
    for i in 0..ADDS {
        let (kp, _) = key_package(&env, rng, &alloc::format!("joiner {i}"));
        let add = propose(
            &env,
            rng,
            &mut carol,
            Proposal::Add(Box::new(kp.key_package)),
        );
        deliver(&env, &mut alice, &add);
    }
    let from_alice = propose(&env, rng, &mut alice, Proposal::Remove(LeafIndex(1)));
    let from_carol = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    deliver(&env, &mut alice, &from_carol);
    let _ = from_alice;

    crypto.take_verified();
    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("a valid subset of the cached proposals");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commit completes");
    assert_eq!(out.skipped.len(), 1, "one Remove of Bob is left out");
    let verified = crypto.take_verified();
    assert!(
        verified <= 8 * ADDS,
        "{verified} signatures verified for {ADDS} Adds"
    );
}

/// When the cached proposals conflict and the caller adds its own, the
/// commit keeps the valid cached ones, then the caller's: Alice commits
/// one of the two cached Removes of Bob and her own Add of Dave, reports
/// the other Remove, and Carol follows.
#[test]
fn cached_conflicts_with_proposals_by_value() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(64);
    let [mut alice, _bob, mut carol] = three(&env, rng);
    let from_alice = propose(&env, rng, &mut alice, Proposal::Remove(LeafIndex(1)));
    let from_carol = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    deliver(&env, &mut alice, &from_carol);
    deliver(&env, &mut carol, &from_alice);
    let (dave, _) = key_package(&env, rng, "dave");
    let options = CommitOptions {
        proposals: vec![Proposal::Add(Box::new(dave.key_package))],
        ..CommitOptions::default()
    };
    let step = alice
        .group
        .commit(&env, rng, options, &NoPsks)
        .expect("a valid subset of the cached proposals and Alice's own");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("completes");
    assert_eq!(out.skipped.len(), 1);
    let _ = alice.group.merge(out.staged).expect("merges");
    assert!(matches!(
        deliver(&env, &mut carol, &out.message),
        Received::Commit { added, removed, .. }
            if added.len() == 1 && removed == [LeafIndex(1)]
    ));
    agree(&env, &[&alice, &carol]);
}

/// A cached proposal that conflicts only with the caller's own is not
/// left out but refused, as the caller's to resolve: Carol's cached
/// Remove of Bob against Alice's Remove of Bob by value.
#[test]
fn a_conflict_with_proposals_by_value_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(65);
    let [mut alice, _bob, mut carol] = three(&env, rng);
    let from_carol = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    deliver(&env, &mut alice, &from_carol);
    let options = CommitOptions {
        proposals: vec![Proposal::Remove(LeafIndex(1))],
        ..CommitOptions::default()
    };
    let refused = alice.group.commit(&env, rng, options, &NoPsks).map(drop);
    assert_eq!(
        refused,
        Err(emls::Error::Check(emls::error::Check::DuplicateLeafChange))
    );
}
