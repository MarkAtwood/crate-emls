//! A commit reports the cached proposals it did not cover, with their
//! senders, so that a member can send its own again in the new epoch
//! (RFC 9420 §12.4): the epoch change discards them. Receivers of the
//! commit and its committer, merging it, report the same.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, deliver, ops, propose, three};
use emls::Env;
use emls::group::{CommitOptions, CommitOutput, NoPsks, Received};
use emls::messages::{Proposal, ProposalRef, Sender};
use emls::registry::Registry;
use emls::state::CachedProposal;
use emls::step::{KeySigner, drive};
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

/// Makes a commit from `member` with `options`, without merging it.
fn make_commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &Member,
    options: CommitOptions,
) -> CommitOutput {
    let step = member
        .group
        .commit(env, rng, options, &NoPsks)
        .expect("commit starts");
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
    .expect("commit completes")
}

/// Merges `out` into `member`'s group, persisting it, and returns what
/// the merge reported.
fn merge(env: &Env<'_>, member: &mut Member, out: CommitOutput) -> Received {
    let (received, changes) = member.group.merge(out.staged).expect("merges");
    member.persist(&changes, env.registry);
    received
}

/// Cached proposals by reference, with their senders, without the order
/// they arrived in, which is each member's own.
type Contents = BTreeMap<ProposalRef, (Sender, Proposal)>;

/// Returns the senders and proposals of `cached`, the entries of a
/// proposal cache or of a commit's uncommitted proposals.
fn contents<'a>(
    cached: impl IntoIterator<Item = (&'a ProposalRef, &'a CachedProposal)>,
) -> Contents {
    cached
        .into_iter()
        .map(|(r, c)| (r.clone(), (c.sender, c.proposal.clone())))
        .collect()
}

/// Returns the proposals a commit reported it did not cover.
#[track_caller]
fn uncommitted(received: Received) -> Contents {
    match received {
        Received::Commit { uncommitted, .. } => contents(&uncommitted),
        other => panic!("expected a commit, got {other:?}"),
    }
}

/// Bob and Carol each propose an Add; Alice commits only a proposal of
/// her own by value. Every member reports both cached proposals, each
/// with its sender, and the new epoch caches neither.
#[test]
fn a_commit_without_cached_proposals_reports_them_all() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(91);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let (dave, _) = common::key_package(&env, rng, "dave");
    let (erin, _) = common::key_package(&env, rng, "erin");
    let from_bob = propose(
        &env,
        rng,
        &mut bob,
        Proposal::Add(Box::new(dave.key_package)),
    );
    let from_carol = propose(
        &env,
        rng,
        &mut carol,
        Proposal::Add(Box::new(erin.key_package)),
    );
    deliver(&env, &mut alice, &from_bob);
    deliver(&env, &mut alice, &from_carol);
    deliver(&env, &mut bob, &from_carol);
    deliver(&env, &mut carol, &from_bob);
    let cached = contents(alice.group.state().proposals());
    let senders: Vec<_> = cached.values().map(|(s, _)| *s).collect();
    assert_eq!(senders.len(), 2);
    assert!(senders.contains(&emls::messages::Sender::Member(LeafIndex(1))));
    assert!(senders.contains(&emls::messages::Sender::Member(LeafIndex(2))));

    let out = make_commit(
        &env,
        rng,
        &alice,
        CommitOptions {
            include_cached: false,
            ..CommitOptions::default()
        },
    );
    let message = out.message.clone();
    assert_eq!(uncommitted(merge(&env, &mut alice, out)), cached);
    assert_eq!(uncommitted(deliver(&env, &mut bob, &message)), cached);
    assert_eq!(uncommitted(deliver(&env, &mut carol, &message)), cached);
    for member in [&alice, &bob, &carol] {
        assert_eq!(member.group.state().proposals().len(), 0);
    }
}

/// Alice and Carol both propose removing Bob. Alice's default commit
/// covers one Remove and leaves the other out as invalid alongside it
/// (RFC 9420 §12.2); the one left out is the only one reported, by every
/// remaining member.
#[test]
fn a_commit_reports_exactly_the_proposals_it_left_out() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(92);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let from_alice = propose(&env, rng, &mut alice, Proposal::Remove(LeafIndex(1)));
    let from_carol = propose(&env, rng, &mut carol, Proposal::Remove(LeafIndex(1)));
    deliver(&env, &mut alice, &from_carol);
    deliver(&env, &mut carol, &from_alice);
    deliver(&env, &mut bob, &from_alice);
    deliver(&env, &mut bob, &from_carol);

    let out = make_commit(&env, rng, &alice, CommitOptions::default());
    assert_eq!(out.skipped.len(), 1);
    let mut expected = contents(alice.group.state().proposals());
    expected.retain(|r, _| out.skipped.contains(r));
    assert_eq!(expected.len(), 1);
    let message = out.message.clone();
    assert_eq!(uncommitted(merge(&env, &mut alice, out)), expected);
    assert_eq!(uncommitted(deliver(&env, &mut carol, &message)), expected);
    assert!(matches!(
        deliver(&env, &mut bob, &message),
        Received::Removed { .. }
    ));
}

/// A commit that covers every cached proposal reports none.
#[test]
fn a_commit_covering_every_proposal_reports_none() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(93);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let from_bob = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    deliver(&env, &mut alice, &from_bob);

    let out = make_commit(&env, rng, &alice, CommitOptions::default());
    let message = out.message.clone();
    assert_eq!(uncommitted(merge(&env, &mut alice, out)), BTreeMap::new());
    assert_eq!(
        uncommitted(deliver(&env, &mut bob, &message)),
        BTreeMap::new()
    );
}

/// A proposal that arrives after Alice made her commit, and before she
/// merges it, is not covered: the merge reports it.
#[test]
fn a_merge_reports_proposals_cached_after_the_commit_was_made() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(94);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let out = make_commit(&env, rng, &alice, CommitOptions::default());
    let from_bob = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    deliver(&env, &mut alice, &from_bob);
    let cached = contents(alice.group.state().proposals());
    assert_eq!(cached.len(), 1);

    assert_eq!(uncommitted(merge(&env, &mut alice, out)), cached);
}
