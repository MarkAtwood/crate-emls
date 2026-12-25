//! What a commit reports: `Received::Commit` names the committer, says
//! whether the commit was external, and carries its authenticated data and
//! every proposal it applied with the proposal's sender, for a commit
//! received and for the member's own commit merged; a hub's
//! `Verdict::Commit` says the same. A removed member learns from
//! `Received::Removed` who removed it, who committed, and the commit's
//! authenticated data.

extern crate alloc;

mod common;

use common::{Member, commit, credential, deliver, group_info, key_package, ops, propose, three};
use emls::Env;
use emls::group::CommittedProposal;
use emls::group::{CommitOptions, ExternalJoinParams, Group, NoPsks, Received};
use emls::hub::{HubGroup, Verdict};
use emls::messages::{Capabilities, Extensions, MlsMessage, Proposal, Sender};
use emls::registry::Registry;
use emls::state::Policy;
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

/// A proposal from `sender`, as a commit report lists it, committed by
/// value.
fn from(sender: Sender, proposal: Proposal) -> CommittedProposal {
    CommittedProposal {
        sender,
        proposal,
        reference: None,
    }
}

/// Alice commits, with authenticated data, Bob's cached Remove of Carol
/// and her own Add of Dave. Bob's report and Alice's own merge name Alice
/// as committer and list both proposals with their senders, and Bob's,
/// committed by reference, with its reference; Carol learns that Bob
/// removed her in Alice's commit.
#[test]
fn a_commit_reports_its_committer_data_and_proposals() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let remove = Proposal::Remove(LeafIndex(2));
    let by_bob = propose(&env, rng, &mut bob, remove.clone());
    for m in [&mut alice, &mut carol] {
        deliver(&env, m, &by_bob);
    }
    let reference = alice
        .group
        .state()
        .proposals()
        .next()
        .expect("Bob's proposal is cached")
        .0
        .clone();
    let (dave, _) = key_package(&env, rng, "dave");
    let add = Proposal::Add(Box::new(dave.key_package));

    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![add.clone()],
                authenticated_data: b"why".to_vec(),
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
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
    let (merged, _) = alice.group.merge(out.staged).expect("merges");

    let expected = vec![
        CommittedProposal {
            reference: Some(reference),
            ..from(Sender::Member(LeafIndex(1)), remove)
        },
        from(Sender::Member(LeafIndex(0)), add),
    ];
    for received in [merged, deliver(&env, &mut bob, &out.message)] {
        let Received::Commit {
            committer,
            external,
            authenticated_data,
            proposals,
            added,
            removed,
            ..
        } = received
        else {
            panic!("expected a commit, got {received:?}")
        };
        assert_eq!(committer, LeafIndex(0));
        assert!(!external);
        assert_eq!(authenticated_data, b"why");
        assert_eq!(proposals, expected);
        assert_eq!(added, [LeafIndex(2)]);
        assert_eq!(removed, [LeafIndex(2)]);
    }
    let Received::Removed {
        remover: got_remover,
        committer: got_committer,
        authenticated_data: got_authenticated_data,
        ..
    } = deliver(&env, &mut carol, &out.message)
    else {
        panic!("not Received::Removed")
    };
    assert_eq!(
        (got_remover, got_committer, got_authenticated_data,),
        (
            Sender::Member(LeafIndex(1)),
            Sender::Member(LeafIndex(0)),
            b"why".to_vec(),
        )
    );
}

/// Joins `alice`'s group by external commit with `old`'s key and
/// credential `name`, with authenticated data `hi`, resyncing `resync`
/// if given.
fn join_external(
    env: &Env<'_>,
    rng: &mut TestRng,
    alice: &Member,
    old: &Member,
    name: &str,
    resync: Option<LeafIndex>,
) -> MlsMessage {
    let gi = group_info(env, alice, true);
    let public = old
        .group
        .state()
        .tree()
        .leaf(old.group.own_leaf())
        .expect("a leaf")
        .signature_key
        .clone();
    let step = Group::join_external(
        env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: credential(name),
            signature_key: public,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync,
            authenticated_data: b"hi".to_vec(),
            policy: Policy::default(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .expect("the join starts");
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &old.sig,
        },
    )
    .expect("the join completes")
    .message
}

/// Bob resyncs by external commit, replacing his own leaf: Alice, Carol
/// and a hub report an external commit by the joiner at his new leaf (his
/// old one, freed by the commit's Remove and filled again), and Bob's old
/// group learns that the joiner's commit removed it.
#[test]
fn an_external_commit_reports_the_joiner_and_a_resync_removes_the_old_leaf() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let gi = group_info(&env, &alice, true);
    let (hub, _) = HubGroup::from_group_info(&env, &gi, None, Policy::default()).expect("follows");
    let message = join_external(&env, rng, &alice, &bob, "bob", Some(LeafIndex(1)));

    let Verdict::Commit {
        committer: hub_committer,
        external: hub_external,
        authenticated_data: hub_data,
        proposals: hub_proposals,
        ..
    } = hub.validate(&env, &message, None).expect("valid").verdict
    else {
        panic!("expected a commit")
    };
    let Received::Commit {
        committer,
        external,
        authenticated_data,
        proposals,
        removed,
        ..
    } = deliver(&env, &mut alice, &message)
    else {
        panic!("expected a commit")
    };
    assert!(external && hub_external);
    assert_eq!(committer, LeafIndex(1));
    assert_eq!(hub_committer, committer);
    assert_eq!(authenticated_data, b"hi");
    assert_eq!(hub_data, authenticated_data);
    assert_eq!(removed, [LeafIndex(1)]);
    assert_eq!(proposals.len(), 2);
    assert!(matches!(proposals[0].proposal, Proposal::ExternalInit(_)));
    assert_eq!(
        proposals[1],
        from(Sender::NewMemberCommit, Proposal::Remove(LeafIndex(1)))
    );
    assert!(
        proposals
            .iter()
            .all(|p| p.sender == Sender::NewMemberCommit)
    );
    assert_eq!(hub_proposals, proposals);
    assert!(matches!(
        deliver(&env, &mut carol, &message),
        Received::Commit { external: true, .. }
    ));
    let Received::Removed {
        remover: got_remover,
        committer: got_committer,
        authenticated_data: got_authenticated_data,
        ..
    } = bob
        .group
        .process(&env, &message, &NoPsks)
        .expect("processes")
        .0
    else {
        panic!("not Received::Removed")
    };
    assert_eq!(
        (got_remover, got_committer, got_authenticated_data,),
        (
            Sender::NewMemberCommit,
            Sender::NewMemberCommit,
            b"hi".to_vec(),
        )
    );
}

/// A Remove a member commits by value names the committer as remover,
/// although another member's proposal comes first in the commit.
#[test]
fn a_remove_by_value_names_the_committer_as_remover() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let (dave, _) = key_package(&env, rng, "dave");
    let by_carol = propose(
        &env,
        rng,
        &mut carol,
        Proposal::Add(Box::new(dave.key_package)),
    );
    for m in [&mut alice, &mut bob] {
        deliver(&env, m, &by_carol);
    }
    let (message, _) = commit(
        &env,
        rng,
        &mut bob,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(0))],
            ..CommitOptions::default()
        },
    );
    let Received::Removed {
        remover: got_remover,
        committer: got_committer,
        authenticated_data: got_authenticated_data,
        ..
    } = alice
        .group
        .process(&env, &message, &NoPsks)
        .expect("processes")
        .0
    else {
        panic!("not Received::Removed")
    };
    assert_eq!(
        (got_remover, got_committer, got_authenticated_data,),
        (
            Sender::Member(LeafIndex(1)),
            Sender::Member(LeafIndex(1)),
            vec![],
        )
    );
}
