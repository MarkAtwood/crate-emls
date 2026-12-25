//! A member's tree keeps the tree hashes of its parent nodes between
//! epochs, so that a commit hashes only the nodes it changes. Through
//! every kind of change a group goes through (a path, Adds, an Update,
//! Removes, a reload from stored parts, an external join and a resync),
//! every hash each member's tree holds stays the one a tree without the
//! cache computes, and the root's is the group context's tree hash.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, agree, commit, credential, deliver, group_info, key_package, ops, three};
use emls::group::{CommitOptions, ExternalJoinParams, Group, JoinInput, NoPsks, Received};
use emls::messages::{
    Capabilities, Extensions, GroupInfo, MlsMessage, MlsMessageBody, Proposal, WireFormat,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, Signer, drive};
use emls::tree::{LeafIndex, NodeIndex};
use emls::{Env, group::LeafChange};
use emls_crypto::SignaturePrivateKey;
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

/// Asserts that every parent hash `member`'s tree has cached is the one
/// computed from its nodes alone, and that the tree hash is the group
/// context's.
#[track_caller]
fn assert_hashes_current(member: &Member) {
    let state = member.group.state();
    let tree = state.tree();
    let fresh = tree.tree_hashes(ops()).expect("the tree hashes");
    assert_eq!(
        tree.tree_hash(ops()).expect("the tree hashes"),
        state.context().tree_hash
    );
    assert_eq!(
        fresh[tree.size().root().0 as usize],
        state.context().tree_hash
    );
    for i in (1..tree.size().nodes()).step_by(2) {
        assert_eq!(
            tree.original_tree_hash(ops(), NodeIndex(i), &[])
                .expect("the tree hashes"),
            fresh[i as usize],
            "node {i}"
        );
    }
}

/// Checks every member's hashes and that they share the epoch.
#[track_caller]
fn check(env: &Env<'_>, members: &[&Member]) {
    for m in members {
        assert_hashes_current(m);
    }
    agree(env, members);
}

/// Delivers `message` to each of `members`.
fn deliver_all(env: &Env<'_>, members: &mut [&mut Member], message: &MlsMessage) {
    for m in members {
        deliver(env, m, message);
    }
}

/// Joins from `welcome` with the KeyPackage of `name`.
fn join(
    env: &Env<'_>,
    welcome: &MlsMessage,
    kp: &emls::key_package::NewKeyPackage,
    sig: SignaturePrivateKey,
) -> Member {
    let MlsMessageBody::Welcome(welcome) = &welcome.body else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        env,
        welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("joins");
    let mut member = Member {
        group: joined.group,
        sig,
        store: BTreeMap::new(),
    };
    member.persist(&joined.changes, env.registry);
    member
}

/// Joins the group of `gi` by external commit as `name` with `sig`,
/// removing `resync`; returns the new member and the commit.
fn join_external(
    env: &Env<'_>,
    rng: &mut TestRng,
    gi: &GroupInfo,
    name: &str,
    sig: SignaturePrivateKey,
    signature_key: Vec<u8>,
    resync: Option<LeafIndex>,
) -> (Member, MlsMessage) {
    let step = Group::join_external(
        env,
        rng,
        gi,
        None,
        ExternalJoinParams {
            credential: credential(name),
            signature_key,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync,
            authenticated_data: vec![],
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
    let joined = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("the join completes");
    let mut member = Member {
        group: joined.group,
        sig,
        store: BTreeMap::new(),
    };
    member.persist(&joined.changes, env.registry);
    (member, joined.message)
}

/// The group goes through each kind of change in turn; after each, every
/// member's cached hashes are current and the members agree.
#[test]
fn cached_tree_hashes_follow_every_change() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(118);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    check(&env, &[&alice, &bob, &carol]);

    // A commit with only a path.
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    deliver_all(&env, &mut [&mut alice, &mut carol], &m);
    check(&env, &[&alice, &bob, &carol]);

    // Adds of Dave and of nine members who never join, which grow the
    // tree to sixteen leaves, so that the cache holds nodes below the
    // root.
    let (dave_kp, dave_sig) = key_package(&env, rng, "dave");
    let mut adds = vec![Proposal::Add(Box::new(dave_kp.key_package.clone()))];
    for i in 0..9 {
        let (kp, _) = key_package(&env, rng, &format!("absent {i}"));
        adds.push(Proposal::Add(Box::new(kp.key_package)));
    }
    let (m, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: adds,
            ..CommitOptions::default()
        },
    );
    deliver_all(&env, &mut [&mut bob, &mut carol], &m);
    let mut dave = join(
        &env,
        &welcome.expect("an Add has a Welcome"),
        &dave_kp,
        dave_sig,
    );
    assert_eq!(alice.group.state().tree().size().leaves(), 16);
    check(&env, &[&alice, &bob, &carol, &dave]);

    // An Update proposal, committed by another member.
    let signer = KeySigner {
        ops: ops(),
        key: &carol.sig,
    };
    let step = carol
        .group
        .frame_update(
            &env,
            rng,
            LeafChange::default(),
            WireFormat::PUBLIC_MESSAGE,
            Vec::new(),
        )
        .expect("the Update frames");
    let unsigned = drive(step, &env, rng, &signer).expect("the Update completes");
    let signature = signer
        .sign(&unsigned.request().content)
        .expect("the Update signs");
    let sent = carol
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("the Update sends");
    carol.persist(&sent.changes, &registry);
    for m in [&mut alice, &mut bob, &mut dave] {
        assert!(matches!(
            deliver(&env, m, &sent.message),
            Received::Proposal { .. }
        ));
    }
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    deliver_all(&env, &mut [&mut alice, &mut carol, &mut dave], &m);
    check(&env, &[&alice, &bob, &carol, &dave]);

    // Removes of absent members, off Alice's path and short of
    // truncating the tree.
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: (9..13).map(|l| Proposal::Remove(LeafIndex(l))).collect(),
            ..CommitOptions::default()
        },
    );
    deliver_all(&env, &mut [&mut bob, &mut carol, &mut dave], &m);
    assert_eq!(alice.group.state().tree().size().leaves(), 16);
    check(&env, &[&alice, &bob, &carol, &dave]);

    // An Add into a blank leaf off Alice's path.
    let (kp, _) = key_package(&env, rng, "frank");
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package))],
            ..CommitOptions::default()
        },
    );
    deliver_all(&env, &mut [&mut bob, &mut carol, &mut dave], &m);
    assert!(alice.group.state().tree().leaf(LeafIndex(9)).is_some());
    check(&env, &[&alice, &bob, &carol, &dave]);

    // Removes of the rest of the right half, which truncate the tree to
    // eight leaves.
    let (m, _) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: (8..10).map(|l| Proposal::Remove(LeafIndex(l))).collect(),
            ..CommitOptions::default()
        },
    );
    deliver_all(&env, &mut [&mut bob, &mut carol, &mut dave], &m);
    assert_eq!(alice.group.state().tree().size().leaves(), 8);
    check(&env, &[&alice, &bob, &carol, &dave]);

    // Bob reloads from his stored parts, with no cache, and commits.
    bob.group = Group::from_parts(bob.store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
        .expect("the store rebuilds");
    check(&env, &[&alice, &bob, &carol, &dave]);
    let (m, _) = commit(&env, rng, &mut bob, CommitOptions::default());
    deliver_all(&env, &mut [&mut alice, &mut carol, &mut dave], &m);
    check(&env, &[&alice, &bob, &carol, &dave]);

    // Erin joins by external commit, at the ninth leaf: the tree grows
    // again.
    let gi = group_info(&env, &alice, true);
    let (erin_sig, erin_public) = ops().signature_key_pair(rng).expect("key generation");
    let (erin, m) = join_external(&env, rng, &gi, "erin", erin_sig, erin_public, None);
    deliver_all(&env, &mut [&mut alice, &mut bob, &mut carol, &mut dave], &m);
    assert_eq!(erin.group.own_leaf(), LeafIndex(8));
    check(&env, &[&alice, &bob, &carol, &dave, &erin]);

    // Carol resyncs: she rejoins by external commit, removing her leaf.
    let gi = group_info(&env, &bob, true);
    let carol_leaf = carol.group.own_leaf();
    let carol_public = carol
        .group
        .state()
        .tree()
        .leaf(carol_leaf)
        .expect("Carol's leaf")
        .signature_key
        .clone();
    let (carol, m) = join_external(
        &env,
        rng,
        &gi,
        "carol",
        carol.sig.clone(),
        carol_public,
        Some(carol_leaf),
    );
    let mut erin = erin;
    deliver_all(&env, &mut [&mut alice, &mut bob, &mut dave, &mut erin], &m);
    check(&env, &[&alice, &bob, &carol, &dave, &erin]);
}
