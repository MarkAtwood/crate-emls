//! A group prepares each leaf's signature key once per epoch and keeps
//! it: a receiver for each of the first 32 other members it hears from,
//! a sender for its own leaf. The prepared keys are derived state, so a
//! key is kept only by a transaction that is applied, a new epoch starts
//! without them, and a copied or rebuilt group prepares them again.
//!
//! The tests count the backend's preparations through a provider that
//! wraps the RustCrypto suite.

extern crate alloc;

mod common;

use common::counting::{Counting, counting};
use common::{commit, deliver, key_package, propose, send_app, three};
use emls::Env;
use emls::group::{CommitOptions, Group, NoPsks};
use emls::messages::{MlsMessage, MlsMessageBody, Proposal};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls_test_vectors::TestRng;

/// The environment over `crypto`.
fn env<'a>(crypto: &'a Counting, registry: &'a Registry) -> Env<'a> {
    Env {
        crypto,
        registry,
        now: 1,
    }
}

/// Bob prepares Alice's key with her first message of an epoch and
/// Carol's with hers, and reuses each for their later messages; after a
/// commit he prepares Alice's again.
#[test]
fn receiver_prepares_each_senders_key_once_per_epoch() {
    let crypto = counting();
    let registry = Registry::new();
    let env = env(&crypto, &registry);
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    crypto.take();
    for _ in 0..3 {
        let m = send_app(&env, rng, &mut alice, b"hi");
        deliver(&env, &mut bob, &m);
    }
    let m = send_app(&env, rng, &mut carol, b"hi");
    deliver(&env, &mut bob, &m);
    let m = send_app(&env, rng, &mut carol, b"hi");
    deliver(&env, &mut bob, &m);
    // Alice's key at her first send, then Bob's preparations: Alice's
    // and Carol's keys, once each. Carol's own key at her first send.
    assert_eq!(crypto.take(), 4);

    let (c, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &c);
    crypto.take();
    for _ in 0..2 {
        let m = send_app(&env, rng, &mut alice, b"hi");
        deliver(&env, &mut bob, &m);
    }
    assert_eq!(crypto.take(), 2, "the new epoch prepares the keys again");
}

/// A member sending proposals prepares its own key once, at the first.
#[test]
fn sender_prepares_its_own_key_once() {
    let crypto = counting();
    let registry = Registry::new();
    let env = env(&crypto, &registry);
    let rng = &mut TestRng::new(2);
    let [_, mut bob, _] = three(&env, rng);
    crypto.take();
    propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    assert_eq!(crypto.take(), 1);
    propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(0)));
    assert_eq!(crypto.take(), 0);
}

/// A key prepared by a transaction that is dropped is not kept, and a
/// copy of the group, or one rebuilt from its parts, prepares again.
#[test]
fn only_applied_transactions_keep_keys_and_copies_prepare_again() {
    let crypto = counting();
    let registry = Registry::new();
    let env = env(&crypto, &registry);
    let rng = &mut TestRng::new(3);
    let [mut alice, mut bob, _] = three(&env, rng);
    let first = send_app(&env, rng, &mut alice, b"one");
    let second = send_app(&env, rng, &mut alice, b"two");
    crypto.take();

    drop(
        bob.group
            .prepare_process(&env, &first, &NoPsks)
            .expect("processes"),
    );
    assert_eq!(crypto.take(), 1);
    deliver(&env, &mut bob, &first);
    assert_eq!(crypto.take(), 1, "the dropped transaction kept the key");

    let mut copy = common::copy(&env, &bob.group);
    let mut rebuilt =
        Group::from_parts(bob.store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
            .expect("the store rebuilds");
    deliver(&env, &mut bob, &second);
    assert_eq!(crypto.take(), 0, "the applied transaction kept the key");
    for group in [&mut copy, &mut rebuilt] {
        let _ = group.process(&env, &second, &NoPsks).expect("processes");
        assert_eq!(crypto.take(), 1);
    }
}

/// A leaf that a commit gives to another member is verified with the new
/// member's key: Carol is removed and Dave added at her leaf, and Bob,
/// who had prepared Carol's key, accepts Dave's message.
#[test]
fn a_leaf_taken_by_another_member_is_verified_with_its_new_key() {
    let crypto = counting();
    let registry = Registry::new();
    let env = env(&crypto, &registry);
    let rng = &mut TestRng::new(4);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let m = send_app(&env, rng, &mut carol, b"carol");
    deliver(&env, &mut bob, &m);
    let (dave_kp, dave_sig) = key_package(&env, rng, "dave");
    let (c, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![
                Proposal::Remove(LeafIndex(2)),
                Proposal::Add(Box::new(dave_kp.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    );
    deliver(&env, &mut bob, &c);
    let Some(MlsMessage {
        body: MlsMessageBody::Welcome(welcome),
        ..
    }) = welcome
    else {
        panic!("an Add makes a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        emls::group::JoinInput {
            key_package: &dave_kp.key_package,
            private: &dave_kp.private,
            ratchet_tree: None,
            policy: emls::state::Policy::default(),
        },
        &NoPsks,
    )
    .expect("Dave joins");
    let mut dave = common::Member {
        group: joined.group,
        sig: dave_sig,
        store: alloc::collections::BTreeMap::new(),
    };
    dave.persist(&joined.changes, &registry);
    assert_eq!(dave.group.own_leaf(), LeafIndex(2));
    let m = send_app(&env, rng, &mut dave, b"dave");
    deliver(&env, &mut bob, &m);
}

/// A group of `n` members, all joined: Alice creates it and adds the
/// others in one commit.
fn joined(env: &Env<'_>, rng: &mut TestRng, n: usize) -> Vec<common::Member> {
    let mut alice = common::create(
        env,
        rng,
        b"crowd",
        "alice",
        emls::messages::Extensions::default(),
    );
    let packages: Vec<_> = (1..n)
        .map(|i| key_package(env, rng, &format!("member {i}")))
        .collect();
    let (_, welcome) = commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: packages
                .iter()
                .map(|(kp, _)| Proposal::Add(Box::new(kp.key_package.clone())))
                .collect(),
            ..CommitOptions::default()
        },
    );
    let Some(MlsMessage {
        body: MlsMessageBody::Welcome(welcome),
        ..
    }) = welcome
    else {
        panic!("adds make a Welcome")
    };
    let mut members = vec![alice];
    for (kp, sig) in packages {
        let joined = Group::join(
            env,
            &welcome,
            emls::group::JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: emls::state::Policy::default(),
            },
            &NoPsks,
        )
        .expect("joins");
        let mut member = common::Member {
            group: joined.group,
            sig,
            store: alloc::collections::BTreeMap::new(),
        };
        member.persist(&joined.changes, env.registry);
        members.push(member);
    }
    members
}

/// A receiver keeps the keys of the first 32 other members it hears
/// from in an epoch and prepares the 33rd's for each of its messages,
/// whether it kept its own key before them or keeps it after.
#[test]
fn a_receiver_keeps_the_keys_of_at_most_32_others() {
    /// The bound the state keeps others' keys under.
    const KEPT: usize = 32;
    let crypto = counting();
    let registry = Registry::new();
    let env = env(&crypto, &registry);
    let rng = &mut TestRng::new(5);
    let mut members = joined(&env, rng, KEPT + 3);
    let (receivers, senders) = members.split_at_mut(2);
    let [early, late] = receivers else {
        panic!("two receivers")
    };
    propose(&env, rng, early, Proposal::Remove(LeafIndex(2)));
    for round in [b"first", b"again"] {
        crypto.take();
        for sender in senders.iter_mut() {
            let m = send_app(&env, rng, sender, round);
            deliver(&env, early, &m);
            deliver(&env, late, &m);
        }
    }
    assert_eq!(
        crypto.take(),
        2,
        "each receiver prepares only the last sender's key again"
    );
    for _ in 0..2 {
        propose(&env, rng, early, Proposal::Remove(LeafIndex(2)));
        propose(&env, rng, late, Proposal::Remove(LeafIndex(2)));
    }
    assert_eq!(crypto.take(), 1, "both receivers keep their own keys");
}
