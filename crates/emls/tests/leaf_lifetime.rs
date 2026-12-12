//! RFC 9420 §7.2: "Applications MUST define a maximum total lifetime that
//! is acceptable for a LeafNode, and reject any LeafNode where the total
//! lifetime is longer than this duration." The bound is the group's
//! `Policy::max_leaf_lifetime`, checked wherever a KeyPackage leaf's
//! lifetime is checked against the current time, and not at all under
//! `LifetimePolicy::Skip`.

extern crate alloc;

mod common;

use common::{SUITE, commit, credential, deliver, ops, send_app, three};
use emls::group::{CommitOptions, CreateParams, Group, NoPsks, Received};
use emls::key_package::{KeyPackageParams, LifetimePolicy, create_key_package};
use emls::messages::{Capabilities, Extensions, KeyPackage, Lifetime, Proposal, WireFormat};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::TreeError;
use emls::{Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// A lifetime that never expires, longer than any finite bound.
const UNBOUNDED: Lifetime = Lifetime {
    not_before: 0,
    not_after: u64::MAX,
};

/// The error a leaf whose lifetime is too long is refused with.
const TOO_LONG: Error = Error::Tree(TreeError::LifetimeTooLong(emls::tree::LeafIndex(0)));

/// A KeyPackage for `name` that never expires.
fn unbounded_key_package(env: &Env<'_>, rng: &mut TestRng, name: &str) -> KeyPackage {
    let (sig, signature_key) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential(name),
            signature_key,
            capabilities: Capabilities::default(),
            lifetime: UNBOUNDED,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("KeyPackage starts");
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("KeyPackage completes")
    .key_package
}

/// Under the default policy, Alice can neither frame nor commit an Add of
/// a KeyPackage that never expires. Carol, whose policy admits any total
/// lifetime, proposes one; Bob refuses it as he receives it and is
/// unchanged, while Carol commits it. Under `LifetimePolicy::Skip`, Alice
/// frames it.
#[test]
fn an_add_of_a_leaf_that_lives_too_long_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(110);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let add = Proposal::Add(Box::new(unbounded_key_package(&env, rng, "dave")));

    assert_eq!(
        alice
            .group
            .frame_proposal(&env, add.clone(), WireFormat::PUBLIC_MESSAGE, Vec::new())
            .map(|_| ())
            .unwrap_err(),
        TOO_LONG
    );
    let options = || CommitOptions {
        proposals: vec![add.clone()],
        ..CommitOptions::default()
    };
    assert_eq!(
        alice
            .group
            .commit(&env, rng, options(), &NoPsks)
            .map(|_| ())
            .unwrap_err(),
        TOO_LONG
    );

    let changes = carol
        .group
        .set_policy(Policy {
            max_leaf_lifetime: u64::MAX,
            ..Policy::default()
        })
        .expect("encodes");
    carol.persist(&changes, &registry);
    let proposal = common::propose(&env, rng, &mut carol, add.clone());
    let before = common::copy(&env, &bob.group);
    assert_eq!(
        bob.group.process(&env, &proposal, &NoPsks).unwrap_err(),
        TOO_LONG
    );
    assert_eq!(bob.group, before);
    common::commit(&env, rng, &mut carol, CommitOptions::default());

    let changes = alice
        .group
        .set_policy(Policy {
            lifetime: LifetimePolicy::Skip,
            ..Policy::default()
        })
        .expect("encodes");
    alice.persist(&changes, &registry);
    alice
        .group
        .frame_proposal(&env, add, WireFormat::PUBLIC_MESSAGE, Vec::new())
        .expect("lifetimes are not checked");
}

/// A creator whose policy bounds total leaf lifetimes cannot start a
/// group with a leaf that never expires, unless the policy skips
/// lifetimes.
#[test]
fn a_creator_leaf_that_lives_too_long_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(111);
    let (_, signature_key) = ops().signature_key_pair(rng).expect("key generation");
    let params = |policy| CreateParams {
        group_id: b"lifetimes".to_vec(),
        cipher_suite: SUITE,
        credential: credential("alice"),
        signature_key: signature_key.clone(),
        capabilities: Capabilities::default(),
        lifetime: UNBOUNDED,
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
        policy,
    };
    assert_eq!(
        Group::create(&env, rng, params(Policy::default()))
            .map(|_| ())
            .unwrap_err(),
        TOO_LONG
    );
    let skip = Policy {
        lifetime: LifetimePolicy::Skip,
        ..Policy::default()
    };
    // Only the start is under test: the creation it begins is dropped.
    let _ = Group::create(&env, rng, params(skip)).expect("lifetimes are not checked");
}

/// RFC 9420 §5.3.2: clients "SHOULD accept signatures from members whose
/// credentials have expired", as when syncing old messages. Long after
/// every member's KeyPackage lifetime ended, Alice accepts Bob's
/// application message and his commit, and Carol, catching up, accepts
/// an application message Bob sent in the epoch before that commit:
/// messages are verified with the key in the tree, whatever the leaf's
/// lifetime.
#[test]
fn messages_from_expired_leaves_are_accepted() {
    let registry = Registry::new();
    let at = |now| Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now,
    };
    let rng = &mut TestRng::new(5322);
    let [mut alice, mut bob, mut carol] = three(&at(1), rng);
    let late = at(emls::state::DEFAULT_MAX_LEAF_LIFETIME + 1_000);

    let old = send_app(&late, rng, &mut bob, b"before the commit");
    assert!(matches!(
        deliver(&late, &mut alice, &old),
        Received::Application { .. }
    ));
    let (message, _) = commit(
        &late,
        rng,
        &mut bob,
        CommitOptions {
            force_path: false,
            ..CommitOptions::default()
        },
    );
    assert!(matches!(
        deliver(&late, &mut alice, &message),
        Received::Commit { .. }
    ));
    assert!(matches!(
        deliver(&late, &mut carol, &message),
        Received::Commit { .. }
    ));
    assert!(matches!(
        deliver(&late, &mut carol, &old),
        Received::Application { .. }
    ));
}
