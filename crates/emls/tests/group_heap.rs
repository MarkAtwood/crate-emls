//! A member of a 2-member group holds little heap: a copy of its state,
//! and the group rebuilt from its stored parts, each stay under a pinned
//! bound.
//!
//! Most of a small group's heap is fixed overhead rather than tree, so
//! an eager allocation, or a map that reserves room for many entries to
//! hold one, shows here first: the retained-epochs map once held its
//! single epoch inline in a `BTreeMap` leaf node with room for 11,
//! 4.6 kB on its own, and a copy held 7 kB in all.
//!
//! A counting global allocator measures the bytes live after each step.
//! Its counters are process-wide, so this binary holds a single test, and
//! nothing else allocates while it measures.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, commit, create, key_package};
use emls::Env;
use emls::group::{CommitOptions, Group, JoinInput, NoPsks};
use emls::messages::{Extensions, MlsMessageBody, Proposal};
use emls::registry::Registry;
use emls::state::Policy;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

/// Counts every allocation of this test binary.
#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The most heap a copy of the joiner's group may hold. It held 2008
/// bytes when pinned, with Ed25519 and X25519 keys, and 7040 before the
/// fixed overhead was cut.
const COPY_MAX: usize = 2200;

/// The most heap the joiner's group rebuilt from its parts may hold. It
/// held 2108 bytes when pinned, and 7076 before the fixed overhead was
/// cut. It is more than a copy's because decoding grows some vectors
/// past their length, which a copy does not.
const LOADED_MAX: usize = 2300;

/// Returns the bytes `f` leaves allocated, with its result, which holds
/// them.
fn held<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let region = Region::new(GLOBAL);
    let out = f();
    let change = region.change();
    let live = change
        .bytes_allocated
        .checked_add_signed(change.bytes_reallocated)
        .and_then(|b| b.checked_sub(change.bytes_deallocated))
        .expect("a region frees no more than it allocated");
    (live, out)
}

/// Bob joins Alice's group, and a copy of his group and his group rebuilt
/// from his stored parts each hold less than their bound.
#[test]
fn a_two_member_group_holds_little_heap() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(3);
    let mut alice = create(&env, rng, b"heap", "alice", Extensions::default());
    let (bob_kp, bob_sig) = key_package(&env, rng, "bob");
    let (_, welcome) = commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("an Add produces a Welcome").body else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("joins");
    let mut bob = Member {
        group: joined.group,
        sig: bob_sig,
        store: BTreeMap::new(),
    };
    bob.persist(&joined.changes, &registry);

    let (copy, copied) = held(|| bob.group.state().clone());
    let (loaded, rebuilt) = held(|| {
        Group::from_parts(bob.store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
            .expect("the store rebuilds")
    });
    assert_eq!(&copied, bob.group.state());
    assert_eq!(rebuilt, bob.group);
    assert!(
        copy <= COPY_MAX,
        "a copy holds {copy} bytes, over {COPY_MAX}"
    );
    assert!(
        loaded <= LOADED_MAX,
        "the rebuilt group holds {loaded} bytes, over {LOADED_MAX}"
    );
}
