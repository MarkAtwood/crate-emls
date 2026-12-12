//! Sending and receiving an application message copy nothing that grows
//! with the group, in the core or through the driver, and the driver adds
//! no copy of the group to a commit or a merge.
//!
//! A counting global allocator measures the bytes each operation
//! allocates, in a 4-member and a 64-member group. A copy of the group
//! state is linear in its size (the 64-member tree alone has 127 nodes),
//! so any copy on these paths makes the two sizes differ by kilobytes.
//! The number of allocations of the core's send is pinned as well.
//!
//! The allocator's counters are process-wide, so this binary holds a
//! single test, and nothing else allocates while it measures.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::{Changes, PartKey, Policy};
use emls::step::{KeySigner, drive};
use emls_crypto::{CryptoProvider, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_driver::{Driver, Event, MemoryStore, Store};
use emls_test_vectors::TestRng;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

/// Counts every allocation of this test binary.
#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The number of allocations of one application message framed, signed
/// and sent by the core, pinned so that an added copy or encoding on the
/// send path shows. It is the same in any group size, and was the same
/// at optimization levels 0, 1 and 3. One is the version part every
/// write carries.
const CORE_SEND_ALLOCATIONS: usize = 34;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// Runs a future whose every await is immediately ready, as with
/// [`MemoryStore`] and synchronous signers.
fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("the test's stores and signers are always ready"),
    }
}

/// Returns the bytes allocated while `f` runs, and its result.
fn allocated<T>(f: impl FnOnce() -> T) -> (usize, T) {
    let ((bytes, _), out) = allocations(f);
    (bytes, out)
}

/// Returns the bytes allocated while `f` runs and the number of
/// allocations that made them, and its result.
fn allocations<T>(f: impl FnOnce() -> T) -> ((usize, usize), T) {
    let region = Region::new(GLOBAL);
    let out = f();
    let change = region.change();
    ((change.bytes_allocated, change.allocations), out)
}

/// A [`Store`] that keeps nothing, so that a driver operation allocates
/// only what the core and the driver themselves allocate.
#[derive(Debug, Default)]
struct DiscardStore;

impl Store for DiscardStore {
    type Error = core::convert::Infallible;

    async fn load(&mut self, _: &[u8]) -> Result<Vec<(PartKey, Vec<u8>)>, Self::Error> {
        Ok(Vec::new())
    }

    async fn write(&mut self, _: &[u8], _: &Changes, _: Event<'_>) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements suite 1")
}

/// A basic credential for member `i`.
fn credential(i: usize) -> Credential {
    Credential::Basic {
        identity: format!("member {i}").into_bytes(),
    }
}

/// The bytes each measured operation allocated in one group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Costs {
    /// One application message sent through the driver.
    driver_send: usize,
    /// One application message received through the driver.
    driver_process: usize,
    /// One application message framed, signed and sent by the core.
    core_send: usize,
    /// The number of allocations of `core_send`.
    core_send_allocations: usize,
    /// One application message received by the core.
    core_process: usize,
    /// A commit through the driver, less the same commit and its staging
    /// in the core.
    driver_commit_extra: isize,
    /// A merge through the driver, less the same merge in the core.
    driver_merge_extra: isize,
    /// A copy of the sender's group, for scale.
    group_copy: usize,
}

/// Builds a group of `members` members, with Alice (leaf 0) committing
/// all the others in and Bob (leaf 1) joining, and measures one
/// application message from Alice to Bob, a commit and a merge.
#[expect(clippy::too_many_lines, reason = "one scenario, step by step")]
fn costs(members: usize) -> Costs {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(7);
    let mut alice_store = Driver::new(MemoryStore::new());
    let mut bob_store = Driver::new(MemoryStore::new());
    let (alice_key, alice_pub) = ops().signature_key_pair(rng).expect("key generation");
    let alice_signer = KeySigner {
        ops: ops(),
        key: &alice_key,
    };
    let mut alice = now(alice_store.create(
        &env,
        rng,
        CreateParams {
            group_id: b"sized".to_vec(),
            cipher_suite: SUITE,
            credential: credential(0),
            signature_key: alice_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
        &alice_signer,
    ))
    .expect("creates");

    let mut key_packages = Vec::new();
    for i in 1..members {
        let (key, public) = ops().signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            &env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential(i),
                signature_key: public,
                capabilities: Capabilities::default(),
                lifetime: MAX_LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        let signer = KeySigner {
            ops: ops(),
            key: &key,
        };
        key_packages.push(drive(step, &env, rng, &signer).expect("completes"));
    }
    let out = now(alice_store.commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: key_packages
                .iter()
                .map(|kp| Proposal::Add(Box::new(kp.key_package.clone())))
                .collect(),
            ..CommitOptions::default()
        },
        &NoPsks,
        &alice_signer,
    ))
    .expect("commits");
    now(alice_store.merge(&mut alice, out.staged)).expect("merges");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let (mut bob, _) = now(bob_store.join(
        &env,
        &welcome,
        JoinInput {
            key_package: &key_packages[0].key_package,
            private: &key_packages[0].private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    ))
    .expect("joins");
    assert_eq!(bob.state().tree().leaves().count(), members);
    let (mut alice_core, mut bob_core) = (copy(&env, &alice), copy(&env, &bob));

    // Through the driver. The first message from a sender in an epoch
    // derives its secret-tree path, which is logarithmic in the group
    // size; the second only advances its ratchet, and is the one measured.
    let send = |store: &mut Driver<MemoryStore>, group: &mut Group, rng: &mut TestRng| {
        now(store.send_application(
            &env,
            rng,
            group,
            b"hello".to_vec(),
            Vec::new(),
            0,
            &alice_signer,
        ))
        .expect("sends")
        .0
    };
    let first = send(&mut alice_store, &mut alice, rng);
    now(bob_store.process(&env, &mut bob, &first, &NoPsks)).expect("processes");
    let (driver_send, second) = allocated(|| send(&mut alice_store, &mut alice, rng));
    let (driver_process, _) =
        allocated(|| now(bob_store.process(&env, &mut bob, &second, &NoPsks)).expect("processes"));

    // The same in the core.
    let core_send = |group: &mut Group, rng: &mut TestRng| -> MlsMessage {
        let unsigned = group
            .frame_application(&env, b"hello".to_vec(), Vec::new())
            .expect("frames");
        let signature = ops()
            .sign(&alice_key, &unsigned.request().content)
            .expect("signs");
        group
            .send(&env, rng, unsigned, signature, 0)
            .expect("sends")
            .message
    };
    let first = core_send(&mut alice_core, rng);
    let _ = bob_core.process(&env, &first, &NoPsks).expect("processes");
    let ((core_send, core_send_allocations), second) =
        allocations(|| core_send(&mut alice_core, rng));
    let (core_process, _) =
        allocated(|| bob_core.process(&env, &second, &NoPsks).expect("processes"));

    // A commit and its merge, through a driver whose store keeps nothing
    // and in the core, from equal groups with equal randomness.
    let (group_copy, _) = allocated(|| alice.state().clone());
    let (mut driven, mut core) = (copy(&env, &alice), copy(&env, &alice));
    let mut discard = Driver::new(DiscardStore);
    let (driver_commit, driver_out) = allocated(|| {
        now(discard.commit(
            &env,
            &mut TestRng::new(11),
            &mut driven,
            CommitOptions::default(),
            &NoPsks,
            &alice_signer,
        ))
        .expect("commits")
    });
    let (core_commit, core_out) = allocated(|| {
        let rng = &mut TestRng::new(11);
        let step = core
            .commit(&env, rng, CommitOptions::default(), &NoPsks)
            .expect("starts");
        let out = drive(step, &env, rng, &alice_signer).expect("completes");
        let _ = core.stage(&out.staged).expect("stages");
        out
    });
    assert_eq!(driver_out.message, core_out.message);
    let (driver_merge, _) =
        allocated(|| now(discard.merge(&mut driven, driver_out.staged)).expect("merges"));
    let (core_merge, _) = allocated(|| core.merge(core_out.staged).expect("merges"));
    assert_eq!(driven, core);

    let signed =
        |a: usize, b: usize| isize::try_from(a).expect("fits") - isize::try_from(b).expect("fits");
    Costs {
        driver_send,
        driver_process,
        core_send,
        core_send_allocations,
        core_process,
        driver_commit_extra: signed(driver_commit, core_commit),
        driver_merge_extra: signed(driver_merge, core_merge),
        group_copy,
    }
}

/// The scenario of the module documentation.
///
/// Once a sender's secret-tree path is derived, sending or receiving one
/// more message allocates the same bytes in any group: the frame, the
/// signature and the ciphertext depend on the message alone, and the
/// changes hold the one ratchet that advanced. The measurements are
/// deterministic (the same code, inputs and randomness every run), so the
/// test asserts equality rather than a bound, and pins the number of the
/// core's send allocations. A copy of the group, which
/// the test also measures, would add kilobytes that differ between the
/// sizes.
///
/// A commit and a merge allocate more in a larger group, as they must;
/// the driver around them, with a store that keeps nothing, allocates
/// exactly what the core does.
#[test]
fn application_messages_allocate_independently_of_group_size() {
    let small = costs(4);
    let large = costs(64);
    assert!(
        large.group_copy > small.group_copy,
        "a copy of the group grows with it: {small:?} {large:?}"
    );
    assert_eq!(small.core_send, large.core_send, "{small:?} {large:?}");
    for costs in [small, large] {
        assert_eq!(
            costs.core_send_allocations, CORE_SEND_ALLOCATIONS,
            "the core's send allocates {} times, not {CORE_SEND_ALLOCATIONS}: \
             if the change is intended, update the constant; {costs:?}",
            costs.core_send_allocations,
        );
    }
    assert_eq!(
        small.core_process, large.core_process,
        "{small:?} {large:?}"
    );
    assert_eq!(small.driver_send, large.driver_send, "{small:?} {large:?}");
    assert_eq!(
        small.driver_process, large.driver_process,
        "{small:?} {large:?}"
    );
    for costs in [small, large] {
        assert_eq!(costs.driver_commit_extra, 0, "{costs:?}");
        assert_eq!(costs.driver_merge_extra, 0, "{costs:?}");
    }
}

/// A second copy of `group`, rebuilt from its own parts as a restart
/// would rebuild it; `Group` is not `Clone`.
fn copy(env: &Env<'_>, group: &Group) -> Group {
    let parts = group.state().to_parts().expect("a group's state encodes");
    Group::from_parts(
        parts.put.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("a group's own parts rebuild it")
}
