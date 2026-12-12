//! Processing a commit moves the past epochs a member keeps into the new
//! state instead of copying them.
//!
//! Two members build the same group from the same randomness, except that
//! one of them fills an epoch's exporter tree before the epoch becomes a
//! past epoch. A counting global allocator then measures the bytes each
//! allocates to process the same commit while that past epoch is kept. A
//! copy of the past epochs would cost the filled member kilobytes more.
//!
//! The allocator's counters are process-wide, so this binary holds a
//! single test, and nothing else allocates while it measures.

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use stats_alloc::{INSTRUMENTED_SYSTEM, Region, StatsAlloc};
use std::alloc::System;

/// Counts every allocation of this test binary.
#[global_allocator]
static GLOBAL: &StatsAlloc<System> = &INSTRUMENTED_SYSTEM;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The components whose secrets the filled member exports in its first
/// epoch, spread over the ID space: each export leaves a path of sibling
/// nodes in the exporter tree, few of them shared with another's.
const EXPORTS: u16 = 64;

/// The distance between two exported component IDs.
const SPREAD: u16 = 1024;

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements suite 1")
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// Commits from `group` with no proposals and merges, returning the commit.
fn commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    group: &mut Group,
    key: &SignaturePrivateKey,
) -> MlsMessage {
    let step = group
        .commit(env, rng, CommitOptions::default(), &NoPsks)
        .expect("commit starts");
    let out = drive(step, env, rng, &KeySigner { ops: ops(), key }).expect("commit completes");
    let _ = group.stage(&out.staged).expect("stages");
    let _ = group.merge(out.staged).expect("merges");
    out.message
}

/// Builds a group of Alice and Bob in which Bob, if `fill`, exports
/// [`EXPORTS`] components' secrets in his first epoch; moves the group on
/// by two commits from Alice; and returns the bytes Bob allocates to
/// process the second, while his first epoch is kept as a past epoch.
fn process_commit_cost(fill: bool) -> usize {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(7);
    let (alice_key, alice_pub) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"past".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: alice_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .expect("creation starts");
    let signer = KeySigner {
        ops: ops(),
        key: &alice_key,
    };
    let mut alice = drive(step, &env, rng, &signer)
        .expect("creation completes")
        .group;
    let (bob_key, bob_pub) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: bob_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )
    .expect("KeyPackage starts");
    let kp = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &bob_key,
        },
    )
    .expect("KeyPackage completes");
    let step = alice
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![Proposal::Add(Box::new(kp.key_package.clone()))],
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("commit starts");
    let out = drive(step, &env, rng, &signer).expect("commit completes");
    let _ = alice.merge(out.staged).expect("merges");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("an add has a Welcome").body else {
        panic!("a Welcome message")
    };
    let mut bob = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )
    .expect("joins")
    .group;
    if fill {
        for component in 0..EXPORTS {
            let _ = bob
                .safe_export(&env, emls::messages::ComponentId(component * SPREAD))
                .expect("exports");
        }
    }
    let first = commit(&env, rng, &mut alice, &alice_key);
    let _ = bob.process(&env, &first, &NoPsks).expect("processes");
    let second = commit(&env, rng, &mut alice, &alice_key);
    let region = Region::new(GLOBAL);
    let (received, _) = bob.process(&env, &second, &NoPsks).expect("processes");
    let allocated = region.change().bytes_allocated;
    assert!(matches!(received, Received::Commit { epoch: 3, .. }));
    let first_epoch = bob.state().epoch() - 2;
    assert!(
        bob.export_in(&env, first_epoch, b"kept", b"", 32).is_ok(),
        "the filled epoch is still kept"
    );
    allocated
}

/// The scenario of the module documentation. The two members differ only
/// in the filled exporter tree, which processing the commit does not
/// touch, and the measurements are deterministic (the same code, inputs
/// and randomness every run), so the test asserts equality.
#[test]
fn processing_a_commit_does_not_copy_past_epochs() {
    let quiet = process_commit_cost(false);
    let filled = process_commit_cost(true);
    assert_eq!(filled, quiet);
}
