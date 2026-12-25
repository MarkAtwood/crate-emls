//! Joining by external commit through the driver (RFC 9420 §12.4.3.2):
//! nothing is stored until the commit is accepted, a group already
//! stored under the ID is refused (§12.4.3.1), and a resync of the
//! member's own leaf replaces its stored group.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use emls::Env;
use emls::group::{CreateParams, ExternalJoinParams, Group, NoPsks};
use emls::messages::{Capabilities, CipherSuite, Credential, Extensions, GroupInfo, Lifetime};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::KeySigner;
use emls::tree::LeafIndex;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_driver::{Driver, DriverError, MemoryStore, StaleWrite, Store};
use emls_test_vectors::TestRng;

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

/// `group`'s GroupInfo with its tree, signed with `key`.
fn group_info(env: &Env<'_>, group: &Group, key: &SignaturePrivateKey) -> GroupInfo {
    let step = group
        .frame_group_info(env, emls::group::RatchetTreeExtension::Included)
        .expect("the GroupInfo frames");
    emls::step::drive(
        step,
        env,
        &mut TestRng::new(0),
        &KeySigner { ops: ops(), key },
    )
    .expect("the GroupInfo is signed")
}

/// Bob's parameters for an external join, resyncing `resync` if given.
fn bob(public: &[u8], resync: Option<LeafIndex>) -> ExternalJoinParams {
    ExternalJoinParams {
        credential: credential("bob"),
        signature_key: public.to_vec(),
        capabilities: Capabilities::default(),
        leaf_extensions: Extensions::default(),
        resync,
        authenticated_data: Vec::new(),
        policy: Policy::default(),
        pending: Vec::new(),
        psks: Vec::new(),
        encryption_key_seed: None,
        first_path_secret: None,
        external_init: None,
        proposals: Vec::new(),
    }
}

/// Bob's external join is not stored until he stores it; joining the
/// same group again without a resync is refused with
/// [`DriverError::AlreadyExists`] and leaves the store as it was; a
/// resync of his own leaf is allowed, and storing it replaces his old
/// group with the rejoined one, leaving only the rejoined group's parts,
/// which the store loads back. His old copy
/// of the group, processing the resync, finds itself removed, and its
/// deletion is refused as stale instead of deleting the rejoined group.
#[test]
fn an_external_join_is_stored_once_accepted_and_never_twice() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(127);
    let mut alice_driver = Driver::new(MemoryStore::new());
    let mut bob_driver = Driver::new(MemoryStore::new());

    let (alice_key, alice_pub) = ops().signature_key_pair(rng).expect("key generation");
    let alice_signer = KeySigner {
        ops: ops(),
        key: &alice_key,
    };
    let mut alice = now(alice_driver.create(
        &env,
        rng,
        CreateParams {
            group_id: b"external".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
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

    let (bob_key, bob_pub) = ops().signature_key_pair(rng).expect("key generation");
    let bob_signer = KeySigner {
        ops: ops(),
        key: &bob_key,
    };
    let gi = group_info(&env, &alice, &alice_key);
    let joined = now(bob_driver.join_external(
        &env,
        rng,
        &gi,
        None,
        bob(&bob_pub, None),
        &NoPsks,
        &bob_signer,
    ))
    .expect("Bob joins");
    assert!(
        now(bob_driver.store_mut().load(b"external"))
            .expect("loads")
            .is_empty(),
        "nothing is stored before the commit is accepted"
    );
    let _ = now(alice_driver.process(&env, &mut alice, &joined.message, &NoPsks))
        .expect("Alice accepts Bob's commit");
    let bob_group = now(bob_driver.store_external_join(joined)).expect("stores");
    assert_eq!(
        now(bob_driver.load(&registry, b"external")).expect("loads"),
        bob_group
    );

    let gi = group_info(&env, &alice, &alice_key);
    let before = now(bob_driver.store_mut().load(b"external")).expect("loads");
    assert!(matches!(
        now(bob_driver.join_external(
            &env,
            rng,
            &gi,
            None,
            bob(&bob_pub, None),
            &NoPsks,
            &bob_signer,
        )),
        Err(DriverError::AlreadyExists)
    ));
    assert_eq!(
        now(bob_driver.store_mut().load(b"external")).expect("loads"),
        before
    );

    let rejoined = now(bob_driver.join_external(
        &env,
        rng,
        &gi,
        None,
        bob(&bob_pub, Some(bob_group.own_leaf())),
        &NoPsks,
        &bob_signer,
    ))
    .expect("Bob resyncs");
    let _ = now(alice_driver.process(&env, &mut alice, &rejoined.message, &NoPsks))
        .expect("Alice accepts the resync");
    let message = rejoined.message.clone();
    let rejoined = now(bob_driver.store_external_join(rejoined)).expect("stores");
    assert_ne!(rejoined, bob_group);
    assert_eq!(
        now(bob_driver.load(&registry, b"external")).expect("loads"),
        rejoined
    );
    let mut stored = now(bob_driver.store_mut().load(b"external")).expect("loads");
    let mut fresh = rejoined.state().to_parts().expect("encodes").put;
    stored.sort();
    fresh.sort();
    assert_eq!(stored, fresh, "no part of the old membership is left");

    let mut stale = bob_group;
    assert!(matches!(
        now(bob_driver.process(&env, &mut stale, &message, &NoPsks)),
        Err(DriverError::Store(StaleWrite))
    ));
    assert_eq!(
        now(bob_driver.load(&registry, b"external")).expect("loads"),
        rejoined
    );
}
