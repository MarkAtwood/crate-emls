//! The driver writes once per operation (a commit's staged record
//! included), stores before it lets a message out, keeps the in-memory group unchanged when the store fails, passes
//! on the key a signer reports, returns a signer's failure as the signer
//! gave it, deletes a group whose member was removed, loads groups back
//! from the store, and never prints a stored secret.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::{Changes, PartKey, Policy};
use emls::step::{KeySigner, Signer};
use emls::tree::LeafIndex;
use emls::{Env, Error};
use emls_crypto::{CryptoError, CryptoProvider, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_driver::{AsyncSigner, Driver, DriverError, Event, MemoryStore, Store, drive};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// Runs a future whose every await is immediately ready, as with
/// [`MemoryStore`] and synchronous signers. No executor is needed: one
/// poll completes it.
fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => out,
        Poll::Pending => panic!("the test's stores and signers are always ready"),
    }
}

/// The error of a [`FlakyStore`] told to fail.
#[derive(Debug, thiserror::Error)]
#[error("injected store failure")]
struct Injected;

/// A [`MemoryStore`] whose next write can be made to fail.
#[derive(Debug, Default)]
struct FlakyStore {
    /// The real store.
    inner: MemoryStore,
    /// Whether the next write fails.
    fail_next: bool,
}

impl Store for FlakyStore {
    type Error = Injected;

    async fn load(&mut self, group_id: &[u8]) -> Result<Vec<(PartKey, Vec<u8>)>, Injected> {
        Ok(self
            .inner
            .load(group_id)
            .await
            .expect("a memory store always loads"))
    }

    async fn write(
        &mut self,
        group_id: &[u8],
        changes: &Changes,
        event: Event<'_>,
    ) -> Result<(), Injected> {
        if core::mem::take(&mut self.fail_next) {
            return Err(Injected);
        }
        self.inner
            .write(group_id, changes, event)
            .await
            .expect("the test writes each group from its one current copy");
        Ok(())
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

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// A signer that signs with `signer` and reports `public_key` as its
/// key.
struct Reporting<'a> {
    /// The signer that signs.
    signer: KeySigner<'a>,
    /// The key reported.
    public_key: Vec<u8>,
}

impl Signer for Reporting<'_> {
    fn sign(&self, content: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Signer::sign(&self.signer, content)
    }

    fn public_key(&self) -> Option<&[u8]> {
        Some(&self.public_key)
    }
}

/// A remote signer that cannot be reached.
struct Offline;

impl Signer for Offline {
    fn sign(&self, _: &[u8]) -> Result<Vec<u8>, CryptoError> {
        Err(CryptoError::SignerUnavailable)
    }
}

/// A remote signing service's refusal.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[error("throttled; retry after {retry_after} s")]
struct Throttled {
    /// When the service will take requests again, in seconds.
    retry_after: u32,
}

/// A remote signer whose service is throttling requests.
struct Remote;

impl AsyncSigner for Remote {
    type Error = Throttled;

    async fn sign(&self, _: &[u8]) -> Result<Vec<u8>, Throttled> {
        Err(Throttled { retry_after: 30 })
    }
}

/// The scenario described in the module documentation.
#[test]
fn driver_persists_each_operation_once() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(3);
    let mut alice_store = Driver::new(FlakyStore::default());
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
            group_id: b"driven".to_vec(),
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
    assert_eq!(alice_store.store().inner.writes(), 1);

    // Bob's KeyPackage, through the async drive helper.
    let (bob_key, bob_pub) = ops().signature_key_pair(rng).expect("key generation");
    let bob_signer = KeySigner {
        ops: ops(),
        key: &bob_key,
    };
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
    .expect("starts");
    let bob_kp = now(drive(step, &env, rng, &bob_signer)).expect("completes");

    // Committing writes the staged record; merging writes the new epoch.
    let out = now(alice_store.commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
        &NoPsks,
        &alice_signer,
    ))
    .expect("commits");
    assert_eq!(alice_store.store().inner.writes(), 2);
    now(alice_store.merge(&mut alice, out.staged)).expect("merges");
    assert_eq!(alice_store.store().inner.writes(), 3);

    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let (mut bob, consumed) = now(bob_store.join(
        &env,
        &welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    ))
    .expect("joins");
    assert_eq!(consumed, Some(bob_kp.reference.clone()));
    assert_eq!(bob_store.store().writes(), 1);

    // A failed store write keeps the message from leaving and the group as
    // it was; the retry then succeeds, with the generation the failed send
    // did not consume, and Bob reports the same generation.
    alice_store.store_mut().fail_next = true;
    let before = alice.state().clone();
    let err = now(alice_store.send_application(
        &env,
        rng,
        &mut alice,
        b"hi".to_vec(),
        vec![],
        0,
        &alice_signer,
    ))
    .expect_err("the store fails");
    assert!(matches!(err, DriverError::Store(Injected)));
    assert_eq!(alice.state(), &before);
    let (message, generation) = now(alice_store.send_application(
        &env,
        rng,
        &mut alice,
        b"hi".to_vec(),
        vec![],
        0,
        &alice_signer,
    ))
    .expect("sends");
    assert_eq!(generation, 0);
    assert_eq!(alice_store.store().inner.writes(), 4);
    let got = now(bob_store.process(&env, &mut bob, &message, &NoPsks)).expect("processes");
    assert!(matches!(
        got,
        Received::Application { ref data, generation: Some(0), .. } if data == b"hi"
    ));
    assert_eq!(bob_store.store().writes(), 2);

    // A signer reporting a key other than Alice's is refused before
    // anything is written, though its signature is hers.
    let writes = alice_store.store().inner.writes();
    let before = alice.state().clone();
    let (_, other_pub) = ops().signature_key_pair(rng).expect("key generation");
    let err = now(alice_store.send_application(
        &env,
        rng,
        &mut alice,
        b"hi".to_vec(),
        vec![],
        0,
        &Reporting {
            signer: KeySigner {
                ops: ops(),
                key: &alice_key,
            },
            public_key: other_pub,
        },
    ))
    .expect_err("the reported key is not Alice's");
    assert!(matches!(err, DriverError::Protocol(Error::Signer)));
    assert_eq!(alice_store.store().inner.writes(), writes);
    assert_eq!(alice.state(), &before);

    // A signer that cannot sign now reaches the application as such, so
    // it can retry; nothing is written.
    let err = now(alice_store.send_application(
        &env,
        rng,
        &mut alice,
        b"hi".to_vec(),
        vec![],
        0,
        &Offline,
    ))
    .expect_err("the signer is offline");
    assert!(matches!(
        err,
        DriverError::Sign(CryptoError::SignerUnavailable)
    ));
    assert_eq!(alice_store.store().inner.writes(), writes);
    assert_eq!(alice.state(), &before);

    // A remote signer's own error reaches the application unchanged.
    let err = now(alice_store.send_application(
        &env,
        rng,
        &mut alice,
        b"hi".to_vec(),
        vec![],
        0,
        &Remote,
    ))
    .expect_err("the service is throttling");
    assert!(matches!(
        err,
        DriverError::Sign(Throttled { retry_after: 30 })
    ));
    // The driver's error is an error, with the signer's as its source.
    let source = core::error::Error::source(&err).expect("the signer's error is the source");
    assert_eq!(
        source.downcast_ref::<Throttled>(),
        Some(&Throttled { retry_after: 30 })
    );
    assert_eq!(alice_store.store().inner.writes(), writes);
    assert_eq!(alice.state(), &before);

    // A refused message writes nothing.
    let err = now(bob_store.process(&env, &mut bob, &message, &NoPsks)).expect_err("replay");
    assert!(matches!(err, DriverError::Protocol(_)));
    // Its error, of an operation that signs nothing, widens to the error
    // of one whose signer is Remote, as the same refusal.
    let widened: DriverError<_, Throttled> = err.widen();
    assert!(matches!(widened, DriverError::Protocol(_)));
    assert_eq!(bob_store.store().writes(), 2);

    // Both groups load back from their stores as they are in memory.
    assert_eq!(
        now(alice_store.load(&registry, b"driven")).expect("loads"),
        alice
    );
    assert_eq!(
        now(bob_store.load(&registry, b"driven")).expect("loads"),
        bob
    );

    // Printing the store or its driver shows no stored part's value: the
    // parts hold the epoch secrets and private keys.
    let stored = bob_store
        .store()
        .group(b"driven")
        .expect("Bob's group is stored");
    for printed in [format!("{:?}", bob_store.store()), format!("{bob_store:?}")] {
        for (key, value) in stored {
            assert!(
                !printed.contains(&format!("{value:?}")),
                "{key:?} is printed by value"
            );
        }
    }

    // A second delivery of the Welcome, which would put Bob back in the
    // epoch he joined, is refused and writes nothing; so is creating a
    // group under an ID the store holds.
    let writes = bob_store.store().writes();
    let err = now(bob_store.join(
        &env,
        &welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    ))
    .expect_err("the group is already stored");
    assert!(matches!(err, DriverError::AlreadyExists));
    assert_eq!(bob_store.store().writes(), writes);
    assert_eq!(
        now(bob_store.load(&registry, b"driven")).expect("loads"),
        bob
    );
    let (_, other_pub) = ops().signature_key_pair(rng).expect("key generation");
    let err = now(bob_store.create(
        &env,
        rng,
        CreateParams {
            group_id: b"driven".to_vec(),
            cipher_suite: SUITE,
            credential: credential("bob"),
            signature_key: other_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
        &bob_signer,
    ))
    .expect_err("the group is already stored");
    assert!(matches!(err, DriverError::AlreadyExists));
    assert_eq!(bob_store.store().writes(), writes);

    // Alice removes Bob; Bob's store forgets the group.
    let out = now(alice_store.commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(1))],
            ..CommitOptions::default()
        },
        &NoPsks,
        &alice_signer,
    ))
    .expect("commits");
    now(alice_store.merge(&mut alice, out.staged)).expect("merges");
    let got = now(bob_store.process(&env, &mut bob, &out.message, &NoPsks)).expect("processes");
    assert!(matches!(got, Received::Removed { .. }));
    assert!(bob_store.store().group(b"driven").is_none());
    assert!(matches!(
        now(bob_store.load(&registry, b"driven")),
        Err(DriverError::NotFound)
    ));
}

/// Two emulators of one client, each with its own store, join from one
/// Welcome with the same seeded KeyPackage; one commits with a seeded
/// path, and the other follows that commit through its driver with the
/// same material, in one write, ending in the same epoch.
#[test]
fn the_driver_follows_an_emulators_own_commit() {
    use emls::key_package::create_key_package_with_seeds;
    use emls::seed::{FirstPathSecret, KeyPackageSeeds, KeySeed, PathSeeds};
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(5);
    let seed = |label: &str| ops().hash(label.as_bytes());
    let mut alice_store = Driver::new(MemoryStore::new());
    let (alice_key, alice_pub) = ops().signature_key_pair(rng).expect("key generation");
    let alice_signer = KeySigner {
        ops: ops(),
        key: &alice_key,
    };
    let mut alice = now(alice_store.create(
        &env,
        rng,
        CreateParams {
            group_id: b"emulated".to_vec(),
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
    let (vc_key, vc_pub) = ops().signature_key_pair(rng).expect("key generation");
    let vc_signer = KeySigner {
        ops: ops(),
        key: &vc_key,
    };
    let step = create_key_package_with_seeds(
        &env,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: credential("vc"),
            signature_key: vc_pub,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
        KeyPackageSeeds {
            init_key: KeySeed::new(seed("init")),
            encryption_key: KeySeed::new(seed("encryption")),
        },
    )
    .expect("starts");
    let kp = now(drive(step, &env, rng, &vc_signer)).expect("completes");
    let out = now(alice_store.commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp.key_package.clone()))],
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
    let mut emulators = [
        Driver::new(MemoryStore::new()),
        Driver::new(MemoryStore::new()),
    ]
    .map(|mut store| {
        let (group, _) = now(store.join(
            &env,
            &welcome,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: Policy::default(),
            },
            &NoPsks,
        ))
        .expect("joins");
        (store, group)
    });

    let seeds = || PathSeeds {
        leaf_key: KeySeed::new(seed("leaf")),
        first_path_secret: FirstPathSecret::new(seed("path")),
    };
    let [(first_store, first), (second_store, second)] = &mut emulators;
    let PathSeeds {
        leaf_key,
        first_path_secret,
    } = seeds();
    let out = now(first_store.commit(
        &env,
        rng,
        first,
        CommitOptions {
            leaf: Some(emls::group::LeafChange {
                encryption_key_seed: Some(leaf_key),
                ..emls::group::LeafChange::default()
            }),
            first_path_secret: Some(first_path_secret),
            ..CommitOptions::default()
        },
        &NoPsks,
        &vc_signer,
    ))
    .expect("commits");
    now(first_store.merge(first, out.staged)).expect("merges");
    now(alice_store.process(&env, &mut alice, &out.message, &NoPsks)).expect("Alice follows");

    let writes = second_store.store().writes();
    let got =
        now(second_store.follow_own_commit(&env, second, &out.message, &NoPsks, Some(seeds())))
            .expect("follows");
    assert!(matches!(got, Received::Commit { epoch: 2, .. }));
    assert_eq!(second_store.store().writes(), writes + 1);
    assert_eq!(
        now(second_store.load(&registry, b"emulated")).expect("loads"),
        *second
    );
    for group in [&*first, &*second] {
        assert_eq!(group.epoch_authenticator(), alice.epoch_authenticator());
    }
    assert_eq!(first.leaf_private_key(), second.leaf_private_key());
}

/// Two copies of a group loaded from one store both send: the first
/// write succeeds and the second, made over the version the first
/// replaced, is refused, so the second message, which would reuse the
/// first's key and nonce, is never released; the refused copy is
/// unchanged, and a copy loaded again sends.
#[test]
fn a_write_from_a_stale_copy_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(5);
    let mut driver = Driver::new(MemoryStore::new());
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &key,
    };
    let group = now(driver.create(
        &env,
        rng,
        CreateParams {
            group_id: b"shared".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
        &signer,
    ))
    .expect("creates");
    drop(group);
    let mut first = now(driver.load(&registry, b"shared")).expect("loads");
    let mut second = now(driver.load(&registry, b"shared")).expect("loads");

    now(driver.send_application(
        &env,
        rng,
        &mut first,
        b"one".to_vec(),
        Vec::new(),
        0,
        &signer,
    ))
    .expect("the first copy sends");
    let before = second.state().clone();
    assert!(matches!(
        now(driver.send_application(
            &env,
            rng,
            &mut second,
            b"two".to_vec(),
            Vec::new(),
            0,
            &signer
        )),
        Err(DriverError::Store(emls_driver::StaleWrite))
    ));
    assert_eq!(second.state(), &before);

    let mut reloaded = now(driver.load(&registry, b"shared")).expect("loads");
    now(driver.send_application(
        &env,
        rng,
        &mut reloaded,
        b"two".to_vec(),
        Vec::new(),
        0,
        &signer,
    ))
    .expect("a copy loaded after the first write sends");
}

/// Creates the group `shared` with one member through `driver`.
fn create_shared<S: Store<Error: core::fmt::Debug>>(
    env: &Env<'_>,
    rng: &mut TestRng,
    driver: &mut Driver<S>,
    signer: &KeySigner<'_>,
    public: Vec<u8>,
) -> Group {
    now(driver.create(
        env,
        rng,
        CreateParams {
            group_id: b"shared".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
        signer,
    ))
    .expect("creates")
}

/// A new group's write, which replaces with no base version, is refused
/// when a group is stored under its ID, in the write's own transaction:
/// a second join of one Welcome would otherwise reset the ratchets the
/// first has used since. The stored group is unchanged.
#[test]
fn a_new_group_is_not_written_over_a_stored_one() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(6);
    let mut driver = Driver::new(MemoryStore::new());
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &key,
    };
    let group = create_shared(&env, rng, &mut driver, &signer, public);
    let whole = group.state().to_parts().expect("encodes");
    assert!(whole.replace && whole.base_version.is_none());
    let before = now(driver.store_mut().load(b"shared")).expect("loads");
    assert!(matches!(
        now(driver.store_mut().write(b"shared", &whole, Event::Created)),
        Err(emls_driver::StaleWrite)
    ));
    assert_eq!(
        now(driver.store_mut().load(b"shared")).expect("loads"),
        before
    );
}

/// A group stored before the Version part existed, with parts but none
/// under that key, is at version 0: it loads at that version, and its
/// next write, made over version 0, is accepted.
#[test]
fn a_group_stored_without_a_version_part_is_at_version_0() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(7);
    let mut driver = Driver::new(MemoryStore::new());
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &key,
    };
    drop(create_shared(&env, rng, &mut driver, &signer, public));
    let erase_version = Changes {
        erase: vec![PartKey::Version],
        ..Changes::default()
    };
    now(driver
        .store_mut()
        .write(b"shared", &erase_version, Event::Maintained))
    .expect("erases");
    let mut group = now(driver.load(&registry, b"shared")).expect("loads");
    now(driver.send_application(
        &env,
        rng,
        &mut group,
        b"after an upgrade".to_vec(),
        Vec::new(),
        0,
        &signer,
    ))
    .expect("the group is written again");
}

/// A [`MemoryStore`] whose next write, once armed, commits and then
/// stays pending, as a store whose commit succeeded before its reply
/// arrived. In the same transaction it keeps what the application needs
/// from each write's event.
#[derive(Debug, Default)]
struct SlowReply {
    /// The real store.
    inner: MemoryStore,
    /// Whether the next write stays pending after committing.
    armed: bool,
    /// What the writes' events carried, in write order.
    kept: Vec<Kept>,
}

/// What a [`SlowReply`] keeps from a write's event.
#[derive(Debug, PartialEq)]
enum Kept {
    /// A processed message's content.
    Received(Received),
    /// A staged commit's Welcome.
    Welcome(Option<Box<MlsMessage>>),
}

impl Store for SlowReply {
    type Error = emls_driver::StaleWrite;

    async fn load(&mut self, group_id: &[u8]) -> Result<Vec<(PartKey, Vec<u8>)>, Self::Error> {
        self.inner.load(group_id).await
    }

    async fn write(
        &mut self,
        group_id: &[u8],
        changes: &Changes,
        event: Event<'_>,
    ) -> Result<(), Self::Error> {
        self.inner.write(group_id, changes, event).await?;
        match event {
            Event::Processed(received) => self.kept.push(Kept::Received(received.clone())),
            Event::CommitStaged(out) => self
                .kept
                .push(Kept::Welcome(out.welcome.clone().map(Box::new))),
            _ => {}
        }
        if core::mem::take(&mut self.armed) {
            core::future::pending::<()>().await;
        }
        Ok(())
    }
}

/// A send dropped after the store committed leaves the store ahead of
/// the group in memory, which is unchanged. That stale copy's next write
/// names the old version and is refused, so the message whose key the
/// store has marked used is never sent again; a copy loaded again sends.
#[test]
fn a_cancelled_write_leaves_a_copy_the_store_refuses() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(8);
    let mut driver = Driver::new(SlowReply::default());
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &key,
    };
    let mut group = now(driver.create(
        &env,
        rng,
        CreateParams {
            group_id: b"shared".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
        &signer,
    ))
    .expect("creates");
    let before = group.state().clone();
    driver.store_mut().armed = true;
    {
        let send = pin!(driver.send_application(
            &env,
            rng,
            &mut group,
            b"lost".to_vec(),
            Vec::new(),
            0,
            &signer,
        ));
        assert!(
            send.poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "the write committed and its reply is pending"
        );
    }
    assert_eq!(group.state(), &before, "the dropped call changed nothing");
    assert!(matches!(
        now(driver.send_application(
            &env,
            rng,
            &mut group,
            b"again".to_vec(),
            Vec::new(),
            0,
            &signer,
        )),
        Err(DriverError::Store(emls_driver::StaleWrite))
    ));
    let mut reloaded = now(driver.load(&registry, b"shared")).expect("loads");
    now(driver.send_application(
        &env,
        rng,
        &mut reloaded,
        b"again".to_vec(),
        Vec::new(),
        0,
        &signer,
    ))
    .expect("a copy loaded again sends");
}

/// A store that keeps each write's event in the write's transaction
/// delivers a message exactly once: when a crash follows the write, the
/// message's content is stored with its consumed key, and the message,
/// delivered again, is refused rather than shown twice. A staged
/// commit's write carries its Welcome, so the Welcome outlives a crash
/// too.
#[test]
fn a_store_keeping_the_event_delivers_exactly_once() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(92);
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &key,
    };
    let mut alice_store = Driver::new(SlowReply::default());
    let mut alice = create_shared(&env, rng, &mut alice_store, &signer, public);
    let (bob_key, bob_pub) = ops().signature_key_pair(rng).expect("key generation");
    let bob_signer = KeySigner {
        ops: ops(),
        key: &bob_key,
    };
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
    .expect("starts");
    let bob_kp = now(drive(step, &env, rng, &bob_signer)).expect("completes");
    let out = now(alice_store.commit(
        &env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
        &NoPsks,
        &signer,
    ))
    .expect("commits");
    assert!(out.welcome.is_some());
    assert_eq!(
        alice_store.store().kept,
        [Kept::Welcome(out.welcome.clone().map(Box::new))]
    );
    now(alice_store.merge(&mut alice, out.staged)).expect("merges");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let mut bob_store = Driver::new(SlowReply::default());
    let (mut bob, _) = now(bob_store.join(
        &env,
        &welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    ))
    .expect("joins");
    let (message, _) = now(alice_store.send_application(
        &env,
        rng,
        &mut alice,
        b"once".to_vec(),
        Vec::new(),
        0,
        &signer,
    ))
    .expect("sends");

    bob_store.store_mut().armed = true;
    {
        let process = pin!(bob_store.process(&env, &mut bob, &message, &NoPsks));
        assert!(
            process
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending(),
            "the write committed and the process call never returned"
        );
    }
    let [Kept::Received(Received::Application { data, .. })] = bob_store.store().kept.as_slice()
    else {
        panic!("the store kept the message: {:?}", bob_store.store().kept)
    };
    assert_eq!(data, b"once");
    let mut reloaded = now(bob_store.load(&registry, b"shared")).expect("loads");
    assert!(matches!(
        now(bob_store.process(&env, &mut reloaded, &message, &NoPsks)),
        Err(DriverError::Protocol(Error::SecretTree(
            emls::secret_tree::SecretTreeError::GenerationConsumed(_)
        )))
    ));
}

/// Replacing the policy and taking a safe-export secret store their
/// changes before changing the group: when the write fails, the group is
/// as it was, so its next write is not refused as stale and the secret
/// can be taken again; when it succeeds, the group reloaded from the
/// store equals the live one, and the secret is consumed.
#[test]
fn set_policy_and_safe_export_store_before_changing_the_group() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(91);
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let signer = KeySigner {
        ops: ops(),
        key: &key,
    };
    let mut driver = Driver::new(FlakyStore::default());
    let mut group = create_shared(&env, rng, &mut driver, &signer, public);
    let policy = Policy {
        max_cached_proposals: 7,
        ..Policy::default()
    };
    let component = emls::messages::ComponentId(0x8001);
    let epoch = group.state().epoch();

    let before = group.state().clone();
    driver.store_mut().fail_next = true;
    assert!(matches!(
        now(driver.set_policy(&mut group, policy)),
        Err(DriverError::Store(Injected))
    ));
    driver.store_mut().fail_next = true;
    assert!(matches!(
        now(driver.safe_export(&env, &mut group, epoch, component)),
        Err(DriverError::Store(Injected))
    ));
    assert_eq!(group.state(), &before);

    now(driver.set_policy(&mut group, policy)).expect("stores the policy");
    let _secret = now(driver.safe_export(&env, &mut group, epoch, component))
        .expect("the secret is still there");
    assert_eq!(group.state().policy(), policy);
    let reloaded = now(driver.load(&registry, b"shared")).expect("loads");
    assert_eq!(reloaded, group);
    assert!(matches!(
        now(driver.safe_export(&env, &mut group, epoch, component)),
        Err(DriverError::Protocol(Error::Check(
            emls::Check::SafeExportConsumed
        )))
    ));
}
