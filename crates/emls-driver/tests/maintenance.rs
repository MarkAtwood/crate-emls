//! The driver rotates a member's signature key (an Update through
//! [`Driver::send_update`], or the member's own commit) with a signer
//! that holds both keys, and the member reloaded from the store signs
//! with the new key; it erases expired past epochs and adopts a rejoined
//! member's former epochs, each stored before the group changes.

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks, Received,
};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessageBody, Proposal,
    WireFormat,
};
use emls::registry::Registry;
use emls::state::{Changes, PartKey, Policy};
use emls::step::{KeySigner, Keyring, Signer};
use emls::tree::LeafIndex;
use emls::{Env, Error};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_driver::{Driver, DriverError, Event, MemoryStore, Store, drive};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The group's ID.
const GROUP: &[u8] = b"maintained";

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

/// The longest lifetime the default policy admits.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The environment at time `at`.
fn env(registry: &Registry, at: u64) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: at,
    }
}

/// The error of a store told to fail.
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

/// A member driven through its own store, with its signature key pair.
struct Driven {
    /// The member's driver and store.
    driver: Driver<FlakyStore>,
    /// The member's group.
    group: Group,
    /// The private signature key.
    key: SignaturePrivateKey,
    /// The public signature key.
    public: Vec<u8>,
}

impl Driven {
    /// Returns a signer of the member's key.
    fn signer(&self) -> KeySigner<'_> {
        KeySigner {
            ops: ops(),
            key: &self.key,
        }
    }

    /// Reloads the member's group from its store, as after a restart,
    /// and checks that it is the group in memory.
    fn reload(&mut self, registry: &Registry) {
        let loaded = now(self.driver.load(registry, GROUP)).expect("the group loads");
        assert_eq!(loaded, self.group);
        self.group = loaded;
    }
}

/// Alice creates the group with `policy` at time 1 and adds Bob, who
/// joins from the Welcome; both are driven.
fn alice_and_bob(registry: &Registry, rng: &mut TestRng, policy: Policy) -> (Driven, Driven) {
    let env = env(registry, 1);
    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let mut driver = Driver::new(FlakyStore::default());
    let group = now(driver.create(
        &env,
        rng,
        CreateParams::new(
            GROUP.to_vec(),
            SUITE,
            credential("alice"),
            public.clone(),
            MAX_LIFETIME,
        )
        .with_capabilities(Capabilities::default())
        .with_leaf_extensions(Extensions::default())
        .with_extensions(Extensions::default())
        .with_policy(policy),
        &KeySigner {
            ops: ops(),
            key: &key,
        },
    ))
    .expect("creates");
    let mut alice = Driven {
        driver,
        group,
        key,
        public,
    };

    let (key, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams::new(SUITE, credential("bob"), public.clone(), MAX_LIFETIME),
    )
    .expect("starts");
    let kp = now(drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &key,
        },
    ))
    .expect("completes");
    let signer_key = alice.key.clone();
    let out = now(alice.driver.commit(
        &env,
        rng,
        &mut alice.group,
        CommitOptions::default()
            .with_proposals(vec![Proposal::Add(Box::new(kp.key_package.clone()))]),
        &NoPsks,
        &KeySigner {
            ops: ops(),
            key: &signer_key,
        },
    ))
    .expect("commits");
    now(alice.driver.merge(&mut alice.group, out.staged)).expect("merges");
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("expected a Welcome")
    };
    let mut driver = Driver::new(FlakyStore::default());
    let (group, _) = now(driver.join(
        &env,
        &welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy,
        },
        &NoPsks,
    ))
    .expect("joins");
    let bob = Driven {
        driver,
        group,
        key,
        public,
    };
    (alice, bob)
}

/// Sends application data from `from`, signed by its current key, to
/// `to`, which must read it.
fn talk(env: &Env<'_>, rng: &mut TestRng, from: &mut Driven, to: &mut Driven) {
    let key = from.key.clone();
    let (message, _) = now(from.driver.send_application(
        env,
        rng,
        &mut from.group,
        b"hello".to_vec(),
        Vec::new(),
        0,
        &KeySigner {
            ops: ops(),
            key: &key,
        },
    ))
    .expect("sends");
    let got = now(to.driver.process(env, &mut to.group, &message, &NoPsks)).expect("processes");
    assert!(matches!(got, Received::Application { .. }));
}

/// Bob rotates his key in an Update through the driver, with a keyring
/// of his old and new signers; Alice commits it. Bob, reloaded from his
/// store, holds the new key and his messages signed by it reach Alice.
/// Then he rotates again in his own commit, and again reloads and talks.
#[test]
fn a_driven_member_rotates_its_signature_key() {
    let registry = Registry::new();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(690);
    let (mut alice, mut bob) = alice_and_bob(&registry, rng, Policy::default());

    let (new_key, new_public) = ops().signature_key_pair(rng).expect("key generation");
    let old_signer = KeySigner {
        ops: ops(),
        key: &bob.key,
    };
    let new_signer = KeySigner {
        ops: ops(),
        key: &new_key,
    };
    // The new key first: each request, the proposal's included, is
    // answered by the key it names, not by the keyring's first.
    let signers: [(&[u8], &dyn Signer); 2] =
        [(&new_public, &new_signer), (&bob.public, &old_signer)];
    let keyring = Keyring { signers: &signers };
    let (update, _) = now(bob.driver.send_update(
        &env,
        rng,
        &mut bob.group,
        LeafChange::default().with_signature_key(Some(new_public.clone())),
        WireFormat::PRIVATE_MESSAGE,
        Vec::new(),
        &keyring,
    ))
    .expect("Bob sends the Update");
    now(alice
        .driver
        .process(&env, &mut alice.group, &update, &NoPsks))
    .expect("Alice caches the Update");
    let alice_signer = alice.key.clone();
    let out = now(alice.driver.commit(
        &env,
        rng,
        &mut alice.group,
        CommitOptions::default(),
        &NoPsks,
        &KeySigner {
            ops: ops(),
            key: &alice_signer,
        },
    ))
    .expect("Alice commits");
    now(alice.driver.merge(&mut alice.group, out.staged)).expect("merges");
    now(bob
        .driver
        .process(&env, &mut bob.group, &out.message, &NoPsks))
    .expect("Bob follows");
    bob.key = new_key;
    bob.public = new_public;
    bob.reload(&registry);
    assert_eq!(
        bob.group
            .signature_key_in(bob.group.state().epoch(), LeafIndex(1)),
        Some(&bob.public[..])
    );
    talk(&env, rng, &mut bob, &mut alice);

    let (newer_key, newer_public) = ops().signature_key_pair(rng).expect("key generation");
    let current_key = bob.key.clone();
    let old_signer = KeySigner {
        ops: ops(),
        key: &current_key,
    };
    let new_signer = KeySigner {
        ops: ops(),
        key: &newer_key,
    };
    let signers: [(&[u8], &dyn Signer); 2] =
        [(&bob.public, &old_signer), (&newer_public, &new_signer)];
    let out = now(bob.driver.commit(
        &env,
        rng,
        &mut bob.group,
        CommitOptions::default().with_leaf(Some(
            LeafChange::default().with_signature_key(Some(newer_public.clone())),
        )),
        &NoPsks,
        &Keyring { signers: &signers },
    ))
    .expect("Bob commits his rotation");
    now(bob.driver.merge(&mut bob.group, out.staged)).expect("merges");
    now(alice
        .driver
        .process(&env, &mut alice.group, &out.message, &NoPsks))
    .expect("Alice follows");
    bob.key = newer_key;
    bob.public = newer_public;
    bob.reload(&registry);
    talk(&env, rng, &mut bob, &mut alice);
}

/// Under a policy that keeps past epochs for 10 seconds, the driver
/// erases those that have outlived it: a failed write leaves the group
/// and its store as they were, and the retry stores the erasures and
/// drops the epochs, so a reload holds none of them. Nothing is written
/// when no epoch has expired.
#[test]
fn the_driver_expires_past_epochs() {
    let registry = Registry::new();
    let policy = Policy::default().with_past_epoch_max_age(Some(10));
    let rng = &mut TestRng::new(691);
    let (mut alice, _bob) = alice_and_bob(&registry, rng, policy);
    let env = env(&registry, 2);
    let alice_signer = alice.key.clone();
    let out = now(alice.driver.commit(
        &env,
        rng,
        &mut alice.group,
        CommitOptions::default(),
        &NoPsks,
        &KeySigner {
            ops: ops(),
            key: &alice_signer,
        },
    ))
    .expect("commits");
    now(alice.driver.merge(&mut alice.group, out.staged)).expect("merges");
    let current = alice.group.state().epoch();
    let past = |alice: &Driven| {
        alice
            .driver
            .store()
            .inner
            .group(GROUP)
            .expect("stored")
            .keys()
            .filter(|k| matches!(k, PartKey::Epoch(e) if *e < current))
            .count()
    };
    assert!(past(&alice) > 0);

    let writes = alice.driver.store().inner.writes();
    now(alice.driver.expire_past_epochs(&env, &mut alice.group)).expect("nothing has expired");
    assert_eq!(alice.driver.store().inner.writes(), writes);

    let later = self::env(&registry, 100);
    let before = alice.group.state().clone();
    alice.driver.store_mut().fail_next = true;
    assert!(matches!(
        now(alice.driver.expire_past_epochs(&later, &mut alice.group)),
        Err(DriverError::Store(Injected))
    ));
    assert_eq!(alice.group.state(), &before);
    alice.reload(&registry);
    now(alice.driver.expire_past_epochs(&later, &mut alice.group)).expect("expires");
    assert_eq!(past(&alice), 0);
    alice.reload(&registry);
}

/// Bob's removal is agreed, so he forgets his later-epoch keys through
/// the driver. The erasures are written before his group changes: a
/// store that fails leaves him holding the keys, so the call can be
/// made again. Once written, his private path parts are gone from the
/// store and the group reloaded from it has forgotten too.
#[test]
fn the_driver_forgets_later_epochs() {
    let registry = Registry::new();
    let rng = &mut TestRng::new(692);
    let (_alice, mut bob) = alice_and_bob(&registry, rng, Policy::default());
    let private = |bob: &Driven| {
        bob.driver
            .store()
            .inner
            .group(GROUP)
            .expect("stored")
            .keys()
            .filter(|k| matches!(k, PartKey::PrivatePath(_)))
            .count()
    };
    assert!(private(&bob) > 0, "a member holds private path parts");

    let before = bob.group.state().clone();
    bob.driver.store_mut().fail_next = true;
    assert!(matches!(
        now(bob.driver.forget_later_epochs(&mut bob.group)),
        Err(DriverError::Store(Injected))
    ));
    assert_eq!(bob.group.state(), &before, "the keys are still held");
    assert!(!bob.group.state().forgotten());
    bob.reload(&registry);

    now(bob.driver.forget_later_epochs(&mut bob.group)).expect("forgets");
    assert!(bob.group.state().forgotten());
    assert_eq!(private(&bob), 0, "no private path part is left");
    bob.reload(&registry);
    assert!(bob.group.state().forgotten(), "a restart has forgotten too");
}

/// Bob rejoins by external commit, removing his old leaf, and stores the
/// new group; the driver then adopts his former group's epochs, storing
/// them, so that the reloaded group reads what Alice sent before the
/// rejoin. Adopting a group that is not his former one changes nothing.
#[test]
fn the_driver_adopts_a_rejoined_members_past_epochs() {
    let registry = Registry::new();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(692);
    let (mut alice, mut bob) = alice_and_bob(&registry, rng, Policy::default());
    let alice_key = alice.key.clone();
    let (late, _) = now(alice.driver.send_application(
        &env,
        rng,
        &mut alice.group,
        b"before the rejoin".to_vec(),
        Vec::new(),
        0,
        &KeySigner {
            ops: ops(),
            key: &alice_key,
        },
    ))
    .expect("sends");
    let step = alice
        .group
        .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
        .expect("the GroupInfo frames");
    let group_info = emls::step::drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice_key,
        },
    )
    .expect("the GroupInfo is signed");
    let step = Group::join_external(
        &env,
        rng,
        &group_info,
        None,
        ExternalJoinParams::new(credential("bob"), bob.public.clone())
            .with_resync(Some(LeafIndex(1))),
        &NoPsks,
    )
    .expect("the rejoin starts");
    let mut joined = emls::step::drive(step, &env, rng, &bob.signer()).expect("Bob rejoins");

    // The rejoin replaces Bob's stored group, made over its version.
    let stored = now(bob.driver.store_mut().load(GROUP)).expect("loads");
    let (_, version) = stored
        .iter()
        .find(|(k, _)| *k == PartKey::Version)
        .expect("Bob's group is stored with its version");
    joined.changes.base_version = Some(u64::from_be_bytes(
        version.as_slice().try_into().expect("8 bytes"),
    ));
    now(bob
        .driver
        .store_mut()
        .write(GROUP, &joined.changes, Event::ExternalJoined))
    .expect("stored");
    now(alice
        .driver
        .process(&env, &mut alice.group, &joined.message, &NoPsks))
    .expect("Alice follows the rejoin");
    let previous = core::mem::replace(&mut bob.group, joined.group);

    let before = bob.group.state().clone();
    assert!(matches!(
        now(bob
            .driver
            .adopt_past_epochs(&env, &mut bob.group, copy(&env, &alice.group))),
        Err(DriverError::Protocol(Error::Check(_)))
    ));
    assert_eq!(bob.group.state(), &before);
    now(bob.driver.adopt_past_epochs(&env, &mut bob.group, previous)).expect("adopts");
    bob.reload(&registry);
    let got = now(bob.driver.process(&env, &mut bob.group, &late, &NoPsks))
        .expect("the late message opens");
    assert!(matches!(got, Received::Application { .. }));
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
