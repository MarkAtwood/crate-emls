//! The emls quick start: Alice creates a group, adds Bob, Bob joins from
//! the Welcome, and Alice sends Bob a message.
//!
//! Everything the core needs from outside comes in as an argument: the
//! crypto backend, the time, the randomness and the signatures. Every
//! operation that changes a group returns the [`Changes`] to persist;
//! here they go into a `BTreeMap`, from which the group is rebuilt.
//!
//! Run with `cargo run -p emls --example quickstart`.

extern crate alloc;

use alloc::collections::BTreeMap;
use core::error::Error;

use emls::Env;
use emls::emls_codec::{Encode as _, decode_exact};
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::{Changes, PartKey, Policy};
use emls::step::{KeySigner, drive};
use emls_crypto_rustcrypto::{CryptoRngSource, RustCryptoProvider};

/// The cipher suite: RFC 9420's mandatory-to-implement suite 1.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// A key-value store of one member's group parts.
type Store = BTreeMap<PartKey, Vec<u8>>;

/// Writes `changes` to `store`, as a database transaction would. The
/// erased parts must really be deleted: forward secrecy depends on it.
fn persist(store: &mut Store, changes: &Changes) {
    changes.apply_to(store);
}

/// Encodes a message for the wire.
fn to_wire(message: &MlsMessage) -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(message.to_bytes()?)
}

/// Decodes a message from the wire.
fn from_wire(bytes: &[u8]) -> Result<MlsMessage, Box<dyn Error>> {
    Ok(decode_exact(bytes)?)
}

/// Returns the time in seconds since the Unix epoch. The core never reads
/// a clock; the application does, and passes the time in [`Env::now`].
#[expect(
    clippy::disallowed_methods,
    reason = "the application, not the core, reads the clock"
)]
fn unix_time() -> Result<u64, Box<dyn Error>> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

fn main() -> Result<(), Box<dyn Error>> {
    // The environment: the crypto backend, the registry of add-ons (none
    // here) and the caller's clock.
    let registry = Registry::new();
    let now = unix_time()?;
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now,
    };
    // emls has no global RNG: the caller supplies one. This is the
    // operating system's, through `getrandom`.
    let rng = &mut CryptoRngSource(getrandom::SysRng);
    let ops = env.suite(SUITE)?;
    let lifetime = Lifetime {
        not_before: now.saturating_sub(3600),
        not_after: now + 90 * 24 * 3600,
    };

    // Each member holds its own signature key; the core never sees it.
    let (alice_key, alice_public) = ops.signature_key_pair(rng)?;
    let (bob_key, bob_public) = ops.signature_key_pair(rng)?;
    let alice_signer = KeySigner {
        ops,
        key: &alice_key,
    };
    let bob_signer = KeySigner { ops, key: &bob_key };
    let mut alice_store = Store::new();
    let mut bob_store = Store::new();

    // 1. Alice creates a group. Operations that sign return a step;
    //    `drive` answers its signature requests with an in-process signer.
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"quickstart".to_vec(),
            cipher_suite: SUITE,
            credential: Credential::Basic {
                identity: b"alice".to_vec(),
            },
            signature_key: alice_public,
            capabilities: Capabilities::default(),
            lifetime,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )?;
    let created = drive(step, &env, rng, &alice_signer)?;
    let mut alice = created.group;
    persist(&mut alice_store, &created.changes);

    // 2. Bob publishes a KeyPackage and keeps its private keys.
    let step = create_key_package(
        &env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: Credential::Basic {
                identity: b"bob".to_vec(),
            },
            signature_key: bob_public,
            capabilities: Capabilities::default(),
            lifetime,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )?;
    let bob_kp = drive(step, &env, rng, &bob_signer)?;

    // 3. Alice commits an Add. Making the commit changes nothing (RFC 9420
    //    §14). She stages it and persists that before sending, and merges
    //    once the delivery service has accepted it. Only then does the
    //    Welcome go out.
    let step = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
        &NoPsks,
    )?;
    let out = drive(step, &env, rng, &alice_signer)?;
    persist(&mut alice_store, &alice.stage(&out.staged)?);
    let _commit_bytes = to_wire(&out.message)?; // to the delivery service
    // ... the delivery service accepts the commit ...
    let (_, changes) = alice.merge(out.staged)?;
    persist(&mut alice_store, &changes);
    let welcome_bytes = to_wire(&out.welcome.ok_or("an Add produces a Welcome")?)?;

    // 4. Bob joins from the Welcome. The KeyPackage is reported consumed
    //    only after the join succeeded; Bob deletes it then.
    let MlsMessageBody::Welcome(welcome) = from_wire(&welcome_bytes)?.body else {
        return Err("expected a Welcome".into());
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
    )?;
    let mut bob = joined.group;
    // RFC 9420 §12.4.3.1: refuse a group ID Bob already holds; writing the
    // join would replace that group. Bob's store holds one group.
    if !bob_store.is_empty() {
        return Err("Bob is already in a group with this ID".into());
    }
    persist(&mut bob_store, &joined.changes);
    assert!(
        joined.consumed.is_some(),
        "a one-time KeyPackage is consumed"
    );

    // 5. Alice sends application data. Framing yields the bytes to sign;
    //    the signature comes back to `send`, which verifies it.
    let unsigned = alice.frame_application(&env, b"hello, Bob".to_vec(), Vec::new())?;
    let signature = ops.sign(&alice_key, &unsigned.request().content)?;
    let sent = alice.send(&env, rng, unsigned, signature, 0)?;
    persist(&mut alice_store, &sent.changes); // before the message leaves
    let message_bytes = to_wire(&sent.message)?;

    // 6. Bob receives it. A refused message changes nothing.
    let (received, changes) = bob.process(&env, &from_wire(&message_bytes)?, &NoPsks)?;
    persist(&mut bob_store, &changes);
    let Received::Application { data, sender, .. } = received else {
        return Err("expected application data".into());
    };
    assert_eq!(data, b"hello, Bob");
    assert_eq!(sender, alice.own_leaf());

    // Both agree on the epoch, and the stores rebuild both groups.
    assert_eq!(alice.epoch_authenticator(), bob.epoch_authenticator());
    for (store, group) in [(&alice_store, &alice), (&bob_store, &bob)] {
        let parts = store.iter().map(|(k, v)| (k, v.as_slice()));
        assert_eq!(&Group::from_parts(parts, &registry)?, group);
    }
    Ok(())
}
