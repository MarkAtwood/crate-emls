//! The MLS WG passive-client vectors: a member joins by Welcome and
//! follows the group through each commit.

use emls::Env;
use emls::group::{Group, JoinInput};
use emls::key_package::{KeyPackagePrivate, LifetimePolicy};
use emls::messages::{CipherSuite, MlsMessage, MlsMessageBody, RatchetTree};
use emls::registry::Registry;
use emls::state::Policy;
use emls_codec::decode_exact;
use emls_crypto::{CryptoProvider, HpkePrivateKey};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{PassiveClient, load};
extern crate alloc;
use alloc::collections::BTreeMap;

/// Runs every case of `file`, returning how many ran.
fn run(file: &str) -> usize {
    let cases: Vec<PassiveClient> = load(file);
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let mut tested = 0;
    for (n, case) in cases.iter().enumerate() {
        assert!(
            RustCryptoProvider
                .suite(CipherSuite(case.cipher_suite))
                .is_some(),
            "the backend implements every suite in the vectors"
        );
        let MlsMessageBody::KeyPackage(kp) = decode_exact::<MlsMessage>(&case.key_package)
            .expect("vector KeyPackages decode")
            .body
        else {
            panic!("expected a KeyPackage")
        };
        let MlsMessageBody::Welcome(welcome) = decode_exact::<MlsMessage>(&case.welcome)
            .expect("vector Welcomes decode")
            .body
        else {
            panic!("expected a Welcome")
        };
        let tree = case
            .ratchet_tree
            .as_ref()
            .map(|t| decode_exact::<RatchetTree>(t).expect("vector trees decode"));
        let psks: BTreeMap<Vec<u8>, Vec<u8>> = case
            .external_psks
            .iter()
            .map(|p| (p.psk_id.to_vec(), p.psk.to_vec()))
            .collect();
        let private = KeyPackagePrivate {
            init_key: HpkePrivateKey::new(case.init_priv.to_vec()),
            encryption_key: HpkePrivateKey::new(case.encryption_priv.to_vec()),
        };
        let joined = Group::join(
            &env,
            &welcome,
            JoinInput {
                key_package: &kp,
                private: &private,
                ratchet_tree: tree.as_ref(),
                policy: Policy {
                    lifetime: LifetimePolicy::Skip,
                    ..Policy::default()
                },
            },
            &psks,
        )
        .unwrap_or_else(|e| panic!("{file} case {n}: join failed: {e:?}"));
        let mut group = joined.group;
        assert_eq!(
            group.epoch_authenticator(),
            &case.initial_epoch_authenticator[..]
        );
        let mut store = BTreeMap::new();
        joined.changes.apply_to(&mut store);

        for (i, epoch) in case.epochs.iter().enumerate() {
            for p in &epoch.proposals {
                let m: MlsMessage = decode_exact(p).expect("vector proposals decode");
                let (_, changes) = group
                    .process(&env, &m, &psks)
                    .unwrap_or_else(|e| panic!("{file} case {n} epoch {i}: proposal: {e:?}"));
                changes.apply_to(&mut store);
            }
            let m: MlsMessage = decode_exact(&epoch.commit).expect("vector commits decode");
            let (_, changes) = group
                .process(&env, &m, &psks)
                .unwrap_or_else(|e| panic!("{file} case {n} epoch {i}: commit: {e:?}"));
            changes.apply_to(&mut store);
            let rebuilt =
                Group::from_parts(store.iter().map(|(k, v)| (k, v.as_slice())), &registry)
                    .expect("stored parts rebuild");
            assert_eq!(rebuilt, group, "{file} case {n} epoch {i}: store diverged");
            assert_eq!(
                group.epoch_authenticator(),
                &epoch.epoch_authenticator[..],
                "{file} case {n} epoch {i}"
            );
        }
        tested += 1;
    }
    tested
}

/// Joining reproduces the initial epoch authenticator.
#[test]
fn passive_client_welcome() {
    assert_eq!(run("passive-client-welcome.json"), 56);
}

/// Each commit reproduces the next epoch authenticator.
#[test]
fn passive_client_handling_commit() {
    assert_eq!(run("passive-client-handling-commit.json"), 91);
}

/// A long random sequence of commits is followed to the end.
#[test]
fn passive_client_random() {
    assert_eq!(run("passive-client-random.json"), 1);
}

/// A Welcome that fails to open, here with a corrupted GroupInfo
/// ciphertext, reports nothing consumed and leaves the KeyPackage usable:
/// the intact Welcome then joins with the same private keys (the OpenMLS
/// #2316 class of bug cannot occur).
#[test]
fn failed_join_does_not_consume_the_key_package() {
    let cases: Vec<PassiveClient> = load("passive-client-welcome.json");
    let case = &cases[0];
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let MlsMessageBody::KeyPackage(kp) =
        decode_exact::<MlsMessage>(&case.key_package).unwrap().body
    else {
        panic!("expected a KeyPackage")
    };
    let MlsMessageBody::Welcome(welcome) = decode_exact::<MlsMessage>(&case.welcome).unwrap().body
    else {
        panic!("expected a Welcome")
    };
    let private = KeyPackagePrivate {
        init_key: HpkePrivateKey::new(case.init_priv.to_vec()),
        encryption_key: HpkePrivateKey::new(case.encryption_priv.to_vec()),
    };
    let tree = case
        .ratchet_tree
        .as_ref()
        .map(|t| decode_exact::<RatchetTree>(t).unwrap());
    let input = JoinInput {
        key_package: &kp,
        private: &private,
        ratchet_tree: tree.as_ref(),
        policy: Policy::default(),
    };
    let mut broken = welcome.clone();
    let last = broken.encrypted_group_info.len() - 1;
    broken.encrypted_group_info[last] ^= 1;
    // The GroupInfo's ciphertext is the HPKE context of the group secrets
    // (RFC 9420 §12.4.3.1), so changing it fails their decryption.
    assert!(matches!(
        Group::join(&env, &broken, input, &emls::group::NoPsks),
        Err(emls::Error::Crypto(emls_crypto::CryptoError::HpkeOpen))
    ));
    let joined = Group::join(&env, &welcome, input, &emls::group::NoPsks).unwrap();
    assert!(joined.consumed.is_some());
    assert!(!joined.changes.put.is_empty());
}
