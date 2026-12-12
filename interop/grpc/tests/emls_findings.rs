//! Minimal reproductions of emls bugs found while running the interop
//! scripts. Each asserts the behaviour RFC 9420 requires.

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, NoPsks};
use emls::key_package::LifetimePolicy;
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, Proposal, ProtocolVersion, ReInit,
    ResumptionPskUsage,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls_crypto::{CryptoProvider as _, RandomError, RandomSource, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;

/// Randomness from the operating system.
struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError> {
        getrandom::fill(buf).map_err(|_| RandomError)
    }
}

/// The operations of `suite`.
fn ops(suite: CipherSuite) -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(suite)
        .expect("the backend has the suite")
}

/// A one-member group in `suite`, and the member's signature key.
fn create(
    env: &Env<'_>,
    suite: CipherSuite,
    group_id: &[u8],
) -> (Group, emls_crypto::SignaturePrivateKey) {
    let (key, public) = ops(suite)
        .signature_key_pair(&mut OsRandom)
        .expect("a key pair");
    let step = Group::create(
        env,
        &mut OsRandom,
        CreateParams {
            group_id: group_id.to_vec(),
            cipher_suite: suite,
            credential: Credential::Basic {
                identity: b"alice".to_vec(),
            },
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: Lifetime {
                not_before: 0,
                not_after: u64::MAX,
            },
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy {
                lifetime: LifetimePolicy::Skip,
                ..Policy::default()
            },
        },
    )
    .expect("starts");
    let signer = KeySigner {
        ops: ops(suite),
        key: &key,
    };
    let group = drive(step, env, &mut OsRandom, &signer)
        .expect("creates")
        .group;
    (group, key)
}

/// RFC 9420 §8.4: a PSK's nonce has KDF.Nh bytes "where KDF is the KDF for
/// the cipher suite of the group into which the PSK is being injected".
/// After a ReInit into a suite with another hash (suite 1, SHA-256, to
/// suite 7, SHA-384), the reinit PSK ID that `Group::resumption_psk_id`
/// makes for the new group's first commit has the new suite's Nh (48
/// bytes), and the new group's creator can commit with it.
#[test]
fn reinit_psk_nonce_has_the_new_suites_hash_length() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let old_suite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;
    let new_suite = CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384;
    let (mut old, old_key) = create(&env, old_suite, b"old");
    let reinit = ReInit {
        group_id: b"new".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: new_suite,
        extensions: Extensions::default(),
    };
    let step = old
        .commit(
            &env,
            &mut OsRandom,
            CommitOptions {
                proposals: vec![Proposal::ReInit(reinit)],
                ..CommitOptions::default()
            },
            &NoPsks,
        )
        .expect("the ReInit commit starts");
    let signer = KeySigner {
        ops: ops(old_suite),
        key: &old_key,
    };
    let out = drive(step, &env, &mut OsRandom, &signer).expect("the ReInit commit");
    let _ = old.merge(out.staged).expect("merges");

    let psk = old
        .resumption_psk_id(&env, &mut OsRandom, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    let (new, new_key) = create(&env, new_suite, b"new");
    let step = new.commit(
        &env,
        &mut OsRandom,
        CommitOptions {
            proposals: vec![Proposal::Psk(psk.clone())],
            ..CommitOptions::default()
        },
        &old,
    );
    let committed = step.and_then(|step| {
        let signer = KeySigner {
            ops: ops(new_suite),
            key: &new_key,
        };
        drive(step, &env, &mut OsRandom, &signer)
    });
    assert_eq!(
        (psk.psk_nonce.len(), committed.err()),
        (ops(new_suite).hash_len(), None),
        "the reinit PSK nonce has the new suite's Nh and the commit succeeds"
    );
}
