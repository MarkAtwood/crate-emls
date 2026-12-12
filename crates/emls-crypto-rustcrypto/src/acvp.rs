//! NIST's ACVP vectors for ML-KEM (FIPS 203) and ML-DSA (FIPS 204), at
//! the commit `scripts/fetch-test-vectors.sh` pins, run through the
//! suites that use them.
//!
//! What the backend does with each primitive is checked through its
//! suite's operations: an ML-DSA private key is the 32-byte KeyGen seed,
//! an ML-KEM private key the 64-byte seed `d || z`, and an HPKE
//! encapsulation to an ML-KEM key draws its 32-byte `m` from the random
//! source. Signature verification runs through the backend's decoding
//! with each vector's context; signing from the vectors' expanded keys,
//! which the backend never holds, runs through `ml-dsa` directly, with
//! the deterministic signing the backend uses.

extern crate std;

use crate::RustCryptoProvider;
use crate::primitives::mldsa;
use alloc::{format, string::String, vec::Vec};
use emls_crypto::{CipherSuite, CryptoProvider as _, HpkePrivateKey, RandomSource, SuiteOps};
use emls_test_vectors::{Hex, load_acvp};
use serde::Deserialize;

/// An ACVP file: its test groups.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File<T> {
    /// The groups.
    test_groups: Vec<Group<T>>,
}

/// An ACVP test group: its parameters, flattened, and its tests.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group<T> {
    /// The group's identifier.
    tg_id: u32,
    /// The parameter set, as `"ML-DSA-65"`; absent in result files.
    #[serde(default)]
    parameter_set: String,
    /// The signature interface, `"external"` or `"internal"`, for
    /// signature groups.
    #[serde(default)]
    signature_interface: String,
    /// `"pure"` or `"preHash"`, for external signature groups.
    #[serde(default)]
    pre_hash: String,
    /// Whether signing is deterministic, for signing groups.
    #[serde(default)]
    deterministic: bool,
    /// The function, for ML-KEM encapsulation and decapsulation groups.
    #[serde(default)]
    function: String,
    /// The tests.
    tests: Vec<T>,
}

/// The fields a test case may have; each set uses some of them.
#[derive(Deserialize, Default)]
#[serde(rename_all = "camelCase", default)]
struct Case {
    /// The case's identifier.
    tc_id: u32,
    /// An ML-DSA KeyGen seed.
    seed: Hex,
    /// An ML-DSA public key.
    pk: Hex,
    /// An ML-DSA expanded private key.
    sk: Hex,
    /// A message.
    message: Hex,
    /// An ML-DSA context.
    context: Hex,
    /// An ML-DSA signature.
    signature: Hex,
    /// Whether an ML-DSA signature verifies.
    test_passed: bool,
    /// ML-KEM KeyGen randomness `d`.
    d: Hex,
    /// ML-KEM KeyGen randomness `z`.
    z: Hex,
    /// An ML-KEM encapsulation key.
    ek: Hex,
    /// ML-KEM encapsulation randomness `m`.
    m: Hex,
    /// An ML-KEM ciphertext.
    c: Hex,
}

/// A prompt group with each of its tests paired with its expected
/// result.
type Joined = (Group<Case>, Vec<(Case, Case)>);

/// The prompt and expected results of an ACVP set, joined.
fn load(set: &str) -> Vec<Joined> {
    let prompt: File<Case> = load_acvp(set, "prompt");
    let results: File<Case> = load_acvp(set, "expectedResults");
    let mut results: Vec<(u32, Vec<Case>)> = results
        .test_groups
        .into_iter()
        .map(|g| (g.tg_id, g.tests))
        .collect();
    prompt
        .test_groups
        .into_iter()
        .map(|mut g| {
            let (_, expected) = results
                .iter_mut()
                .find(|(id, _)| *id == g.tg_id)
                .expect("every prompt group has results");
            let cases = core::mem::take(&mut g.tests)
                .into_iter()
                .map(|t| {
                    let i = expected
                        .iter()
                        .position(|e| e.tc_id == t.tc_id)
                        .expect("every prompt case has a result");
                    (t, expected.swap_remove(i))
                })
                .collect();
            (g, cases)
        })
        .collect()
}

/// Serves fixed bytes, then fails.
struct FixedRng(Vec<u8>);

impl RandomSource for FixedRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        if dest.len() > self.0.len() {
            return Err(emls_crypto::RandomError);
        }
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

/// The suite signing with an ML-DSA parameter set, or `None` for another
/// algorithm.
fn mldsa_suite(parameter_set: &str) -> Option<&'static dyn SuiteOps> {
    let id = match parameter_set {
        "ML-DSA-44" => CipherSuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        "ML-DSA-65" => CipherSuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        "ML-DSA-87" => CipherSuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        _ => return None,
    };
    RustCryptoProvider.suite(id)
}

/// The suite whose KEM is an ML-KEM parameter set alone, or `None` for
/// one no suite uses.
fn mlkem_suite(parameter_set: &str) -> Option<&'static dyn SuiteOps> {
    let id = match parameter_set {
        "ML-KEM-768" => CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_ED25519,
        "ML-KEM-1024" => CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
        _ => return None,
    };
    RustCryptoProvider.suite(id)
}

/// Key generation from each ACVP seed, drawn as the suite's signature
/// key pair, gives the vector's public key, and the seed is the private
/// key.
#[test]
fn mldsa_key_generation() {
    let mut n = 0;
    for (group, cases) in load("ML-DSA-keyGen-FIPS204") {
        let ops = mldsa_suite(&group.parameter_set).expect("a suite for every ML-DSA set");
        for (case, expected) in cases {
            let (sk, pk) = ops
                .signature_key_pair(&mut FixedRng(case.seed.0.clone()))
                .expect("generates");
            assert_eq!(
                pk, expected.pk.0,
                "{} case {}",
                group.parameter_set, case.tc_id
            );
            assert_eq!(sk.as_bytes(), case.seed.0.as_slice());
            n += 1;
        }
    }
    assert_eq!(n, 75);
}

/// Every external, pure ML-DSA signature in the set verifies or not, with
/// its context, as the vector says; those with an empty context do so
/// through the suite's own `verify` as well.
#[test]
fn mldsa_signature_verification() {
    let (mut n, mut empty) = (0, 0);
    for (group, cases) in load("ML-DSA-sigVer-FIPS204") {
        if group.signature_interface != "external" || group.pre_hash != "pure" {
            continue;
        }
        let ops = mldsa_suite(&group.parameter_set).expect("a suite for every ML-DSA set");
        for (case, expected) in cases {
            let (pk, m, ctx, sig) = (
                &case.pk.0,
                &case.message.0,
                &case.context.0,
                &case.signature.0,
            );
            let verified = match group.parameter_set.as_str() {
                "ML-DSA-44" => mldsa::verify_with_context::<ml_dsa::MlDsa44>(pk, m, ctx, sig),
                "ML-DSA-65" => mldsa::verify_with_context::<ml_dsa::MlDsa65>(pk, m, ctx, sig),
                _ => mldsa::verify_with_context::<ml_dsa::MlDsa87>(pk, m, ctx, sig),
            };
            let what = format!("{} case {}", group.parameter_set, case.tc_id);
            assert_eq!(verified.is_ok(), expected.test_passed, "{what}");
            if ctx.is_empty() {
                assert_eq!(
                    ops.verify(pk, m, sig).is_ok(),
                    expected.test_passed,
                    "{what}"
                );
                empty += 1;
            }
            n += 1;
        }
    }
    assert_eq!((n, empty), (45, 4));
}

/// Deterministic external, pure ML-DSA signing, as the backend signs,
/// gives each vector's signature.
#[test]
#[allow(deprecated, reason = "ACVP gives expanded private keys")]
fn mldsa_deterministic_signing() {
    /// Signs `message` with `ctx` under the expanded key `sk`.
    fn sign<P: ml_dsa::MlDsaParams>(sk: &[u8], message: &[u8], ctx: &[u8]) -> Vec<u8> {
        let sk = ml_dsa::ExpandedSigningKeyBytes::<P>::try_from(sk).expect("a key of the set");
        ml_dsa::ExpandedSigningKey::<P>::from_expanded(&sk)
            .sign_deterministic(message, ctx)
            .expect("signs")
            .encode()
            .to_vec()
    }
    let mut n = 0;
    for (group, cases) in load("ML-DSA-sigGen-FIPS204") {
        if group.signature_interface != "external"
            || group.pre_hash != "pure"
            || !group.deterministic
        {
            continue;
        }
        for (case, expected) in cases {
            let (sk, m, ctx) = (&case.sk.0, &case.message.0, &case.context.0);
            let signature = match group.parameter_set.as_str() {
                "ML-DSA-44" => sign::<ml_dsa::MlDsa44>(sk, m, ctx),
                "ML-DSA-65" => sign::<ml_dsa::MlDsa65>(sk, m, ctx),
                _ => sign::<ml_dsa::MlDsa87>(sk, m, ctx),
            };
            assert_eq!(
                signature, expected.signature.0,
                "{} case {}",
                group.parameter_set, case.tc_id
            );
            n += 1;
        }
    }
    assert_eq!(n, 45);
}

/// An ML-KEM private key, the seed `d || z`, gives each vector's
/// encapsulation key as its public key.
#[test]
fn mlkem_key_generation() {
    let mut n = 0;
    for (group, cases) in load("ML-KEM-keyGen-FIPS203") {
        let Some(ops) = mlkem_suite(&group.parameter_set) else {
            continue;
        };
        for (case, expected) in cases {
            let seed = [case.d.0.as_slice(), case.z.0.as_slice()].concat();
            assert_eq!(
                ops.kem_public_key(&HpkePrivateKey::new(seed))
                    .expect("a key"),
                expected.ek.0,
                "{} case {}",
                group.parameter_set,
                case.tc_id
            );
            n += 1;
        }
    }
    assert_eq!(n, 50);
}

/// An HPKE encapsulation to each vector's key whose random source yields
/// the vector's `m` sends the vector's ciphertext as `enc`.
#[test]
fn mlkem_encapsulation() {
    let mut n = 0;
    for (group, cases) in load("ML-KEM-encapDecap-FIPS203") {
        if group.function != "encapsulation" {
            continue;
        }
        let Some(ops) = mlkem_suite(&group.parameter_set) else {
            continue;
        };
        for (case, expected) in cases {
            let (enc, _) = ops
                .hpke_export_send(&case.ek.0, b"", b"", 32, &mut FixedRng(case.m.0.clone()))
                .expect("encapsulates");
            assert_eq!(
                enc, expected.c.0,
                "{} case {}",
                group.parameter_set, case.tc_id
            );
            n += 1;
        }
    }
    assert_eq!(n, 50);
}
