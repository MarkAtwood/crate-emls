//! Every ECDSA signature the backend makes carries the lower of the two
//! `s` values that satisfy the verification equation.
//!
//! RustCrypto leaves `s` as RFC 6979 produced it for the NIST curves, so
//! without normalizing about half of them would carry the high one. A
//! signature's two encodings verify alike, and RFC 9420 §8.2 covers the
//! signature in `ConfirmedTranscriptHashInput`, so a member given the
//! re-encoded copy of a commit refuses it and is left behind
//! (`emls/tests/signature_reencoding.rs`). One encoding per signature is
//! the part a signer can fix; refusing a high `s` is a rule on the
//! verifying side, which RFC 9420 does not state. See `interop/bcmls`,
//! which shows both forms being accepted.

use emls_crypto::{CipherSuite, CryptoProvider, RandomError, RandomSource};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{CryptoBasics, load};

/// A counter as a random source: these tests need distinct keys, not
/// unpredictable ones, and the backend must not depend on the quality.
struct Counter(u8);

impl RandomSource for Counter {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), RandomError> {
        for byte in out.iter_mut() {
            self.0 = self.0.wrapping_add(1);
            *byte = self.0;
        }
        Ok(())
    }
}

/// Whether `signature`, DER for the curve of `suite`, carries the high `s`.
fn is_high_s(suite: CipherSuite, signature: &[u8]) -> bool {
    /// Each curve crate re-exports its own `Signature`, so the three
    /// arms differ only in which one they name.
    macro_rules! high {
        ($c:ident) => {{
            let parsed = $c::ecdsa::Signature::from_der(signature).expect("the backend signs DER");
            parsed.normalize_s() != parsed
        }};
    }
    match suite {
        CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256 => high!(p256),
        CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521 => high!(p521),
        CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384 => high!(p384),
        other => panic!("{other:?} does not sign with ECDSA"),
    }
}

/// Signing the same message twice gives the same bytes, and none of a
/// run of signatures carries the high `s`. Without the normalization
/// about half would, so a few dozen is enough to fail reliably.
#[test]
fn ecdsa_signatures_carry_the_low_s() {
    let provider = RustCryptoProvider;
    for suite in [
        CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
        CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
    ] {
        let ops = provider.suite(suite).expect("an RFC 9420 suite");
        let mut rng = Counter(0);
        let (private, public) = ops.signature_key_pair(&mut rng).expect("a key pair");
        for i in 0..64u32 {
            let message = i.to_be_bytes();
            let signature = ops.sign(&private, &message).expect("signs");
            assert!(
                !is_high_s(suite, &signature),
                "{suite:?} signature {i} carries the high s"
            );
            assert!(
                ops.verify(&public, &message, &signature).is_ok(),
                "{suite:?} verifies what it signed"
            );
            assert_eq!(
                signature,
                ops.sign(&private, &message).expect("signs"),
                "{suite:?} signing is deterministic, so normalizing is too"
            );
        }
    }
}

/// The working group's own vectors are not signed with the low `s`, so
/// emls cannot refuse a high one as a verifier without failing them.
///
/// `crypto-basics.json` gives one signature per suite with its content
/// beside it, and at the pinned vectors the P-384 one carries the high
/// `s` while P-256's and P-521's do not. Refusing a high `s` was tried
/// across the whole suite, by making the backend's `ecdsa_verify!` do
/// it: seven tests fail, over `crypto-basics`, `message-protection`,
/// `welcome`, `tree-validation` and both `passive-client` files. That
/// is the cost of the mitigation Ronald Peters' MLS list thread discusses,
/// and `emls-ksa4.133` is where the choice is tracked.
///
/// This test exists to notice if the working group ever regenerates the
/// vectors with low-`s` signatures, which would lift the constraint. It
/// asserts the constraint still binds, not a count: the vectors are
/// fetched at a pin rather than vendored, so counts move when the pin
/// does.
#[test]
fn the_wg_vectors_are_not_signed_with_the_low_s() {
    let provider = RustCryptoProvider;
    let mut any_high = false;
    let mut checked = 0;
    for case in load::<Vec<CryptoBasics>>("crypto-basics.json") {
        let suite = CipherSuite(case.cipher_suite);
        let Some(ops) = provider.suite(suite) else {
            continue;
        };
        if !matches!(
            suite,
            CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256
                | CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521
                | CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384
        ) {
            continue;
        }
        let c = &case.sign_with_label;
        emls_crypto::labeled::verify_with_label(
            ops,
            &c.public,
            c.label.as_bytes(),
            &c.content,
            &c.signature,
        )
        .unwrap_or_else(|e| panic!("the {suite:?} vector signature verifies, so what follows is only about how it is encoded: {e}"));
        checked += 1;
        any_high |= is_high_s(suite, &c.signature);
    }
    assert_eq!(checked, 3, "the vectors cover all three ECDSA suites");
    assert!(
        any_high,
        "no ECDSA vector signature carries the high s any more; if the working group \
         has regenerated them, emls could refuse a high s as a verifier, and \
         emls-ksa4.133 should be reconsidered"
    );
}
