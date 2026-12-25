//! An ML-DSA signature has exactly one encoding its hint can wear,
//! because the backend's verifier makes the FIPS 204 Algorithm 21
//! checks.
//!
//! `HintBitUnpack` reads a list of coefficient indices and, per
//! polynomial, a cut into that list. Three properties of the encoding
//! are not implied by the hint it carries: the cuts rise, the indices
//! within one cut rise strictly, and the bytes past the last cut are
//! zero. Algorithm 21 refuses an encoding that breaks any of them. A
//! verifier that skipped the last two would accept a second encoding of
//! a signature it already holds. That is the loss of strong
//! unforgeability Ronald Peters raised on the MLS list on 2026-11-24: under
//! RFC 9420 §8.2
//! the signature is covered by `ConfirmedTranscriptHashInput`, so two
//! members given different encodings of one commit compute different
//! transcript hashes, and `emls/tests/signature_reencoding.rs` follows
//! what that costs for ECDSA, where the slack is real.
//!
//! `ml-dsa` 0.1.3 makes all three checks, so the ML-DSA suites of
//! draft-ietf-mls-pq-ciphersuites carry none of that exposure. These
//! tests hold it to that: each one re-encodes a genuine signature so
//! that the hint it decodes to is unchanged — shown here, not assumed —
//! and requires the backend to refuse the new bytes anyway. Each check
//! was removed from a local copy of `ml-dsa` in turn to confirm the
//! test it answers fails without it.

#![cfg(feature = "pq")]

use emls_crypto::{CipherSuite, CryptoProvider, RandomError, RandomSource, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;

/// A counter as a random source: these tests need a key, not an
/// unpredictable one, and the backend must not depend on the quality.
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

/// What the hint encoding of a parameter set looks like: `k`
/// polynomials, at most `omega` hint bits across them, and the
/// signature length, which is checked so that a wrong `k` or `omega`
/// cannot pass unnoticed.
struct Params {
    k: usize,
    omega: usize,
    signature_len: usize,
}

/// The three ML-DSA suites of draft-ietf-mls-pq-ciphersuites, with the
/// FIPS 204 Table 2 parameters of each.
fn suites() -> [(CipherSuite, Params); 3] {
    [
        (
            CipherSuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
            Params {
                k: 4,
                omega: 80,
                signature_len: 2420,
            },
        ),
        (
            CipherSuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
            Params {
                k: 6,
                omega: 55,
                signature_len: 3309,
            },
        ),
        (
            CipherSuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
            Params {
                k: 8,
                omega: 75,
                signature_len: 4627,
            },
        ),
    ]
}

/// Where the hint region begins: it is the last `omega + k` bytes of
/// the signature, after the commitment hash and `z`.
fn hint_start(p: &Params) -> usize {
    p.signature_len - (p.omega + p.k)
}

/// The cuts of `signature`, one per polynomial: the end of that
/// polynomial's run of indices.
fn cuts(p: &Params, signature: &[u8]) -> Vec<usize> {
    signature[hint_start(p) + p.omega..]
        .iter()
        .map(|&c| usize::from(c))
        .collect()
}

/// Algorithm 21's reconstruction with its validity checks removed: the
/// `(polynomial, coefficient)` pairs the encoding sets. Two encodings
/// that reconstruct alike carry the same hint, so a verifier without
/// the checks would accept both. Only for encodings whose cuts rise,
/// which is every encoding these tests build.
fn hint_bits(p: &Params, signature: &[u8]) -> Vec<(usize, u8)> {
    let indices = &signature[hint_start(p)..hint_start(p) + p.omega];
    let mut bits = Vec::new();
    let mut start = 0;
    for (i, end) in cuts(p, signature).into_iter().enumerate() {
        bits.extend(indices[start..end].iter().map(|&j| (i, j)));
        start = end;
    }
    bits.sort_unstable();
    bits
}

/// A message whose signature leaves room for both re-encodings: a
/// padding byte past the last cut, and some polynomial with two indices
/// to put out of order. Hint weights vary with the message, so this
/// tries a few; one has always been enough.
fn malleable_signature(
    ops: &dyn SuiteOps,
    p: &Params,
    key: &emls_crypto::SignaturePrivateKey,
) -> ([u8; 4], Vec<u8>) {
    for i in 0..64u32 {
        let message = i.to_be_bytes();
        let signature = ops.sign(key, &message).expect("signs");
        assert_eq!(
            signature.len(),
            p.signature_len,
            "FIPS 204 signature length"
        );
        let cuts = cuts(p, &signature);
        let padded = *cuts.last().expect("a cut per polynomial") < p.omega;
        let has_run = cuts
            .iter()
            .zip(core::iter::once(&0).chain(cuts.iter()))
            .any(|(end, start)| end - start >= 2);
        if padded && has_run {
            return (message, signature);
        }
    }
    panic!("no signature in 64 left room in its hint encoding");
}

/// Runs one `mutate` over all three parameter sets. The signature it is
/// given must verify first, so that a refusal afterwards can only be the
/// bytes `mutate` changed. With `expect_same_hint`, the mutation is a
/// re-encoding and the test also shows that the hint it decodes to is
/// untouched; the one mutation that is not a re-encoding passes `false`.
fn each_suite(mutate: fn(&Params, &mut Vec<u8>), expect_same_hint: bool) {
    let provider = RustCryptoProvider;
    for (suite, p) in suites() {
        let ops = provider
            .suite(suite)
            .expect("a draft-ietf-mls-pq-ciphersuites suite");
        let (private, public) = ops.signature_key_pair(&mut Counter(0)).expect("a key pair");
        let (message, signature) = malleable_signature(ops, &p, &private);
        assert!(
            ops.verify(&public, &message, &signature).is_ok(),
            "{suite:?} verifies what it signed"
        );

        let mut reencoded = signature.clone();
        mutate(&p, &mut reencoded);
        assert_ne!(reencoded, signature, "{suite:?} the mutation changed bytes");
        if expect_same_hint {
            assert_eq!(
                hint_bits(&p, &reencoded),
                hint_bits(&p, &signature),
                "{suite:?} the mutation left the hint alone, so only Algorithm 21 can refuse it"
            );
        }
        assert!(
            ops.verify(&public, &message, &reencoded).is_err(),
            "{suite:?} refuses the re-encoded hint"
        );
    }
}

/// A byte past the last cut is never read when the hint is rebuilt, so
/// setting one gives a second encoding of the same signature. Algorithm
/// 21's final loop refuses it.
#[test]
fn a_nonzero_byte_past_the_last_cut_is_refused() {
    each_suite(
        |p, signature| {
            let last = *cuts(p, signature).last().expect("a cut per polynomial");
            signature[hint_start(p) + last] = 1;
        },
        true,
    );
}

/// The indices of one polynomial are a set; the encoding also fixes
/// their order. Swapping a pair rebuilds the same hint, and Algorithm
/// 21 refuses it for not rising strictly.
#[test]
fn hint_indices_out_of_order_are_refused() {
    each_suite(
        |p, signature| {
            let cuts = cuts(p, signature);
            let start = cuts
                .iter()
                .zip(core::iter::once(0).chain(cuts.iter().copied()))
                .find_map(|(&end, start)| (end - start >= 2).then_some(start))
                .expect("malleable_signature found a polynomial with two indices");
            signature.swap(hint_start(p) + start, hint_start(p) + start + 1);
        },
        true,
    );
}

/// A cut below the one before it would make a run of negative length.
/// Algorithm 21 refuses it. This is the one check of the three that is
/// not about malleability: with it removed, `ml-dsa` panics on the
/// slice (`slice index starts at 80 but ends at 0`), so it is what
/// keeps a hostile signature from being worse for the verifier than a
/// failed one.
#[test]
fn a_cut_below_the_one_before_it_is_refused() {
    each_suite(
        |p, signature| {
            let last = p.signature_len - 1;
            signature[last] = 0;
            signature[last - 1] = u8::try_from(p.omega).expect("omega is under 256");
        },
        false,
    );
}
