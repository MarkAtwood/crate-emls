//! Ed448 verification refuses what RFC 8032's cofactorless equation may
//! accept but no honest signer produces: small-order public keys, small-
//! order R, and non-canonical point encodings. Each test first shows,
//! with `ed448-goldilocks`'s own point arithmetic, that the signature it
//! builds satisfies a verification equation a laxer verifier checks, so
//! the refusal is not an accident of a malformed signature.
//!
//! The Ed448 suites come with the `curve448` feature.
#![cfg(feature = "curve448")]

use ed448_goldilocks::{
    CompressedEdwardsY, EdwardsPoint, EdwardsScalar, SigningKey, WideEdwardsScalarBytes,
    shake::{
        Shake256,
        digest::{ExtendableOutput, Update, XofReader},
    },
};
use emls_crypto::{CipherSuite, CryptoError, CryptoProvider, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;

/// `p - 1` for p = 2^448 - 2^224 - 1, little-endian: the y-coordinate of
/// the point of order 2.
const P_MINUS_ONE: [u8; 56] = {
    let mut y = [0xff; 56];
    y[0] = 0xfe;
    y[28] = 0xfe;
    y
};

/// The encodings of the four points of small order on edwards448, with
/// both values of the sign bit: y = 0 (x = ±1, order 4), y = 1 (the
/// identity) and y = p - 1 (order 2). For y = 1 and y = p - 1, x is zero
/// and the encoding with the sign bit set is not canonical.
fn small_order_encodings() -> Vec<[u8; 57]> {
    let mut out = Vec::new();
    for y in [[0u8; 56], one(), P_MINUS_ONE] {
        for sign in [0x00, 0x80] {
            let mut p = [0u8; 57];
            p[..56].copy_from_slice(&y);
            p[56] = sign;
            out.push(p);
        }
    }
    out
}

/// The field element 1, little-endian.
fn one() -> [u8; 56] {
    let mut y = [0u8; 56];
    y[0] = 1;
    y
}

/// The operations of each Ed448 suite.
fn ed448_suites() -> [&'static dyn SuiteOps; 2] {
    [
        CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
        CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448,
    ]
    .map(|s| {
        RustCryptoProvider
            .suite(s)
            .expect("the backend implements the Ed448 suites")
    })
}

/// Asserts that `ops` refuses `signature` over `message` under
/// `public_key`, through both the encoded-key and the prepared-key paths.
fn assert_refused(ops: &dyn SuiteOps, public_key: &[u8], message: &[u8], signature: &[u8]) {
    assert!(matches!(
        ops.verify(public_key, message, signature),
        Err(CryptoError::InvalidKey | CryptoError::InvalidSignature)
    ));
    if let Ok(prepared) = ops.prepare_verifying_key(public_key) {
        assert_eq!(
            ops.verify_prepared(&prepared, message, signature),
            Err(CryptoError::InvalidSignature)
        );
    }
}

/// Decodes `encoding` without the subgroup check, as a lax verifier
/// would, panicking if it is not a curve point at all.
fn point(encoding: &[u8; 57]) -> EdwardsPoint {
    Option::from(CompressedEdwardsY(*encoding).decompress_unchecked())
        .map(|p: ed448_goldilocks::AffinePoint| p.to_edwards())
        .expect("the encoding is a curve point")
}

/// RFC 8032's `k = SHAKE256(dom4(0, "") || R || A || M, 114)`, reduced
/// modulo the group order: pure Ed448 with an empty context.
fn challenge(r: &[u8; 57], a: &[u8; 57], message: &[u8]) -> EdwardsScalar {
    let mut wide = WideEdwardsScalarBytes::default();
    Shake256::default()
        .chain(b"SigEd448\x00\x00")
        .chain(r)
        .chain(a)
        .chain(message)
        .finalize_xof()
        .read(&mut wide);
    EdwardsScalar::from_bytes_mod_order_wide(&wide)
}

/// The signature `R || s`.
fn signature(r: &[u8; 57], s: &EdwardsScalar) -> Vec<u8> {
    [&r[..], &s.to_bytes_rfc_8032()[..]].concat()
}

/// The Ed448 key whose 57-byte seed repeats `byte`.
fn signing_key(byte: u8) -> SigningKey {
    let seed: ed448_goldilocks::SecretKey = [byte; 57].into();
    SigningKey::from(&seed)
}

/// The canonical encoding of the base point.
fn base_point() -> [u8; 57] {
    EdwardsPoint::GENERATOR.to_affine().compress().0
}

/// Under a small-order key A, R = B and s = 1 satisfy the cofactorless
/// equation `[s]B = R + [k]A` whenever `[k]A` is the identity, which for
/// some messages it is; every such signature is refused.
#[test]
fn small_order_ed448_key_is_refused() {
    let r = base_point();
    let s = EdwardsScalar::ONE;
    for a in small_order_encodings() {
        let a_point = point(&a);
        let mut forgeries = 0;
        for i in 0u8..64 {
            let message = [i];
            let k = challenge(&r, &a, &message);
            if EdwardsPoint::GENERATOR * s == point(&r) + a_point * k {
                forgeries += 1;
            }
            for ops in ed448_suites() {
                assert_refused(ops, &a, &message, &signature(&r, &s));
            }
        }
        assert!(forgeries > 0, "no message forges for {a:02x?}");
    }
}

/// With an honest key A = [a]B and a small-order R, s = k·a satisfies the
/// cofactored equation `[4][s]B = [4](R + [k]A)`, and for R the identity
/// the cofactorless one too; every such signature is refused.
#[test]
fn small_order_ed448_r_is_refused() {
    let sk = signing_key(7);
    let a = sk.verifying_key().to_bytes();
    let message = b"any message";
    for r in small_order_encodings() {
        let k = challenge(&r, &a, message);
        let s = k * sk.to_scalar();
        let lhs = EdwardsPoint::GENERATOR * s;
        let rhs = point(&r) + sk.verifying_key().to_edwards() * k;
        assert_eq!(lhs.double().double(), rhs.double().double());
        if r[..56] == one() {
            assert_eq!(lhs, rhs);
        }
        for ops in ed448_suites() {
            assert_refused(ops, &a, message, &signature(&r, &s));
        }
    }
}

/// Sets one of the seven bits of the last byte that RFC 8032's decoding
/// requires clear: with them set the encoded y is at least 2^448 > p.
fn non_canonical(mut encoding: [u8; 57]) -> [u8; 57] {
    encoding[56] |= 0x01;
    encoding
}

/// A signature over the non-canonical encoding of an honest key verifies
/// under `ed448-goldilocks`, which ignores the stray bit, but RFC 8032
/// decoding fails, and so does verification here.
#[test]
fn non_canonical_ed448_key_is_refused() {
    let sk = signing_key(9);
    let a = non_canonical(sk.verifying_key().to_bytes());
    let message = b"any message";
    let nonce = EdwardsScalar::from(3u32);
    let r = (EdwardsPoint::GENERATOR * nonce).to_affine().compress().0;
    let s = nonce + challenge(&r, &a, message) * sk.to_scalar();
    let sig = signature(&r, &s);
    let lax = ed448_goldilocks::VerifyingKey::from_bytes(&a).expect("the library decodes it");
    lax.verify_raw(
        &ed448_goldilocks::Signature::from_slice(&sig).expect("114 bytes"),
        message,
    )
    .expect("the library accepts it");
    for ops in ed448_suites() {
        assert_refused(ops, &a, message, &sig);
    }
}

/// Likewise for a non-canonical encoding of R under an honest key.
#[test]
fn non_canonical_ed448_r_is_refused() {
    let sk = signing_key(11);
    let a = sk.verifying_key().to_bytes();
    let message = b"any message";
    let nonce = EdwardsScalar::from(5u32);
    let r = non_canonical((EdwardsPoint::GENERATOR * nonce).to_affine().compress().0);
    let s = nonce + challenge(&r, &a, message) * sk.to_scalar();
    let sig = signature(&r, &s);
    sk.verifying_key()
        .verify_raw(
            &ed448_goldilocks::Signature::from_slice(&sig).expect("114 bytes"),
            message,
        )
        .expect("the library accepts it");
    for ops in ed448_suites() {
        assert_refused(ops, &a, message, &sig);
    }
}

/// An honest signature, for contrast, verifies through both paths: the
/// refusals above are not of every signature.
#[test]
fn honest_ed448_signature_verifies() {
    for ops in ed448_suites() {
        let seed = [13u8; 57];
        let a = signing_key(13).verifying_key().to_bytes();
        let sig = ops
            .sign(&emls_crypto::SignaturePrivateKey::new(seed.to_vec()), b"m")
            .expect("signs");
        ops.verify(&a, b"m", &sig).expect("verifies");
        let prepared = ops.prepare_verifying_key(&a).expect("decodes");
        ops.verify_prepared(&prepared, b"m", &sig)
            .expect("verifies prepared");
    }
}
