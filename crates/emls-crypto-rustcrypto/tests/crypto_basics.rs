//! The MLS WG `crypto-basics.json` vectors, plus round trips through the
//! operations that use randomness.

use emls_crypto::{
    CipherSuite, CryptoError, CryptoProvider, HpkeCiphertext, HpkePrivateKey, SignaturePrivateKey,
    labeled,
};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{CryptoBasics, TestRng, load};

/// Whether `suite` is one of the X448 and Ed448 suites, which come with
/// the `curve448` feature.
fn is_curve448(suite: CipherSuite) -> bool {
    suite == CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448
        || suite == CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448
}

/// Every suite in the vectors is implemented, the X448 ones when the
/// `curve448` feature is on, and reproduces every labeled operation.
#[test]
fn crypto_basics_json() {
    let cases: Vec<CryptoBasics> = load("crypto-basics.json");
    let provider = RustCryptoProvider;
    let mut tested = 0;
    for case in &cases {
        let suite = CipherSuite(case.cipher_suite);
        let Some(ops) = provider.suite(suite) else {
            assert!(
                !cfg!(feature = "curve448") && is_curve448(suite),
                "the backend implements suite {} of the vectors",
                case.cipher_suite
            );
            continue;
        };
        let cs = case.cipher_suite;

        let c = &case.ref_hash;
        assert_eq!(
            labeled::ref_hash(ops, c.label.as_bytes(), &c.value).unwrap(),
            *c.out,
            "ref_hash {cs}"
        );

        let c = &case.expand_with_label;
        let out = labeled::expand_with_label(
            ops,
            &c.secret,
            c.label.as_bytes(),
            &c.context,
            c.length.into(),
        )
        .unwrap();
        assert_eq!(out.as_bytes(), &*c.out, "expand_with_label {cs}");

        let c = &case.derive_secret;
        let out = labeled::derive_secret(ops, &c.secret, c.label.as_bytes()).unwrap();
        assert_eq!(out.as_bytes(), &*c.out, "derive_secret {cs}");

        let c = &case.derive_tree_secret;
        let out = labeled::derive_tree_secret(
            ops,
            &c.secret,
            c.label.as_bytes(),
            c.generation,
            c.length.into(),
        )
        .unwrap();
        assert_eq!(out.as_bytes(), &*c.out, "derive_tree_secret {cs}");

        let c = &case.sign_with_label;
        labeled::verify_with_label(ops, &c.public, c.label.as_bytes(), &c.content, &c.signature)
            .unwrap_or_else(|e| panic!("vector signature for suite {cs}: {e}"));
        let tbs = labeled::sign_content(c.label.as_bytes(), &c.content).unwrap();
        let sig = ops
            .sign(&SignaturePrivateKey::new(c.private.to_vec()), &tbs)
            .unwrap();
        labeled::verify_with_label(ops, &c.public, c.label.as_bytes(), &c.content, &sig).unwrap();
        let mut bad = c.content.to_vec();
        bad.push(0);
        assert!(
            labeled::verify_with_label(ops, &c.public, c.label.as_bytes(), &bad, &sig).is_err()
        );

        let c = &case.encrypt_with_label;
        let sk = HpkePrivateKey::new(c.private.to_vec());
        assert_eq!(
            ops.kem_public_key(&sk).unwrap(),
            *c.public,
            "kem_public_key {cs}"
        );
        let ct = HpkeCiphertext {
            kem_output: c.kem_output.to_vec(),
            ciphertext: c.ciphertext.to_vec(),
        };
        let pt =
            labeled::decrypt_with_label(ops, &sk, c.label.as_bytes(), &c.context, &ct).unwrap();
        assert_eq!(pt, *c.plaintext, "decrypt_with_label {cs}");
        let pt = labeled::decrypt_with_key_pair(
            ops,
            &sk,
            &c.public,
            c.label.as_bytes(),
            &c.context,
            &ct,
        )
        .unwrap();
        assert_eq!(pt, *c.plaintext, "decrypt_with_key_pair {cs}");
        let mut rng = TestRng::new(u64::from(cs));
        let ct = labeled::encrypt_with_label(
            ops,
            &c.public,
            c.label.as_bytes(),
            &c.context,
            &c.plaintext,
            &mut rng,
        )
        .unwrap();
        let pt =
            labeled::decrypt_with_label(ops, &sk, c.label.as_bytes(), &c.context, &ct).unwrap();
        assert_eq!(pt, *c.plaintext, "encrypt round trip {cs}");
        tested += 1;
    }
    assert_eq!(tested, if cfg!(feature = "curve448") { 7 } else { 5 });
}

/// Opening with the receiver's public key given: in the X25519 suites,
/// which use it for the KEM context, another key fails to open, as a
/// wrong private key would, and a key of the wrong length is refused; in
/// the others it is not used.
#[test]
fn opening_with_a_public_key_needs_the_right_one() {
    let provider = RustCryptoProvider;
    for suite in [1u16, 2, 3] {
        let ops = provider.suite(CipherSuite(suite)).unwrap();
        let (sk, pk) = ops.kem_derive_key_pair(&vec![5u8; ops.hash_len()]).unwrap();
        let (_, other) = ops.kem_derive_key_pair(&vec![6u8; ops.hash_len()]).unwrap();
        let ct = ops
            .hpke_seal(&pk, b"info", b"aad", b"secret", &mut TestRng::new(1))
            .unwrap();
        let open = |pk: &[u8]| ops.hpke_open_with_public_key(&sk, pk, &ct, b"info", b"aad");
        assert_eq!(open(&pk).unwrap(), b"secret", "suite {suite}");
        if suite == 2 {
            assert_eq!(open(&other).unwrap(), b"secret");
        } else {
            assert_eq!(open(&other), Err(CryptoError::HpkeOpen), "suite {suite}");
            assert_eq!(
                open(&pk[1..]),
                Err(CryptoError::InvalidKey),
                "suite {suite}"
            );
        }
    }
}

/// A generated signature key pair signs and verifies, and a derived HPKE
/// key pair's public key matches the one recomputed from its private key.
/// Every KEM derives from `Nh` bytes, the length of the secrets MLS
/// derives node keys from. DHKEM refuses anything shorter than `Nsk`, or
/// for P-521 than `Nh`: `Nsk` is `Nh` for X25519, P-256 and P-384, and
/// 56 bytes for X448, whose suites' `Nh` is 64. The draft-ietf-hpke-pq
/// KEMs (suites from 0x0010) take any length.
#[test]
fn generated_keys_work() {
    let provider = RustCryptoProvider;
    for suite in provider.supported_suites() {
        let ops = provider.suite(suite).unwrap();
        let mut rng = TestRng::new(7);
        let (sk, pk) = ops.signature_key_pair(&mut rng).unwrap();
        let sig = ops.sign(&sk, b"message").unwrap();
        ops.verify(&pk, b"message", &sig).unwrap();
        assert!(ops.verify(&pk, b"other", &sig).is_err());

        let ikm = vec![5u8; ops.hash_len()];
        let (hsk, hpk) = ops.kem_derive_key_pair(&ikm).unwrap();
        assert_eq!(ops.kem_public_key(&hsk).unwrap(), hpk);
        let shortest = match suite.0 {
            4 | 6 => 56,
            ..0x0010 => ops.hash_len(),
            _ => 0,
        };
        assert!(ops.kem_derive_key_pair(&ikm[..shortest]).is_ok());
        if shortest > 0 {
            assert!(
                ops.kem_derive_key_pair(&ikm[..shortest - 1]).is_err(),
                "suite {suite:?}"
            );
        }
    }
}

/// A P-521 HPKE private key encoded without its leading zero byte, as
/// some implementations write it, yields the same public key and opens
/// the same ciphertexts as its 66-byte encoding, while a truncated X25519
/// key, which has no such reading, is refused.
#[test]
fn short_nist_private_keys_are_left_padded() {
    let p521 = RustCryptoProvider
        .suite(CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521)
        .unwrap();
    let mut rng = TestRng::new(3);
    // Derive until the scalar's first byte is zero, as it is about half
    // the time for P-521, so that dropping it keeps the value.
    let (full, public) = (0u8..)
        .map(|seed| p521.kem_derive_key_pair(&[seed; 64]).unwrap())
        .find(|(sk, _)| sk.as_bytes()[0] == 0)
        .unwrap();
    let short = HpkePrivateKey::new(full.as_bytes()[1..].to_vec());
    assert_eq!(p521.kem_public_key(&short).unwrap(), public);
    let ct = p521
        .hpke_seal(&public, b"info", b"aad", b"plaintext", &mut rng)
        .unwrap();
    assert_eq!(
        p521.hpke_open(&short, &ct, b"info", b"aad").unwrap(),
        b"plaintext"
    );

    let x25519 = RustCryptoProvider
        .suite(CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
        .unwrap();
    let (full, _) = x25519.kem_derive_key_pair(&[1; 32]).unwrap();
    let short = HpkePrivateKey::new(full.as_bytes()[1..].to_vec());
    assert!(x25519.kem_public_key(&short).is_err());
}

/// AEAD decryption fails when the associated data changes.
#[test]
fn aead_authenticates_aad() {
    let provider = RustCryptoProvider;
    for suite in provider.supported_suites() {
        let ops = provider.suite(suite).unwrap();
        let key = vec![1u8; ops.aead_key_len()];
        let nonce = vec![2u8; ops.aead_nonce_len()];
        let ct = ops.aead_seal(&key, &nonce, b"aad", b"plaintext").unwrap();
        assert_eq!(
            ops.aead_open(&key, &nonce, b"aad", &ct).unwrap(),
            b"plaintext"
        );
        assert!(ops.aead_open(&key, &nonce, b"aaD", &ct).is_err());
        assert!(ops.aead_seal(&key[1..], &nonce, b"", b"").is_err());
    }
}

/// A derived HPKE public key can be encrypted to; X25519's all-zero point
/// (of small order, RFC 9180 §7.1.4), a P-256 point off the curve, and a
/// key of the wrong length cannot, and the check says so.
#[test]
fn kem_public_keys_are_checked() {
    for (suite, off_curve) in [
        (
            CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
            vec![0; 32],
        ),
        (CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256, {
            let mut point = vec![0x04];
            point.extend([1; 64]);
            point
        }),
    ] {
        let ops = RustCryptoProvider.suite(suite).expect("implemented");
        let (_, public) = ops
            .kem_derive_key_pair(&vec![7; ops.kem_secret_len()])
            .expect("derives");
        assert_eq!(ops.kem_check_public_key(&public), Ok(()), "{suite:?}");
        assert_eq!(
            ops.kem_check_public_key(&off_curve),
            Err(CryptoError::InvalidKey),
            "{suite:?}"
        );
        assert_eq!(
            ops.kem_check_public_key(&public[1..]),
            Err(CryptoError::InvalidKey),
            "{suite:?}"
        );
    }
}
