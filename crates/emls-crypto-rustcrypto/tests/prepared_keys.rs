//! Prepared verifying keys: every suite's prepared key verifies exactly
//! what its encoded key verifies, the backend's preparation is its own,
//! and the `SuiteOps` defaults fall back to the encoded key.

use emls_crypto::{
    CipherSuite, CryptoError, CryptoProvider, HpkeCiphertext, HpkePrivateKey, PreparedVerifyingKey,
    RandomSource, Secret, SignatureScheme, SuiteOps, labeled,
};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::{CryptoBasics, TestRng, load};

/// For every suite, a generated key's prepared form accepts the key's
/// signature and refuses it over another message, as the encoded key
/// does, and is the backend's decoded key rather than the bytes.
#[test]
fn prepared_keys_verify_like_encoded_keys() {
    let provider = RustCryptoProvider;
    for suite in provider.supported_suites() {
        let ops = provider.suite(suite).expect("supported");
        let mut rng = TestRng::new(11);
        let (sk, pk) = ops.signature_key_pair(&mut rng).expect("key generation");
        let sig = ops.sign(&sk, b"message").expect("signs");
        let prepared = ops.prepare_verifying_key(&pk).expect("prepares");
        assert_eq!(prepared.as_bytes(), None, "suite {suite:?} kept the bytes");
        assert_eq!(ops.verify_prepared(&prepared, b"message", &sig), Ok(()));
        assert_eq!(
            ops.verify_prepared(&prepared, b"other", &sig),
            Err(CryptoError::InvalidSignature),
            "suite {suite:?}"
        );
        assert_eq!(
            ops.verify_prepared(&prepared, b"message", &sig[1..]),
            Err(CryptoError::InvalidSignature),
            "suite {suite:?}"
        );
    }
}

/// Whether `suite` is one of the X448 and Ed448 suites, which come with
/// the `curve448` feature.
fn is_curve448(suite: CipherSuite) -> bool {
    suite == CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448
        || suite == CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448
}

/// The signatures of the MLS WG `crypto-basics.json` vectors verify with
/// prepared keys, and fail over other content; the X448 suites' only
/// with the `curve448` feature.
#[test]
fn crypto_basics_signatures_verify_with_prepared_keys() {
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
        let c = &case.sign_with_label;
        let prepared = ops.prepare_verifying_key(&c.public).expect("prepares");
        let signed = labeled::sign_content(c.label.as_bytes(), &c.content).expect("encodes");
        assert_eq!(
            ops.verify_prepared(&prepared, &signed, &c.signature),
            Ok(()),
            "suite {}",
            case.cipher_suite
        );
        let other = labeled::sign_content(b"other", &c.content).expect("encodes");
        assert_eq!(
            ops.verify_prepared(&prepared, &other, &c.signature),
            Err(CryptoError::InvalidSignature),
            "suite {}",
            case.cipher_suite
        );
        tested += 1;
    }
    assert_eq!(tested, if cfg!(feature = "curve448") { 7 } else { 5 });
}

/// A malformed key is refused when it is prepared, and a key prepared by
/// another signature scheme, or kept as bytes, is refused as a key rather
/// than taken for one of this scheme's.
#[test]
fn foreign_and_malformed_keys_are_invalid() {
    let provider = RustCryptoProvider;
    let ed25519 = provider
        .suite(CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
        .expect("supported");
    let p256 = provider
        .suite(CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256)
        .expect("supported");
    let mut rng = TestRng::new(12);
    let (sk, pk) = p256.signature_key_pair(&mut rng).expect("key generation");
    let sig = p256.sign(&sk, b"message").expect("signs");

    assert_eq!(
        p256.prepare_verifying_key(&pk[1..]).map(drop),
        Err(CryptoError::InvalidKey)
    );
    assert_eq!(
        ed25519.prepare_verifying_key(&[0u8; 31]).map(drop),
        Err(CryptoError::InvalidKey)
    );
    let (_, ed_pk) = ed25519
        .signature_key_pair(&mut rng)
        .expect("key generation");
    let foreign = ed25519.prepare_verifying_key(&ed_pk).expect("prepares");
    assert_eq!(
        p256.verify_prepared(&foreign, b"message", &sig),
        Err(CryptoError::InvalidKey)
    );
    let bytes = PreparedVerifyingKey::from_bytes(&pk);
    assert_eq!(
        p256.verify_prepared(&bytes, b"message", &sig),
        Err(CryptoError::InvalidKey)
    );
}

/// An ECDSA signature key in compressed SEC1 form is refused, both to
/// verify with and to prepare, though it is the same point as the
/// uncompressed key that verifies: RFC 9420 §5.1.1 gives the uncompressed
/// form, and a second encoding would let one key sit in two leaves.
#[test]
fn compressed_ecdsa_keys_are_invalid() {
    let provider = RustCryptoProvider;
    for suite in [
        CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
        CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
    ] {
        let ops = provider.suite(suite).expect("supported");
        let (sk, pk) = ops
            .signature_key_pair(&mut TestRng::new(13))
            .expect("key generation");
        let sig = ops.sign(&sk, b"message").expect("signs");
        assert_eq!(ops.verify(&pk, b"message", &sig), Ok(()));
        // 0x04 || x || y becomes 0x02 or 0x03 (y's parity) || x.
        let n = (pk.len() - 1) / 2;
        let y_odd = pk.last().expect("a key has bytes") & 1;
        let compressed = [&[0x02 | y_odd][..], &pk[1..=n]].concat();
        assert_eq!(
            ops.verify(&compressed, b"message", &sig),
            Err(CryptoError::InvalidKey),
            "suite {suite:?}"
        );
        assert_eq!(
            ops.prepare_verifying_key(&compressed).map(drop),
            Err(CryptoError::InvalidKey),
            "suite {suite:?}"
        );
    }
}

/// A backend that leaves `prepare_verifying_key`, `verify_prepared`,
/// `sign` and `signature_key_pair` to their defaults: suite 1 of the
/// RustCrypto backend, delegated method by method except those four, as
/// a backend whose signing keys live in an HSM would be.
struct Defaults(&'static dyn SuiteOps);

impl SuiteOps for Defaults {
    fn cipher_suite(&self) -> CipherSuite {
        self.0.cipher_suite()
    }
    fn signature_scheme(&self) -> SignatureScheme {
        self.0.signature_scheme()
    }
    fn hash_len(&self) -> usize {
        self.0.hash_len()
    }
    fn aead_key_len(&self) -> usize {
        self.0.aead_key_len()
    }
    fn aead_nonce_len(&self) -> usize {
        self.0.aead_nonce_len()
    }
    fn kem_secret_len(&self) -> usize {
        self.0.kem_secret_len()
    }
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        self.0.hash(data)
    }
    fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        self.0.mac(key, data)
    }
    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Secret {
        self.0.kdf_extract(salt, ikm)
    }
    fn kdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Secret, CryptoError> {
        self.0.kdf_expand(prk, info, len)
    }
    fn aead_seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.0.aead_seal(key, nonce, aad, plaintext)
    }
    fn aead_open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.0.aead_open(key, nonce, aad, ciphertext)
    }
    fn hpke_seal(
        &self,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<HpkeCiphertext, CryptoError> {
        self.0.hpke_seal(public_key, info, aad, plaintext, rng)
    }
    fn hpke_open(
        &self,
        private_key: &HpkePrivateKey,
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.0.hpke_open(private_key, ciphertext, info, aad)
    }
    fn hpke_export_send(
        &self,
        public_key: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
        rng: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, Secret), CryptoError> {
        self.0
            .hpke_export_send(public_key, info, exporter_context, len, rng)
    }
    fn hpke_export_receive(
        &self,
        private_key: &HpkePrivateKey,
        kem_output: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
    ) -> Result<Secret, CryptoError> {
        self.0
            .hpke_export_receive(private_key, kem_output, info, exporter_context, len)
    }
    fn kem_derive_key_pair(&self, ikm: &[u8]) -> Result<(HpkePrivateKey, Vec<u8>), CryptoError> {
        self.0.kem_derive_key_pair(ikm)
    }
    fn kem_public_key(&self, private_key: &HpkePrivateKey) -> Result<Vec<u8>, CryptoError> {
        self.0.kem_public_key(private_key)
    }
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.0.verify(public_key, message, signature)
    }
}

/// The defaults keep the encoded key and verify with it through
/// `verify`, and refuse a key a backend prepared, which they cannot read.
#[test]
fn defaults_verify_with_the_encoded_key() {
    let backend = RustCryptoProvider
        .suite(CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
        .expect("supported");
    let ops = Defaults(backend);
    let mut rng = TestRng::new(13);
    let (sk, pk) = backend
        .signature_key_pair(&mut rng)
        .expect("key generation");
    let sig = backend.sign(&sk, b"message").expect("signs");
    let prepared = ops.prepare_verifying_key(&pk).expect("prepares");
    assert_eq!(prepared.as_bytes(), Some(pk.as_slice()));
    assert_eq!(ops.verify_prepared(&prepared, b"message", &sig), Ok(()));
    assert_eq!(
        ops.verify_prepared(&prepared, b"other", &sig),
        Err(CryptoError::InvalidSignature)
    );
    let backend_key = backend.prepare_verifying_key(&pk).expect("prepares");
    assert_eq!(
        ops.verify_prepared(&backend_key, b"message", &sig),
        Err(CryptoError::InvalidKey)
    );
}

/// A backend that leaves in-memory signing to the defaults refuses both
/// signing and signature key generation with `Unsupported`.
#[test]
fn defaults_do_not_sign() {
    let backend = RustCryptoProvider
        .suite(CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519)
        .expect("supported");
    let ops = Defaults(backend);
    let mut rng = TestRng::new(14);
    let (sk, _) = backend
        .signature_key_pair(&mut rng)
        .expect("key generation");
    assert_eq!(ops.sign(&sk, b"message"), Err(CryptoError::Unsupported));
    assert_eq!(
        ops.signature_key_pair(&mut rng).map(drop),
        Err(CryptoError::Unsupported)
    );
}
