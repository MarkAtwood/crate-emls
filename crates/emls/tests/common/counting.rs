//! A RustCrypto suite that counts the work it is asked to do, for tests
//! that pin how often the core prepares keys and verifies signatures.

use super::{SUITE, ops};
use core::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use emls::messages::CipherSuite;
use emls_crypto::{
    CryptoError, CryptoProvider, HpkeCiphertext, HpkePrivateKey, PreparedVerifyingKey,
    RandomSource, Secret, SignaturePrivateKey, SignatureScheme, SuiteOps,
};

/// The RustCrypto suite, counting the keys it prepares and the
/// signatures it verifies.
pub(crate) struct Counting {
    /// The keys prepared so far.
    prepared: AtomicUsize,
    /// The signatures verified so far.
    verified: AtomicUsize,
}

impl Counting {
    /// Returns the keys prepared since the last call.
    pub(crate) fn take(&self) -> usize {
        self.prepared.swap(0, Relaxed)
    }

    /// Returns the signatures verified since the last call.
    pub(crate) fn take_verified(&self) -> usize {
        self.verified.swap(0, Relaxed)
    }
}

impl CryptoProvider for Counting {
    fn suite(&self, suite: CipherSuite) -> Option<&dyn SuiteOps> {
        (suite == SUITE).then_some(self)
    }

    fn supported_suites(&self) -> Vec<CipherSuite> {
        vec![SUITE]
    }
}

impl SuiteOps for Counting {
    fn prepare_verifying_key(
        &self,
        public_key: &[u8],
    ) -> Result<PreparedVerifyingKey, CryptoError> {
        self.prepared.fetch_add(1, Relaxed);
        ops().prepare_verifying_key(public_key)
    }
    fn verify_prepared(
        &self,
        public_key: &PreparedVerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.verified.fetch_add(1, Relaxed);
        ops().verify_prepared(public_key, message, signature)
    }
    fn cipher_suite(&self) -> CipherSuite {
        ops().cipher_suite()
    }
    fn signature_scheme(&self) -> SignatureScheme {
        ops().signature_scheme()
    }
    fn hash_len(&self) -> usize {
        ops().hash_len()
    }
    fn aead_key_len(&self) -> usize {
        ops().aead_key_len()
    }
    fn aead_nonce_len(&self) -> usize {
        ops().aead_nonce_len()
    }
    fn kem_secret_len(&self) -> usize {
        ops().kem_secret_len()
    }
    fn hash(&self, data: &[u8]) -> Vec<u8> {
        ops().hash(data)
    }
    fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        ops().mac(key, data)
    }
    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Secret {
        ops().kdf_extract(salt, ikm)
    }
    fn kdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Secret, CryptoError> {
        ops().kdf_expand(prk, info, len)
    }
    fn aead_seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        ops().aead_seal(key, nonce, aad, plaintext)
    }
    fn aead_open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        ops().aead_open(key, nonce, aad, ciphertext)
    }
    fn hpke_seal(
        &self,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<HpkeCiphertext, CryptoError> {
        ops().hpke_seal(public_key, info, aad, plaintext, rng)
    }
    fn hpke_open(
        &self,
        private_key: &HpkePrivateKey,
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        ops().hpke_open(private_key, ciphertext, info, aad)
    }
    fn hpke_export_send(
        &self,
        public_key: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
        rng: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, Secret), CryptoError> {
        ops().hpke_export_send(public_key, info, exporter_context, len, rng)
    }
    fn hpke_export_receive(
        &self,
        private_key: &HpkePrivateKey,
        kem_output: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
    ) -> Result<Secret, CryptoError> {
        ops().hpke_export_receive(private_key, kem_output, info, exporter_context, len)
    }
    fn kem_derive_key_pair(&self, ikm: &[u8]) -> Result<(HpkePrivateKey, Vec<u8>), CryptoError> {
        ops().kem_derive_key_pair(ikm)
    }
    fn kem_public_key(&self, private_key: &HpkePrivateKey) -> Result<Vec<u8>, CryptoError> {
        ops().kem_public_key(private_key)
    }
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.verified.fetch_add(1, Relaxed);
        ops().verify(public_key, message, signature)
    }
    fn sign(
        &self,
        private_key: &SignaturePrivateKey,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        ops().sign(private_key, message)
    }
    fn signature_key_pair(
        &self,
        rng: &mut dyn RandomSource,
    ) -> Result<(SignaturePrivateKey, Vec<u8>), CryptoError> {
        ops().signature_key_pair(rng)
    }
}

/// A fresh counting provider.
pub(crate) fn counting() -> Counting {
    Counting {
        prepared: AtomicUsize::new(0),
        verified: AtomicUsize::new(0),
    }
}
