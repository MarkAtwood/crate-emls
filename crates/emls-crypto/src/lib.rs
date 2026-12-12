//! Cryptographic interfaces that a caller supplies to the emls MLS core.
//!
//! The core never chooses or instantiates cryptography itself. It looks up
//! a [`SuiteOps`] for a [`CipherSuite`] through the caller's
//! [`CryptoProvider`] and draws randomness from the caller's
//! [`RandomSource`]. Backend crates implement these traits.
//!
//! The [`labeled`] module builds the MLS-specific operations of RFC 9420
//! (`ExpandWithLabel`, `SignWithLabel`, `EncryptWithLabel`, `RefHash`, …)
//! on top of a [`SuiteOps`], so every backend shares one implementation of
//! them.
#![no_std]
extern crate alloc;

pub mod labeled;
mod prepared;
mod secret;
mod suite;

// The codec of the types in this crate's API (HpkeCiphertext),
// re-exported so a caller gets the same version.
pub use emls_codec;
pub use prepared::PreparedVerifyingKey;
pub use secret::{HpkePrivateKey, Secret, SignaturePrivateKey};
pub use suite::{CipherSuite, SignatureScheme};

use alloc::vec::Vec;

/// The reason a cryptographic operation failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum CryptoError {
    /// A key had the wrong length or was not a valid point or scalar.
    #[error("invalid key")]
    InvalidKey,
    /// A signature did not verify.
    #[error("signature verification failed")]
    InvalidSignature,
    /// AEAD decryption failed: the ciphertext, nonce, key or associated data
    /// is wrong.
    #[error("AEAD decryption failed")]
    AeadOpen,
    /// HPKE decryption failed.
    #[error("HPKE decryption failed")]
    HpkeOpen,
    /// An input or requested output length is not allowed by the algorithm,
    /// such as a KDF output longer than `255 * Nh`.
    #[error("invalid length")]
    InvalidLength,
    /// The randomness source failed.
    #[error("randomness source failed")]
    Randomness,
    /// The operation is not supported by this backend for this suite.
    #[error("operation not supported by this backend")]
    Unsupported,
    /// Signing produced no signature, as ML-DSA's bounded rejection loop
    /// can for a key and message with negligible probability.
    #[error("signing failed")]
    Signing,
    /// The signer cannot sign now, though the same request may succeed
    /// later: a remote or hardware signer timed out, was throttled, or is
    /// offline. Nothing was signed; the caller may retry the operation.
    /// A signer whose key is gone for good, or that refuses the request,
    /// reports [`Self::InvalidKey`] instead.
    #[error("the signer is unavailable")]
    SignerUnavailable,
}

/// A failure of a [`RandomSource`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("randomness source failed")]
pub struct RandomError;

impl From<RandomError> for CryptoError {
    fn from(_: RandomError) -> Self {
        Self::Randomness
    }
}

/// A source of cryptographically secure random bytes, supplied by the
/// caller.
pub trait RandomSource {
    /// Fills `buf` with random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the source cannot produce randomness.
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError>;
}

/// A borrowed source draws from the source it borrows, so code generic
/// over a sized source also takes `&mut dyn RandomSource`.
impl<R: RandomSource + ?Sized> RandomSource for &mut R {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), RandomError> {
        (**self).fill(buf)
    }
}

/// An HPKE ciphertext as MLS carries it (RFC 9420 §5.1.3, `HPKECiphertext`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct HpkeCiphertext {
    /// The KEM encapsulation (`enc`).
    pub kem_output: Vec<u8>,
    /// The AEAD ciphertext.
    pub ciphertext: Vec<u8>,
}

/// The primitive operations of one MLS cipher suite (RFC 9420 §5.1).
///
/// Implementations must be deterministic except where they draw from the
/// [`RandomSource`] they are given, and must not retain the keys they are
/// passed. They are `Sync`, so a shared provider can serve futures that
/// move between threads; the operations hold no mutable state.
pub trait SuiteOps: Sync {
    /// The cipher suite these operations implement.
    fn cipher_suite(&self) -> CipherSuite;

    /// The signature scheme of the suite.
    fn signature_scheme(&self) -> SignatureScheme;

    /// The output length of the suite's hash and KDF, `Nh`.
    fn hash_len(&self) -> usize;

    /// The AEAD key length, `Nk`.
    fn aead_key_len(&self) -> usize;

    /// The AEAD nonce length, `Nn`.
    fn aead_nonce_len(&self) -> usize;

    /// The length of the KEM's private-key derivation input, `Nsk`.
    fn kem_secret_len(&self) -> usize;

    /// Hashes `data` with the suite's hash function.
    fn hash(&self, data: &[u8]) -> Vec<u8>;

    /// Computes HMAC with the suite's hash function.
    fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8>;

    /// `KDF.Extract(salt, ikm)`.
    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Secret;

    /// `KDF.Expand(prk, info, len)`.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if `len` exceeds what the KDF
    /// can produce or `prk` is shorter than `Nh`.
    fn kdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Secret, CryptoError>;

    /// AEAD encryption.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] or
    /// [`CryptoError::InvalidLength`] if the key or nonce has the wrong
    /// length.
    fn aead_seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    /// AEAD decryption.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::AeadOpen`] if authentication fails, and
    /// [`CryptoError::InvalidKey`] or [`CryptoError::InvalidLength`] for a
    /// key or nonce of the wrong length.
    fn aead_open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    /// HPKE `SealBase` to `public_key` (RFC 9180 §6.1).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] for a malformed public key and
    /// [`CryptoError::Randomness`] if `rng` fails.
    fn hpke_seal(
        &self,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<HpkeCiphertext, CryptoError>;

    /// HPKE `OpenBase` with `private_key` (RFC 9180 §6.1).
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::HpkeOpen`] if decryption fails and
    /// [`CryptoError::InvalidKey`] for a malformed key or encapsulation.
    fn hpke_open(
        &self,
        private_key: &HpkePrivateKey,
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError>;

    /// HPKE `OpenBase` with `private_key`, whose serialized public key the
    /// caller already holds as `public_key` (RFC 9180 §6.1). `Decap`
    /// needs the receiver's public key for its KEM context (§4.1); a
    /// backend may take it from here instead of computing it from the
    /// private key, which for a Diffie-Hellman KEM costs a scalar
    /// multiplication. The default ignores `public_key` and calls
    /// [`SuiteOps::hpke_open`].
    ///
    /// `public_key` must be `private_key`'s. Another key changes the KEM
    /// context, so the open fails as for a wrong private key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::HpkeOpen`] if decryption fails and
    /// [`CryptoError::InvalidKey`] for a malformed key or encapsulation.
    fn hpke_open_with_public_key(
        &self,
        private_key: &HpkePrivateKey,
        public_key: &[u8],
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let _ = public_key;
        self.hpke_open(private_key, ciphertext, info, aad)
    }

    /// HPKE `SealPSK` to `public_key` with `psk` identified by `psk_id`
    /// (RFC 9180 §6.1). The default reports [`CryptoError::Unsupported`],
    /// for backends that implement only base mode; add-ons that need PSK
    /// mode, such as targeted messages, then refuse to run.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] for a malformed public key or an
    /// empty PSK or identifier, and [`CryptoError::Randomness`] if `rng`
    /// fails.
    #[allow(clippy::too_many_arguments, reason = "RFC 9180's SealPSK inputs")]
    fn hpke_seal_psk(
        &self,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        psk: &[u8],
        psk_id: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<HpkeCiphertext, CryptoError> {
        let _ = (public_key, info, aad, plaintext, psk, psk_id, rng);
        Err(CryptoError::Unsupported)
    }

    /// HPKE `OpenPSK` with `private_key` and `psk` identified by `psk_id`
    /// (RFC 9180 §6.1). The default reports [`CryptoError::Unsupported`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::HpkeOpen`] if decryption fails and
    /// [`CryptoError::InvalidKey`] for a malformed key or encapsulation or
    /// an empty PSK or identifier.
    fn hpke_open_psk(
        &self,
        private_key: &HpkePrivateKey,
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
        psk: &[u8],
        psk_id: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let _ = (private_key, ciphertext, info, aad, psk, psk_id);
        Err(CryptoError::Unsupported)
    }

    /// HPKE `SetupBaseS(public_key, info)` followed by
    /// `Export(exporter_context, len)` on the sender's context (RFC 9180
    /// §5.1, §5.3). Returns the encapsulation and the exported secret.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] for a malformed public key,
    /// [`CryptoError::InvalidLength`] if `len` is too large to export, and
    /// [`CryptoError::Randomness`] if `rng` fails.
    fn hpke_export_send(
        &self,
        public_key: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
        rng: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, Secret), CryptoError>;

    /// HPKE `SetupBaseR(kem_output, private_key, info)` followed by
    /// `Export(exporter_context, len)` on the receiver's context.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] for a malformed key or
    /// encapsulation and [`CryptoError::InvalidLength`] if `len` is too
    /// large to export.
    fn hpke_export_receive(
        &self,
        private_key: &HpkePrivateKey,
        kem_output: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
    ) -> Result<Secret, CryptoError>;

    /// `KEM.DeriveKeyPair(ikm)` (RFC 9180 §7.1.3): returns the private key
    /// and the serialized public key.
    ///
    /// An implementation must accept an `ikm` of [`SuiteOps::hash_len`]
    /// bytes in every suite: TreeKEM derives node keys from `Nh`-byte
    /// secrets (RFC 9420 §7.4), which in some suites, such as P-521 and
    /// ML-KEM's, are shorter than [`SuiteOps::kem_secret_len`].
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if `ikm` is shorter than
    /// the implementation accepts, which is at most
    /// [`SuiteOps::hash_len`], or [`CryptoError::InvalidKey`] if no key
    /// pair can be derived.
    fn kem_derive_key_pair(&self, ikm: &[u8]) -> Result<(HpkePrivateKey, Vec<u8>), CryptoError>;

    /// Returns the serialized public key of an HPKE private key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if `private_key` is malformed.
    fn kem_public_key(&self, private_key: &HpkePrivateKey) -> Result<Vec<u8>, CryptoError>;

    /// Checks that `public_key` is a usable serialized KEM public key of
    /// the suite: one that [`SuiteOps::hpke_seal`] can encrypt to, with
    /// the checks RFC 9180 §7.1.4 has a sender make. emls calls it on
    /// every key it receives, so that a key nobody can encrypt to is
    /// refused on receipt rather than failing a later commit. The default
    /// accepts every key.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] if the key is unusable.
    fn kem_check_public_key(&self, public_key: &[u8]) -> Result<(), CryptoError> {
        let _ = public_key;
        Ok(())
    }

    /// Verifies `signature` over `message` with the suite's signature
    /// scheme.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSignature`] if the signature does not
    /// verify and [`CryptoError::InvalidKey`] for a malformed public key.
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError>;

    /// Decodes `public_key` into the form [`SuiteOps::verify_prepared`]
    /// verifies with, so that a caller verifying many signatures by one
    /// key decodes it once.
    ///
    /// The default keeps the encoded key, for backends with nothing to
    /// prepare; its [`SuiteOps::verify_prepared`] then calls
    /// [`SuiteOps::verify`]. A backend overriding one overrides both.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] for a malformed public key, if
    /// the backend decodes it here; the default does not.
    fn prepare_verifying_key(
        &self,
        public_key: &[u8],
    ) -> Result<PreparedVerifyingKey, CryptoError> {
        Ok(PreparedVerifyingKey::from_bytes(public_key))
    }

    /// Verifies `signature` over `message` with a key that
    /// [`SuiteOps::prepare_verifying_key`] of this suite prepared: the
    /// check of [`SuiteOps::verify`], without decoding the key again.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidSignature`] if the signature does not
    /// verify, and [`CryptoError::InvalidKey`] for a malformed key or one
    /// prepared by another backend or signature scheme.
    fn verify_prepared(
        &self,
        public_key: &PreparedVerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let bytes = public_key.as_bytes().ok_or(CryptoError::InvalidKey)?;
        self.verify(bytes, message, signature)
    }

    /// Signs `message` with an in-memory private key.
    ///
    /// The protocol core never calls this: it hands signing to the caller
    /// as a step. Backends provide it so callers holding keys in memory
    /// have a ready signer; a backend whose keys never leave an HSM keeps
    /// the default, which refuses.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidKey`] for a malformed private key, and
    /// [`CryptoError::Unsupported`] from a backend that does not sign in
    /// memory.
    fn sign(
        &self,
        private_key: &SignaturePrivateKey,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let _ = (private_key, message);
        Err(CryptoError::Unsupported)
    }

    /// Generates a signature key pair, returning the private key and the
    /// serialized public key. Like [`sign`](Self::sign), it is optional:
    /// the default refuses.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::Randomness`] if `rng` fails, and
    /// [`CryptoError::Unsupported`] from a backend that does not generate
    /// signature keys in memory.
    fn signature_key_pair(
        &self,
        rng: &mut dyn RandomSource,
    ) -> Result<(SignaturePrivateKey, Vec<u8>), CryptoError> {
        let _ = rng;
        Err(CryptoError::Unsupported)
    }
}

/// Looks up the operations of a cipher suite. The caller supplies one.
///
/// Providers are `Sync`, like [`SuiteOps`], so an `Env` borrowing one can
/// be held across an `.await` in a `Send` future.
pub trait CryptoProvider: Sync {
    /// Returns the operations for `suite`, or `None` if this provider does
    /// not implement it.
    fn suite(&self, suite: CipherSuite) -> Option<&dyn SuiteOps>;

    /// Returns every suite this provider implements, in preference order.
    fn supported_suites(&self) -> Vec<CipherSuite>;
}
