//! A RustCrypto backend for emls.
//!
//! [`RustCryptoProvider`] implements the seven cipher suites RFC 9420
//! §17.1 numbers, 0x0001 to 0x0007, with the RustCrypto primitives and
//! the `hpke` crate, and with the `pq` feature (on by
//! default) the eleven suites of draft-ietf-mls-pq-ciphersuites-09,
//! 0x0010 to 0x0017 and 0x0020 to 0x0022: ML-KEM, X-Wing and the
//! ML-KEM/ECDH hybrids of draft-ietf-hpke-pq through `hpke`, and ML-DSA
//! through `ml-dsa`. It is `no_std` and draws all randomness from the
//! caller's [`RandomSource`].
//!
//! The post-quantum suites follow an Internet-Draft, and its two halves
//! are at different stages (checked 2026-12-25). The code points are
//! settled: the eleven values are identical in -08 and -09, and IANA
//! review reached "IANA OK - Actions Needed" on 2026-12-23. The key
//! derivation is not: draft-ietf-mls-pq-ciphersuites defines none and
//! defers the KEMs to draft-ietf-hpke-pq, which is at -05 with no
//! shepherd, no responsible AD and no ballot, and whose seed length
//! already moved from 32 to 64 bytes between -03 and -05. A PQ group's
//! wire bytes can still change; the RFC 9420 suites' cannot.
//!
//! The X448 and Ed448 suites, 0x0004 and 0x0006, come with the
//! `curve448` feature (on by default). They use RustCrypto prerelease
//! crates, `x448` and `ed448-goldilocks`, pinned exactly; they will move
//! to the stable releases when those are published. Turn the feature off
//! to keep those prereleases out of your dependency tree. The `hpke`
//! crate has no DHKEM(X448, HKDF-SHA512), so this crate composes it from
//! `x448` and HKDF-SHA512 per RFC 9180 and checks it against RFC 9180's
//! test vectors. Ed448 is pure Ed448 with an empty context, and verifies
//! strictly, as Ed25519 does: small-order keys and R, and non-canonical
//! point encodings, are refused.
//!
//! [`CryptoRngSource`] adapts a `rand_core` cryptographic generator, such
//! as `getrandom::SysRng`, into the [`RandomSource`] every emls operation
//! takes. The `rand_core` it uses is re-exported.
#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]
extern crate alloc;

#[cfg(all(test, feature = "pq"))]
mod acvp;
mod dhkem_x25519;
#[cfg(feature = "curve448")]
mod dhkem_x448;
mod hpke_ops;
#[cfg(all(test, feature = "pq"))]
mod pq_vectors;
mod primitives;
#[cfg(all(test, feature = "curve448"))]
mod x448_vectors;

use alloc::vec::Vec;
use emls_crypto::{
    CipherSuite, CryptoError, CryptoProvider, HpkeCiphertext, HpkePrivateKey, PreparedVerifyingKey,
    RandomSource, Secret, SignaturePrivateKey, SignatureScheme, SuiteOps,
};
use primitives::{AeadAlg, HashAlg, KemAlg, SigAlg};
// The crates whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same versions.
pub use emls_crypto;
pub use rand_core;

/// A [`RandomSource`] drawing from a `rand_core` cryptographic generator.
///
/// The bound is [`TryCryptoRng`](rand_core::TryCryptoRng), so a generator
/// that does not claim to be cryptographically secure, such as a small
/// fast one meant for simulations, is refused at compile time. A seeded
/// generator still type-checks: seed it only in tests.
///
/// ```
/// use emls_crypto_rustcrypto::CryptoRngSource;
/// # fn use_it(_: &mut dyn emls_crypto::RandomSource) {}
/// use_it(&mut CryptoRngSource(getrandom::SysRng));
/// ```
///
/// A generator that is only [`TryRng`](rand_core::TryRng) is refused:
///
/// ```compile_fail
/// use emls_crypto_rustcrypto::{CryptoRngSource, rand_core};
/// struct Fast;
/// impl rand_core::TryRng for Fast {
///     type Error = core::convert::Infallible;
///     fn try_next_u32(&mut self) -> Result<u32, Self::Error> { Ok(4) }
///     fn try_next_u64(&mut self) -> Result<u64, Self::Error> { Ok(4) }
///     fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> { Ok(()) }
/// }
/// # fn use_it(_: &mut dyn emls_crypto::RandomSource) {}
/// use_it(&mut CryptoRngSource(Fast));
/// ```
#[derive(Debug, Clone, Default)]
pub struct CryptoRngSource<R>(pub R);

impl<R: rand_core::TryCryptoRng> RandomSource for CryptoRngSource<R> {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        self.0
            .try_fill_bytes(buf)
            .map_err(|_| emls_crypto::RandomError)
    }
}

/// The primitives that make up one cipher suite.
#[derive(Debug, Clone, Copy)]
struct Suite {
    /// The suite's registry value.
    id: CipherSuite,
    /// Hash, HMAC and HKDF function.
    hash: HashAlg,
    /// AEAD algorithm.
    aead: AeadAlg,
    /// HPKE KEM.
    kem: KemAlg,
    /// Signature algorithm.
    sig: SigAlg,
}

/// The RFC 9420 suites this backend implements, other than the X448
/// ones, in preference order.
const SUITES: &[Suite] = &[
    Suite {
        id: CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
        hash: HashAlg::Sha256,
        aead: AeadAlg::Aes128Gcm,
        kem: KemAlg::X25519,
        sig: SigAlg::Ed25519,
    },
    Suite {
        id: CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519,
        hash: HashAlg::Sha256,
        aead: AeadAlg::ChaCha20Poly1305,
        kem: KemAlg::X25519,
        sig: SigAlg::Ed25519,
    },
    Suite {
        id: CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
        hash: HashAlg::Sha256,
        aead: AeadAlg::Aes128Gcm,
        kem: KemAlg::P256,
        sig: SigAlg::P256,
    },
    Suite {
        id: CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::P384,
        sig: SigAlg::P384,
    },
    Suite {
        id: CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
        hash: HashAlg::Sha512,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::P521,
        sig: SigAlg::P521,
    },
];

/// The RFC 9420 X448 and Ed448 suites, after the other RFC 9420 ones in
/// preference order.
#[cfg(feature = "curve448")]
const CURVE448_SUITES: &[Suite] = &[
    Suite {
        id: CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
        hash: HashAlg::Sha512,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::X448,
        sig: SigAlg::Ed448,
    },
    Suite {
        id: CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448,
        hash: HashAlg::Sha512,
        aead: AeadAlg::ChaCha20Poly1305,
        kem: KemAlg::X448,
        sig: SigAlg::Ed448,
    },
];

/// No X448 or Ed448 suites without the `curve448` feature.
#[cfg(not(feature = "curve448"))]
const CURVE448_SUITES: &[Suite] = &[];

/// The suites of draft-ietf-mls-pq-ciphersuites-09 (Table 2), after the
/// RFC 9420 ones in preference order.
#[cfg(feature = "pq")]
const PQ_SUITES: &[Suite] = &[
    Suite {
        id: CipherSuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_ED25519,
        hash: HashAlg::Sha256,
        aead: AeadAlg::Aes128Gcm,
        kem: KemAlg::XWing,
        sig: SigAlg::Ed25519,
    },
    Suite {
        id: CipherSuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_ED25519,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::XWing,
        sig: SigAlg::Ed25519,
    },
    Suite {
        id: CipherSuite::MLS_128_MLKEM768P256_AES128GCM_SHA256_P256,
        hash: HashAlg::Sha256,
        aead: AeadAlg::Aes128Gcm,
        kem: KemAlg::MlKem768P256,
        sig: SigAlg::P256,
    },
    Suite {
        id: CipherSuite::MLS_128_MLKEM768P256_AES256GCM_SHA384_P256,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::MlKem768P256,
        sig: SigAlg::P256,
    },
    Suite {
        id: CipherSuite::MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::MlKem1024P384,
        sig: SigAlg::P384,
    },
    Suite {
        id: CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_ED25519,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::MlKem768,
        sig: SigAlg::Ed25519,
    },
    Suite {
        id: CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::MlKem768,
        sig: SigAlg::P256,
    },
    Suite {
        id: CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::MlKem1024,
        sig: SigAlg::P384,
    },
    Suite {
        id: CipherSuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
        hash: HashAlg::Sha384,
        aead: AeadAlg::ChaCha20Poly1305,
        kem: KemAlg::XWing,
        sig: SigAlg::MlDsa44,
    },
    Suite {
        id: CipherSuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::MlKem768,
        sig: SigAlg::MlDsa65,
    },
    Suite {
        id: CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_MLDSA87,
        hash: HashAlg::Sha384,
        aead: AeadAlg::Aes256Gcm,
        kem: KemAlg::MlKem1024,
        sig: SigAlg::MlDsa87,
    },
];

/// No post-quantum suites without the `pq` feature.
#[cfg(not(feature = "pq"))]
const PQ_SUITES: &[Suite] = &[];

/// Every suite this backend implements, in preference order.
fn suites() -> impl Iterator<Item = &'static Suite> {
    SUITES.iter().chain(CURVE448_SUITES).chain(PQ_SUITES)
}

/// A [`CryptoProvider`] backed by RustCrypto. It holds no state.
#[derive(Debug, Default, Clone, Copy)]
pub struct RustCryptoProvider;

impl CryptoProvider for RustCryptoProvider {
    fn suite(&self, suite: CipherSuite) -> Option<&dyn SuiteOps> {
        suites().find(|s| s.id == suite).map(|s| s as &dyn SuiteOps)
    }

    fn supported_suites(&self) -> Vec<CipherSuite> {
        suites().map(|s| s.id).collect()
    }
}

impl SuiteOps for Suite {
    fn cipher_suite(&self) -> CipherSuite {
        self.id
    }

    fn signature_scheme(&self) -> SignatureScheme {
        self.sig.scheme()
    }

    fn hash_len(&self) -> usize {
        self.hash.len()
    }

    fn aead_key_len(&self) -> usize {
        self.aead.key_len()
    }

    fn aead_nonce_len(&self) -> usize {
        12
    }

    fn kem_secret_len(&self) -> usize {
        self.kem.secret_len()
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        self.hash.hash(data)
    }

    fn mac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        self.hash.hmac(key, data)
    }

    fn kdf_extract(&self, salt: &[u8], ikm: &[u8]) -> Secret {
        Secret::new(self.hash.hkdf_extract(salt, ikm))
    }

    fn kdf_expand(&self, prk: &[u8], info: &[u8], len: usize) -> Result<Secret, CryptoError> {
        self.hash.hkdf_expand(prk, info, len).map(Secret::new)
    }

    fn aead_seal(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.aead.seal(key, nonce, aad, plaintext)
    }

    fn aead_open(
        &self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.aead.open(key, nonce, aad, ciphertext)
    }

    fn hpke_seal(
        &self,
        public_key: &[u8],
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        rng: &mut dyn RandomSource,
    ) -> Result<HpkeCiphertext, CryptoError> {
        hpke_ops::seal(self, public_key, info, aad, plaintext, None, rng)
    }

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
        hpke_ops::seal(
            self,
            public_key,
            info,
            aad,
            plaintext,
            Some((psk, psk_id)),
            rng,
        )
    }

    fn hpke_open_psk(
        &self,
        private_key: &HpkePrivateKey,
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
        psk: &[u8],
        psk_id: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        hpke_ops::open(
            self,
            private_key,
            ciphertext,
            info,
            aad,
            Some((psk, psk_id)),
        )
    }

    fn hpke_open(
        &self,
        private_key: &HpkePrivateKey,
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        hpke_ops::open(self, private_key, ciphertext, info, aad, None)
    }

    fn hpke_open_with_public_key(
        &self,
        private_key: &HpkePrivateKey,
        public_key: &[u8],
        ciphertext: &HpkeCiphertext,
        info: &[u8],
        aad: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        hpke_ops::open_with_public_key(self, private_key, public_key, ciphertext, info, aad)
    }

    fn hpke_export_send(
        &self,
        public_key: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
        rng: &mut dyn RandomSource,
    ) -> Result<(Vec<u8>, Secret), CryptoError> {
        hpke_ops::export_send(self, public_key, info, exporter_context, len, rng)
    }

    fn hpke_export_receive(
        &self,
        private_key: &HpkePrivateKey,
        kem_output: &[u8],
        info: &[u8],
        exporter_context: &[u8],
        len: usize,
    ) -> Result<Secret, CryptoError> {
        hpke_ops::export_receive(self, private_key, kem_output, info, exporter_context, len)
    }

    fn kem_derive_key_pair(&self, ikm: &[u8]) -> Result<(HpkePrivateKey, Vec<u8>), CryptoError> {
        hpke_ops::derive_key_pair(self.kem, ikm)
    }

    fn kem_public_key(&self, private_key: &HpkePrivateKey) -> Result<Vec<u8>, CryptoError> {
        hpke_ops::public_key(self.kem, private_key)
    }

    fn kem_check_public_key(&self, public_key: &[u8]) -> Result<(), CryptoError> {
        hpke_ops::check_public_key(self, public_key)
    }

    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.sig.verify(public_key, message, signature)
    }

    fn prepare_verifying_key(
        &self,
        public_key: &[u8],
    ) -> Result<PreparedVerifyingKey, CryptoError> {
        self.sig.prepare(public_key)
    }

    fn verify_prepared(
        &self,
        public_key: &PreparedVerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        self.sig.verify_prepared(public_key, message, signature)
    }

    fn sign(
        &self,
        private_key: &SignaturePrivateKey,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        self.sig.sign(private_key, message)
    }

    fn signature_key_pair(
        &self,
        rng: &mut dyn RandomSource,
    ) -> Result<(SignaturePrivateKey, Vec<u8>), CryptoError> {
        self.sig.generate(rng)
    }
}
