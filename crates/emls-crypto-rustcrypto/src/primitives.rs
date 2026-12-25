//! Hash, HMAC, HKDF, AEAD and signature algorithms, dispatched by enum.

use alloc::vec::Vec;
use emls_crypto::{
    CryptoError, PreparedVerifyingKey, RandomSource, SignaturePrivateKey, SignatureScheme,
};
use zeroize::Zeroizing;

/// A hash function together with its HMAC and HKDF.
#[derive(Debug, Clone, Copy)]
pub(crate) enum HashAlg {
    /// SHA-256.
    Sha256,
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

/// Runs `$body` with `$h` bound to the RustCrypto hash type for `$alg`.
macro_rules! with_hash {
    ($alg:expr, $h:ident => $body:expr) => {
        match $alg {
            HashAlg::Sha256 => {
                type $h = sha2::Sha256;
                $body
            }
            HashAlg::Sha384 => {
                type $h = sha2::Sha384;
                $body
            }
            HashAlg::Sha512 => {
                type $h = sha2::Sha512;
                $body
            }
        }
    };
}

impl HashAlg {
    /// The output length, `Nh`.
    pub(crate) const fn len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// Hashes `data`.
    pub(crate) fn hash(self, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        with_hash!(self, H => H::digest(data).to_vec())
    }

    /// Computes HMAC over `data` with `key`.
    pub(crate) fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        use hmac::{KeyInit, Mac};
        with_hash!(self, H => {
            let mut mac = <hmac::Hmac<H> as KeyInit>::new_from_slice(key)
                .expect("HMAC accepts keys of any length");
            mac.update(data);
            mac.finalize().into_bytes().to_vec()
        })
    }

    /// `HKDF-Extract(salt, ikm)`.
    pub(crate) fn hkdf_extract(self, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
        with_hash!(self, H => hkdf::Hkdf::<H>::extract(Some(salt), ikm).0.to_vec())
    }

    /// `HKDF-Expand(prk, info, len)`.
    pub(crate) fn hkdf_expand(
        self,
        prk: &[u8],
        info: &[u8],
        len: usize,
    ) -> Result<Vec<u8>, CryptoError> {
        with_hash!(self, H => {
            let hk = hkdf::Hkdf::<H>::from_prk(prk).map_err(|_| CryptoError::InvalidLength)?;
            let mut okm = alloc::vec![0u8; len];
            hk.expand(info, &mut okm).map_err(|_| CryptoError::InvalidLength)?;
            Ok(okm)
        })
    }
}

/// An AEAD algorithm.
#[derive(Debug, Clone, Copy)]
pub(crate) enum AeadAlg {
    /// AES-128-GCM.
    Aes128Gcm,
    /// AES-256-GCM.
    Aes256Gcm,
    /// ChaCha20-Poly1305.
    ChaCha20Poly1305,
}

/// Runs `$body` with `$a` bound to the RustCrypto AEAD type for `$alg`.
macro_rules! with_aead {
    ($alg:expr, $a:ident => $body:expr) => {
        match $alg {
            AeadAlg::Aes128Gcm => {
                type $a = aes_gcm::Aes128Gcm;
                $body
            }
            AeadAlg::Aes256Gcm => {
                type $a = aes_gcm::Aes256Gcm;
                $body
            }
            AeadAlg::ChaCha20Poly1305 => {
                type $a = chacha20poly1305::ChaCha20Poly1305;
                $body
            }
        }
    };
}

impl AeadAlg {
    /// The key length, `Nk`.
    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 => 32,
        }
    }

    /// Encrypts `plaintext`.
    pub(crate) fn seal(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        with_aead!(self, A => {
            let cipher = A::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
            let nonce = nonce.try_into().map_err(|_| CryptoError::InvalidLength)?;
            cipher
                .encrypt(nonce, Payload { msg: plaintext, aad })
                .map_err(|_| CryptoError::InvalidLength)
        })
    }

    /// Decrypts `ciphertext`.
    pub(crate) fn open(
        self,
        key: &[u8],
        nonce: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        use aes_gcm::aead::{Aead, KeyInit, Payload};
        with_aead!(self, A => {
            let cipher = A::new_from_slice(key).map_err(|_| CryptoError::InvalidKey)?;
            let nonce = nonce.try_into().map_err(|_| CryptoError::InvalidLength)?;
            cipher
                .decrypt(nonce, Payload { msg: ciphertext, aad })
                .map_err(|_| CryptoError::AeadOpen)
        })
    }
}

/// An HPKE KEM.
#[derive(Debug, Clone, Copy)]
pub(crate) enum KemAlg {
    /// DHKEM(X25519, HKDF-SHA256).
    X25519,
    /// DHKEM(P-256, HKDF-SHA256).
    P256,
    /// DHKEM(P-384, HKDF-SHA384).
    P384,
    /// DHKEM(X448, HKDF-SHA512), composed in this crate
    /// (`crate::dhkem_x448`).
    #[cfg(feature = "curve448")]
    X448,
    /// DHKEM(P-521, HKDF-SHA512).
    P521,
    /// ML-KEM-768 (draft-ietf-hpke-pq, 0x0041).
    #[cfg(feature = "pq")]
    MlKem768,
    /// ML-KEM-1024 (0x0042).
    #[cfg(feature = "pq")]
    MlKem1024,
    /// MLKEM768-P256 (0x0050).
    #[cfg(feature = "pq")]
    MlKem768P256,
    /// MLKEM1024-P384 (0x0051).
    #[cfg(feature = "pq")]
    MlKem1024P384,
    /// MLKEM768-X25519, that is X-Wing (0x647a).
    #[cfg(feature = "pq")]
    XWing,
}

impl KemAlg {
    /// The private key length, `Nsk`.
    pub(crate) const fn secret_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 => 32,
            Self::P384 => 48,
            #[cfg(feature = "curve448")]
            Self::X448 => crate::dhkem_x448::NSK,
            Self::P521 => 66,
            #[cfg(feature = "pq")]
            Self::MlKem768 | Self::MlKem1024 => 64,
            #[cfg(feature = "pq")]
            Self::MlKem768P256 | Self::MlKem1024P384 | Self::XWing => 32,
        }
    }

    /// The shortest input `DeriveKeyPair` takes. RFC 9180 asks DHKEM for
    /// at least `Nsk` bytes; draft-ietf-hpke-pq's KEMs derive through
    /// SHAKE256 from any input, which matters because MLS derives node
    /// keys from `Nh`-byte secrets, shorter than ML-KEM's 64-byte `Nsk`.
    /// P-521 meets the same mismatch: its suite's `Nh` is 64 and its
    /// `Nsk` 66. Its DHKEM derives through HKDF, which takes any input
    /// length, so we take 64 bytes, 512 bits of entropy for a KEM at the
    /// 256-bit security level.
    pub(crate) const fn min_ikm_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 | Self::P384 => self.secret_len(),
            #[cfg(feature = "curve448")]
            Self::X448 => self.secret_len(),
            Self::P521 => 64,
            #[cfg(feature = "pq")]
            _ => 0,
        }
    }

    /// How many random bytes one encapsulation may draw: an ephemeral
    /// DHKEM key's worth; ML-KEM's 32-byte `m`; and for the hybrids that
    /// plus the traditional part, which for P-256 is four 32-byte tries of
    /// rejection sampling (`Nseed` = 128 in
    /// draft-irtf-cfrg-concrete-hybrid-kems).
    pub(crate) const fn encap_randomness_len(self) -> usize {
        match self {
            Self::X25519 | Self::P256 | Self::P384 | Self::P521 => self.secret_len(),
            #[cfg(feature = "curve448")]
            Self::X448 => self.secret_len(),
            #[cfg(feature = "pq")]
            Self::MlKem768 | Self::MlKem1024 => 32,
            #[cfg(feature = "pq")]
            Self::XWing => 64,
            #[cfg(feature = "pq")]
            Self::MlKem768P256 => 32 + 128,
            #[cfg(feature = "pq")]
            Self::MlKem1024P384 => 32 + 48,
        }
    }
}

/// A signature algorithm.
#[derive(Debug, Clone, Copy)]
pub(crate) enum SigAlg {
    /// Ed25519 (RFC 8032).
    Ed25519,
    /// ECDSA over P-256 with SHA-256, DER-encoded signatures.
    P256,
    /// ECDSA over P-384 with SHA-384, DER-encoded signatures.
    P384,
    /// ECDSA over P-521 with SHA-512, DER-encoded signatures.
    P521,
    /// Ed448 (RFC 8032), pure, with an empty context.
    #[cfg(feature = "curve448")]
    Ed448,
    /// ML-DSA-44 (FIPS 204).
    #[cfg(feature = "pq")]
    MlDsa44,
    /// ML-DSA-65.
    #[cfg(feature = "pq")]
    MlDsa65,
    /// ML-DSA-87.
    #[cfg(feature = "pq")]
    MlDsa87,
}

/// Runs `$f::<P>($args)` with the `ml-dsa` parameter set of an ML-DSA
/// `$alg`, or evaluates `$other` for the other algorithms.
macro_rules! with_mldsa {
    ($alg:expr, $f:ident($($args:expr),*), other => $other:expr) => {
        match $alg {
            #[cfg(feature = "pq")]
            SigAlg::MlDsa44 => mldsa::$f::<ml_dsa::MlDsa44>($($args),*),
            #[cfg(feature = "pq")]
            SigAlg::MlDsa65 => mldsa::$f::<ml_dsa::MlDsa65>($($args),*),
            #[cfg(feature = "pq")]
            SigAlg::MlDsa87 => mldsa::$f::<ml_dsa::MlDsa87>($($args),*),
            _ => $other,
        }
    };
}

/// Runs `$body` with `$c` bound to the curve crate for an ECDSA `$alg`,
/// or evaluates `$ed` or `$ed448` for the EdDSA algorithms. `$ed448` is
/// dropped unexpanded without the `curve448` feature.
macro_rules! with_ecdsa {
    ($alg:expr, $c:ident => $body:expr, ed25519 => $ed:expr, ed448 => $ed448:expr) => {
        match $alg {
            SigAlg::Ed25519 => $ed,
            #[cfg(feature = "curve448")]
            SigAlg::Ed448 => $ed448,
            SigAlg::P256 => {
                use p256 as $c;
                $body
            }
            SigAlg::P384 => {
                use p384 as $c;
                $body
            }
            SigAlg::P521 => {
                use p521 as $c;
                $body
            }
            #[cfg(feature = "pq")]
            SigAlg::MlDsa44 | SigAlg::MlDsa65 | SigAlg::MlDsa87 => {
                unreachable!("with_mldsa handles ML-DSA before with_ecdsa")
            }
        }
    };
}

/// Verifies a DER-encoded ECDSA `$signature` over `$message` with
/// `$vk`, a `&VerifyingKey` of the curve crate `$c`.
macro_rules! ecdsa_verify {
    ($c:ident, $vk:expr, $message:expr, $signature:expr) => {{
        use $c::ecdsa::signature::Verifier;
        let sig = $c::ecdsa::Signature::from_der($signature)
            .map_err(|_| CryptoError::InvalidSignature)?;
        $vk.verify($message, &sig)
            .map_err(|_| CryptoError::InvalidSignature)
    }};
}

/// Decodes an Ed25519 public key, decompressing its point.
fn ed25519_key(public_key: &[u8]) -> Result<ed25519_dalek::VerifyingKey, CryptoError> {
    let pk: &[u8; 32] = public_key.try_into().map_err(|_| CryptoError::InvalidKey)?;
    ed25519_dalek::VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::InvalidKey)
}

/// Verifies an Ed25519 `signature` over `message` with `vk`, strictly:
/// a small-order key, or a signature whose R is small order, is refused.
/// RFC 8032 accepts those, but with them one signature can verify for
/// every message, and no honest signer produces one.
fn ed25519_verify(
    vk: &ed25519_dalek::VerifyingKey,
    message: &[u8],
    signature: &[u8],
) -> Result<(), CryptoError> {
    let sig = ed25519_dalek::Signature::from_slice(signature)
        .map_err(|_| CryptoError::InvalidSignature)?;
    vk.verify_strict(message, &sig)
        .map_err(|_| CryptoError::InvalidSignature)
}

/// Ed448 (RFC 8032) as MLS uses it: pure Ed448 with an empty context;
/// the public key is the 57-byte point encoding and the private key the
/// 57-byte seed.
#[cfg(feature = "curve448")]
mod ed448 {
    use super::{CryptoError, RandomSource, SignaturePrivateKey, Vec, Zeroizing};
    use ed448_goldilocks::{
        CompressedEdwardsY, PUBLIC_KEY_LENGTH, SECRET_KEY_LENGTH, SecretKey, Signature, SigningKey,
        VerifyingKey,
    };

    /// Whether `encoding` is the canonical encoding of a point: the one
    /// its decoding re-encodes to. RFC 8032 §5.2.3 requires decoding to
    /// fail for an encoded y of p or more, which includes any string with
    /// one of the last byte's seven low bits set, and for x = 0 with the
    /// sign bit set. `ed448-goldilocks` reduces y and ignores those bits,
    /// so we compare the re-encoding instead.
    fn is_canonical(encoding: &[u8; PUBLIC_KEY_LENGTH]) -> bool {
        Option::from(CompressedEdwardsY(*encoding).decompress_unchecked())
            .is_some_and(|p: ed448_goldilocks::AffinePoint| p.compress().0 == *encoding)
    }

    /// Decodes a public key, strictly: a non-canonical encoding is
    /// refused here, and `ed448-goldilocks` refuses the identity and
    /// every point outside the prime-order subgroup, the small-order
    /// points among them.
    pub(super) fn key(public_key: &[u8]) -> Result<VerifyingKey, CryptoError> {
        let pk: &[u8; PUBLIC_KEY_LENGTH] =
            public_key.try_into().map_err(|_| CryptoError::InvalidKey)?;
        if !is_canonical(pk) {
            return Err(CryptoError::InvalidKey);
        }
        VerifyingKey::from_bytes(pk).map_err(|_| CryptoError::InvalidKey)
    }

    /// Verifies a pure Ed448 `signature` over `message` with `vk` and an
    /// empty context, strictly: R must be canonically encoded, and
    /// `ed448-goldilocks` refuses an R that is the identity or outside
    /// the prime-order subgroup, as `ed25519_verify` refuses small-order
    /// R, and an s of zero or not below the group order.
    pub(super) fn verify(
        vk: &VerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let sig = Signature::from_slice(signature).map_err(|_| CryptoError::InvalidSignature)?;
        if !is_canonical(sig.r_bytes()) {
            return Err(CryptoError::InvalidSignature);
        }
        vk.verify_raw(&sig, message)
            .map_err(|_| CryptoError::InvalidSignature)
    }

    /// The signing key of the seed `private_key`.
    fn signing_key(private_key: &SignaturePrivateKey) -> Result<SigningKey, CryptoError> {
        let seed =
            SecretKey::try_from(private_key.as_bytes()).map_err(|_| CryptoError::InvalidKey)?;
        Ok(SigningKey::from(&seed))
    }

    /// Signs `message`: pure Ed448 with an empty context.
    pub(super) fn sign(
        private_key: &SignaturePrivateKey,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Ok(signing_key(private_key)?
            .sign_raw(message)
            .to_bytes()
            .to_vec())
    }

    /// Generates a key pair from a seed drawn from `rng`.
    pub(super) fn generate(
        rng: &mut dyn RandomSource,
    ) -> Result<(SignaturePrivateKey, Vec<u8>), CryptoError> {
        let mut seed = Zeroizing::new([0u8; SECRET_KEY_LENGTH]);
        rng.fill(&mut *seed)?;
        let private_key = SignaturePrivateKey::new(seed.to_vec());
        let pk = signing_key(&private_key)?
            .verifying_key()
            .to_bytes()
            .to_vec();
        Ok((private_key, pk))
    }
}

/// Returns `public_key` if it is in the uncompressed SEC1 form RFC 9420
/// §5.1.1 gives ECDSA signature keys: tag 0x04, then the coordinates,
/// whose length the curve's decoder checks. A compressed key would let
/// one key appear in two leaves under two encodings, past the byte-wise
/// check that no two leaves share a signature key.
fn uncompressed(public_key: &[u8]) -> Result<&[u8], CryptoError> {
    match public_key.first() {
        Some(0x04) => Ok(public_key),
        _ => Err(CryptoError::InvalidKey),
    }
}

impl SigAlg {
    /// The TLS signature scheme.
    pub(crate) const fn scheme(self) -> SignatureScheme {
        match self {
            Self::Ed25519 => SignatureScheme::ED25519,
            Self::P256 => SignatureScheme::ECDSA_SECP256R1_SHA256,
            Self::P384 => SignatureScheme::ECDSA_SECP384R1_SHA384,
            Self::P521 => SignatureScheme::ECDSA_SECP521R1_SHA512,
            #[cfg(feature = "curve448")]
            Self::Ed448 => SignatureScheme::ED448,
            #[cfg(feature = "pq")]
            Self::MlDsa44 => SignatureScheme::MLDSA44,
            #[cfg(feature = "pq")]
            Self::MlDsa65 => SignatureScheme::MLDSA65,
            #[cfg(feature = "pq")]
            Self::MlDsa87 => SignatureScheme::MLDSA87,
        }
    }

    /// Verifies `signature` over `message`.
    pub(crate) fn verify(
        self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        with_mldsa!(self, verify(public_key, message, signature), other => with_ecdsa!(self, c => {
            let vk = c::ecdsa::VerifyingKey::from_sec1_bytes(uncompressed(public_key)?)
                .map_err(|_| CryptoError::InvalidKey)?;
            ecdsa_verify!(c, &vk, message, signature)
        }, ed25519 => {
            ed25519_verify(&ed25519_key(public_key)?, message, signature)
        }, ed448 => {
            ed448::verify(&ed448::key(public_key)?, message, signature)
        }))
    }

    /// Decodes `public_key` for [`Self::verify_prepared`]: the decoded
    /// key [`Self::verify`] makes, kept.
    pub(crate) fn prepare(self, public_key: &[u8]) -> Result<PreparedVerifyingKey, CryptoError> {
        with_mldsa!(self, prepare(public_key), other => with_ecdsa!(self, c => {
            let vk = c::ecdsa::VerifyingKey::from_sec1_bytes(uncompressed(public_key)?)
                .map_err(|_| CryptoError::InvalidKey)?;
            Ok(PreparedVerifyingKey::from_backend(vk))
        }, ed25519 => {
            Ok(PreparedVerifyingKey::from_backend(ed25519_key(public_key)?))
        }, ed448 => {
            Ok(PreparedVerifyingKey::from_backend(ed448::key(public_key)?))
        }))
    }

    /// Verifies `signature` over `message` with a key [`Self::prepare`]
    /// decoded for this algorithm.
    pub(crate) fn verify_prepared(
        self,
        public_key: &PreparedVerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        with_mldsa!(self, verify_prepared(public_key, message, signature), other => with_ecdsa!(self, c => {
            let vk = public_key
                .backend::<c::ecdsa::VerifyingKey>()
                .ok_or(CryptoError::InvalidKey)?;
            ecdsa_verify!(c, vk, message, signature)
        }, ed25519 => {
            let vk = public_key
                .backend::<ed25519_dalek::VerifyingKey>()
                .ok_or(CryptoError::InvalidKey)?;
            ed25519_verify(vk, message, signature)
        }, ed448 => {
            let vk = public_key
                .backend::<ed448_goldilocks::VerifyingKey>()
                .ok_or(CryptoError::InvalidKey)?;
            ed448::verify(vk, message, signature)
        }))
    }

    /// Signs `message`.
    ///
    /// An ECDSA signature is normalized to the lower of the two `s`
    /// values that satisfy the verification equation, so that what this
    /// backend signs has one encoding. RustCrypto leaves `s` as RFC 6979
    /// produced it for the NIST curves, which would make about half of
    /// them the high one.
    ///
    /// This does not make an ECDSA signature unre-encodable, and is not
    /// meant to: anyone relaying a signed message can still replace `s`
    /// with `n - s`, and `verify` accepts either, as every verifier known
    /// to interoperate does. A member given the re-encoded copy of a
    /// commit refuses it rather than applying it, since RFC 9420 §8.2
    /// covers the signature in `ConfirmedTranscriptHashInput` and the
    /// member then derives a different epoch than the committer
    /// confirmed, so the cost is a partitioned group and not a forked
    /// one (`emls/tests/signature_reencoding.rs`). Refusing a high `s`
    /// outright is a verifier rule RFC 9420 does not state and the MLS
    /// working group has not agreed; normalizing here is the half that
    /// costs nothing and is what any such rule would require of a signer.
    pub(crate) fn sign(
        self,
        private_key: &SignaturePrivateKey,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        with_mldsa!(self, sign(private_key, message), other => with_ecdsa!(self, c => {
            use c::ecdsa::signature::Signer;
            let sk = c::ecdsa::SigningKey::from_slice(private_key.as_bytes())
                .map_err(|_| CryptoError::InvalidKey)?;
            let sig: c::ecdsa::Signature = sk.sign(message);
            Ok(sig.normalize_s().to_der().as_bytes().to_vec())
        }, ed25519 => {
            use ed25519_dalek::Signer;
            let seed: &[u8; 32] = private_key.as_bytes().try_into().map_err(|_| CryptoError::InvalidKey)?;
            let sk = ed25519_dalek::SigningKey::from_bytes(seed);
            Ok(sk.sign(message).to_bytes().to_vec())
        }, ed448 => {
            ed448::sign(private_key, message)
        }))
    }

    /// Generates a key pair from `rng`.
    pub(crate) fn generate(
        self,
        rng: &mut dyn RandomSource,
    ) -> Result<(SignaturePrivateKey, Vec<u8>), CryptoError> {
        with_mldsa!(self, generate(rng), other => with_ecdsa!(self, c => {
            // A random string is a valid scalar except with probability
            // at most 2^-32 (P-256); draw again in that case. Eight
            // misses in a row mean the source is not random (all zeros,
            // say), which is reported rather than retried forever.
            for _ in 0..8 {
                let mut bytes = Zeroizing::new(alloc::vec![0u8; self.scalar_len()]);
                rng.fill(&mut bytes)?;
                bytes[0] &= self.scalar_top_byte_mask();
                if let Ok(sk) = c::ecdsa::SigningKey::from_slice(&bytes) {
                    let pk = sk.verifying_key().to_sec1_point(false).as_bytes().to_vec();
                    return Ok((SignaturePrivateKey::new(bytes.to_vec()), pk));
                }
            }
            Err(CryptoError::Randomness)
        }, ed25519 => {
            let mut seed = Zeroizing::new([0u8; 32]);
            rng.fill(&mut *seed)?;
            let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
            Ok((SignaturePrivateKey::new(seed.to_vec()), sk.verifying_key().to_bytes().to_vec()))
        }, ed448 => {
            ed448::generate(rng)
        }))
    }

    /// The length of an ECDSA private scalar.
    fn scalar_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
            Self::Ed25519 => unreachable!("EdDSA has no ECDSA scalar"),
            #[cfg(feature = "curve448")]
            Self::Ed448 => unreachable!("EdDSA has no ECDSA scalar"),
            #[cfg(feature = "pq")]
            Self::MlDsa44 | Self::MlDsa65 | Self::MlDsa87 => {
                unreachable!("ML-DSA has no ECDSA scalar")
            }
        }
    }

    /// The mask that clears the bits of a big-endian ECDSA scalar's first
    /// byte above the bit length of the group order. P-521's order has
    /// 521 bits, so only the low bit of the first of its 66 bytes may be
    /// set; without the mask, almost every random string would exceed the
    /// order and be drawn again.
    fn scalar_top_byte_mask(self) -> u8 {
        match self {
            Self::P521 => 0x01,
            _ => 0xff,
        }
    }
}

/// ML-DSA as draft-ietf-mls-pq-ciphersuites uses it: the public key is
/// `pkEncode`, the private key is the 32-byte KeyGen seed `xi`, and
/// signing is FIPS 204's deterministic variant with an empty context.
/// Deterministic signing is used because `SuiteOps::sign` draws no
/// randomness; its signatures verify like hedged ones.
#[cfg(feature = "pq")]
pub(crate) mod mldsa {
    use super::{
        CryptoError, PreparedVerifyingKey, RandomSource, SignaturePrivateKey, Vec, Zeroizing,
    };
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Keypair as _, MlDsaParams, Seed,
        Signature, SigningKey, VerifyingKey,
    };

    /// The expanded signing key for the seed `private_key`.
    fn signing_key<P: MlDsaParams>(
        private_key: &SignaturePrivateKey,
    ) -> Result<ExpandedSigningKey<P>, CryptoError> {
        let seed = Seed::try_from(private_key.as_bytes()).map_err(|_| CryptoError::InvalidKey)?;
        Ok(ExpandedSigningKey::from_seed(&seed))
    }

    /// `ML-DSA.Verify` with an empty context.
    pub(super) fn verify<P: MlDsaParams>(
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_with_context::<P>(public_key, message, &[], signature)
    }

    /// `ML-DSA.Verify` with the context `ctx`: the public key and
    /// signature decoding of [`verify`], which tests check against
    /// vectors whose contexts are not empty.
    pub(crate) fn verify_with_context<P: MlDsaParams>(
        public_key: &[u8],
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        verify_key(&decode_key::<P>(public_key)?, message, ctx, signature)
    }

    /// Decodes a public key: `pkDecode`, and the expansion of its matrix
    /// and vector that verification uses.
    fn decode_key<P: MlDsaParams>(public_key: &[u8]) -> Result<VerifyingKey<P>, CryptoError> {
        let pk =
            EncodedVerifyingKey::<P>::try_from(public_key).map_err(|_| CryptoError::InvalidKey)?;
        Ok(VerifyingKey::<P>::decode(&pk))
    }

    /// `ML-DSA.Verify` with the context `ctx` and a decoded key.
    fn verify_key<P: MlDsaParams>(
        vk: &VerifyingKey<P>,
        message: &[u8],
        ctx: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let sig = EncodedSignature::<P>::try_from(signature)
            .ok()
            .and_then(|s| Signature::<P>::decode(&s))
            .ok_or(CryptoError::InvalidSignature)?;
        if vk.verify_with_context(message, ctx, &sig) {
            Ok(())
        } else {
            Err(CryptoError::InvalidSignature)
        }
    }

    /// Decodes a public key for [`verify_prepared`].
    pub(super) fn prepare<P: MlDsaParams + 'static>(
        public_key: &[u8],
    ) -> Result<PreparedVerifyingKey, CryptoError> {
        Ok(PreparedVerifyingKey::from_backend(decode_key::<P>(
            public_key,
        )?))
    }

    /// `ML-DSA.Verify` with an empty context and a key [`prepare`]
    /// decoded for this parameter set.
    pub(super) fn verify_prepared<P: MlDsaParams + 'static>(
        public_key: &PreparedVerifyingKey,
        message: &[u8],
        signature: &[u8],
    ) -> Result<(), CryptoError> {
        let vk = public_key
            .backend::<VerifyingKey<P>>()
            .ok_or(CryptoError::InvalidKey)?;
        verify_key(vk, message, &[], signature)
    }

    /// Deterministic `ML-DSA.Sign` with an empty context.
    pub(super) fn sign<P: MlDsaParams>(
        private_key: &SignaturePrivateKey,
        message: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let sig = signing_key::<P>(private_key)?
            .sign_deterministic(message, &[])
            .map_err(|_| CryptoError::Signing)?;
        Ok(sig.encode().to_vec())
    }

    /// `ML-DSA.KeyGen` from a 32-byte seed drawn from `rng`.
    pub(super) fn generate<P: MlDsaParams>(
        rng: &mut dyn RandomSource,
    ) -> Result<(SignaturePrivateKey, Vec<u8>), CryptoError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        rng.fill(&mut *seed)?;
        let sk = SigningKey::<P>::from_seed(&(*seed).into());
        Ok((
            SignaturePrivateKey::new(seed.to_vec()),
            sk.verifying_key().encode().to_vec(),
        ))
    }
}
