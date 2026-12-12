//! HPKE base and PSK modes (RFC 9180), with the KEMs of RFC 9180 and
//! draft-ietf-hpke-pq, through the `hpke` crate; DHKEM(X448), which
//! `hpke` lacks, is this crate's `dhkem_x448` (with the `curve448`
//! feature).

#[cfg(feature = "curve448")]
use crate::dhkem_x448::DhX448HkdfSha512;
use crate::{
    Suite,
    dhkem_x25519::{DhX25519HkdfSha256, DhX25519Receiver},
    primitives::{AeadAlg, HashAlg, KemAlg},
};
use alloc::vec::Vec;
use core::convert::Infallible;
use emls_crypto::{CryptoError, HpkeCiphertext, HpkePrivateKey, RandomSource, Secret};
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, PskBundle, Serializable,
    aead::{Aead, AesGcm128, AesGcm256, ChaCha20Poly1305},
    kdf::{HkdfSha256, HkdfSha384, HkdfSha512, Kdf as KdfTrait},
    kem::{DhP256HkdfSha256, DhP384HkdfSha384, DhP521HkdfSha512},
    rand_core::{TryCryptoRng, TryRng},
};
use zeroize::Zeroizing;

/// The post-quantum and hybrid KEMs of draft-ietf-hpke-pq.
#[cfg(feature = "pq")]
mod pq {
    pub(super) use hpke::kem::{MlKem768, MlKem768P256, MlKem1024, MlKem1024P384, XWing};
}

/// Serves the randomness drawn in advance for one encapsulation.
///
/// `hpke` takes an infallible RNG, but the caller's [`RandomSource`] can
/// fail. An encapsulation draws a bounded amount of input
/// ([`KemAlg::encap_randomness_len`]), so we draw that many bytes fallibly
/// first and hand them over here. Rejection sampling could in principle
/// ask for more, with negligible probability; the request is then served
/// zeros and [`PreparedRng::finish`] reports the result unusable.
struct PreparedRng {
    /// The bytes still to be served.
    bytes: Zeroizing<Vec<u8>>,
    /// Whether a request found the bytes exhausted.
    exhausted: bool,
}

impl PreparedRng {
    /// Draws `suite`'s encapsulation randomness from `rng`.
    fn draw(suite: &Suite, rng: &mut dyn RandomSource) -> Result<Self, CryptoError> {
        let mut bytes = Zeroizing::new(alloc::vec![0u8; suite.kem.encap_randomness_len()]);
        rng.fill(&mut bytes)?;
        Ok(Self {
            bytes,
            exhausted: false,
        })
    }

    /// Returns `result`, or [`CryptoError::Randomness`] if the prepared
    /// bytes ran out while computing it.
    fn finish<T>(&self, result: Result<T, CryptoError>) -> Result<T, CryptoError> {
        if self.exhausted {
            return Err(CryptoError::Randomness);
        }
        result
    }
}

impl TryRng for PreparedRng {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
        if dst.len() > self.bytes.len() {
            self.exhausted = true;
            dst.fill(0);
            return Ok(());
        }
        let rest = self.bytes.split_off(dst.len());
        dst.copy_from_slice(&self.bytes);
        self.bytes = Zeroizing::new(rest);
        Ok(())
    }
}

impl TryCryptoRng for PreparedRng {}

/// Runs `$f::<A, Kdf, Kem>($args)` with the `hpke` types of `$suite`:
/// its KEM, its AEAD, and HKDF with its hash, as MLS suites pair them.
macro_rules! dispatch {
    ($suite:expr, $f:ident($($args:expr),*)) => {
        match ($suite.kem, $suite.aead, $suite.hash) {
            (KemAlg::X25519, AeadAlg::Aes128Gcm, HashAlg::Sha256) => $f::<AesGcm128, HkdfSha256, DhX25519HkdfSha256>($($args),*),
            (KemAlg::X25519, AeadAlg::ChaCha20Poly1305, HashAlg::Sha256) => $f::<ChaCha20Poly1305, HkdfSha256, DhX25519HkdfSha256>($($args),*),
            (KemAlg::P256, AeadAlg::Aes128Gcm, HashAlg::Sha256) => $f::<AesGcm128, HkdfSha256, DhP256HkdfSha256>($($args),*),
            (KemAlg::P384, AeadAlg::Aes256Gcm, HashAlg::Sha384) => $f::<AesGcm256, HkdfSha384, DhP384HkdfSha384>($($args),*),
            (KemAlg::P521, AeadAlg::Aes256Gcm, HashAlg::Sha512) => $f::<AesGcm256, HkdfSha512, DhP521HkdfSha512>($($args),*),
            #[cfg(feature = "curve448")]
            (KemAlg::X448, AeadAlg::Aes256Gcm, HashAlg::Sha512) => $f::<AesGcm256, HkdfSha512, DhX448HkdfSha512>($($args),*),
            #[cfg(feature = "curve448")]
            (KemAlg::X448, AeadAlg::ChaCha20Poly1305, HashAlg::Sha512) => $f::<ChaCha20Poly1305, HkdfSha512, DhX448HkdfSha512>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::XWing, AeadAlg::Aes128Gcm, HashAlg::Sha256) => $f::<AesGcm128, HkdfSha256, pq::XWing>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::XWing, AeadAlg::Aes256Gcm, HashAlg::Sha384) => $f::<AesGcm256, HkdfSha384, pq::XWing>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::XWing, AeadAlg::ChaCha20Poly1305, HashAlg::Sha384) => $f::<ChaCha20Poly1305, HkdfSha384, pq::XWing>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::MlKem768P256, AeadAlg::Aes128Gcm, HashAlg::Sha256) => $f::<AesGcm128, HkdfSha256, pq::MlKem768P256>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::MlKem768P256, AeadAlg::Aes256Gcm, HashAlg::Sha384) => $f::<AesGcm256, HkdfSha384, pq::MlKem768P256>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::MlKem1024P384, AeadAlg::Aes256Gcm, HashAlg::Sha384) => $f::<AesGcm256, HkdfSha384, pq::MlKem1024P384>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::MlKem768, AeadAlg::Aes256Gcm, HashAlg::Sha384) => $f::<AesGcm256, HkdfSha384, pq::MlKem768>($($args),*),
            #[cfg(feature = "pq")]
            (KemAlg::MlKem1024, AeadAlg::Aes256Gcm, HashAlg::Sha384) => $f::<AesGcm256, HkdfSha384, pq::MlKem1024>($($args),*),
            // Combinations no MLS suite uses, for draft-ietf-hpke-pq's
            // test vectors of X-Wing and ML-KEM-768.
            #[cfg(all(test, feature = "pq"))]
            (KemAlg::XWing, AeadAlg::ChaCha20Poly1305, HashAlg::Sha256) => $f::<ChaCha20Poly1305, HkdfSha256, pq::XWing>($($args),*),
            #[cfg(all(test, feature = "pq"))]
            (KemAlg::MlKem768, AeadAlg::Aes128Gcm, HashAlg::Sha256) => $f::<AesGcm128, HkdfSha256, pq::MlKem768>($($args),*),
            _ => Err(CryptoError::Unsupported),
        }
    };
}

/// Runs `$f::<Kem>($args)` with the `hpke` KEM type of `$kem`.
macro_rules! dispatch_kem {
    ($kem:expr, $f:ident($($args:expr),*)) => {
        match $kem {
            KemAlg::X25519 => $f::<DhX25519HkdfSha256>($($args),*),
            KemAlg::P256 => $f::<DhP256HkdfSha256>($($args),*),
            KemAlg::P384 => $f::<DhP384HkdfSha384>($($args),*),
            KemAlg::P521 => $f::<DhP521HkdfSha512>($($args),*),
            #[cfg(feature = "curve448")]
            KemAlg::X448 => $f::<DhX448HkdfSha512>($($args),*),
            #[cfg(feature = "pq")]
            KemAlg::MlKem768 => $f::<pq::MlKem768>($($args),*),
            #[cfg(feature = "pq")]
            KemAlg::MlKem1024 => $f::<pq::MlKem1024>($($args),*),
            #[cfg(feature = "pq")]
            KemAlg::MlKem768P256 => $f::<pq::MlKem768P256>($($args),*),
            #[cfg(feature = "pq")]
            KemAlg::MlKem1024P384 => $f::<pq::MlKem1024P384>($($args),*),
            #[cfg(feature = "pq")]
            KemAlg::XWing => $f::<pq::XWing>($($args),*),
        }
    };
}

/// Returns `private_key` left-padded with zeros to the KEM's `Nsk`, when
/// `kem` is a NIST-curve DHKEM and the key is shorter; `None` otherwise.
///
/// WORKAROUND: the MLS WG vectors carry NIST-curve private scalars
/// encoded without their leading zero bytes: many of the P-521 private
/// keys in `passive-client-welcome.json` are 65 bytes, not RFC 9180's
/// 66, as a P-521 scalar's first byte is zero about half the time. The
/// `hpke` crate takes exactly `Nsk` bytes. A short big-endian scalar has
/// one meaning, so we pad it, as `elliptic-curve`'s `SecretKey::from_slice`
/// does for the ECDSA keys.
fn padded_private_key(kem: KemAlg, private_key: &HpkePrivateKey) -> Option<HpkePrivateKey> {
    let bytes = private_key.as_bytes();
    let nsk = kem.secret_len();
    let big_endian_scalar = matches!(kem, KemAlg::P256 | KemAlg::P384 | KemAlg::P521);
    if !big_endian_scalar || bytes.is_empty() || bytes.len() >= nsk {
        return None;
    }
    let mut padded = alloc::vec![0u8; nsk];
    padded[nsk - bytes.len()..].copy_from_slice(bytes);
    Some(HpkePrivateKey::new(padded))
}

/// A PSK and its identifier, for HPKE PSK mode; `None` is base mode.
pub(crate) type Psk<'a> = Option<(&'a [u8], &'a [u8])>;

/// Returns the `hpke` PSK bundle for `psk`.
fn bundle<'a>(psk: (&'a [u8], &'a [u8])) -> Result<PskBundle<'a>, CryptoError> {
    PskBundle::new(psk.0, psk.1).map_err(|_| CryptoError::InvalidKey)
}

/// `SealBase`, or `SealPSK` with `psk`, for `suite`.
pub(crate) fn seal(
    suite: &Suite,
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    psk: Psk<'_>,
    rng: &mut dyn RandomSource,
) -> Result<HpkeCiphertext, CryptoError> {
    let mut rng = PreparedRng::draw(suite, rng)?;
    let result = dispatch!(
        suite,
        seal_g(public_key, info, aad, plaintext, psk, &mut rng)
    );
    rng.finish(result)
}

/// Checks that `public_key` can be sealed to, by sealing an empty
/// message to it with fixed randomness: the check fails exactly where a
/// real seal would, the small-order DH result of RFC 9180 §7.1.4
/// included.
// ponytail: a whole seal (one encapsulation) per key checked, where a
// per-KEM decode and small-order test would be cheaper; it doubles the
// cost of a received leaf at most, beside its signature check.
pub(crate) fn check_public_key(suite: &Suite, public_key: &[u8]) -> Result<(), CryptoError> {
    let mut rng = PreparedRng {
        bytes: Zeroizing::new(alloc::vec![0x5a; suite.kem.encap_randomness_len()]),
        exhausted: false,
    };
    let result = dispatch!(suite, seal_g(public_key, b"", b"", b"", None, &mut rng));
    rng.finish(result).map(|_| ())
}

/// `SealBase` or `SealPSK` for concrete `hpke` types.
fn seal_g<A: Aead, Kdf: KdfTrait, Kem: KemTrait>(
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    psk: Psk<'_>,
    rng: &mut PreparedRng,
) -> Result<HpkeCiphertext, CryptoError> {
    let pk = Kem::PublicKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidKey)?;
    let mode = match psk {
        None => OpModeS::Base,
        Some(p) => OpModeS::Psk(bundle(p)?),
    };
    let (enc, ciphertext) =
        hpke::single_shot_seal_with_rng::<A, Kdf, Kem>(&mode, &pk, info, plaintext, aad, rng)
            .map_err(|_| CryptoError::InvalidKey)?;
    Ok(HpkeCiphertext {
        kem_output: enc.to_bytes().to_vec(),
        ciphertext,
    })
}

/// `SetupBaseS` then `Export` for `suite`.
pub(crate) fn export_send(
    suite: &Suite,
    public_key: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    len: usize,
    rng: &mut dyn RandomSource,
) -> Result<(Vec<u8>, Secret), CryptoError> {
    let mut rng = PreparedRng::draw(suite, rng)?;
    let result = dispatch!(
        suite,
        export_send_g(public_key, info, exporter_context, len, &mut rng)
    );
    rng.finish(result)
}

/// `SetupBaseS` then `Export` for concrete `hpke` types.
fn export_send_g<A: Aead, Kdf: KdfTrait, Kem: KemTrait>(
    public_key: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    len: usize,
    rng: &mut PreparedRng,
) -> Result<(Vec<u8>, Secret), CryptoError> {
    let pk = Kem::PublicKey::from_bytes(public_key).map_err(|_| CryptoError::InvalidKey)?;
    let (enc, ctx) = hpke::setup_sender_with_rng::<A, Kdf, Kem>(&OpModeS::Base, &pk, info, rng)
        .map_err(|_| CryptoError::InvalidKey)?;
    let mut out = alloc::vec![0u8; len];
    ctx.export(exporter_context, &mut out)
        .map_err(|_| CryptoError::InvalidLength)?;
    Ok((enc.to_bytes().to_vec(), Secret::new(out)))
}

/// `SetupBaseR` then `Export` for `suite`.
pub(crate) fn export_receive(
    suite: &Suite,
    private_key: &HpkePrivateKey,
    kem_output: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    len: usize,
) -> Result<Secret, CryptoError> {
    let padded = padded_private_key(suite.kem, private_key);
    let private_key = padded.as_ref().unwrap_or(private_key);
    dispatch!(
        suite,
        export_receive_g(private_key, kem_output, info, exporter_context, len)
    )
}

/// `SetupBaseR` then `Export` for concrete `hpke` types.
fn export_receive_g<A: Aead, Kdf: KdfTrait, Kem: KemTrait>(
    private_key: &HpkePrivateKey,
    kem_output: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    len: usize,
) -> Result<Secret, CryptoError> {
    let sk =
        Kem::PrivateKey::from_bytes(private_key.as_bytes()).map_err(|_| CryptoError::InvalidKey)?;
    let enc = Kem::EncappedKey::from_bytes(kem_output).map_err(|_| CryptoError::InvalidKey)?;
    let ctx = hpke::setup_receiver::<A, Kdf, Kem>(&OpModeR::Base, &sk, &enc, info)
        .map_err(|_| CryptoError::InvalidKey)?;
    let mut out = alloc::vec![0u8; len];
    ctx.export(exporter_context, &mut out)
        .map_err(|_| CryptoError::InvalidLength)?;
    Ok(Secret::new(out))
}

/// `OpenBase`, or `OpenPSK` with `psk`, for `suite`.
pub(crate) fn open(
    suite: &Suite,
    private_key: &HpkePrivateKey,
    ciphertext: &HpkeCiphertext,
    info: &[u8],
    aad: &[u8],
    psk: Psk<'_>,
) -> Result<Vec<u8>, CryptoError> {
    let padded = padded_private_key(suite.kem, private_key);
    let private_key = padded.as_ref().unwrap_or(private_key).as_bytes();
    dispatch!(suite, open_g(private_key, ciphertext, info, aad, psk))
}

/// `OpenBase` for `suite` with `private_key`, whose serialized public key
/// is `public_key`. For DHKEM(X25519), `Decap` takes `public_key` for
/// the KEM context instead of computing it ([`DhX25519Receiver`]); other
/// KEMs open as [`open`] does.
pub(crate) fn open_with_public_key(
    suite: &Suite,
    private_key: &HpkePrivateKey,
    public_key: &[u8],
    ciphertext: &HpkeCiphertext,
    info: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    // `skR || pkR`, the serialization of a `DhX25519Receiver` private key;
    // a key of the wrong length fails to decode as one.
    let pair = || Zeroizing::new([private_key.as_bytes(), public_key].concat());
    match (suite.kem, suite.aead, suite.hash) {
        (KemAlg::X25519, AeadAlg::Aes128Gcm, HashAlg::Sha256) => {
            open_g::<AesGcm128, HkdfSha256, DhX25519Receiver>(&pair(), ciphertext, info, aad, None)
        }
        (KemAlg::X25519, AeadAlg::ChaCha20Poly1305, HashAlg::Sha256) => {
            open_g::<ChaCha20Poly1305, HkdfSha256, DhX25519Receiver>(
                &pair(),
                ciphertext,
                info,
                aad,
                None,
            )
        }
        _ => open(suite, private_key, ciphertext, info, aad, None),
    }
}

/// `OpenBase` or `OpenPSK` for concrete `hpke` types, with the private
/// key's serialization `private_key`.
fn open_g<A: Aead, Kdf: KdfTrait, Kem: KemTrait>(
    private_key: &[u8],
    ciphertext: &HpkeCiphertext,
    info: &[u8],
    aad: &[u8],
    psk: Psk<'_>,
) -> Result<Vec<u8>, CryptoError> {
    let sk = Kem::PrivateKey::from_bytes(private_key).map_err(|_| CryptoError::InvalidKey)?;
    let enc = Kem::EncappedKey::from_bytes(&ciphertext.kem_output)
        .map_err(|_| CryptoError::InvalidKey)?;
    let mode = match psk {
        None => OpModeR::Base,
        Some(p) => OpModeR::Psk(bundle(p)?),
    };
    hpke::single_shot_open::<A, Kdf, Kem>(&mode, &sk, &enc, info, &ciphertext.ciphertext, aad)
        .map_err(|_| CryptoError::HpkeOpen)
}

/// `DeriveKeyPair(ikm)` for `kem`.
pub(crate) fn derive_key_pair(
    kem: KemAlg,
    ikm: &[u8],
) -> Result<(HpkePrivateKey, Vec<u8>), CryptoError> {
    if ikm.len() < kem.min_ikm_len() {
        return Err(CryptoError::InvalidLength);
    }
    Ok(dispatch_kem!(kem, derive_g(ikm)))
}

/// `DeriveKeyPair(ikm)` for a concrete KEM.
fn derive_g<Kem: KemTrait>(ikm: &[u8]) -> (HpkePrivateKey, Vec<u8>) {
    let (sk, pk) = Kem::derive_keypair(ikm);
    (
        HpkePrivateKey::new(sk.to_bytes().to_vec()),
        pk.to_bytes().to_vec(),
    )
}

/// The public key of `private_key` for `kem`.
pub(crate) fn public_key(
    kem: KemAlg,
    private_key: &HpkePrivateKey,
) -> Result<Vec<u8>, CryptoError> {
    let padded = padded_private_key(kem, private_key);
    let private_key = padded.as_ref().unwrap_or(private_key);
    dispatch_kem!(kem, public_key_g(private_key))
}

/// The public key of `private_key` for a concrete KEM.
fn public_key_g<Kem: KemTrait>(private_key: &HpkePrivateKey) -> Result<Vec<u8>, CryptoError> {
    let sk =
        Kem::PrivateKey::from_bytes(private_key.as_bytes()).map_err(|_| CryptoError::InvalidKey)?;
    Ok(Kem::sk_to_pk(&sk).to_bytes().to_vec())
}
