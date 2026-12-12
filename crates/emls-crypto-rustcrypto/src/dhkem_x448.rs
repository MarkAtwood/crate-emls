//! DHKEM(X448, HKDF-SHA512), KEM 0x0021 of RFC 9180, composed from the
//! `x448` crate's Diffie-Hellman function and HKDF-SHA512, and plugged
//! into the `hpke` crate's key schedule and AEADs as a [`hpke::Kem`].
//!
//! `hpke` 0.15 implements DHKEM over X25519 and the NIST curves but not
//! X448. Everything here is RFC 9180 protocol: `DeriveKeyPair` (§7.1.3),
//! `Encap`/`Decap` (§4.1) with `ExtractAndExpand` and the labeled HKDF
//! (§4), and the private key clamping of §7.1.2. The curve arithmetic,
//! clamping included, is the `x448` crate's.
//!
//! The authenticated modes (`AuthEncap`/`AuthDecap`) are not provided:
//! MLS uses HPKE in base and PSK modes only.
//!
//! WORKAROUND: the `Kem` trait's `decap`, `encap_with_rng` and `NSecret`
//! are `#[doc(hidden)]` in `hpke`, so a minor release could change them
//! without a semver bump; this module would then fail to compile, not
//! misbehave. RFC 9180's vectors for KEM 0x0021 check the composition
//! (`x448_vectors`). Remove this module when `hpke` ships DHKEM(X448).

use crate::primitives::HashAlg;
use alloc::vec::Vec;
use hpke::{
    Deserializable, HpkeError, Serializable,
    hybrid_array::typenum::{U56, U64},
    kem::{Kem, SharedSecret},
    rand_core::CryptoRng,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

/// The KEM identifier, RFC 9180 §7.1.
const KEM_ID: u16 = 0x0021;

/// `suite_id` for the KEM's labeled HKDF: `"KEM" || I2OSP(kem_id, 2)`.
const SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x21];

/// `Nsk`, `Npk`, `Nenc` and `Ndh`: X448 keys and outputs are 56 bytes.
pub(crate) const NSK: usize = 56;

/// `Nsecret`: HKDF-SHA512's 64-byte output.
const NSECRET: usize = 64;

/// The KDF of this DHKEM, independent of the HPKE suite's KDF.
const KDF: HashAlg = HashAlg::Sha512;

/// `LabeledExtract("", label, ikm)` of RFC 9180 §4 with this KEM's
/// `suite_id`; every extraction the DHKEM makes has an empty salt.
fn labeled_extract(label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
    let labeled_ikm = Zeroizing::new([b"HPKE-v1", &SUITE_ID[..], label, ikm].concat());
    Zeroizing::new(KDF.hkdf_extract(&[], &labeled_ikm))
}

/// `LabeledExpand(prk, label, info, L)` of RFC 9180 §4 with this KEM's
/// `suite_id`.
///
/// # Panics
///
/// If `len` exceeds HKDF-SHA512's limit of 255 · 64 bytes; this module
/// asks for at most 64.
fn labeled_expand(prk: &[u8], label: &[u8], info: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
    let len16 = u16::try_from(len).expect("the DHKEM expands at most Nsecret bytes");
    let labeled_info = [&len16.to_be_bytes()[..], b"HPKE-v1", &SUITE_ID, label, info].concat();
    Zeroizing::new(
        KDF.hkdf_expand(prk, &labeled_info, len)
            .expect("the DHKEM expands at most Nsecret bytes"),
    )
}

/// The array an `Nsk`-byte slice holds, if it is that long.
fn array(bytes: &[u8]) -> Result<[u8; NSK], HpkeError> {
    bytes
        .try_into()
        .map_err(|_| HpkeError::IncorrectInputLength(NSK, bytes.len()))
}

/// An X448 public key: any 56-byte string, as RFC 7748 accepts. A key
/// that gives an all-zero shared secret is refused when it is used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublicKey(x448::PublicKey);

impl Serializable for PublicKey {
    type OutputSize = U56;

    fn write_exact(&self, buf: &mut [u8]) {
        buf.copy_from_slice(self.0.as_bytes());
    }
}

impl Deserializable for PublicKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        let pk = x448::PublicKey::from_bytes_unchecked(&array(encoded)?)
            .expect("x448 takes any 56 bytes unchecked");
        Ok(Self(pk))
    }
}

/// An X448 private key. `x448`'s `StaticSecret` clamps the scalar when
/// it is made and serializes the clamped form, as RFC 9180 §7.1.2
/// requires of `SerializePrivateKey` and `DeserializePrivateKey`.
#[derive(Clone)]
pub(crate) struct PrivateKey(x448::StaticSecret);

impl PrivateKey {
    /// The private key `bytes`, clamped.
    fn new(bytes: [u8; NSK]) -> Self {
        let bytes = Zeroizing::new(bytes);
        Self(x448::StaticSecret::from(*bytes))
    }

    /// The matching public key, `pk(sk)`.
    fn public_key(&self) -> PublicKey {
        PublicKey(x448::PublicKey::from(&self.0))
    }

    /// `DH(sk, pk)`, or `None` if the result is all zeros, which RFC
    /// 9180 §7.1.4 requires both parties to refuse: `pk` then has small
    /// order.
    fn dh(&self, pk: &PublicKey) -> Option<Zeroizing<[u8; NSK]>> {
        let shared = Zeroizing::new(*self.0.diffie_hellman(&pk.0).as_bytes());
        if bool::from(shared.ct_eq(&[0u8; NSK])) {
            return None;
        }
        Some(shared)
    }
}

impl ConstantTimeEq for PrivateKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.0.as_bytes().ct_eq(other.0.as_bytes())
    }
}

impl Serializable for PrivateKey {
    type OutputSize = U56;

    fn write_exact(&self, buf: &mut [u8]) {
        buf.copy_from_slice(self.0.as_bytes());
    }
}

impl Deserializable for PrivateKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        Ok(Self::new(array(encoded)?))
    }
}

/// DHKEM(X448, HKDF-SHA512).
pub(crate) struct DhX448HkdfSha512;

impl DhX448HkdfSha512 {
    /// `ExtractAndExpand(dh, kem_context)` of RFC 9180 §4.1, where
    /// `kem_context` is `enc || pkRm`.
    fn extract_and_expand(dh: &[u8], enc: &PublicKey, pk_r: &PublicKey) -> SharedSecret<Self> {
        let kem_context = [&enc.0.as_bytes()[..], &pk_r.0.as_bytes()[..]].concat();
        let eae_prk = labeled_extract(b"eae_prk", dh);
        let okm = labeled_expand(&eae_prk, b"shared_secret", &kem_context, NSECRET);
        let mut shared = SharedSecret::<Self>::default();
        shared.0.copy_from_slice(&okm);
        shared
    }
}

impl Kem for DhX448HkdfSha512 {
    type PublicKey = PublicKey;
    type PrivateKey = PrivateKey;
    type EncappedKey = PublicKey;
    type NSecret = U64;
    const KEM_ID: u16 = KEM_ID;

    fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
        sk.public_key()
    }

    /// `DeriveKeyPair(ikm)` of RFC 9180 §7.1.3 for X448: the private key
    /// is `LabeledExpand(dkp_prk, "sk", "", Nsk)`, clamped.
    fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
        let dkp_prk = labeled_extract(b"dkp_prk", ikm);
        let sk = labeled_expand(&dkp_prk, b"sk", b"", NSK);
        let sk = PrivateKey::new(array(&sk).expect("LabeledExpand gives Nsk bytes"));
        let pk = sk.public_key();
        (sk, pk)
    }

    /// `Decap(enc, skR)` of RFC 9180 §4.1; `AuthDecap` is refused.
    fn decap(
        sk_recip: &PrivateKey,
        pk_sender_id: Option<&PublicKey>,
        encapped_key: &PublicKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if pk_sender_id.is_some() {
            return Err(HpkeError::DecapError);
        }
        let dh = sk_recip.dh(encapped_key).ok_or(HpkeError::DecapError)?;
        Ok(Self::extract_and_expand(
            &*dh,
            encapped_key,
            &sk_recip.public_key(),
        ))
    }

    /// `Encap(pkR)` of RFC 9180 §4.1, with the ephemeral key pair
    /// `DeriveKeyPair` makes from `Nsk` bytes of `csprng`, as the `hpke`
    /// crate's own `GenerateKeyPair` and RFC 9180's test vectors do;
    /// `AuthEncap` is refused.
    fn encap_with_rng(
        pk_recip: &PublicKey,
        sender_id_keypair: Option<(&PrivateKey, &PublicKey)>,
        csprng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, PublicKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }
        let mut ikm = Zeroizing::new([0u8; NSK]);
        csprng.fill_bytes(&mut *ikm);
        let (sk_e, pk_e) = Self::derive_keypair(&*ikm);
        let dh = sk_e.dh(pk_recip).ok_or(HpkeError::EncapError)?;
        let shared = Self::extract_and_expand(&*dh, &pk_e, pk_recip);
        Ok((shared, pk_e))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::convert::Infallible;
    use hpke::rand_core::{TryCryptoRng, TryRng};

    /// Serves a constant byte.
    struct ConstRng(u8);

    impl TryRng for ConstRng {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(u32::from_ne_bytes([self.0; 4]))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(u64::from_ne_bytes([self.0; 8]))
        }

        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            dst.fill(self.0);
            Ok(())
        }
    }

    impl TryCryptoRng for ConstRng {}

    /// The encoding of u = 0, a point of small order: X448 with it gives
    /// all zeros for every scalar.
    fn zero_key() -> PublicKey {
        PublicKey::from_bytes(&[0u8; NSK]).expect("any 56 bytes decode")
    }

    /// Both `Encap` and `Decap` refuse a key whose Diffie-Hellman output
    /// is all zeros; an honest pair agrees.
    #[test]
    fn all_zero_shared_secret_is_refused() {
        let (sk, pk) = DhX448HkdfSha512::derive_keypair(&[1u8; NSK]);
        assert!(matches!(
            DhX448HkdfSha512::encap_with_rng(&zero_key(), None, &mut ConstRng(2)),
            Err(HpkeError::EncapError)
        ));
        assert!(matches!(
            DhX448HkdfSha512::decap(&sk, None, &zero_key()),
            Err(HpkeError::DecapError)
        ));
        let (sent, enc) =
            DhX448HkdfSha512::encap_with_rng(&pk, None, &mut ConstRng(2)).expect("encaps");
        let received = DhX448HkdfSha512::decap(&sk, None, &enc).expect("decaps");
        assert_eq!(sent.0, received.0);
    }

    /// The authenticated modes, which MLS does not use, are refused
    /// rather than run as base mode.
    #[test]
    fn auth_mode_is_refused() {
        let (sk, pk) = DhX448HkdfSha512::derive_keypair(&[1u8; NSK]);
        assert!(matches!(
            DhX448HkdfSha512::encap_with_rng(&pk, Some((&sk, &pk)), &mut ConstRng(2)),
            Err(HpkeError::EncapError)
        ));
        let (_, enc) =
            DhX448HkdfSha512::encap_with_rng(&pk, None, &mut ConstRng(2)).expect("encaps");
        assert!(matches!(
            DhX448HkdfSha512::decap(&sk, Some(&pk), &enc),
            Err(HpkeError::DecapError)
        ));
    }

    /// Keys of any length but 56 bytes are refused.
    #[test]
    fn wrong_length_keys_are_refused() {
        for len in [55, 57] {
            assert!(PublicKey::from_bytes(&alloc::vec![1u8; len]).is_err());
            assert!(PrivateKey::from_bytes(&alloc::vec![1u8; len]).is_err());
        }
    }
}
