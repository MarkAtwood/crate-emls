//! DHKEM(X25519, HKDF-SHA256), KEM 0x0020 of RFC 9180, as the `hpke`
//! crate's [`X25519HkdfSha256`] with an `Encap` that computes the
//! ephemeral public key once, and a `Decap` that takes the receiver's
//! public key instead of computing it.
//!
//! `hpke` 0.15's `Encap` derives the ephemeral key pair, drops its public
//! key and computes it again from the private key: two fixed-base scalar
//! multiplications where RFC 9180 §4.1 needs one. An UpdatePath seals a
//! path secret to every node of a copath resolution, so that second
//! multiplication was about a sixth of the cost of a large commit. Its
//! `Decap` computes `pkR` from `skR` for the KEM context, a fixed-base
//! multiplication on top of the Diffie-Hellman one, although MLS always
//! holds the public key of the private key it decrypts with (a tree node's
//! or a KeyPackage's): about a seventh of processing a small group's
//! commit.
//!
//! [`DhX25519HkdfSha256`] keeps `hpke`'s key derivation, `Decap` and key
//! types, with `Encap` as RFC 9180 §4.1 with `ExtractAndExpand` and the
//! labeled HKDF (§4) and the curve arithmetic `x25519-dalek`'s.
//! [`DhX25519Receiver`] is the same KEM for opening only: its private key
//! type carries the public key with it, and its `Decap` uses that key
//! for the KEM context.
//!
//! The authenticated modes (`AuthEncap`, `AuthDecap`) are not provided:
//! MLS uses HPKE in base and PSK modes only.
//!
//! WORKAROUND: the `Kem` trait's `decap`, `encap_with_rng` and `NSecret`
//! are `#[doc(hidden)]` in `hpke`, so a minor release could change them
//! without a semver bump; this module would then fail to compile, not
//! misbehave. RFC 9180's vectors for KEM 0x0020 check the composition
//! (`tests::rfc9180_base_vector`). Remove this module when `hpke`
//! computes the ephemeral public key once and lets a receiver supply its
//! public key.

use crate::primitives::HashAlg;
use hpke::{
    Deserializable, HpkeError, Serializable,
    hybrid_array::typenum::{U32, U64},
    kem::{Kem, SharedSecret, X25519HkdfSha256},
    rand_core::CryptoRng,
};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

/// `suite_id` for the KEM's labeled HKDF: `"KEM" || I2OSP(0x0020, 2)`.
const SUITE_ID: [u8; 5] = [b'K', b'E', b'M', 0x00, 0x20];

/// `Nsk`, `Npk`, `Nenc` and `Ndh`: X25519 keys and outputs are 32 bytes.
const NSK: usize = 32;

/// `Nsecret`: HKDF-SHA256's 32-byte output.
const NSECRET: usize = 32;

/// The KDF of this DHKEM.
const KDF: HashAlg = HashAlg::Sha256;

/// The public key type, `hpke`'s.
type PublicKey = <X25519HkdfSha256 as Kem>::PublicKey;

/// The private key type, `hpke`'s.
type PrivateKey = <X25519HkdfSha256 as Kem>::PrivateKey;

/// DHKEM(X25519, HKDF-SHA256).
pub(crate) struct DhX25519HkdfSha256;

/// `ExtractAndExpand(dh, kem_context)` of RFC 9180 §4.1, where
/// `kem_context` is `enc || pkRm`, as the shared secret of `K`, one of
/// this module's KEMs.
fn extract_and_expand<K: Kem<NSecret = U32>>(
    dh: &[u8],
    enc: &[u8],
    pk_r: &[u8],
) -> SharedSecret<K> {
    let labeled_ikm = Zeroizing::new([b"HPKE-v1", &SUITE_ID[..], b"eae_prk", dh].concat());
    let eae_prk = Zeroizing::new(KDF.hkdf_extract(&[], &labeled_ikm));
    let len = u16::try_from(NSECRET).expect("Nsecret fits in two bytes");
    let labeled_info = [
        &len.to_be_bytes()[..],
        b"HPKE-v1",
        &SUITE_ID,
        b"shared_secret",
        enc,
        pk_r,
    ]
    .concat();
    let okm = Zeroizing::new(
        KDF.hkdf_expand(&eae_prk, &labeled_info, NSECRET)
            .expect("HKDF-SHA256 expands to 32 bytes"),
    );
    let mut shared = SharedSecret::<K>::default();
    shared.0.copy_from_slice(&okm);
    shared
}

/// X25519's `DH(sk, pk)`, of a serialized private and public key: `skE`
/// and `pkR` to encapsulate, `skR` and `pkE` to decapsulate.
///
/// # Errors
///
/// Returns `err` if the result is all zeros: RFC 9180 §7.1.4 has both
/// parties refuse a public key of small order.
fn dh(sk: &[u8; NSK], pk: &[u8; NSK], err: HpkeError) -> Result<Zeroizing<[u8; NSK]>, HpkeError> {
    let dh = Zeroizing::new(
        x25519_dalek::StaticSecret::from(*sk)
            .diffie_hellman(&x25519_dalek::PublicKey::from(*pk))
            .to_bytes(),
    );
    if bool::from(dh.ct_eq(&[0u8; NSK])) {
        return Err(err);
    }
    Ok(dh)
}

impl Kem for DhX25519HkdfSha256 {
    type PublicKey = PublicKey;
    type PrivateKey = PrivateKey;
    type EncappedKey = <X25519HkdfSha256 as Kem>::EncappedKey;
    type NSecret = U32;
    const KEM_ID: u16 = X25519HkdfSha256::KEM_ID;

    fn sk_to_pk(sk: &PrivateKey) -> PublicKey {
        X25519HkdfSha256::sk_to_pk(sk)
    }

    fn derive_keypair(ikm: &[u8]) -> (PrivateKey, PublicKey) {
        X25519HkdfSha256::derive_keypair(ikm)
    }

    /// `Decap(enc, skR)`, `hpke`'s, whose shared secret is this KEM's.
    fn decap(
        sk_recip: &PrivateKey,
        pk_sender_id: Option<&PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        let shared = X25519HkdfSha256::decap(sk_recip, pk_sender_id, encapped_key)?;
        let mut out = SharedSecret::<Self>::default();
        out.0.copy_from_slice(&shared.0);
        Ok(out)
    }

    /// `Encap(pkR)` of RFC 9180 §4.1, with the ephemeral key pair
    /// `DeriveKeyPair` makes from `Nsk` bytes of `csprng`, as `hpke`'s
    /// own `Encap` does; `AuthEncap` is refused.
    fn encap_with_rng(
        pk_recip: &PublicKey,
        sender_id_keypair: Option<(&PrivateKey, &PublicKey)>,
        csprng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }
        let mut ikm = Zeroizing::new([0u8; NSK]);
        csprng.fill_bytes(&mut *ikm);
        let (sk_e, pk_e) = X25519HkdfSha256::derive_keypair(&*ikm);
        let sk_bytes = Zeroizing::new(<[u8; NSK]>::from(sk_e.to_bytes()));
        let pk_r: [u8; NSK] = pk_recip.to_bytes().into();
        let enc: [u8; NSK] = pk_e.to_bytes().into();
        let dh = dh(&sk_bytes, &pk_r, HpkeError::EncapError)?;
        let shared = extract_and_expand(&*dh, &enc, &pk_r);
        let encapped = <Self::EncappedKey as hpke::Deserializable>::from_bytes(&enc)
            .map_err(|_| HpkeError::EncapError)?;
        Ok((shared, encapped))
    }
}

/// A private key of [`DhX25519Receiver`]: an X25519 private key and its
/// public key, serialized as the two concatenated (`skR || pkR`, 64
/// bytes). The pair is the caller's claim; a public key that is not the
/// private key's makes `Decap` compute another shared secret, so the open
/// fails.
#[derive(Clone)]
pub(crate) struct ReceiverKey {
    /// The private key, `hpke`'s.
    sk: PrivateKey,
    /// Its public key.
    pk: PublicKey,
}

impl ConstantTimeEq for ReceiverKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.sk.ct_eq(&other.sk) & self.pk.to_bytes().ct_eq(&other.pk.to_bytes())
    }
}

impl Serializable for ReceiverKey {
    type OutputSize = U64;

    fn write_exact(&self, buf: &mut [u8]) {
        let (sk, pk) = buf.split_at_mut(NSK);
        self.sk.write_exact(sk);
        self.pk.write_exact(pk);
    }
}

impl Deserializable for ReceiverKey {
    fn from_bytes(encoded: &[u8]) -> Result<Self, HpkeError> {
        if encoded.len() != 2 * NSK {
            return Err(HpkeError::IncorrectInputLength(2 * NSK, encoded.len()));
        }
        let (sk, pk) = encoded.split_at(NSK);
        Ok(Self {
            sk: PrivateKey::from_bytes(sk)?,
            pk: PublicKey::from_bytes(pk)?,
        })
    }
}

/// DHKEM(X25519, HKDF-SHA256) for a receiver that holds its public key:
/// [`DhX25519HkdfSha256`] with a [`ReceiverKey`] as private key, so that
/// `Decap` reads `pkR` rather than computing it. Use it to open only;
/// `Encap` is [`DhX25519HkdfSha256`]'s.
pub(crate) struct DhX25519Receiver;

impl Kem for DhX25519Receiver {
    type PublicKey = PublicKey;
    type PrivateKey = ReceiverKey;
    type EncappedKey = <X25519HkdfSha256 as Kem>::EncappedKey;
    type NSecret = U32;
    const KEM_ID: u16 = X25519HkdfSha256::KEM_ID;

    fn sk_to_pk(sk: &ReceiverKey) -> PublicKey {
        sk.pk.clone()
    }

    fn derive_keypair(ikm: &[u8]) -> (ReceiverKey, PublicKey) {
        let (sk, pk) = X25519HkdfSha256::derive_keypair(ikm);
        (ReceiverKey { sk, pk: pk.clone() }, pk)
    }

    /// `Decap(enc, skR)` of RFC 9180 §4.1, with `pkR` from the key pair;
    /// `AuthDecap` is refused.
    fn decap(
        sk_recip: &ReceiverKey,
        pk_sender_id: Option<&PublicKey>,
        encapped_key: &Self::EncappedKey,
    ) -> Result<SharedSecret<Self>, HpkeError> {
        if pk_sender_id.is_some() {
            return Err(HpkeError::DecapError);
        }
        let sk = Zeroizing::new(<[u8; NSK]>::from(sk_recip.sk.to_bytes()));
        let pk_r: [u8; NSK] = sk_recip.pk.to_bytes().into();
        let enc: [u8; NSK] = encapped_key.to_bytes().into();
        let dh = dh(&sk, &enc, HpkeError::DecapError)?;
        Ok(extract_and_expand(&*dh, &enc, &pk_r))
    }

    /// [`DhX25519HkdfSha256`]'s `Encap`.
    fn encap_with_rng(
        pk_recip: &PublicKey,
        sender_id_keypair: Option<(&ReceiverKey, &PublicKey)>,
        csprng: &mut impl CryptoRng,
    ) -> Result<(SharedSecret<Self>, Self::EncappedKey), HpkeError> {
        if sender_id_keypair.is_some() {
            return Err(HpkeError::EncapError);
        }
        let (shared, encapped) = DhX25519HkdfSha256::encap_with_rng(pk_recip, None, csprng)?;
        let mut out = SharedSecret::<Self>::default();
        out.0.copy_from_slice(&shared.0);
        Ok((out, encapped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec::Vec;
    use core::convert::Infallible;
    use hpke::{
        Deserializable, OpModeR, OpModeS,
        aead::AesGcm128,
        kdf::HkdfSha256,
        rand_core::{TryCryptoRng, TryRng},
    };

    /// Serves fixed bytes, then zeros.
    struct FixedRng(Vec<u8>);

    impl TryRng for FixedRng {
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
            let n = dst.len().min(self.0.len());
            dst[..n].copy_from_slice(&self.0[..n]);
            dst[n..].fill(0);
            self.0.drain(..n);
            Ok(())
        }
    }

    impl TryCryptoRng for FixedRng {}

    /// Decodes a hex string.
    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// A base-mode vector of DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
    /// AES-128-GCM from the CFRG's HPKE test vectors (`test-vectors.json`
    /// of draft-irtf-cfrg-hpke, as mlspp vendors it): `Encap` with the
    /// vector's `ikmE` gives its `enc` and first ciphertext, which `Decap`
    /// opens, both `hpke`'s and [`DhX25519Receiver`]'s given `pkR`. With
    /// another `pkR`, the receiver's `Decap` gives another shared secret
    /// and the open fails.
    #[test]
    fn rfc9180_base_vector() {
        let ikm_e = hex("1dacee520c81ade608f4fa3e5ccae0ecedcc7880e3fc6f3e5afd2e4af8396571");
        let pk_rm = hex("8bd766c487fa9266ce3ac898827439aea2fa9c0099ab62da954b06f979f2141b");
        let sk_rm = hex("c867f27c253f720c7074f9b4a495f2c690060629e249f86991bb55edf804f7bd");
        let enc = hex("890e346283bf75af9d786a526c4a191b84d0110c794b6aa7e9a0b6205fe2c10c");
        let info = hex("4f6465206f6e2061204772656369616e2055726e");
        let aad = hex("436f756e742d30");
        let pt = hex("4265617574792069732074727574682c20747275746820626561757479");
        let ct = hex(
            "1d2ae93bff2fc322a909669c94372cdd2ac0da261face2a706e417a952272f6e\
             5eaa20d0cd15fc28ee52026c4d",
        );
        let pk = PublicKey::from_bytes(&pk_rm).expect("a 32-byte key");
        let (sent_enc, sent_ct) = hpke::single_shot_seal_with_rng::<
            AesGcm128,
            HkdfSha256,
            DhX25519HkdfSha256,
        >(
            &OpModeS::Base, &pk, &info, &pt, &aad, &mut FixedRng(ikm_e)
        )
        .expect("seals");
        assert_eq!(sent_enc.to_bytes().as_slice(), &enc[..]);
        assert_eq!(sent_ct, ct);
        let sk = PrivateKey::from_bytes(&sk_rm).expect("a 32-byte key");
        let opened = hpke::single_shot_open::<AesGcm128, HkdfSha256, DhX25519HkdfSha256>(
            &OpModeR::Base,
            &sk,
            &sent_enc,
            &info,
            &ct,
            &aad,
        )
        .expect("opens");
        assert_eq!(opened, pt);

        let open_with = |pk: &[u8]| {
            let pair = ReceiverKey::from_bytes(&[&sk_rm[..], pk].concat()).expect("64 bytes");
            hpke::single_shot_open::<AesGcm128, HkdfSha256, DhX25519Receiver>(
                &OpModeR::Base,
                &pair,
                &sent_enc,
                &info,
                &ct,
                &aad,
            )
        };
        assert_eq!(open_with(&pk_rm).expect("opens"), pt);
        let (_, other) = DhX25519HkdfSha256::derive_keypair(&[3u8; NSK]);
        assert!(open_with(&other.to_bytes()).is_err());
    }

    /// A receiver key pair serializes as `skR || pkR`, refuses another
    /// length, and its `Decap` refuses an all-zero Diffie-Hellman result
    /// and the authenticated mode.
    #[test]
    fn receiver_key_pairs_and_refusals() {
        let (pair, pk) = DhX25519Receiver::derive_keypair(&[1u8; NSK]);
        let (sk, same_pk) = X25519HkdfSha256::derive_keypair(&[1u8; NSK]);
        assert_eq!(pk, same_pk);
        assert_eq!(DhX25519Receiver::sk_to_pk(&pair), pk);
        let bytes = pair.to_bytes();
        assert_eq!(&bytes[..NSK], sk.to_bytes().as_slice());
        assert_eq!(&bytes[NSK..], pk.to_bytes().as_slice());
        let back = ReceiverKey::from_bytes(&bytes).expect("64 bytes");
        assert!(bool::from(back.ct_eq(&pair)));
        assert!(matches!(
            ReceiverKey::from_bytes(&bytes[..NSK]),
            Err(HpkeError::IncorrectInputLength(64, 32))
        ));

        let zero = <DhX25519Receiver as Kem>::EncappedKey::from_bytes(&[0u8; NSK])
            .expect("any 32 bytes decode");
        assert!(matches!(
            DhX25519Receiver::decap(&pair, None, &zero),
            Err(HpkeError::DecapError)
        ));
        let (_, enc) =
            DhX25519Receiver::encap_with_rng(&pk, None, &mut FixedRng(alloc::vec![2; NSK]))
                .expect("encapsulates");
        assert!(DhX25519Receiver::decap(&pair, None, &enc).is_ok());
        assert!(matches!(
            DhX25519Receiver::decap(&pair, Some(&pk), &enc),
            Err(HpkeError::DecapError)
        ));
    }

    /// `Encap` refuses a recipient key whose Diffie-Hellman output is all
    /// zeros, and the authenticated mode.
    #[test]
    fn refuses_small_order_key_and_auth_mode() {
        let zero = PublicKey::from_bytes(&[0u8; NSK]).expect("any 32 bytes decode");
        assert!(matches!(
            DhX25519HkdfSha256::encap_with_rng(&zero, None, &mut FixedRng(alloc::vec![2; NSK])),
            Err(HpkeError::EncapError)
        ));
        let (sk, pk) = DhX25519HkdfSha256::derive_keypair(&[1u8; NSK]);
        assert!(matches!(
            DhX25519HkdfSha256::encap_with_rng(
                &pk,
                Some((&sk, &pk)),
                &mut FixedRng(alloc::vec![2; NSK])
            ),
            Err(HpkeError::EncapError)
        ));
    }
}
