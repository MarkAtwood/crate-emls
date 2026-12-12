//! The RFC 9180 test vectors for DHKEM(X448, HKDF-SHA512), KEM 0x0021,
//! from `test-vectors.json` in the cfrg/draft-irtf-cfrg-hpke repository
//! at commit b1f7cb0cdeab: those with HKDF-SHA512 and AES-256-GCM or
//! ChaCha20-Poly1305, the pairings of MLS suites 0x0004 and 0x0006, in
//! modes base and PSK, cut to the first encryption of each.

extern crate std;

use crate::{Suite, hpke_ops, primitives::*};
use alloc::{string::String, vec::Vec};
use emls_crypto::{CipherSuite, HpkeCiphertext, RandomSource};
use emls_test_vectors::Hex;
use serde::Deserialize;

/// One HPKE test vector.
#[derive(Deserialize)]
struct Vector {
    /// The mode: 0 is base, 1 PSK.
    mode: u8,
    /// The HPKE KEM identifier.
    kem_id: u16,
    /// The HPKE KDF identifier.
    kdf_id: u16,
    /// The HPKE AEAD identifier.
    aead_id: u16,
    /// The HPKE info.
    info: Hex,
    /// The encapsulation randomness: the ephemeral key's `DeriveKeyPair`
    /// input.
    #[serde(rename = "ikmE")]
    ikm_e: Hex,
    /// The ephemeral private key.
    #[serde(rename = "skEm")]
    sk_e: Hex,
    /// The ephemeral public key.
    #[serde(rename = "pkEm")]
    pk_e: Hex,
    /// The recipient's key derivation input.
    #[serde(rename = "ikmR")]
    ikm_r: Hex,
    /// The recipient's private key.
    #[serde(rename = "skRm")]
    sk_r: Hex,
    /// The recipient's public key.
    #[serde(rename = "pkRm")]
    pk_r: Hex,
    /// The PSK, in PSK mode.
    #[serde(default)]
    psk: Option<Hex>,
    /// The PSK's identifier, in PSK mode.
    #[serde(default)]
    psk_id: Option<Hex>,
    /// The encapsulation.
    enc: Hex,
    /// Encryptions at sequence numbers from 0; the first is kept.
    encryptions: Vec<Encryption>,
    /// Exported values.
    exports: Vec<Export>,
}

impl Vector {
    /// The vector's PSK and identifier, `None` in base mode.
    fn psk(&self) -> hpke_ops::Psk<'_> {
        match (self.mode, &self.psk, &self.psk_id) {
            (0, None, None) => None,
            (1, Some(psk), Some(id)) => Some((&psk.0, &id.0)),
            _ => panic!("mode {} with an unexpected PSK", self.mode),
        }
    }
}

/// One encryption.
#[derive(Deserialize)]
struct Encryption {
    /// The associated data.
    aad: Hex,
    /// The ciphertext.
    ct: Hex,
    /// The plaintext.
    pt: Hex,
    /// The nonce, unused here.
    #[serde(rename = "nonce")]
    _nonce: String,
}

/// One export.
#[derive(Deserialize)]
struct Export {
    /// The exporter context.
    exporter_context: Hex,
    /// The length exported.
    #[serde(rename = "L")]
    len: usize,
    /// The exported value.
    exported_value: Hex,
}

/// Serves fixed bytes, then fails.
struct FixedRng(Vec<u8>);

impl RandomSource for FixedRng {
    fn fill(&mut self, dest: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        if dest.len() > self.0.len() {
            return Err(emls_crypto::RandomError);
        }
        let rest = self.0.split_off(dest.len());
        dest.copy_from_slice(&self.0);
        self.0 = rest;
        Ok(())
    }
}

/// The parsed vectors: each of the two AEADs in each of the two modes.
fn vectors() -> Vec<Vector> {
    let v: Vec<Vector> = serde_json::from_str(include_str!("../testdata/hpke-x448.json"))
        .expect("the vectors parse");
    let mut kinds: Vec<(u8, u16)> = v.iter().map(|v| (v.mode, v.aead_id)).collect();
    kinds.sort_unstable();
    assert_eq!(kinds, [(0, 2), (0, 3), (1, 2), (1, 3)]);
    v
}

/// The suite with the vector's KEM, KDF and AEAD.
fn suite(v: &Vector) -> Suite {
    assert_eq!(
        (v.kem_id, v.kdf_id),
        (0x0021, 3),
        "DHKEM(X448), HKDF-SHA512"
    );
    let aead = match v.aead_id {
        2 => AeadAlg::Aes256Gcm,
        3 => AeadAlg::ChaCha20Poly1305,
        other => panic!("the vector file holds no AEAD {other}"),
    };
    Suite {
        id: CipherSuite(0),
        hash: HashAlg::Sha512,
        aead,
        kem: KemAlg::X448,
        sig: SigAlg::Ed448,
    }
}

/// RFC 7748's clamping of an X448 scalar: clear the two low bits, set
/// the high one.
fn clamped(sk: &[u8]) -> Vec<u8> {
    let mut sk = sk.to_vec();
    sk[0] &= 0xfc;
    sk[55] |= 0x80;
    sk
}

/// `DeriveKeyPair` gives the vector's recipient and ephemeral key pairs,
/// and each public key follows from its private key. The vectors list
/// the private keys unclamped; RFC 9180 §7.1.2 has `SerializePrivateKey`
/// clamp its output, as `hpke` does for X25519, and the clamped and
/// unclamped strings are the same key, since `DeserializePrivateKey`
/// clamps its input.
#[test]
fn derive_key_pair() {
    for v in vectors() {
        for (ikm, sk_want, pk_want) in [(&v.ikm_r, &v.sk_r, &v.pk_r), (&v.ikm_e, &v.sk_e, &v.pk_e)]
        {
            let (sk, pk) = hpke_ops::derive_key_pair(KemAlg::X448, &ikm.0).expect("derives");
            assert_eq!(
                (sk.as_bytes(), pk.as_slice()),
                (clamped(&sk_want.0).as_slice(), pk_want.0.as_slice())
            );
            let unclamped = emls_crypto::HpkePrivateKey::new(sk_want.0.clone());
            assert_eq!(
                hpke_ops::public_key(KemAlg::X448, &unclamped).expect("a valid key"),
                pk_want.0
            );
        }
    }
}

/// The recipient opens the first encryption and exports the vector's
/// values. Exports are base mode only in this backend, so they are
/// checked for the base-mode vectors.
#[test]
fn open_and_export() {
    for v in vectors() {
        let s = suite(&v);
        let e = &v.encryptions[0];
        let ct = HpkeCiphertext {
            kem_output: v.enc.0.clone(),
            ciphertext: e.ct.0.clone(),
        };
        let pt = hpke_ops::open(
            &s,
            &emls_crypto::HpkePrivateKey::new(v.sk_r.0.clone()),
            &ct,
            &v.info.0,
            &e.aad.0,
            v.psk(),
        )
        .expect("opens");
        assert_eq!(pt, e.pt.0, "mode {} AEAD {}", v.mode, v.aead_id);
        if v.mode != 0 {
            continue;
        }
        for x in &v.exports {
            let out = hpke_ops::export_receive(
                &s,
                &emls_crypto::HpkePrivateKey::new(v.sk_r.0.clone()),
                &v.enc.0,
                &v.info.0,
                &x.exporter_context.0,
                x.len,
            )
            .expect("exports");
            assert_eq!(out.as_bytes(), x.exported_value.0.as_slice());
        }
    }
}

/// Encapsulating with the vector's `ikmE` as randomness reproduces its
/// encapsulation, ciphertext and exports: an encapsulation draws exactly
/// `Nsk` bytes and derives the ephemeral key from them.
#[test]
fn deterministic_encapsulation() {
    for v in vectors() {
        let s = suite(&v);
        assert_eq!(s.kem.encap_randomness_len(), v.ikm_e.0.len());
        let e = &v.encryptions[0];
        let ct = hpke_ops::seal(
            &s,
            &v.pk_r.0,
            &v.info.0,
            &e.aad.0,
            &e.pt.0,
            v.psk(),
            &mut FixedRng(v.ikm_e.0.clone()),
        )
        .expect("seals");
        assert_eq!(
            (ct.kem_output, ct.ciphertext),
            (v.enc.0.clone(), e.ct.0.clone()),
            "mode {} AEAD {}",
            v.mode,
            v.aead_id
        );
        if v.mode != 0 {
            continue;
        }
        let x = &v.exports[0];
        let (enc, out) = hpke_ops::export_send(
            &s,
            &v.pk_r.0,
            &v.info.0,
            &x.exporter_context.0,
            x.len,
            &mut FixedRng(v.ikm_e.0.clone()),
        )
        .expect("exports");
        assert_eq!(
            (enc, out.as_bytes()),
            (v.enc.0.clone(), x.exported_value.0.as_slice())
        );
    }
}

/// A recipient refuses an encapsulation whose Diffie-Hellman output is
/// all zeros, as RFC 9180 §7.1.4 requires: here the encoding of zero,
/// a point of small order. A wrong-length encapsulation is refused too.
#[test]
fn bad_encapsulation_is_refused() {
    let v = &vectors()[0];
    let s = suite(v);
    let sk = emls_crypto::HpkePrivateKey::new(v.sk_r.0.clone());
    for kem_output in [alloc::vec![0u8; 56], alloc::vec![1u8; 55]] {
        let ct = HpkeCiphertext {
            kem_output,
            ciphertext: v.encryptions[0].ct.0.clone(),
        };
        assert!(hpke_ops::open(&s, &sk, &ct, &v.info.0, &v.encryptions[0].aad.0, None).is_err());
    }
    let mut zero_rng = FixedRng(v.ikm_e.0.clone());
    assert!(
        hpke_ops::seal(&s, &[0u8; 56], b"", b"", b"", None, &mut zero_rng).is_err(),
        "a sender refuses a small-order recipient key"
    );
}
