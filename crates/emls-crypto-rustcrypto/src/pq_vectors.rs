//! The test vectors of draft-ietf-hpke-pq-05 (Appendix A, from
//! `test-vectors.json` in the hpkewg/hpke-pq repository at commit
//! 6433c8fce0b8), for the KEMs of draft-ietf-mls-pq-ciphersuites with the
//! HKDF KDFs MLS uses, cut to the first encryption of each.

extern crate std;

use crate::{Suite, hpke_ops, primitives::*};
use alloc::{string::String, vec::Vec};
use emls_crypto::{CipherSuite, CryptoError, HpkeCiphertext, RandomSource};
use emls_test_vectors::Hex;
use serde::Deserialize;

/// One HPKE test vector, base mode.
#[derive(Deserialize)]
struct Vector {
    /// The HPKE KEM identifier.
    kem_id: u16,
    /// The HPKE KDF identifier.
    kdf_id: u16,
    /// The HPKE AEAD identifier.
    aead_id: u16,
    /// The HPKE info.
    info: Hex,
    /// The encapsulation randomness.
    #[serde(rename = "ikmE")]
    ikm_e: Hex,
    /// The recipient's key derivation input.
    #[serde(rename = "ikmR")]
    ikm_r: Hex,
    /// The recipient's private key.
    #[serde(rename = "skRm")]
    sk_r: Hex,
    /// The recipient's public key.
    #[serde(rename = "pkRm")]
    pk_r: Hex,
    /// The encapsulation.
    enc: Hex,
    /// Encryptions at sequence numbers from 0; the first is kept.
    encryptions: Vec<Encryption>,
    /// Exported values.
    exports: Vec<Export>,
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

/// The parsed vectors.
fn vectors() -> Vec<Vector> {
    let v: Vec<Vector> =
        serde_json::from_str(include_str!("../testdata/hpke-pq.json")).expect("the vectors parse");
    assert_eq!(v.len(), 5, "one vector per KEM");
    v
}

/// A suite with the vector's KEM, KDF and AEAD.
fn suite(v: &Vector) -> Suite {
    let kem = match v.kem_id {
        0x0041 => KemAlg::MlKem768,
        0x0042 => KemAlg::MlKem1024,
        0x0050 => KemAlg::MlKem768P256,
        0x0051 => KemAlg::MlKem1024P384,
        0x647a => KemAlg::XWing,
        other => panic!("the vector file holds no KEM {other:#x}"),
    };
    let hash = match v.kdf_id {
        1 => HashAlg::Sha256,
        2 => HashAlg::Sha384,
        other => panic!("the vector file holds no KDF {other}"),
    };
    let aead = match v.aead_id {
        1 => AeadAlg::Aes128Gcm,
        2 => AeadAlg::Aes256Gcm,
        3 => AeadAlg::ChaCha20Poly1305,
        other => panic!("the vector file holds no AEAD {other}"),
    };
    Suite {
        id: CipherSuite(0),
        hash,
        aead,
        kem,
        sig: SigAlg::Ed25519,
    }
}

/// `DeriveKeyPair(ikmR)` gives the vector's key pair, and the public key
/// follows from the private one.
#[test]
fn derive_key_pair() {
    for v in vectors() {
        let s = suite(&v);
        let (sk, pk) = hpke_ops::derive_key_pair(s.kem, &v.ikm_r.0).expect("derives");
        assert_eq!(
            (sk.as_bytes(), pk.as_slice()),
            (v.sk_r.0.as_slice(), v.pk_r.0.as_slice()),
            "KEM {:#x}",
            v.kem_id
        );
        assert_eq!(
            hpke_ops::public_key(s.kem, &sk).expect("a valid key"),
            v.pk_r.0
        );
    }
}

/// The recipient opens the first encryption and exports the vector's
/// values.
#[test]
fn open_and_export() {
    for v in vectors() {
        let s = suite(&v);
        let (sk, _) = hpke_ops::derive_key_pair(s.kem, &v.ikm_r.0).expect("derives");
        let e = &v.encryptions[0];
        let ct = HpkeCiphertext {
            kem_output: v.enc.0.clone(),
            ciphertext: e.ct.0.clone(),
        };
        let pt = hpke_ops::open(&s, &sk, &ct, &v.info.0, &e.aad.0, None).expect("opens");
        assert_eq!(pt, e.pt.0, "KEM {:#x}", v.kem_id);
        for x in &v.exports {
            let out = hpke_ops::export_receive(
                &s,
                &sk,
                &v.enc.0,
                &v.info.0,
                &x.exporter_context.0,
                x.len,
            )
            .expect("exports");
            assert_eq!(
                out.as_bytes(),
                x.exported_value.0.as_slice(),
                "KEM {:#x}",
                v.kem_id
            );
        }
    }
}

/// Encapsulating with the vector's `ikmE` as randomness reproduces its
/// encapsulation, ciphertext and exports: the prepared randomness is
/// exactly what each KEM draws, in the draft's order.
#[test]
fn deterministic_encapsulation() {
    for v in vectors() {
        let s = suite(&v);
        assert_eq!(
            s.kem.encap_randomness_len(),
            v.ikm_e.0.len(),
            "KEM {:#x}",
            v.kem_id
        );
        let e = &v.encryptions[0];
        let ct = hpke_ops::seal(
            &s,
            &v.pk_r.0,
            &v.info.0,
            &e.aad.0,
            &e.pt.0,
            None,
            &mut FixedRng(v.ikm_e.0.clone()),
        )
        .expect("seals");
        assert_eq!(
            (ct.kem_output, ct.ciphertext),
            (v.enc.0.clone(), e.ct.0.clone()),
            "KEM {:#x}",
            v.kem_id
        );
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

/// A randomness source that fails is reported, not served around.
#[test]
fn failing_randomness_is_reported() {
    let v = &vectors()[0];
    let short = FixedRng(v.ikm_e.0[..1].to_vec());
    let mut short = short;
    assert_eq!(
        hpke_ops::seal(&suite(v), &v.pk_r.0, b"", b"", b"", None, &mut short)
            .expect_err("too little"),
        CryptoError::Randomness
    );
}
