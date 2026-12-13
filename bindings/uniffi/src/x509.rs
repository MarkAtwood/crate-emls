//! The built-in X.509 chain verifier: a certification path from a
//! credential's end entity to one of the caller's trust anchors, checked
//! with the RustCrypto backend's signature algorithms.
//!
//! ponytail: a minimal RFC 5280 path check, not full PKIX. The ceiling is
//! no RSA, no name constraints, policies or revocation, and names compared
//! octet for octet. The upgrade path is a maintained PKIX stack (for
//! example rustls-webpki) behind emls-x509's `ChainVerifier`, offered as a
//! separate `CredentialRules` constructor: this verifier's verdicts change
//! only to fix a defect, since members whose verifiers disagree fork the
//! group.
//! Until then, a `CredentialVerifier` on the platform's validator covers
//! the rest.

use crate::{CRYPTO, EmlsError};
use emls::{
    error::Refusal,
    messages::CipherSuite,
    registry::{LeafCheck, LeafOrigin},
};
use emls_crypto::CryptoProvider;
use emls_x509::{
    ChainVerifier, X509Credential,
    x509_cert::{
        Certificate,
        certificate::Version,
        der::{Decode, Encode, asn1::ObjectIdentifier, oid::AssociatedOid},
        ext::pkix::{BasicConstraints, KeyUsage, SubjectAltName},
        name::Name,
        spki::SubjectPublicKeyInfoOwned,
    },
};

/// `id-Ed25519` (RFC 8410), as a key and as a signature algorithm.
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// `id-Ed448` (RFC 8410), as a key and as a signature algorithm.
const ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
/// `id-ecPublicKey` (RFC 5480).
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `secp256r1` (RFC 5480).
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `secp384r1` (RFC 5480).
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `secp521r1` (RFC 5480).
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");
/// `ecdsa-with-SHA256` (RFC 5758).
const ECDSA_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
/// `ecdsa-with-SHA384` (RFC 5758).
const ECDSA_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
/// `ecdsa-with-SHA512` (RFC 5758).
const ECDSA_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.4");

/// The most certificates a chain may hold, the end entity included. A
/// longer chain is refused before any signature is checked, so a chain
/// of made-up CA certificates cannot cost one signature verification per
/// certificate. Real chains hold three or four.
const MAX_CHAIN_LENGTH: usize = 8;

/// The longest grace period, in seconds, a verifier accepts: 30 days. A
/// longer one all but disables the validity check, and is most likely a
/// value in milliseconds given where seconds are meant.
pub(crate) const MAX_EXPIRY_GRACE_SECS: u64 = 30 * 86_400;

/// A refusal whose detail is formatted text: which certificate failed,
/// and the values it failed with. The text is for people, not a stable
/// contract.
#[derive(Debug)]
struct Detail(String);

impl core::fmt::Display for Detail {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

impl core::error::Error for Detail {}

/// Returns a refusal with `detail` as its text.
fn detail(detail: String) -> Refusal {
    Refusal::new(Detail(detail))
}

/// The kinds of public key a certificate in a chain may hold: those of
/// MLS's signature schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    /// Ed25519.
    Ed25519,
    /// Ed448.
    Ed448,
    /// ECDSA on P-256.
    P256,
    /// ECDSA on P-384.
    P384,
    /// ECDSA on P-521.
    P521,
}

impl KeyKind {
    /// Returns the kind of `spki`'s key, or `None` for any other.
    fn of(spki: &SubjectPublicKeyInfoOwned) -> Option<Self> {
        let algorithm = &spki.algorithm;
        match algorithm.oid {
            ED25519 if algorithm.parameters.is_none() => Some(Self::Ed25519),
            ED448 if algorithm.parameters.is_none() => Some(Self::Ed448),
            EC_PUBLIC_KEY => match algorithm.parameters.as_ref()?.decode_as().ok()? {
                P256 => Some(Self::P256),
                P384 => Some(Self::P384),
                P521 => Some(Self::P521),
                _ => None,
            },
            _ => None,
        }
    }

    /// Returns the signature algorithm a key of this kind signs
    /// certificates with: for ECDSA, with the hash MLS pairs with its
    /// curve, so that an MLS cipher suite's verification checks it.
    fn signature_algorithm(self) -> ObjectIdentifier {
        match self {
            Self::Ed25519 => ED25519,
            Self::Ed448 => ED448,
            Self::P256 => ECDSA_SHA256,
            Self::P384 => ECDSA_SHA384,
            Self::P521 => ECDSA_SHA512,
        }
    }

    /// Returns the cipher suite whose signature scheme is this kind's
    /// with [`Self::signature_algorithm`]. Both encode signatures as
    /// X.509 does: EdDSA's raw, ECDSA's as a DER `Ecdsa-Sig-Value`.
    fn suite(self) -> CipherSuite {
        match self {
            Self::Ed25519 => CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
            Self::Ed448 => CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
            Self::P256 => CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
            Self::P384 => CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
            Self::P521 => CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
        }
    }
}

/// A trust anchor: the subject and key of a certificate the caller
/// trusts (RFC 5280 §6.1.1 (d)). Nothing else of the certificate is used,
/// so every copy of a root with the same subject and key is the same
/// anchor, whatever its validity period or extensions.
#[derive(Debug)]
struct Anchor {
    /// Its subject.
    subject: Name,
    /// Its public key.
    key: SubjectPublicKeyInfoOwned,
}

/// A [`ChainVerifier`] that accepts a chain leading to one of its trust
/// anchors; see [`CredentialRules::x509`](crate::CredentialRules::x509)
/// for exactly what it checks.
#[derive(Debug)]
pub(crate) struct AnchorVerifier {
    /// The trust anchors.
    anchors: Vec<Anchor>,
    /// How far, in seconds, a certificate may be used outside its
    /// validity period.
    expiry_grace_secs: u64,
}

impl AnchorVerifier {
    /// Returns a verifier trusting `anchors` (DER certificates), allowing
    /// `expiry_grace_secs` seconds either side of a validity period.
    ///
    /// # Errors
    ///
    /// Returns [`EmlsError::InvalidArgument`] if `anchors` is empty, an
    /// anchor is not a DER certificate with a key of a [`KeyKind`], or
    /// `expiry_grace_secs` exceeds [`MAX_EXPIRY_GRACE_SECS`].
    pub(crate) fn new(anchors: &[Vec<u8>], expiry_grace_secs: u64) -> Result<Self, EmlsError> {
        if anchors.is_empty() {
            return Err(EmlsError::invalid_argument("no trust anchors"));
        }
        if expiry_grace_secs > MAX_EXPIRY_GRACE_SECS {
            return Err(EmlsError::invalid_argument(format!(
                "an expiry grace of {expiry_grace_secs} seconds, more than {MAX_EXPIRY_GRACE_SECS}"
            )));
        }
        let anchors = anchors
            .iter()
            .enumerate()
            .map(|(i, der)| {
                let certificate = Certificate::from_der(der).map_err(|e| {
                    EmlsError::invalid_argument(format!("trust anchor {i} is malformed: {e}"))
                })?;
                let tbs = certificate.tbs_certificate();
                let key = tbs.subject_public_key_info().clone();
                if KeyKind::of(&key).is_none() {
                    return Err(EmlsError::invalid_argument(format!(
                        "trust anchor {i} has a key that is not Ed25519, Ed448 or ECDSA on P-256, P-384 or P-521"
                    )));
                }
                Ok(Anchor {
                    subject: tbs.subject().clone(),
                    key,
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            anchors,
            expiry_grace_secs,
        })
    }

    /// Checks that `now` is within `certificate`'s validity period,
    /// widened by the grace period; a refusal gives the period and `now`.
    fn check_validity(&self, certificate: &Certificate, now: u64) -> Result<(), Refusal> {
        let validity = certificate.tbs_certificate().validity();
        let not_before = validity.not_before.to_unix_duration().as_secs();
        let not_after = validity.not_after.to_unix_duration().as_secs();
        if not_before.saturating_sub(self.expiry_grace_secs) <= now
            && now <= not_after.saturating_add(self.expiry_grace_secs)
        {
            Ok(())
        } else {
            Err(detail(format!(
                "a certificate outside its validity period: from {not_before} to {not_after} \
                 (Unix seconds), with {} seconds of grace, at {now}",
                self.expiry_grace_secs
            )))
        }
    }
}

impl ChainVerifier for AnchorVerifier {
    /// Walks the chain from the end entity up: each certificate must be
    /// signed by the next, or, for the last, by a trust anchor; a
    /// certificate above the end entity with an anchor's subject and key
    /// is that anchor, and ends the walk, trusted. The certificate below
    /// it was signed with the anchor's key, so trust does not rest on the
    /// copy itself, which is matched as the anchors are matched at the
    /// chain's end: by subject and key, never by its other contents.
    ///
    /// A refusal for one certificate names its place in the chain, 0
    /// being the end entity's.
    fn verify(&self, credential: &X509Credential, check: &LeafCheck<'_>) -> Result<(), Refusal> {
        let chain = credential.certificates();
        if chain.len() > MAX_CHAIN_LENGTH {
            return Err("a chain longer than this verifier accepts".into());
        }
        for depth in 0..chain.len() {
            let walked = self
                .check_certificate(chain, depth, check)
                .map_err(|e| detail(format!("certificate {depth} of the chain: {e}")))?;
            if walked {
                return Ok(());
            }
        }
        // ponytail: unreachable, since the last certificate ends the walk
        // and emls-x509 refuses an empty chain; refusing keeps it so.
        Err("an x509 credential without certificates".into())
    }
}

impl AnchorVerifier {
    /// Checks the certificate `depth` places above the end entity in
    /// `chain`, returning whether it ends the walk, trusted: it is a
    /// trust anchor, or the last certificate and signed by one.
    fn check_certificate(
        &self,
        chain: &[Certificate],
        depth: usize,
        check: &LeafCheck<'_>,
    ) -> Result<bool, Refusal> {
        let certificate = &chain[depth];
        let tbs = certificate.tbs_certificate();
        if depth > 0
            && self
                .anchors
                .iter()
                .any(|a| &a.subject == tbs.subject() && &a.key == tbs.subject_public_key_info())
        {
            return Ok(true);
        }
        // ponytail: an external sender's validity is not checked, so
        // that a group whose sender's certificate has expired stays
        // joinable: emls-x509 checks the senders, with this origin,
        // both when a commit introduces them and when a client joins,
        // and cannot tell the two apart. The ceiling: an expired
        // sender certificate is accepted when a member commits it. The
        // upgrade path is a core origin for senders taken as they are.
        if !matches!(check.origin, LeafOrigin::Tree | LeafOrigin::ExternalSender) {
            self.check_validity(certificate, check.now)?;
        }
        // The intermediate certificates below this one that a path length
        // constraint counts: not the end entity, and not a self-issued one
        // (RFC 5280 §6.1.4 (l)), such as a CA's key rollover link.
        let below = chain
            .get(1..depth)
            .unwrap_or_default()
            .iter()
            .filter(|c| c.tbs_certificate().issuer() != c.tbs_certificate().subject())
            .count();
        check_extensions(certificate, depth, below)?;
        let issuer = certificate.tbs_certificate().issuer();
        match chain.get(depth + 1) {
            Some(next) => {
                if next.tbs_certificate().subject() != issuer {
                    return Err("a chain whose issuer and subject names do not match".into());
                }
                check_signature(
                    certificate,
                    next.tbs_certificate().subject_public_key_info(),
                )?;
                Ok(false)
            }
            None => {
                // Of the anchors named as the issuer, one must have
                // signed it; if none did, the first one's refusal
                // says why, rather than that no anchor was found.
                let mut first_refusal = None;
                for anchor in self.anchors.iter().filter(|a| &a.subject == issuer) {
                    match check_signature(certificate, &anchor.key) {
                        Ok(()) => return Ok(true),
                        Err(refusal) => {
                            first_refusal.get_or_insert(refusal);
                        }
                    }
                }
                Err(match first_refusal {
                    None => "a chain that does not lead to a trust anchor".into(),
                    Some(refusal) => detail(format!(
                        "a chain whose last issuer is named as a trust anchor, but {refusal}"
                    )),
                })
            }
        }
    }
}

/// Checks `certificate`'s extensions for its place in the chain, `depth`
/// certificates above the end entity: extensions only in a v3
/// certificate and unique identifiers in no v1 one (RFC 5280 §4.1.2.1),
/// no extension twice (§4.2), no critical extension this verifier does
/// not process, keyUsage that allows its use, and, for a CA,
/// basicConstraints that make it one and allow the `below` intermediate
/// certificates under it that its path length constraint counts.
fn check_extensions(certificate: &Certificate, depth: usize, below: usize) -> Result<(), Refusal> {
    let tbs = certificate.tbs_certificate();
    let extensions = tbs.extensions().map_or(&[][..], Vec::as_slice);
    if tbs.version() != Version::V3 && !extensions.is_empty() {
        return Err("a certificate older than v3 with extensions".into());
    }
    if tbs.version() == Version::V1
        && (tbs.issuer_unique_id().is_some() || tbs.subject_unique_id().is_some())
    {
        return Err("a v1 certificate with unique identifiers".into());
    }
    let mut ids: Vec<_> = extensions.iter().map(|e| e.extn_id).collect();
    ids.sort_unstable();
    if ids.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err("a certificate with a repeated extension".into());
    }
    let processed = [BasicConstraints::OID, KeyUsage::OID, SubjectAltName::OID];
    if extensions
        .iter()
        .any(|e| e.critical && !processed.contains(&e.extn_id))
    {
        return Err(
            "a certificate with a critical extension this verifier does not process".into(),
        );
    }
    let malformed = |_| Refusal::from("a certificate with a malformed extension");
    let key_usage = tbs.get_extension::<KeyUsage>().map_err(malformed)?;
    if depth == 0 {
        if key_usage.is_some_and(|(_, ku)| !ku.digital_signature()) {
            return Err("an end-entity certificate whose key usage excludes signing".into());
        }
        return Ok(());
    }
    if key_usage.is_some_and(|(_, ku)| !ku.key_cert_sign()) {
        return Err("a CA certificate whose key usage excludes certificate signing".into());
    }
    match tbs.get_extension::<BasicConstraints>().map_err(malformed)? {
        Some((_, bc)) if bc.ca => {
            if bc
                .path_len_constraint
                .is_some_and(|max| usize::from(max) < below)
            {
                return Err("a chain longer than a CA's path length constraint".into());
            }
            Ok(())
        }
        _ => Err("an issuing certificate that is not a CA".into()),
    }
}

/// Checks that `certificate` is signed by the key `issuer`, with the
/// signature algorithm that key's kind signs with.
fn check_signature(
    certificate: &Certificate,
    issuer: &SubjectPublicKeyInfoOwned,
) -> Result<(), Refusal> {
    let algorithm = certificate.signature_algorithm();
    if algorithm != certificate.tbs_certificate().signature() {
        return Err("a certificate whose two signature algorithms differ".into());
    }
    let kind = KeyKind::of(issuer).ok_or("an issuer key of an unsupported algorithm")?;
    if algorithm.oid != kind.signature_algorithm() || algorithm.parameters.is_some() {
        return Err("a signature algorithm the issuer's key does not sign with".into());
    }
    let ops = CRYPTO
        .suite(kind.suite())
        .ok_or("a signature algorithm this build does not implement")?;
    let tbs = certificate
        .tbs_certificate()
        .to_der()
        .map_err(|_| "a certificate that cannot be encoded again")?;
    let signature = certificate
        .signature()
        .as_bytes()
        .ok_or("a malformed certificate signature")?;
    let key = issuer
        .subject_public_key
        .as_bytes()
        .ok_or("a malformed issuer key")?;
    ops.verify(key, &tbs, signature)
        .map_err(|_| "a certificate signature that does not verify".into())
}
