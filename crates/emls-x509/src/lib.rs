//! The `x509` credential of RFC 9420 §5.3 as an emls add-on.
//!
//! ```text
//! struct {
//!     opaque cert_data<V>;
//! } Certificate;
//!
//! case x509:
//!     Certificate certificates<V>;
//! ```
//!
//! The core decodes the credential; this crate gives it rules, registered
//! with [`register`] as the handler of [`CredentialType::X509`]. Wherever
//! RFC 9420 §7.3 validates a leaf (a KeyPackage, a ratchet tree, an Update
//! proposal, an UpdatePath) a leaf with an `x509` credential must pass, in
//! order, the checks below. So must an `x509` credential in the group's
//! `external_senders` extension, against the signature key listed with
//! it, when a group is created, joined or observed with the extension and
//! when a commit adds or changes it (RFC 9420 §5.3.1); the verifier sees
//! [`LeafOrigin::ExternalSender`] then. The checks:
//!
//! - **Encoding** ([`X509Credential::from_credential`]): at least one
//!   certificate, end entity first, each one canonical DER (it decodes and
//!   re-encodes to the same octets, with nothing after it).
//! - **Binding** ([`X509Credential::check_binding`]): "The public key
//!   encoded in the subjectPublicKeyInfo of the end-entity certificate MUST
//!   be identical to the signature_key in the LeafNode". The key's
//!   algorithm must be an MLS signature algorithm (Ed25519, Ed448, or
//!   ECDSA on P-256, P-384 or P-521) whose public key has the key's
//!   length; since the leaf's own signature verifies under `signature_key`
//!   with the suite's algorithm, that makes the certificate's key the
//!   suite's.
//! - **Validation** ([`ChainVerifier::verify`]): the caller's verifier
//!   builds and checks a certification path to its trust anchors. emls has
//!   no clock and no trust store, so this check is the caller's; emls
//!   passes it the [`LeafCheck`] of the leaf: the caller's time
//!   ([`Env::now`](emls::Env::now)) to check validity periods against,
//!   and why the leaf is checked
//!   ([`LeafOrigin`]), for rules that differ
//!   between, say, a member being added and one already in a tree.
//!
//! When a member's `x509` credential is replaced (§5.3.1), the new one
//! must also be an `x509` credential, and [`ChainVerifier::successor`]
//! must accept it; by default it requires the same identifiers
//! ([`X509Credential::identifiers`]). What may replace another type's
//! credential with an `x509` one is that type's policy; these rules do
//! not [vouch](emls::registry::ExtensionHandler::accepts_credential_type_change)
//! for such a change, so a registry with its default identity rule
//! ([`Registry::new`](emls::registry::Registry::new)) refuses it.
//!
//! # Agreement between members
//!
//! A leaf that fails any of these checks is invalid, so a commit that
//! brings it in is refused. Every member must therefore reach the same
//! verdict on every leaf, or the group forks: members whose verifiers
//! disagree (different anchors, different times, one of them seeing a
//! revocation) process the same commit differently. A verifier should
//! refuse only what every member is sure to refuse, and report other
//! doubts to the application some other way. Time is the usual case:
//! members process a commit at different times, so a certificate that
//! expires while the commit is in flight is valid for some and not for
//! others. A verifier that checks expiry can allow a margin, and can
//! accept, in a tree a client joins
//! ([`LeafOrigin::Tree`]), members whose
//! certificates expired after they were added. RFC 9420 §5.3.1 leaves the
//! rest to the application's authentication service.
//!
//! # Limitations
//!
//! - The certificates' own signatures, validity periods, extensions and
//!   revocation are not examined here: that is path validation, the
//!   verifier's.
//! - Only the end entity's key and names are read. The chain may omit
//!   certificates "that supported peers are known to already possess"
//!   (§5.3); the verifier supplies them.
//!
//! The `x509-cert-03` feature, off by default, adds
//! `X509Credential::certificates`, `end_entity` and `subject_alt_names`,
//! which return `x509-cert` 0.3
//! types, and re-exports that crate; turning it on ties the caller to
//! that release. Without it, the certificates come as DER
//! ([`X509Credential::der`]) and the names as DER `GeneralName`s
//! ([`X509Credential::identifiers`]) or URIs ([`X509Credential::uris`]).

#![no_std]
#![cfg_attr(docsrs, feature(doc_cfg))]

extern crate alloc;

// The crate whose types appear in this one's API, re-exported so a
// caller names them through this crate and gets the same version.
pub use emls;

use alloc::collections::BTreeSet;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use der::asn1::ObjectIdentifier;
use der::{Decode, Encode};
use emls::emls_codec::{Decode as _, Reader};
use emls::error::Refusal;
use emls::messages::{Credential, CredentialType, ExtensionType, LeafNode};
use emls::registry::{EpochCheck, ExtensionHandler, LeafCheck, LeafOrigin, Registry};
use x509_cert::Certificate;
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;

/// The x509-cert release whose types [`X509Credential::certificates`],
/// [`X509Credential::end_entity`] and
/// [`X509Credential::subject_alt_names`] return. These, and this
/// re-export, are behind the `x509-cert-03` feature, so that a new
/// x509-cert release is a new feature rather than a breaking change;
/// without it, [`X509Credential::der`] gives the certificates to parse
/// with any X.509 library.
#[cfg(feature = "x509-cert-03")]
pub use x509_cert;

/// `id-Ed25519` (RFC 8410).
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
/// `id-Ed448` (RFC 8410).
const ED448: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.113");
/// `id-ecPublicKey` (RFC 5480).
const EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
/// `secp256r1` (RFC 5480).
const P256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
/// `secp384r1` (RFC 5480).
const P384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
/// `secp521r1` (RFC 5480).
const P521: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.35");

/// Why an `x509` credential cannot be decoded, does not bind to its
/// leaf, or cannot be read. A registry handler reports it as the
/// [`Refusal`] it converts into, which downcasts back to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum X509Error {
    /// The credential holds no certificate.
    #[error("an x509 credential without certificates")]
    NoCertificates,
    /// A certificate is not a DER-encoded X.509 certificate.
    #[error("an x509 credential with a malformed certificate")]
    MalformedCertificate,
    /// A certificate decodes but is not in canonical DER, so it does not
    /// have one encoding for everyone to sign and hash.
    #[error("an x509 credential with a certificate not in canonical DER")]
    NotCanonical,
    /// The end entity's key is of an algorithm no MLS cipher suite signs
    /// with, or on a curve none uses.
    #[error("an end-entity key of an algorithm or curve MLS does not sign with")]
    UnsupportedKey,
    /// The end entity's key is malformed for its algorithm: EdDSA with
    /// parameters, ECDSA without a named curve, or the wrong length.
    #[error("a malformed end-entity key")]
    MalformedKey,
    /// The end entity's key is not the leaf's signature key (§5.3).
    #[error("an end-entity key that is not the leaf's signature key")]
    KeyMismatch,
    /// The end entity's subjectAltName extension is malformed or
    /// repeated, or a name in it cannot be encoded again.
    #[error("a malformed or repeated subjectAltName extension")]
    MalformedNames,
    /// The end entity has neither subject alternative names nor a
    /// subject, so it presents no identity to compare.
    #[error("an end entity with no subject and no subject alternative names")]
    NoIdentifiers,
}

impl From<X509Error> for Refusal {
    fn from(e: X509Error) -> Self {
        Self::new(e)
    }
}

/// A decoded `x509` credential: its certificates, end entity first, both
/// as received and parsed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509Credential {
    /// Each certificate's DER encoding, as received.
    der: Vec<Vec<u8>>,
    /// Each certificate, parsed.
    certificates: Vec<Certificate>,
}

impl X509Credential {
    /// Decodes `credential` if it is an `x509` credential, or returns
    /// `None` for any other type.
    ///
    /// # Errors
    ///
    /// Returns [`X509Error::NoCertificates`],
    /// [`X509Error::MalformedCertificate`] or [`X509Error::NotCanonical`]
    /// for a malformed credential.
    pub fn from_credential(credential: &Credential) -> Result<Option<Self>, X509Error> {
        let Credential::X509 { certificates } = credential else {
            return Ok(None);
        };
        if certificates.is_empty() {
            return Err(X509Error::NoCertificates);
        }
        let mut parsed = Vec::with_capacity(certificates.len());
        for c in certificates {
            let certificate =
                Certificate::from_der(&c.cert_data).map_err(|_| X509Error::MalformedCertificate)?;
            if certificate.to_der().ok().as_deref() != Some(&c.cert_data[..]) {
                return Err(X509Error::NotCanonical);
            }
            parsed.push(certificate);
        }
        Ok(Some(Self {
            der: certificates.iter().map(|c| c.cert_data.clone()).collect(),
            certificates: parsed,
        }))
    }

    /// Returns the certificates, end entity first, as x509-cert 0.3
    /// parsed them.
    #[cfg(feature = "x509-cert-03")]
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Returns each certificate's DER encoding as received, end entity
    /// first.
    #[must_use]
    pub fn der(&self) -> &[Vec<u8>] {
        &self.der
    }

    /// Returns the end-entity certificate's DER encoding, as received.
    #[must_use]
    pub fn end_entity_der(&self) -> &[u8] {
        self.der
            .first()
            .expect("from_credential refuses a credential without certificates")
    }

    /// Returns the end-entity certificate, as x509-cert 0.3 parsed it.
    #[cfg(feature = "x509-cert-03")]
    #[must_use]
    pub fn end_entity(&self) -> &Certificate {
        self.leaf()
    }

    /// Returns the end-entity certificate.
    fn leaf(&self) -> &Certificate {
        self.certificates
            .first()
            .expect("from_credential refuses a credential without certificates")
    }

    /// Checks that the end entity's public key is identical to
    /// `signature_key`, the leaf's (§5.3).
    ///
    /// # Errors
    ///
    /// Returns [`X509Error::UnsupportedKey`] if the key's algorithm is
    /// not an MLS signature algorithm, [`X509Error::MalformedKey`] if it
    /// is malformed for its algorithm, and [`X509Error::KeyMismatch`] if
    /// it differs from `signature_key`.
    pub fn check_binding(&self, signature_key: &[u8]) -> Result<(), X509Error> {
        let spki = self.leaf().tbs_certificate().subject_public_key_info();
        let length = match spki.algorithm.oid {
            ED25519 | ED448 if spki.algorithm.parameters.is_some() => {
                return Err(X509Error::MalformedKey);
            }
            ED25519 => 32,
            ED448 => 57,
            EC_PUBLIC_KEY => {
                let curve: ObjectIdentifier = spki
                    .algorithm
                    .parameters
                    .as_ref()
                    .and_then(|p| p.decode_as().ok())
                    .ok_or(X509Error::MalformedKey)?;
                match curve {
                    P256 => 65,
                    P384 => 97,
                    P521 => 133,
                    _ => return Err(X509Error::UnsupportedKey),
                }
            }
            _ => return Err(X509Error::UnsupportedKey),
        };
        let key = spki
            .subject_public_key
            .as_bytes()
            .filter(|k| k.len() == length)
            .ok_or(X509Error::MalformedKey)?;
        if key != signature_key {
            return Err(X509Error::KeyMismatch);
        }
        Ok(())
    }

    /// Returns the end entity's subject alternative names, as x509-cert
    /// 0.3 types.
    ///
    /// # Errors
    ///
    /// Returns [`X509Error::MalformedNames`] if the extension is
    /// malformed or repeated.
    #[cfg(feature = "x509-cert-03")]
    pub fn subject_alt_names(&self) -> Result<Vec<GeneralName>, X509Error> {
        self.names()
    }

    /// Returns the end entity's subject alternative names.
    fn names(&self) -> Result<Vec<GeneralName>, X509Error> {
        Ok(self
            .leaf()
            .tbs_certificate()
            .get_extension::<SubjectAltName>()
            .map_err(|_| X509Error::MalformedNames)?
            .map(|(_, names)| names.0)
            .unwrap_or_default())
    }

    /// Returns the end entity's URI subject alternative names, in the
    /// certificate's order.
    ///
    /// # Errors
    ///
    /// Returns [`X509Error::MalformedNames`] if the extension is
    /// malformed or repeated.
    pub fn uris(&self) -> Result<Vec<String>, X509Error> {
        Ok(self
            .names()?
            .into_iter()
            .filter_map(|name| match name {
                GeneralName::UniformResourceIdentifier(uri) => Some(String::from(uri.as_str())),
                _ => None,
            })
            .collect())
    }

    /// Returns the identifiers the end entity presents, as the DER
    /// encodings of `GeneralName`s: its subject alternative names, or, if
    /// it has none, its subject as a `directoryName`. Certificates that
    /// list the same names in another order present the same set.
    ///
    /// # Errors
    ///
    /// Returns [`X509Error::MalformedNames`] if the subjectAltName
    /// extension is malformed or repeated, or a name cannot be encoded,
    /// and [`X509Error::NoIdentifiers`] if the end entity has neither
    /// alternative names nor a subject: all such certificates would
    /// otherwise present the same, empty, identity.
    pub fn identifiers(&self) -> Result<BTreeSet<Vec<u8>>, X509Error> {
        let mut names = self.names()?;
        if names.is_empty() {
            let subject = self.leaf().tbs_certificate().subject();
            if subject.is_empty() {
                return Err(X509Error::NoIdentifiers);
            }
            names.push(GeneralName::DirectoryName(subject.clone()));
        }
        names
            .iter()
            .map(|n| n.to_der().map_err(|_| X509Error::MalformedNames))
            .collect()
    }
}

/// The caller's authentication service for `x509` credentials: it
/// validates chains, with the anchors it chooses, at the time emls passes
/// it, and decides which credentials may succeed which.
///
/// See the crate docs on keeping every member's verdicts the same.
pub trait ChainVerifier: core::fmt::Debug + Send + Sync {
    /// Validates the credential's certification path. It runs after the
    /// binding check, on every leaf with an `x509` credential that emls
    /// validates. `check` says why the leaf is checked and at what time;
    /// a verifier checks validity periods against [`LeafCheck::now`],
    /// never a clock of its own.
    ///
    /// # Errors
    ///
    /// Returns the reason the chain is not acceptable, which makes the
    /// leaf invalid.
    fn verify(
        &self,
        credential: &X509Credential,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal>;

    /// Checks that `new` may replace a member's credential `old` (RFC 9420
    /// §5.3.1: the new identifiers must be "valid as a successor" to the
    /// old ones "according to the application's policy"). `new` has
    /// passed [`verify`](Self::verify); `old` passed it when it entered the
    /// group, and need not pass it now: an expired certificate is replaced
    /// this way. `check` is `new`'s, as [`verify`](Self::verify) got it.
    /// The default requires the same [`X509Credential::identifiers`], and
    /// so refuses to replace or be replaced by a certificate that presents
    /// none ([`X509Error::NoIdentifiers`]).
    ///
    /// # Errors
    ///
    /// Returns the reason `new` is not a valid successor, which refuses
    /// the proposal or commit.
    fn successor(
        &self,
        old: &X509Credential,
        new: &X509Credential,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let _ = check;
        if old.identifiers()? == new.identifiers()? {
            Ok(())
        } else {
            Err("an x509 credential replaced by one with other identifiers".into())
        }
    }
}

/// The rules of the `x509` credential, with the caller's verifier.
/// Register them with [`register`].
#[derive(Debug)]
pub struct X509Rules {
    /// The caller's verifier.
    verifier: Arc<dyn ChainVerifier>,
}

impl X509Rules {
    /// Returns the rules, checking chains with `verifier`.
    #[must_use]
    pub fn new(verifier: Arc<dyn ChainVerifier>) -> Self {
        Self { verifier }
    }

    /// Decodes and checks `leaf`'s credential, checked for `check`, or
    /// returns `None` if it is not an `x509` credential.
    fn check(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> Result<Option<X509Credential>, emls::error::Refusal> {
        let Some(credential) = X509Credential::from_credential(&leaf.credential)? else {
            return Ok(None);
        };
        credential.check_binding(&leaf.signature_key)?;
        self.verifier.verify(&credential, check)?;
        Ok(Some(credential))
    }

    /// Checks each `x509` credential in the epoch's `external_senders`
    /// extension as a leaf's, against the signature key listed with it,
    /// unless the epoch comes from a commit that left the extension as it
    /// was: then they were checked when it was introduced.
    ///
    /// The list is walked by hand rather than decoded, since decoding a
    /// credential of an add-on's type needs the registry, which a handler
    /// does not see. Each credential's body after its type is taken to be
    /// one vector, as every type RFC 9420 and the drafts define is.
    fn check_external_senders(
        &self,
        epoch: &EpochCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let Some(data) = epoch.extensions.get(ExtensionType::EXTERNAL_SENDERS) else {
            return Ok(());
        };
        if epoch
            .previous
            .and_then(|p| p.get(ExtensionType::EXTERNAL_SENDERS))
            == Some(data)
        {
            return Ok(());
        }
        let malformed = |_| emls::error::Refusal::from("a malformed external_senders extension");
        let mut outer = Reader::new(data);
        let mut list = outer.vector().map_err(malformed)?;
        outer.finish().map_err(malformed)?;
        let check = LeafCheck {
            origin: LeafOrigin::ExternalSender,
            now: epoch.now,
            extensions: Some(epoch.extensions),
        };
        while !list.is_empty() {
            let signature_key = list.opaque().map_err(malformed)?;
            let credential_type = CredentialType::decode(&mut list.clone()).map_err(malformed)?;
            if credential_type != CredentialType::X509 {
                CredentialType::decode(&mut list).map_err(malformed)?;
                list.opaque().map_err(malformed)?;
                continue;
            }
            let credential = Credential::decode(&mut list).map_err(malformed)?;
            let credential = X509Credential::from_credential(&credential)?
                .expect("an x509 credential decodes as one");
            credential.check_binding(signature_key)?;
            self.verifier.verify(&credential, &check)?;
        }
        Ok(())
    }
}

impl ExtensionHandler for X509Rules {
    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.check(leaf, check).map(|_| ())
    }

    /// An `x509` credential may be replaced only by another that the
    /// verifier accepts as its successor; a credential of another type
    /// would drop the identity the chain binds. Only the credentials are
    /// decoded here: the core validates `new` as a leaf on its own, and
    /// `old` is not validated again.
    fn validate_successor(
        &self,
        old: &LeafNode,
        new: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let Some(old) = X509Credential::from_credential(&old.credential)? else {
            return Ok(());
        };
        let new = X509Credential::from_credential(&new.credential)?
            .ok_or("an x509 credential replaced by another type")?;
        self.verifier.successor(&old, &new, check)
    }

    /// `x509` credentials in `external_senders` are checked as leaves'
    /// credentials are, when the list is introduced or changed.
    fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> emls::Result<()> {
        self.check_external_senders(epoch)
            .map_err(|r| emls::Error::Check(emls::Check::AddOnRule(r)))
    }
}

/// Registers `rules` with `registry` as the handler of `x509`
/// credentials.
pub fn register(registry: &mut Registry, rules: X509Rules) {
    registry.register_credential_handler(CredentialType::X509, Arc::new(rules));
}
