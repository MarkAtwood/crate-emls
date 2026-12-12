//! X.509 credentials across emls and mls-rs (RFC 9420 §5.3): every
//! member presents a certificate for its Ed25519 signature key from one
//! test CA. emls checks them with `emls-x509` and a verifier that accepts
//! what the CA signed; mls-rs with `mls-rs-identity-x509` and
//! RustCrypto's validator, rooted at the CA's self-signed certificate.
//! Each side joins the other's group and commits, and every member agrees
//! on the epoch authenticator and an exported secret after every step.

mod common;

use common::*;
use core::str::FromStr;
use der::Encode;
use der::asn1::{BitString, ObjectIdentifier};
use ed25519_dalek::{Signature, SigningKey, Verifier};
use emls::group::CommitOptions;
use emls::messages::{Credential, CredentialType, Proposal};
use emls::registry::{LeafCheck, Registry};
use emls_test_vectors::TestRng;
use emls_x509::{ChainVerifier, X509Credential, X509Rules};
use mls_rs::client_builder::MlsConfig;
use mls_rs::identity::SigningIdentity;
use mls_rs::time::MlsTime;
use mls_rs::{CipherSuiteProvider, Client, CryptoProvider};
use mls_rs_crypto_rustcrypto::x509::{X509Reader, X509Validator};
use mls_rs_identity_x509::{
    CertificateChain, DerCertificate, SubjectIdentityExtractor, X509IdentityProvider,
};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{
    AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate};

/// The test CA's name.
const CA_NAME: &str = "CN=Interop CA";

/// The test CA's key.
fn ca_key() -> SigningKey {
    SigningKey::from_bytes(&[9; 32])
}

/// `id-Ed25519` (RFC 8410).
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// The SubjectPublicKeyInfo of the Ed25519 key `key`.
fn ed25519_spki(key: &[u8]) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ED25519,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(key).expect("a key"),
    }
}

/// A builder profile issuing from the test CA to `subject`.
struct Issue {
    /// The subject.
    subject: Name,
}

impl BuilderProfile for Issue {
    fn get_issuer(&self, _subject: &Name) -> Name {
        Name::from_str(CA_NAME).expect("a name")
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<x509_cert::ext::Extension>> {
        Ok(Vec::new())
    }
}

/// The validity of every test certificate: from 2023 on, covering both
/// [`NOW`] and the system clock, which mls-rs reads where no time is
/// given.
fn validity() -> Validity {
    Validity::new(
        Time::from_str("2023-01-01T00:00:00Z").expect("a time"),
        Time::INFINITY,
    )
}

/// The test CA's self-signed certificate, a CA by its basic constraints
/// and allowed to sign certificates by its key usage (RFC 5280 §4.2.1.9,
/// §4.2.1.3), as mls-rs's validator requires of a root.
fn ca_certificate() -> Vec<u8> {
    let mut builder = CertificateBuilder::new(
        Issue {
            subject: Name::from_str(CA_NAME).expect("a name"),
        },
        SerialNumber::from(1u32),
        validity(),
        ed25519_spki(ca_key().verifying_key().as_bytes()),
    )
    .expect("a builder");
    builder
        .add_extension(&BasicConstraints {
            ca: true,
            path_len_constraint: None,
        })
        .expect("an extension");
    builder
        .add_extension(&KeyUsage(KeyUsages::KeyCertSign.into()))
        .expect("an extension");
    let certificate: Certificate = builder
        .build::<_, Signature>(&ca_key())
        .expect("a certificate");
    certificate.to_der().expect("encodes")
}

/// A certificate from the test CA for the Ed25519 key `key`, with common
/// name `name`, which both sides take as the identity.
fn issue(key: &[u8], serial: u32, name: &str) -> Vec<u8> {
    let builder = CertificateBuilder::new(
        Issue {
            subject: Name::from_str(&format!("CN={name}")).expect("a name"),
        },
        SerialNumber::from(serial),
        validity(),
        ed25519_spki(key),
    )
    .expect("a builder");
    let certificate: Certificate = builder
        .build::<_, Signature>(&ca_key())
        .expect("a certificate");
    certificate.to_der().expect("encodes")
}

/// The emls verifier: the test CA must have signed the end entity.
#[derive(Debug)]
struct CaVerifier;

impl ChainVerifier for CaVerifier {
    fn verify(
        &self,
        credential: &X509Credential,
        _check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        let ee = <Certificate as der::Decode<'_>>::from_der(credential.end_entity_der())
            .expect("from_credential parsed it");
        if ee.tbs_certificate().issuer() != &Name::from_str(CA_NAME).expect("a name") {
            return Err("not issued by the test CA".into());
        }
        let signature = Signature::from_slice(ee.signature().raw_bytes())
            .map_err(|_| "a malformed signature")?;
        let tbs = ee.tbs_certificate().to_der().expect("encodes");
        ca_key()
            .verifying_key()
            .verify(&tbs, &signature)
            .map_err(|_| "not signed by the test CA".into())
    }
}

/// A registry checking `x509` credentials.
fn x509_registry() -> Registry {
    let mut registry = Registry::new();
    emls_x509::register(
        &mut registry,
        X509Rules::new(std::sync::Arc::new(CaVerifier)),
    );
    registry
}

/// An emls member `name` with a certificate for its key.
fn emls_member(rng: &mut TestRng, name: &'static str, serial: u32) -> Emls {
    let mut member = Emls::new(rng, name);
    let cert_data = issue(&member.public, serial, name);
    member.other_credential = Some(Credential::X509 {
        certificates: vec![emls::messages::Certificate { cert_data }],
    });
    member.capabilities.credentials = vec![CredentialType::X509];
    member
}

/// An mls-rs client `name` with a certificate for its key, validating
/// others' against the test CA.
fn mls_rs_member(name: &str, serial: u32) -> Client<impl MlsConfig + use<>> {
    let crypto = rustcrypto();
    let cs = crypto
        .cipher_suite_provider(mls_rs_suite(SUITE_1))
        .expect("suite 1");
    let (secret, public) = cs.signature_key_generate().expect("key generation");
    let chain = CertificateChain::from(vec![DerCertificate::new(issue(
        public.as_bytes(),
        serial,
        name,
    ))]);
    let identity = SigningIdentity::new(chain.into_credential(), public);
    let validator =
        X509Validator::new(vec![DerCertificate::new(ca_certificate())]).expect("a validator");
    Client::builder()
        .identity_provider(X509IdentityProvider::new(
            SubjectIdentityExtractor::new(X509Reader::new()),
            validator,
        ))
        .crypto_provider(crypto)
        .signing_identity(identity, secret, mls_rs_suite(SUITE_1))
        .build()
}

/// X.509 credentials from one CA interoperate: emls creates a group and
/// adds an mls-rs member, each checking the other's certificate; both
/// commit with paths; the mls-rs member adds an emls member and another
/// mls-rs member; the new emls member commits with a path; emls removes
/// the new mls-rs member.
#[test]
fn x509_credentials_both_ways() {
    let registry = x509_registry();
    let env = env(&registry);
    let rng = &mut TestRng::new(501);
    let mut alice = emls_member(rng, "alice", 10);
    alice.create(&env, rng, b"x509");
    let bob = mls_rs_member("bob", 11);
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs accepts emls's certificate");
    agree(&[&alice, &bob_group]);

    let (commit, _) = mls_rs_commit(&mut bob_group);
    alice.process(&env, &commit);
    agree(&[&alice, &bob_group]);

    let mut carol = emls_member(rng, "carol", 12);
    let (carol_kp, carol_private) = carol.mls_rs_key_package(&env, rng);
    let dave = mls_rs_member("dave", 13);
    let dave_kp = dave
        .generate_key_package_message(Default::default(), Default::default(), mls_rs_now())
        .expect("KeyPackage");
    let out = bob_group
        .commit_builder()
        .add_member(carol_kp)
        .expect("adds emls")
        .add_member(dave_kp)
        .expect("adds mls-rs")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("commits");
    bob_group.apply_pending_commit().expect("merges");
    alice.process(&env, &to_emls(&out.commit_message));
    let welcome = &out.welcome_messages[0];
    carol.join(&env, &to_emls(welcome), &carol_private);
    let (mut dave_group, _) = dave.join_group(None, welcome, mls_rs_now()).expect("joins");
    agree(&[&alice, &carol, &bob_group, &dave_group]);

    let (commit, _) = carol.commit(&env, rng, CommitOptions::default());
    alice.process(&env, &commit);
    mls_rs_receive(&mut bob_group, &commit);
    mls_rs_receive(&mut dave_group, &commit);
    agree(&[&alice, &carol, &bob_group, &dave_group]);

    let (commit, _) = alice.commit_proposals(
        &env,
        rng,
        vec![Proposal::Remove(emls::tree::LeafIndex(
            dave_group.current_member_index(),
        ))],
    );
    carol.process(&env, &commit);
    mls_rs_receive(&mut bob_group, &commit);
    assert!(removed(mls_rs_receive(&mut dave_group, &commit)));
    agree(&[&alice, &carol, &bob_group]);
}
