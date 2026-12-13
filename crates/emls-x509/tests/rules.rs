//! The `x509` credential's rules on real groups. Certificates are issued
//! by a test CA with an Ed25519 key, and the test verifier accepts a
//! certificate if the CA signed it, its serial number is at least the
//! verifier's minimum, a stand-in for revocation, and it is valid at the
//! time of the check, except in a tree a client joins.

extern crate alloc;

use alloc::sync::Arc;
use core::str::FromStr;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

use der::Encode;
use der::asn1::{BitString, Ia5String, ObjectIdentifier};
use ed25519_dalek::{Signature, SigningKey, Verifier};
use emls::error::Check;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, LeafChange, NoPsks};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, CredentialType, Extension, ExtensionType, Extensions,
    ExternalSender, Lifetime, MlsMessage, MlsMessageBody, Proposal,
};
use emls::registry::{LeafCheck, LeafOrigin, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::{LeafIndex, TreeError};
use emls::{Env, Error};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use emls_x509::{ChainVerifier, X509Credential, X509Error, X509Rules};
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::ext::pkix::SubjectAltName;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{
    AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate};

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The test CA's name.
const CA_NAME: &str = "CN=Test CA";

/// The test CA's key.
fn ca() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

/// The test verifier: the test CA must have signed the end entity, whose
/// serial number must be at least `min_serial`, and which must be valid at
/// the time of the check unless it is in a tree a client joins, where a
/// member's certificate may have expired since it was added.
#[derive(Debug)]
struct TestVerifier {
    /// The lowest serial number accepted.
    min_serial: AtomicU32,
    /// The chain checks made, one bit for each origin and time (see
    /// [`check_bit`]).
    checks: AtomicU64,
    /// The successor checks made, likewise.
    successors: AtomicU64,
}

/// The time of the tests' later checks.
const LATE: u64 = 7200;

/// The bit of [`TestVerifier::checks`] that records a check of `origin` at
/// `now`: one bit for time 1, the tests' early time, one for [`LATE`],
/// and one for any other.
fn check_bit(origin: LeafOrigin, now: u64) -> u64 {
    let origin = match origin {
        LeafOrigin::KeyPackage => 0,
        LeafOrigin::Add => 1,
        LeafOrigin::Update => 2,
        LeafOrigin::Commit => 3,
        LeafOrigin::ExternalCommit => 4,
        LeafOrigin::Tree => 5,
        LeafOrigin::NewGroup => 6,
        LeafOrigin::ExternalSender => 7,
        LeafOrigin::ReceivedExternalSender => 8,
        _ => 9,
    };
    let time = match now {
        1 => 0,
        LATE => 1,
        _ => 2,
    };
    1 << (origin * 3 + time)
}

impl TestVerifier {
    /// A verifier accepting every serial number.
    const fn new() -> Self {
        Self {
            min_serial: AtomicU32::new(0),
            checks: AtomicU64::new(0),
            successors: AtomicU64::new(0),
        }
    }

    /// Returns whether a chain check of `origin` at `now` was made.
    fn checked(&self, origin: LeafOrigin, now: u64) -> bool {
        self.checks.load(Ordering::Relaxed) & check_bit(origin, now) != 0
    }

    /// Returns whether a successor check of `origin` at `now` was made.
    fn checked_successor(&self, origin: LeafOrigin, now: u64) -> bool {
        self.successors.load(Ordering::Relaxed) & check_bit(origin, now) != 0
    }
}

impl ChainVerifier for TestVerifier {
    fn verify(
        &self,
        credential: &X509Credential,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.checks
            .fetch_or(check_bit(check.origin, check.now), Ordering::Relaxed);
        let ee = <Certificate as der::Decode<'_>>::from_der(credential.end_entity_der())
            .expect("from_credential parsed it");
        if ee.tbs_certificate().issuer() != &Name::from_str(CA_NAME).expect("a name") {
            return Err("not issued by the test CA".into());
        }
        let signature = Signature::from_slice(ee.signature().raw_bytes())
            .map_err(|_| "a malformed signature")?;
        let tbs = ee.tbs_certificate().to_der().expect("encodes");
        ca().verifying_key()
            .verify(&tbs, &signature)
            .map_err(|_| "not signed by the test CA")?;
        let serial = ee.tbs_certificate().serial_number().as_bytes();
        let serial = serial.iter().fold(0u32, |n, b| {
            n.saturating_mul(256).saturating_add(u32::from(*b))
        });
        if serial < self.min_serial.load(Ordering::Relaxed) {
            return Err("a certificate below the minimum serial number".into());
        }
        let validity = ee.tbs_certificate().validity();
        let valid = validity.not_before.to_unix_duration().as_secs() <= check.now
            && check.now <= validity.not_after.to_unix_duration().as_secs();
        if !valid
            && !matches!(
                check.origin,
                LeafOrigin::Tree | LeafOrigin::ReceivedExternalSender
            )
        {
            return Err("a certificate outside its validity period".into());
        }
        Ok(())
    }

    /// The default rule, same identifiers, recording the check.
    fn successor(
        &self,
        old: &X509Credential,
        new: &X509Credential,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        self.successors
            .fetch_or(check_bit(check.origin, check.now), Ordering::Relaxed);
        if old.identifiers()? == new.identifiers()? {
            Ok(())
        } else {
            Err("an x509 credential replaced by one with other identifiers".into())
        }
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

/// `id-Ed25519`.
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

/// A certificate from the test CA for `spki`, with serial number
/// `serial`, subject `subject` and URI subject alternative names `uris`,
/// valid from the Unix epoch on.
fn issue(spki: SubjectPublicKeyInfoOwned, serial: u32, subject: &str, uris: &[&str]) -> Vec<u8> {
    issue_until(spki, serial, subject, uris, Time::INFINITY)
}

/// A certificate as [`issue`] makes, valid until `not_after`.
fn issue_until(
    spki: SubjectPublicKeyInfoOwned,
    serial: u32,
    subject: &str,
    uris: &[&str],
    not_after: Time,
) -> Vec<u8> {
    let mut builder = CertificateBuilder::new(
        Issue {
            // An empty subject is the empty RDN sequence, which RFC 4514
            // text cannot write.
            subject: if subject.is_empty() {
                Name::default()
            } else {
                Name::from_str(subject).expect("a name")
            },
        },
        SerialNumber::from(serial),
        Validity::new(
            Time::from_str("1970-01-01T00:00:00Z").expect("a time"),
            not_after,
        ),
        spki,
    )
    .expect("a builder");
    if !uris.is_empty() {
        builder
            .add_extension(&SubjectAltName(
                uris.iter()
                    .map(|u| {
                        GeneralName::UniformResourceIdentifier(Ia5String::new(u).expect("ASCII"))
                    })
                    .collect(),
            ))
            .expect("an extension");
    }
    let certificate: Certificate = builder.build::<_, Signature>(&ca()).expect("a certificate");
    certificate.to_der().expect("encodes")
}

/// An `x509` credential holding `certificates`.
fn credential(certificates: Vec<Vec<u8>>) -> Credential {
    Credential::X509 {
        certificates: certificates
            .into_iter()
            .map(|cert_data| emls::messages::Certificate { cert_data })
            .collect(),
    }
}

/// The suite most tests use.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The operations of `suite`.
fn ops(suite: CipherSuite) -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(suite)
        .expect("an implemented suite")
}

/// A registry with the rules of `verifier`.
fn registry(verifier: Arc<TestVerifier>) -> Registry {
    let mut registry = Registry::new();
    emls_x509::register(&mut registry, X509Rules::new(verifier));
    registry
}

/// Capabilities supporting x509 and basic credentials.
fn capabilities() -> Capabilities {
    Capabilities {
        credentials: vec![CredentialType::X509, CredentialType::BASIC],
        ..Capabilities::default()
    }
}

/// A device: its signature key pair, in `suite`.
struct Device {
    /// The suite.
    suite: CipherSuite,
    /// The private key.
    sig: SignaturePrivateKey,
    /// The public key.
    public: Vec<u8>,
}

/// A new device key in `suite`.
fn device(rng: &mut TestRng, suite: CipherSuite) -> Device {
    let (sig, public) = ops(suite).signature_key_pair(rng).expect("key generation");
    Device { suite, sig, public }
}

/// A member.
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
    /// Its suite.
    suite: CipherSuite,
}

impl Member {
    /// Commits `proposals` and a new credential `leaf_credential`, if
    /// any, then merges; returns the commit and the Welcome.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposals: Vec<Proposal>,
        leaf_credential: Option<Credential>,
    ) -> emls::Result<(MlsMessage, Option<MlsMessage>)> {
        let options = CommitOptions {
            proposals,
            leaf: leaf_credential.map(|credential| LeafChange {
                credential: Some(credential),
                ..LeafChange::default()
            }),
            ..CommitOptions::default()
        };
        let step = self.group.commit(env, rng, options, &NoPsks)?;
        let out = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(self.suite),
                key: &self.sig,
            },
        )?;
        let _ = self.group.merge(out.staged).expect("merges");
        Ok((out.message, out.welcome))
    }
}

/// A KeyPackage for `device` with `credential`.
fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    device: &Device,
    credential: Credential,
) -> emls::Result<NewKeyPackage> {
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: device.suite,
            credential,
            signature_key: device.public.clone(),
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )?;
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(device.suite),
            key: &device.sig,
        },
    )
}

/// Creates a group for `device` with `credential`.
fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    device: &Device,
    credential: Credential,
) -> emls::Result<Member> {
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"x509".to_vec(),
            cipher_suite: device.suite,
            credential,
            signature_key: device.public.clone(),
            capabilities: capabilities(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )?;
    let group = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(device.suite),
            key: &device.sig,
        },
    )?
    .group;
    Ok(Member {
        group,
        sig: device.sig.clone(),
        suite: device.suite,
    })
}

/// Joins from a Welcome message.
fn join(
    env: &Env<'_>,
    welcome: MlsMessage,
    kp: &NewKeyPackage,
    device: &Device,
) -> emls::Result<Member> {
    let MlsMessageBody::Welcome(welcome) = welcome.body else {
        panic!("a Welcome message")
    };
    let group = Group::join(
        env,
        &welcome,
        JoinInput {
            key_package: &kp.key_package,
            private: &kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &NoPsks,
    )?
    .group;
    Ok(Member {
        group,
        sig: device.sig.clone(),
        suite: device.suite,
    })
}

/// Returns the reason an add-on rule gave for refusing `result`: as an
/// invalid leaf, or as an invalid successor.
#[track_caller]
fn refused<T>(result: emls::Result<T>) -> emls::error::Refusal {
    match result {
        Err(
            Error::Check(Check::AddOnRule(reason))
            | Error::Tree(TreeError::Rejected { reason, .. }),
        ) => reason,
        Err(e) => panic!("refused with {e:?}, not an add-on rule"),
        Ok(_) => panic!("accepted"),
    }
}

/// Alice creates a group with a certificate for her key and adds Bob,
/// who has one for his; Bob joins, checking Alice's leaf in the tree.
/// Returns both members and Bob's device.
fn alice_and_bob(env: &Env<'_>, rng: &mut TestRng) -> (Member, Member, Device, Device) {
    let alice = device(rng, SUITE);
    let bob = device(rng, SUITE);
    let mut a = create(
        env,
        rng,
        &alice,
        credential(vec![issue(
            ed25519_spki(&alice.public),
            1,
            "CN=Alice",
            &["mimi://example.com/u/alice"],
        )]),
    )
    .expect("Alice's certificate binds her key");
    let kp = key_package(
        env,
        rng,
        &bob,
        credential(vec![issue(
            ed25519_spki(&bob.public),
            1,
            "CN=Bob",
            &["mimi://example.com/u/bob"],
        )]),
    )
    .expect("Bob's certificate binds his key");
    let (_, welcome) = a
        .commit(
            env,
            rng,
            vec![Proposal::Add(Box::new(kp.key_package.clone()))],
            None,
        )
        .expect("adds Bob");
    let b = join(env, welcome.expect("an Add makes a Welcome"), &kp, &bob).expect("Bob joins");
    (a, b, alice, bob)
}

/// Members whose certificates bind their keys form a group, and the
/// joiner accepts the creator's leaf.
#[test]
fn bound_certificates_form_a_group() {
    let verifier = Arc::new(TestVerifier::new());
    let registry = registry(verifier.clone());
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(1);
    let (a, b, _, _) = alice_and_bob(&env, rng);
    assert_eq!(a.group.epoch_authenticator(), b.group.epoch_authenticator());
}

/// A KeyPackage is refused when its certificate's key is not the leaf's,
/// when it has no certificate, when a certificate is not canonical DER,
/// and when the verifier refuses the chain; the crate's own refusals
/// carry the typed [`X509Error`].
#[test]
fn malformed_unbound_or_unverified_credentials_are_refused() {
    let verifier = Arc::new(TestVerifier::new());
    let registry = registry(verifier.clone());
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(2);
    let bob = device(rng, SUITE);
    let other = device(rng, SUITE);

    assert_eq!(
        refused(key_package(
            &env,
            rng,
            &bob,
            credential(vec![issue(ed25519_spki(&other.public), 1, "CN=Bob", &[])]),
        )),
        "an end-entity key that is not the leaf's signature key"
    );
    let empty = refused(key_package(&env, rng, &bob, credential(Vec::new())));
    assert_eq!(empty, "an x509 credential without certificates");
    assert_eq!(
        empty.downcast_ref::<X509Error>(),
        Some(&X509Error::NoCertificates)
    );
    // A length in more octets than it needs is not DER.
    let good = issue(ed25519_spki(&bob.public), 1, "CN=Bob", &[]);
    let (length, body) = match good[1] {
        0x81 => (usize::from(good[2]), &good[3..]),
        0x82 => (usize::from(good[2]) << 8 | usize::from(good[3]), &good[4..]),
        other => panic!("an unexpected length octet {other:#x}"),
    };
    let mut not_der = vec![0x30, 0x83, 0, (length >> 8) as u8, length as u8];
    not_der.extend_from_slice(body);
    assert_eq!(
        refused(key_package(&env, rng, &bob, credential(vec![not_der]))),
        "an x509 credential with a malformed certificate"
    );
    // An extension's `critical` written out as FALSE, its DEFAULT: the
    // parser reads it, but DER omits a DEFAULT value, so it re-encodes
    // shorter.
    let named = issue(
        ed25519_spki(&bob.public),
        1,
        "CN=Bob",
        &["https://bob.example"],
    );
    let explicit = refused(key_package(
        &env,
        rng,
        &bob,
        credential(vec![with_explicit_noncritical(&named)]),
    ));
    assert_eq!(
        explicit.downcast_ref::<X509Error>(),
        Some(&X509Error::NotCanonical)
    );
    let mut forged = good.clone();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert_eq!(
        refused(key_package(&env, rng, &bob, credential(vec![forged]))),
        "not signed by the test CA"
    );
}

/// Splits the DER TLV at the start of `der` into its tag, its content and
/// what follows it. Lengths up to two octets, as the test certificates
/// use.
fn tlv(der: &[u8]) -> (u8, &[u8], &[u8]) {
    let (len, header) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        0x81 => (usize::from(der[2]), 3),
        0x82 => (usize::from(der[2]) << 8 | usize::from(der[3]), 4),
        other => panic!("an unexpected length octet {other:#x}"),
    };
    (der[0], &der[header..header + len], &der[header + len..])
}

/// Returns the whole TLVs that `content` holds, in order.
fn children(mut content: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    while !content.is_empty() {
        let (_, _, rest) = tlv(content);
        out.push(&content[..content.len() - rest.len()]);
        content = rest;
    }
    out
}

/// Encodes a TLV of `tag` around `content`, with a minimal DER length.
fn encode_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n if n < 0x80 => out.push(n as u8),
        n if n < 0x100 => out.extend([0x81, n as u8]),
        n => out.extend([0x82, (n >> 8) as u8, n as u8]),
    }
    out.extend_from_slice(content);
    out
}

/// Returns `certificate` with its extensions, as whole TLVs, changed by
/// `edit`, and every enclosing length fixed; the signature no longer
/// covers it.
fn with_extensions(certificate: &[u8], edit: impl FnOnce(&mut Vec<Vec<u8>>)) -> Vec<u8> {
    let (cert_tag, cert, _) = tlv(certificate);
    let parts = children(cert);
    let (tbs_tag, tbs, _) = tlv(parts[0]);
    let mut tbs_children: Vec<Vec<u8>> = children(tbs).into_iter().map(<[u8]>::to_vec).collect();
    let at = tbs_children
        .iter()
        .position(|c| c[0] == 0xa3)
        .expect("the certificate has extensions");
    let (_, wrapper, _) = tlv(&tbs_children[at]);
    let (list_tag, list, _) = tlv(wrapper);
    let mut extensions: Vec<Vec<u8>> = children(list).into_iter().map(<[u8]>::to_vec).collect();
    edit(&mut extensions);
    tbs_children[at] = encode_tlv(0xa3, &encode_tlv(list_tag, &extensions.concat()));
    let mut cert_content = encode_tlv(tbs_tag, &tbs_children.concat());
    cert_content.extend(parts[1..].concat());
    encode_tlv(cert_tag, &cert_content)
}

/// Returns `certificate` with an explicit `critical FALSE` in its first
/// extension that omits `critical`.
fn with_explicit_noncritical(certificate: &[u8]) -> Vec<u8> {
    with_extensions(certificate, |extensions| {
        let which = extensions
            .iter()
            .position(|e| children(tlv(e).1).len() == 2)
            .expect("an extension without `critical`");
        let (tag, ext, _) = tlv(&extensions[which]);
        let fields = children(ext);
        let mut content = fields[0].to_vec();
        content.extend([0x01, 0x01, 0x00]);
        content.extend_from_slice(fields[1]);
        extensions[which] = encode_tlv(tag, &content);
    })
}

/// The DER of the subjectAltName extension's OID, 2.5.29.17.
const SAN_OID: [u8; 5] = [0x06, 0x03, 0x55, 0x1d, 0x11];

/// The position of the subjectAltName extension among `extensions`.
fn san_at(extensions: &[Vec<u8>]) -> usize {
    extensions
        .iter()
        .position(|e| tlv(e).1.starts_with(&SAN_OID))
        .expect("the certificate names URIs")
}

/// A certificate whose subjectAltName extension is repeated, or whose
/// value is not GeneralNames, presents no identifiers: the default
/// successor rule compares them, so neither is guessed.
#[test]
fn malformed_names_are_refused() {
    let rng = &mut TestRng::new(5);
    let bob = device(rng, SUITE);
    let named = issue(
        ed25519_spki(&bob.public),
        1,
        "CN=Bob",
        &["https://bob.example"],
    );
    let repeated = with_extensions(&named, |extensions| {
        let san = extensions[san_at(extensions)].clone();
        extensions.push(san);
    });
    let garbled = with_extensions(&named, |extensions| {
        let at = san_at(extensions);
        let mut content = SAN_OID.to_vec();
        content.extend(encode_tlv(0x04, &[0xff]));
        extensions[at] = encode_tlv(0x30, &content);
    });
    for (what, der) in [("repeated", repeated), ("garbled", garbled)] {
        let parsed = X509Credential::from_credential(&credential(vec![der]))
            .expect("the certificate parses")
            .expect("an x509 credential");
        assert_eq!(
            parsed.identifiers(),
            Err(X509Error::MalformedNames),
            "{what}"
        );
    }
}

/// A member may replace its certificate with one presenting the same
/// names, even after the verifier stops accepting the old one, and the
/// other member follows; a certificate with other names, or a credential
/// of another type, is not a valid successor (RFC 9420 §5.3.1).
#[test]
fn a_successor_presents_the_same_names() {
    let verifier = Arc::new(TestVerifier::new());
    let registry = registry(verifier.clone());
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(3);
    let (mut a, mut b, alice, _) = alice_and_bob(&env, rng);
    let alice_cert = |serial, uris: &[&str]| {
        credential(vec![issue(
            ed25519_spki(&alice.public),
            serial,
            "CN=Alice",
            uris,
        )])
    };

    // Alice's first certificate is no longer accepted.
    verifier.min_serial.store(2, Ordering::Relaxed);
    let renewed = alice_cert(2, &["mimi://example.com/u/alice"]);
    let (commit, _) = a
        .commit(&env, rng, Vec::new(), Some(renewed.clone()))
        .expect("a renewed certificate with the same names");
    let _ = b
        .group
        .process(&env, &commit, &NoPsks)
        .expect("Bob follows");
    assert_eq!(
        b.group
            .state()
            .tree()
            .leaf(LeafIndex(0))
            .map(|l| &l.credential),
        Some(&renewed)
    );

    assert_eq!(
        refused(a.commit(
            &env,
            rng,
            Vec::new(),
            Some(alice_cert(3, &["mimi://example.com/u/mallory"])),
        )),
        "an x509 credential replaced by one with other identifiers"
    );
    assert_eq!(
        refused(a.commit(
            &env,
            rng,
            Vec::new(),
            Some(Credential::Basic {
                identity: b"alice".to_vec(),
            }),
        )),
        "an x509 credential replaced by another type"
    );
    assert_eq!(
        refused(a.commit(
            &env,
            rng,
            Vec::new(),
            Some(alice_cert(1, &["mimi://example.com/u/alice"])),
        )),
        "a certificate below the minimum serial number"
    );
}

/// The verifier checks certificates at the caller's time, `Env::now`,
/// and knows why each leaf is checked. Bob's certificate expires an hour
/// after the Unix epoch. Within that hour his KeyPackage is made and
/// added; later, the same KeyPackage is refused, both on its own and in
/// an Add, though its own lifetime has not ended. Carol joins later still,
/// and accepts Bob's expired certificate in the tree, which the verifier
/// exempts; Bob then renews his certificate by commit, which the others
/// check at their time and follow.
#[test]
fn certificates_are_checked_at_the_callers_time() {
    let verifier = Arc::new(TestVerifier::new());
    let registry = registry(verifier.clone());
    let early = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let late = Env { now: LATE, ..early };
    let rng = &mut TestRng::new(5);
    let alice = device(rng, SUITE);
    let bob = device(rng, SUITE);
    let carol = device(rng, SUITE);
    let names = |who: &str| [format!("mimi://example.com/u/{who}")];
    let cert = |device: &Device, who: &str, not_after: Time| {
        let names = names(who);
        let uris: Vec<&str> = names.iter().map(String::as_str).collect();
        credential(vec![issue_until(
            ed25519_spki(&device.public),
            1,
            &format!("CN={who}"),
            &uris,
            not_after,
        )])
    };
    let in_an_hour = Time::from_str("1970-01-01T01:00:00Z").expect("a time");
    let mut a = create(&early, rng, &alice, cert(&alice, "alice", Time::INFINITY))
        .expect("Alice's certificate is valid");
    let bob_kp = key_package(&early, rng, &bob, cert(&bob, "bob", in_an_hour))
        .expect("Bob's certificate is valid within the hour");
    assert!(verifier.checked(LeafOrigin::NewGroup, 1));
    assert!(verifier.checked(LeafOrigin::KeyPackage, 1));

    let expired = "a certificate outside its validity period";
    assert_eq!(
        refused(key_package(&late, rng, &bob, cert(&bob, "bob", in_an_hour))),
        expired
    );
    assert_eq!(
        refused(a.commit(
            &late,
            rng,
            vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            None,
        )),
        expired
    );
    assert!(verifier.checked(LeafOrigin::Add, LATE));

    let (_, welcome) = a
        .commit(
            &early,
            rng,
            vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            None,
        )
        .expect("Alice adds Bob within the hour");
    let mut b = join(
        &early,
        welcome.expect("an Add makes a Welcome"),
        &bob_kp,
        &bob,
    )
    .expect("Bob joins");

    let carol_kp = key_package(&late, rng, &carol, cert(&carol, "carol", Time::INFINITY))
        .expect("Carol's certificate is valid");
    let (commit, welcome) = a
        .commit(
            &late,
            rng,
            vec![Proposal::Add(Box::new(carol_kp.key_package.clone()))],
            None,
        )
        .expect("Alice adds Carol");
    let _ = b
        .group
        .process(&late, &commit, &NoPsks)
        .expect("Bob follows");
    let mut c = join(
        &late,
        welcome.expect("an Add makes a Welcome"),
        &carol_kp,
        &carol,
    )
    .expect("Carol accepts Bob's expired certificate in the tree");
    assert!(verifier.checked(LeafOrigin::Tree, LATE));

    let (commit, _) = b
        .commit(
            &late,
            rng,
            Vec::new(),
            Some(cert(&bob, "bob", Time::INFINITY)),
        )
        .expect("Bob renews his certificate");
    assert!(verifier.checked(LeafOrigin::Commit, LATE));
    assert!(verifier.checked_successor(LeafOrigin::Commit, LATE));
    for member in [&mut a, &mut c] {
        let _ = member
            .group
            .process(&late, &commit, &NoPsks)
            .expect("the others follow");
    }
    assert_eq!(a.group.epoch_authenticator(), c.group.epoch_authenticator());
}

/// Identifiers are a set: the same names in another order identify the
/// same member, and a certificate without names is identified by its
/// subject.
#[test]
fn identifiers_are_the_names_as_a_set() {
    let key = [9; 32];
    let parse = |der: Vec<u8>| {
        X509Credential::from_credential(&credential(vec![der]))
            .expect("decodes")
            .expect("an x509 credential")
    };
    let ab = parse(issue(ed25519_spki(&key), 1, "CN=A", &["a:1", "b:2"]));
    let ba = parse(issue(ed25519_spki(&key), 2, "CN=B", &["b:2", "a:1"]));
    assert_eq!(ab.identifiers(), ba.identifiers());
    assert_eq!(ab.uris().expect("names"), ["a:1", "b:2"]);
    let subject_a = parse(issue(ed25519_spki(&key), 3, "CN=A", &[]));
    let subject_b = parse(issue(ed25519_spki(&key), 4, "CN=B", &[]));
    assert_eq!(subject_a.identifiers().expect("names").len(), 1);
    assert_ne!(subject_a.identifiers(), subject_b.identifiers());
    assert_ne!(subject_a.identifiers(), ab.identifiers());
    // RFC 5280 §4.1.2.6: an empty subject needs alternative names; a
    // certificate with neither presents no identity, rather than the
    // same empty one as every other such certificate.
    let nameless = parse(issue(ed25519_spki(&key), 5, "", &[]));
    assert_eq!(nameless.identifiers(), Err(X509Error::NoIdentifiers));
    assert!(
        parse(issue(ed25519_spki(&key), 6, "", &["a:1"]))
            .identifiers()
            .is_ok()
    );
}

/// The end entity is available as the DER received, end entity first,
/// without x509-cert 0.3 in the API; with the `x509-cert-03` feature,
/// the parsed end entity encodes to that same DER.
#[test]
fn the_end_entity_is_its_received_der() {
    let ee = issue(ed25519_spki(&[9; 32]), 1, "CN=A", &["a:1"]);
    let ca = issue(ed25519_spki(&[8; 32]), 2, "CN=CA", &[]);
    let parsed = X509Credential::from_credential(&credential(vec![ee.clone(), ca.clone()]))
        .expect("decodes")
        .expect("an x509 credential");
    assert_eq!(parsed.end_entity_der(), ee.as_slice());
    assert_eq!(parsed.der(), [ee.clone(), ca]);
    #[cfg(feature = "x509-cert-03")]
    assert_eq!(parsed.end_entity().to_der().expect("encodes"), ee);
}

/// In the P-256 suite, a certificate binds the leaf's key when it holds
/// the same point as an `id-ecPublicKey` on `secp256r1`; the same octets
/// labelled as another curve do not bind: P-384, whose points are
/// longer, as a malformed key, and secp256k1, whose points are as long,
/// as an algorithm MLS does not sign with.
#[test]
fn a_p256_certificate_binds() {
    let verifier = Arc::new(TestVerifier::new());
    let registry = registry(verifier.clone());
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(4);
    let p256 = device(rng, CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256);
    let ec_spki = |curve: &str| SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.10045.2.1"),
            parameters: Some(
                ObjectIdentifier::new(curve)
                    .expect("an OID")
                    .to_der()
                    .and_then(|d| <der::Any as der::Decode<'_>>::from_der(&d))
                    .expect("an OID parameter"),
            ),
        },
        subject_public_key: BitString::from_bytes(&p256.public).expect("a key"),
    };
    let _ = create(
        &env,
        rng,
        &p256,
        credential(vec![issue(ec_spki("1.2.840.10045.3.1.7"), 1, "CN=P", &[])]),
    )
    .expect("a P-256 certificate binds");
    assert_eq!(
        refused(create(
            &env,
            rng,
            &p256,
            credential(vec![issue(ec_spki("1.3.132.0.34"), 1, "CN=P", &[])]),
        )),
        "a malformed end-entity key"
    );
    let secp256k1 = refused(create(
        &env,
        rng,
        &p256,
        credential(vec![issue(ec_spki("1.3.132.0.10"), 1, "CN=P", &[])]),
    ));
    assert_eq!(
        secp256k1.downcast_ref::<X509Error>(),
        Some(&X509Error::UnsupportedKey)
    );
}

/// RFC 9420 §5.3.1: an `x509` credential in an `external_senders`
/// extension a commit introduces is validated as a leaf's: its
/// certificate must bind the signature key listed with it, and the
/// verifier must accept its chain, with the origin
/// [`LeafOrigin::ExternalSender`]. The committer refuses its own commit
/// otherwise; the commit introducing a valid one is accepted by every
/// member. A client joining after the sender's certificate expired sees
/// it with the origin [`LeafOrigin::ReceivedExternalSender`], which the
/// verifier accepts expired, as it does a tree's leaves.
#[test]
fn external_sender_credentials_are_checked() {
    let verifier = Arc::new(TestVerifier::new());
    let registry = registry(verifier.clone());
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(31);
    let (mut a, mut b, _, _) = alice_and_bob(&env, rng);
    let server = device(rng, SUITE);
    let other = device(rng, SUITE);
    // A certificate for `key`, valid at time 1 until 3600 if `valid`,
    // else expired.
    let senders = |key: &[u8], valid: bool| {
        let not_after = if valid {
            Time::from_str("1970-01-01T01:00:00Z").expect("a time")
        } else {
            Time::from_str("1970-01-01T00:00:00Z").expect("a time")
        };
        let senders = vec![ExternalSender {
            signature_key: server.public.clone(),
            credential: credential(vec![issue_until(
                ed25519_spki(key),
                1,
                "CN=Server",
                &["mimi://example.com/server"],
                not_after,
            )]),
        }];
        vec![Proposal::GroupContextExtensions(Extensions(vec![
            Extension {
                extension_type: ExtensionType::EXTERNAL_SENDERS,
                extension_data: emls::emls_codec::Encode::to_bytes(&senders).expect("encodes"),
            },
        ]))]
    };

    assert_eq!(
        refused(a.commit(&env, rng, senders(&other.public, true), None)).to_string(),
        X509Error::KeyMismatch.to_string()
    );
    assert_eq!(
        refused(a.commit(&env, rng, senders(&server.public, false), None)).to_string(),
        "a certificate outside its validity period"
    );
    assert!(verifier.checked(LeafOrigin::ExternalSender, 1));

    let (commit, _) = a
        .commit(&env, rng, senders(&server.public, true), None)
        .expect("a bound, verified external sender");
    let _ = b
        .group
        .process(&env, &commit, &NoPsks)
        .expect("Bob accepts the external sender");

    // A commit that leaves the list as it is does not check it again: an
    // external sender whose certificate has since expired stays.
    let late = Env { now: LATE, ..env };
    let (commit, _) = a.commit(&late, rng, vec![], None).expect("an empty commit");
    let _ = b
        .group
        .process(&late, &commit, &NoPsks)
        .expect("Bob follows");

    let carol = device(rng, SUITE);
    let kp = key_package(
        &late,
        rng,
        &carol,
        credential(vec![issue(
            ed25519_spki(&carol.public),
            1,
            "CN=Carol",
            &["mimi://example.com/u/carol"],
        )]),
    )
    .expect("Carol's certificate binds her key");
    let (_, welcome) = a
        .commit(
            &late,
            rng,
            vec![Proposal::Add(Box::new(kp.key_package.clone()))],
            None,
        )
        .expect("Alice adds Carol");
    join(&late, welcome.expect("an Add makes a Welcome"), &kp, &carol)
        .expect("Carol joins with the expired external sender");
    assert!(verifier.checked(LeafOrigin::ReceivedExternalSender, LATE));
    assert!(!verifier.checked(LeafOrigin::ExternalSender, LATE));
}

/// A commit that changes the `external_senders` list checks only the
/// entries it adds: one the list already had was checked when it was
/// introduced, so a sender whose certificate has since expired does not
/// block adding another, while an expired sender being added is still
/// refused.
#[test]
fn a_changed_sender_list_checks_only_the_entries_it_adds() {
    let verifier = Arc::new(TestVerifier::new());
    let registry = registry(verifier.clone());
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let late = Env { now: LATE, ..env };
    let rng = &mut TestRng::new(32);
    let (mut a, mut b, _, _) = alice_and_bob(&env, rng);
    // An external sender named `name`, whose certificate is valid from
    // time 1 until `not_after`.
    let mut sender = |name: &str, not_after: &str| {
        let device = device(rng, SUITE);
        ExternalSender {
            signature_key: device.public.clone(),
            credential: credential(vec![issue_until(
                ed25519_spki(&device.public),
                1,
                &format!("CN={name}"),
                &[&format!("mimi://example.com/{name}")],
                Time::from_str(not_after).expect("a time"),
            )]),
        }
    };
    // Valid until 3600, so expired at LATE.
    let first = sender("first", "1970-01-01T01:00:00Z");
    let second = sender("second", "2100-01-01T00:00:00Z");
    let expired = sender("expired", "1970-01-01T00:00:00Z");
    let listing = |senders: Vec<ExternalSender>| {
        vec![Proposal::GroupContextExtensions(Extensions(vec![
            Extension {
                extension_type: ExtensionType::EXTERNAL_SENDERS,
                extension_data: emls::emls_codec::Encode::to_bytes(&senders)
                    .expect("external senders encode"),
            },
        ]))]
    };

    let (commit, _) = a
        .commit(&env, rng, listing(vec![first.clone()]), None)
        .expect("the first sender is valid when listed");
    let _ = b
        .group
        .process(&env, &commit, &NoPsks)
        .expect("Bob accepts the first sender");

    let (commit, _) = a
        .commit(
            &late,
            rng,
            listing(vec![first.clone(), second.clone()]),
            None,
        )
        .expect("the kept first sender is not checked again");
    let _ = b
        .group
        .process(&late, &commit, &NoPsks)
        .expect("Bob accepts the second sender beside the expired first");
    assert!(verifier.checked(LeafOrigin::ExternalSender, LATE));

    assert_eq!(
        refused(a.commit(&late, rng, listing(vec![first, second, expired]), None)).to_string(),
        "a certificate outside its validity period"
    );
}
