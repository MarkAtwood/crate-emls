//! Tests of credential verification through the binding API: a foreign
//! `CredentialVerifier` implemented outside the crate, as a Kotlin one
//! would be, and the built-in X.509 chain verifier over trust anchors.
//!
//! Certificates are issued here: a root CA with an Ed25519 key, an
//! intermediate CA with a P-256 key (so a chain checks both an EdDSA and an
//! ECDSA signature), and end entities with the members' Ed25519 MLS keys.
#![expect(
    clippy::disallowed_types,
    reason = "the test verifier is shared with the bindings, which require Sync"
)]

use emls_uniffi::{
    CallbackError, ChangeSet, ChangeWriter, CommitOptions, Credential, CredentialRules,
    CredentialVerifier, DEFAULT_CIPHER_SUITE, EmlsError, ExternalJoinParams, Group, GroupEvent,
    KeySigner, LeafCheck, LeafOrigin, LeafParams, Lifetime, Received, Signer, WireFormat,
    create_group, create_key_package, default_policy, join_group, join_group_external, load_group,
};
use p256::pkcs8::EncodePublicKey;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use x509_cert::builder::profile::BuilderProfile;
use x509_cert::builder::{Builder, CertificateBuilder};
use x509_cert::der::asn1::{BitString, Ia5String, ObjectIdentifier, OctetString, UtcTime};
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages, SubjectAltName};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{
    AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned, SubjectPublicKeyInfoRef,
};
use x509_cert::time::{Time, Validity};
use x509_cert::{Certificate, TbsCertificate};

/// The time every operation runs at, unless a test says otherwise.
const NOW: u64 = 1_800_000_000;

/// A writer that accepts every change set and keeps nothing: these tests
/// reload groups from [`Group::parts`].
struct NullStore;

impl ChangeWriter for NullStore {
    fn write(&self, _: ChangeSet, _: GroupEvent) -> Result<(), CallbackError> {
        Ok(())
    }
}

/// Returns a writer.
fn writer() -> Arc<dyn ChangeWriter> {
    Arc::new(NullStore)
}

/// Commit options adding `add` (KeyPackages), as a PublicMessage.
fn adding(add: Vec<Vec<u8>>) -> CommitOptions {
    CommitOptions {
        add,
        remove: Vec::new(),
        include_cached: true,
        force_path: true,
        wire_format: WireFormat::PublicMessage,
        ratchet_tree_in_welcome: true,
        welcome_per_joiner: false,
        authenticated_data: Vec::new(),
        padding: None,
    }
}

/// A client: a signature key and the credential it presents.
struct Client {
    /// Its signer.
    signer: Arc<KeySigner>,
    /// Its credential.
    credential: Credential,
}

impl Client {
    /// A client with a fresh key and the basic credential `name`.
    fn basic(name: &str) -> Self {
        Self {
            signer: KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported"),
            credential: Credential::Basic {
                identity: name.as_bytes().to_vec(),
            },
        }
    }

    /// A client with a fresh key and an `x509` credential from `issue`,
    /// which gets the key's SubjectPublicKeyInfo and returns the chain.
    fn x509(issue: impl FnOnce(SubjectPublicKeyInfoOwned) -> Vec<Vec<u8>>) -> Self {
        let signer = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
        let certificates = issue(ed25519_spki(&signer.signature_key()));
        Self {
            signer,
            credential: Credential::X509 { certificates },
        }
    }

    /// The client's leaf parameters, with x509 and basic credentials
    /// supported.
    fn leaf(&self) -> LeafParams {
        LeafParams {
            cipher_suite: DEFAULT_CIPHER_SUITE,
            credential: self.credential.clone(),
            signature_key: self.signer.signature_key(),
            capabilities: emls_uniffi::Capabilities {
                credentials: vec![CREDENTIAL_X509],
                ..Default::default()
            },
            lifetime: Lifetime {
                not_before: NOW - 3600,
                not_after: NOW + 30 * 86_400,
            },
        }
    }

    /// The client's signer as a trait object.
    fn signer(&self) -> Arc<dyn Signer> {
        self.signer.clone()
    }

    /// Creates a group with `rules` at time `now`.
    fn create(&self, now: u64, rules: &Arc<CredentialRules>) -> Result<Arc<Group>, EmlsError> {
        create_group(
            now,
            b"group".to_vec(),
            self.leaf(),
            default_policy(),
            rules.clone(),
            self.signer(),
            writer(),
        )
    }

    /// Creates a KeyPackage checked with `rules` at time `now`.
    fn key_package(
        &self,
        now: u64,
        rules: &Arc<CredentialRules>,
    ) -> Result<emls_uniffi::NewKeyPackage, EmlsError> {
        create_key_package(now, self.leaf(), rules.clone(), self.signer())
    }
}

/// The x509 credential type, which a member lists to accept others'
/// x509 credentials; its own credential's type is listed for it.
const CREDENTIAL_X509: u16 = 0x0002;

/// Returns the detail of an `AddOnRule` refusal, failing on anything else.
#[track_caller]
fn add_on_refusal<T: core::fmt::Debug>(result: Result<T, EmlsError>) -> String {
    match result {
        Err(EmlsError::Check { check, detail }) if check == "AddOnRule" => detail,
        other => panic!("expected an AddOnRule refusal, got {other:?}"),
    }
}

/// A foreign verifier that records every call and refuses a chosen
/// identity, and, if asked, every successor.
#[derive(Default)]
struct RecordingVerifier {
    /// Each verified credential with its check.
    verified: Mutex<Vec<(Credential, Vec<u8>, LeafCheck)>>,
    /// Each successor check: the old and new credentials and the check.
    successors: Mutex<Vec<(Credential, Credential, LeafCheck)>>,
    /// The basic identity to refuse.
    refused: Option<Vec<u8>>,
    /// Whether every successor is refused.
    refuse_successors: bool,
}

impl RecordingVerifier {
    /// Returns the origins of the verified credentials, in order.
    fn origins(&self) -> Vec<LeafOrigin> {
        let verified = self.verified.lock().unwrap();
        verified.iter().map(|(_, _, check)| check.origin).collect()
    }
}

impl CredentialVerifier for RecordingVerifier {
    fn verify(
        &self,
        credential: Credential,
        signature_key: Vec<u8>,
        check: LeafCheck,
    ) -> Result<(), CallbackError> {
        let refused = matches!(&credential, Credential::Basic { identity } if Some(identity) == self.refused.as_ref());
        self.verified
            .lock()
            .unwrap()
            .push((credential, signature_key, check));
        if refused {
            return Err(CallbackError::Failed {
                reason: "an identity the directory does not know".into(),
            });
        }
        Ok(())
    }

    fn successor(
        &self,
        old: Credential,
        new: Credential,
        check: LeafCheck,
    ) -> Result<(), CallbackError> {
        self.successors.lock().unwrap().push((old, new, check));
        if self.refuse_successors {
            return Err(CallbackError::Failed {
                reason: "no successor allowed".into(),
            });
        }
        Ok(())
    }
}

/// The verifier is asked about the creator's leaf, a KeyPackage, an added
/// member's KeyPackage, and, on the joiner's side, every leaf of the tree
/// it joins, each with its signature key and the caller's time; a commit's
/// own new leaf is asked about as a successor.
#[test]
fn a_foreign_verifier_sees_every_credential_with_its_origin() {
    let verifier = Arc::new(RecordingVerifier::default());
    let rules = CredentialRules::with_verifier(verifier.clone());
    let alice = Client::basic("alice");
    let bob = Client::basic("bob");

    let group = alice.create(NOW, &rules).expect("Alice creates her group");
    assert_eq!(verifier.origins(), [LeafOrigin::NewGroup]);
    let kp = bob
        .key_package(NOW + 1, &rules)
        .expect("Bob's KeyPackage is created");
    assert_eq!(verifier.origins().last(), Some(&LeafOrigin::KeyPackage));
    let commit = group
        .commit(
            NOW,
            adding(vec![kp.key_package.clone()]),
            alice.signer(),
            writer(),
        )
        .expect("Alice commits Bob's Add");
    group
        .merge(commit.staged, writer())
        .expect("Alice merges her commit");
    assert!(verifier.origins().contains(&LeafOrigin::Add));
    // The committer's own UpdatePath leaf replaces its old one.
    let successors = verifier.successors.lock().unwrap().clone();
    assert!(
        successors
            .iter()
            .any(|(old, new, check)| old == &alice.credential
                && new == &alice.credential
                && check.origin == LeafOrigin::Commit)
    );

    verifier.verified.lock().unwrap().clear();
    join_group(
        NOW,
        commit.welcome.expect("an Add makes a Welcome"),
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules.clone(),
        writer(),
    )
    .expect("Bob joins");
    let verified = verifier.verified.lock().unwrap().clone();
    for client in [&alice, &bob] {
        assert!(
            verified.contains(&(
                client.credential.clone(),
                client.signer.signature_key(),
                LeafCheck {
                    origin: LeafOrigin::Tree,
                    now: NOW
                }
            )),
            "the joiner checks each leaf of the tree, with its key"
        );
    }
}

/// A verifier's refusal fails the member's own operation before anything
/// is sent, and refuses a received commit that brings the credential in:
/// the error carries the verifier's reason and the group stays in its
/// epoch. A group reloaded with the same rules refuses it too.
#[test]
fn a_refusing_verifier_refuses_the_credential_and_leaves_the_group() {
    let strict = CredentialRules::with_verifier(Arc::new(RecordingVerifier {
        refused: Some(b"mallory".to_vec()),
        ..RecordingVerifier::default()
    }));
    let open = CredentialRules::unverified();
    let alice = Client::basic("alice");
    let bob = Client::basic("bob");
    let mallory = Client::basic("mallory");

    assert_eq!(
        add_on_refusal(mallory.key_package(NOW, &strict)),
        "an identity the directory does not know"
    );
    let mallory_kp = mallory
        .key_package(NOW, &open)
        .expect("Mallory's KeyPackage is created unverified");

    // Alice, checking credentials, refuses to commit Mallory.
    let strict_group = alice
        .create(NOW, &strict)
        .expect("Alice creates her strict group");
    let refused = strict_group.commit(
        NOW,
        adding(vec![mallory_kp.key_package.clone()]),
        alice.signer(),
        writer(),
    );
    assert!(add_on_refusal(refused).contains("does not know"));
    assert_eq!(strict_group.epoch(), 0);

    // Bob, checking credentials, refuses Alice's commit adding Mallory,
    // made by Alice without checks.
    let open_group = alice
        .create(NOW, &open)
        .expect("Alice creates her open group");
    let bob_kp = bob
        .key_package(NOW, &strict)
        .expect("Bob's KeyPackage is created");
    let add_bob = open_group
        .commit(
            NOW,
            adding(vec![bob_kp.key_package.clone()]),
            alice.signer(),
            writer(),
        )
        .expect("Alice commits Bob's Add");
    open_group
        .merge(add_bob.staged, writer())
        .expect("Alice merges her commit");
    let bob_group = join_group(
        NOW,
        add_bob.welcome.expect("an Add makes a Welcome"),
        bob_kp.key_package,
        bob_kp.private,
        None,
        default_policy(),
        strict.clone(),
        writer(),
    )
    .expect("Bob joins")
    .group;
    let add_mallory = open_group
        .commit(
            NOW,
            adding(vec![mallory_kp.key_package]),
            alice.signer(),
            writer(),
        )
        .expect("Alice commits Mallory without checks");
    let refused = bob_group.process(NOW, add_mallory.commit.clone(), writer());
    assert!(add_on_refusal(refused).contains("does not know"));
    assert_eq!(bob_group.epoch(), 1);

    let reloaded = load_group(bob_group.parts().expect("Bob's group encodes"), strict)
        .expect("Bob's group loads under strict rules");
    assert!(
        add_on_refusal(reloaded.process(NOW, add_mallory.commit.clone(), writer()))
            .contains("does not know")
    );
    let unchecked = load_group(bob_group.parts().expect("Bob's group encodes"), open)
        .expect("Bob's group loads unchecked");
    assert!(matches!(
        unchecked.process(NOW, add_mallory.commit, writer()),
        Ok(Received::Commit { .. })
    ));
}

/// A verifier that refuses every successor refuses a commit that replaces
/// the committer's own leaf, and the group stays in its epoch.
#[test]
fn a_refused_successor_refuses_the_commit() {
    let rules = CredentialRules::with_verifier(Arc::new(RecordingVerifier {
        refuse_successors: true,
        ..RecordingVerifier::default()
    }));
    let alice = Client::basic("alice");
    let group = alice.create(NOW, &rules).expect("Alice creates her group");
    let refused = group.commit(NOW, adding(Vec::new()), alice.signer(), writer());
    assert_eq!(add_on_refusal(refused), "no successor allowed");
    assert_eq!(group.epoch(), 0);
}

/// A foreign verifier gets an `X509` credential only once emls-x509 has
/// checked it: a certificate whose key is not the leaf's is refused
/// without asking the verifier, while a bound one reaches it with the
/// leaf's key.
#[test]
fn a_foreign_verifier_gets_only_bound_x509_credentials() {
    let verifier = Arc::new(RecordingVerifier::default());
    let rules = CredentialRules::with_verifier(verifier.clone());
    let pki = Pki::new();
    let alice = Client::x509(|spki| pki.chain("CN=alice", spki));
    let other = KeySigner::generate(DEFAULT_CIPHER_SUITE).expect("the suite is supported");
    let unbound = Client {
        signer: other,
        credential: alice.credential.clone(),
    };

    assert!(add_on_refusal(unbound.key_package(NOW, &rules)).contains("signature key"));
    assert!(verifier.verified.lock().unwrap().is_empty());
    alice
        .key_package(NOW, &rules)
        .expect("a bound credential passes");
    let verified = verifier.verified.lock().unwrap().clone();
    assert_eq!(
        verified,
        [(
            alice.credential.clone(),
            alice.signer.signature_key(),
            LeafCheck {
                origin: LeafOrigin::KeyPackage,
                now: NOW
            }
        )]
    );
}

/// The built-in X.509 rules accept members whose chains lead to the trust
/// anchor through an intermediate CA, across a commit and a join.
#[test]
fn x509_rules_accept_chains_to_the_anchor() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let alice = Client::x509(|spki| pki.chain("CN=alice", spki));
    let bob = Client::x509(|spki| pki.chain("CN=bob", spki));

    let group = alice.create(NOW, &rules).expect("Alice creates her group");
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let commit = group
        .commit(
            NOW,
            adding(vec![kp.key_package.clone()]),
            alice.signer(),
            writer(),
        )
        .expect("Alice commits Bob's Add");
    group
        .merge(commit.staged, writer())
        .expect("Alice merges her commit");
    let joined = join_group(
        NOW,
        commit.welcome.expect("an Add makes a Welcome"),
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    )
    .expect("Bob joins");
    assert_eq!(
        joined.group.epoch_authenticator(),
        group.epoch_authenticator()
    );
}

/// A chain that includes the anchor itself is accepted too: the walk ends
/// at a certificate with an anchor's subject and key.
#[test]
fn x509_rules_accept_a_chain_that_includes_the_anchor() {
    let pki = Pki::new();
    let alice = Client::x509(|spki| {
        let mut chain = pki.chain("CN=alice", spki);
        chain.push(pki.root_der.clone());
        chain
    });
    alice
        .key_package(NOW, &pki.rules(0))
        .expect("the anchor ends the chain");
}

/// The built-in rules refuse, each with its reason: an intermediate whose
/// names copy the anchor's but which the anchor did not sign, an end
/// entity its intermediate did not sign, a basic credential, an
/// intermediate that is not a CA, a CA whose key usage excludes
/// certificate signing, a path longer than a CA allows, an end entity
/// whose key usage excludes signing, and a certificate with a critical
/// extension they do not process.
#[test]
fn x509_rules_refuse_what_rfc_5280_refuses() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let refusal = |client: Client| add_on_refusal(client.key_package(NOW, &rules));

    let impostor = Pki::impostor();
    assert!(refusal(Client::x509(|spki| impostor.chain("CN=eve", spki))).contains("trust anchor"));
    let forged = Client::x509(|spki| {
        let other = p256::ecdsa::SigningKey::from_slice(&[11; 32])
            .expect("the bytes are a valid P-256 key");
        let ee = sign_p256(
            &other,
            builder(INTERMEDIATE, "CN=eve", spki, Profile::end_entity()),
        );
        vec![ee, pki.intermediate.der.clone()]
    });
    assert!(refusal(forged).contains("does not verify"));
    assert!(refusal(Client::basic("alice")).contains("not x509"));

    let not_a_ca = pki.intermediate_with(Profile {
        ca: None,
        ..Profile::ca()
    });
    assert!(
        refusal(Client::x509(|spki| pki.chain_via(&not_a_ca, "CN=a", spki))).contains("not a CA")
    );

    let no_cert_sign = pki.intermediate_with(Profile {
        key_usage: Some(KeyUsages::DigitalSignature.into()),
        ..Profile::ca()
    });
    assert!(
        refusal(Client::x509(|spki| pki.chain_via(
            &no_cert_sign,
            "CN=a",
            spki
        )))
        .contains("certificate signing")
    );

    // The intermediate allows no CA below it, and a sub-CA issues the end
    // entity.
    let no_sub_ca = pki.intermediate_with(Profile {
        ca: Some(Some(0)),
        ..Profile::ca()
    });
    let via_sub_ca = |intermediate: &Intermediate| {
        let sub_ca = ed25519_dalek::SigningKey::from_bytes(&[10; 32]);
        let sub_ca_der = sign_p256(
            &intermediate.key,
            builder(
                INTERMEDIATE,
                "CN=Test Sub-CA",
                ed25519_spki(sub_ca.verifying_key().as_bytes()),
                Profile::ca(),
            ),
        );
        Client::x509(|spki| {
            let ee = sign_ed25519(
                &sub_ca,
                builder("CN=Test Sub-CA", "CN=a", spki, Profile::end_entity()),
            );
            vec![ee, sub_ca_der, intermediate.der.clone()]
        })
    };
    via_sub_ca(&pki.intermediate)
        .key_package(NOW, &rules)
        .expect("an unconstrained intermediate allows a sub-CA");
    assert!(refusal(via_sub_ca(&no_sub_ca)).contains("path length"));
    // At the boundary, each constraint allows exactly what it says: a CA
    // with a path length of 0 issues end entities, one of 1 a sub-CA.
    Client::x509(|spki| pki.chain_via(&no_sub_ca, "CN=a", spki))
        .key_package(NOW, &rules)
        .expect("a path length of 0 allows an end entity");
    let one_sub_ca = pki.intermediate_with(Profile {
        ca: Some(Some(1)),
        ..Profile::ca()
    });
    via_sub_ca(&one_sub_ca)
        .key_package(NOW, &rules)
        .expect("a path length of 1 allows a sub-CA");

    let ee_no_sign = Profile {
        key_usage: Some(KeyUsages::KeyEncipherment.into()),
        ..Profile::end_entity()
    };
    assert!(
        refusal(Client::x509(|spki| pki.chain_with("CN=a", spki, ee_no_sign)))
            .contains("excludes signing")
    );

    let critical = Profile {
        critical_unknown: true,
        ..Profile::end_entity()
    };
    assert!(
        refusal(Client::x509(|spki| pki.chain_with("CN=a", spki, critical)))
            .contains("critical extension")
    );
}

/// A certificate is accepted within its validity period widened by the
/// grace period, refused outside it, and accepted, expired, in a tree a
/// client joins.
#[test]
fn x509_rules_check_validity_with_grace_except_in_a_joined_tree() {
    let pki = Pki::new();
    let alice = Client::x509(|spki| {
        pki.chain_with(
            "CN=alice",
            spki,
            Profile {
                not_after: NOW + 100,
                ..Profile::end_entity()
            },
        )
    });
    let refusal = add_on_refusal(alice.key_package(NOW + 200, &pki.rules(0)));
    assert!(refusal.contains("validity period"));
    alice
        .key_package(NOW + 200, &pki.rules(100))
        .expect("Alice's certificate is within the grace period");
    assert!(add_on_refusal(alice.key_package(NOW + 201, &pki.rules(100))).contains("validity"));

    // Alice adds Bob while her certificate is valid; Bob joins after it
    // expired, which the tree check allows.
    let rules = pki.rules(0);
    let bob = Client::x509(|spki| pki.chain("CN=bob", spki));
    let group = alice.create(NOW, &rules).expect("Alice creates her group");
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let commit = group
        .commit(
            NOW,
            adding(vec![kp.key_package.clone()]),
            alice.signer(),
            writer(),
        )
        .expect("Alice commits Bob's Add");
    join_group(
        NOW + 1000,
        commit.welcome.expect("an Add makes a Welcome"),
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    )
    .expect("an expired member in the tree is accepted");
}

/// The built-in rules refuse to be built without anchors or with a
/// malformed one.
#[test]
fn x509_rules_need_well_formed_anchors() {
    assert!(matches!(
        CredentialRules::x509(Vec::new(), 0),
        Err(EmlsError::InvalidArgument { .. })
    ));
    assert!(matches!(
        CredentialRules::x509(vec![vec![0x30, 0x00]], 0),
        Err(EmlsError::InvalidArgument { .. })
    ));
}

// The test PKI.

/// `id-Ed25519`.
const ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");

/// The SubjectPublicKeyInfo of the Ed25519 key `key`.
fn ed25519_spki(key: &[u8]) -> SubjectPublicKeyInfoOwned {
    SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ED25519,
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(key).expect("the key's bytes make a bit string"),
    }
}

/// A time as UTCTime, which RFC 5280 uses before 2050.
fn utc(unix: u64) -> Time {
    Time::UtcTime(
        UtcTime::from_unix_duration(Duration::from_secs(unix))
            .expect("the test times are before 2050"),
    )
}

/// What a certificate says besides its names and key.
#[derive(Clone, Copy)]
struct Profile {
    /// basicConstraints: `None` for none, else the path length
    /// constraint of a CA (`Some(None)` for no constraint).
    ca: Option<Option<u8>>,
    /// keyUsage, if any.
    key_usage: Option<x509_cert::der::flagset::FlagSet<KeyUsages>>,
    /// Whether to add a critical extension of an unknown type.
    critical_unknown: bool,
    /// The start of the validity period.
    not_before: u64,
    /// The end of the validity period.
    not_after: u64,
}

impl Profile {
    /// A CA's: basicConstraints with no path length constraint, and
    /// keyUsage allowing certificate signing.
    fn ca() -> Self {
        Self {
            ca: Some(None),
            key_usage: Some(KeyUsages::KeyCertSign | KeyUsages::CRLSign),
            critical_unknown: false,
            not_before: NOW - 86_400,
            not_after: NOW + 365 * 86_400,
        }
    }

    /// An end entity's: no basicConstraints, keyUsage allowing signing.
    fn end_entity() -> Self {
        Self {
            ca: None,
            key_usage: Some(KeyUsages::DigitalSignature.into()),
            ..Self::ca()
        }
    }
}

/// The builder profile of one certificate: its issuer and subject.
struct Names {
    /// The issuer.
    issuer: Name,
    /// The subject.
    subject: Name,
}

impl BuilderProfile for Names {
    fn get_issuer(&self, _subject: &Name) -> Name {
        self.issuer.clone()
    }

    fn get_subject(&self) -> Name {
        self.subject.clone()
    }

    fn build_extensions(
        &self,
        _spk: SubjectPublicKeyInfoRef<'_>,
        _issuer_spk: SubjectPublicKeyInfoRef<'_>,
        _tbs: &TbsCertificate,
    ) -> x509_cert::builder::Result<Vec<Extension>> {
        Ok(Vec::new())
    }
}

/// Returns a builder of a certificate from `issuer` to `subject` for
/// `spki`, as `profile` says.
fn builder(
    issuer: &str,
    subject: &str,
    spki: SubjectPublicKeyInfoOwned,
    profile: Profile,
) -> CertificateBuilder<Names> {
    let mut builder = CertificateBuilder::new(
        Names {
            issuer: Name::from_str(issuer).expect("the issuer name parses"),
            subject: Name::from_str(subject).expect("the subject name parses"),
        },
        SerialNumber::from(1u32),
        Validity::new(utc(profile.not_before), utc(profile.not_after)),
        spki,
    )
    .expect("the certificate's fields are valid");
    if let Some(path_len_constraint) = profile.ca {
        builder
            .add_extension(&BasicConstraints {
                ca: true,
                path_len_constraint,
            })
            .expect("the extension encodes");
    }
    if let Some(usages) = profile.key_usage {
        builder
            .add_extension(&KeyUsage(usages))
            .expect("the extension encodes");
    }
    if subject.starts_with("CN=") && profile.ca.is_none() {
        let uri = format!("mls:{}", &subject[3..]);
        builder
            .add_extension(&SubjectAltName(vec![
                GeneralName::UniformResourceIdentifier(
                    Ia5String::new(&uri).expect("the URI is ASCII"),
                ),
            ]))
            .expect("the extension encodes");
    }
    if profile.critical_unknown {
        builder
            .add_extension(Extension {
                extn_id: ObjectIdentifier::new_unwrap("1.3.6.1.4.1.99999.1"),
                critical: true,
                extn_value: OctetString::new(vec![0x05, 0x00])
                    .expect("two octets fit an octet string"),
            })
            .expect("the extension encodes");
    }
    builder
}

/// An intermediate CA: its certificate from the root, and its P-256 key.
struct Intermediate {
    /// The certificate, DER-encoded.
    der: Vec<u8>,
    /// The key.
    key: p256::ecdsa::SigningKey,
}

/// The intermediate's name.
const INTERMEDIATE: &str = "CN=Test Intermediate";

/// A two-level PKI: an Ed25519 root, trusted, and a P-256 intermediate.
struct Pki {
    /// The root's name.
    root_name: &'static str,
    /// The root's key.
    root: ed25519_dalek::SigningKey,
    /// The root's self-signed certificate, the trust anchor.
    root_der: Vec<u8>,
    /// The intermediate.
    intermediate: Intermediate,
}

/// Signs the certificate `builder` makes with the Ed25519 `key`.
fn sign_ed25519(key: &ed25519_dalek::SigningKey, builder: CertificateBuilder<Names>) -> Vec<u8> {
    let certificate: Certificate = builder
        .build::<_, ed25519_dalek::Signature>(key)
        .expect("the key signs the certificate");
    certificate.to_der().expect("the certificate encodes")
}

/// Signs the certificate `builder` makes with the P-256 `key`
/// (ecdsa-with-SHA256).
fn sign_p256(key: &p256::ecdsa::SigningKey, builder: CertificateBuilder<Names>) -> Vec<u8> {
    let certificate: Certificate = builder
        .build::<_, p256::ecdsa::DerSignature>(key)
        .expect("the key signs the certificate");
    certificate.to_der().expect("the certificate encodes")
}

impl Pki {
    /// The PKI whose root is `CN=Test Root CA`.
    fn new() -> Self {
        Self::build("CN=Test Root CA", [7; 32])
    }

    /// A PKI that copies this one's names and intermediate key, but whose
    /// root has another key: only signatures tell them apart.
    fn impostor() -> Self {
        Self::build("CN=Test Root CA", [8; 32])
    }

    /// A PKI whose root, named `root_name`, has key seed `seed`.
    fn build(root_name: &'static str, seed: [u8; 32]) -> Self {
        let root = ed25519_dalek::SigningKey::from_bytes(&seed);
        let root_der = sign_ed25519(
            &root,
            builder(
                root_name,
                root_name,
                ed25519_spki(root.verifying_key().as_bytes()),
                Profile::ca(),
            ),
        );
        let intermediate = Self::intermediate(&root, root_name, Profile::ca());
        Self {
            root_name,
            root,
            root_der,
            intermediate,
        }
    }

    /// An intermediate CA with the intermediate key, issued by `root`,
    /// named `root_name`, as `profile` says.
    fn intermediate(
        root: &ed25519_dalek::SigningKey,
        root_name: &str,
        profile: Profile,
    ) -> Intermediate {
        let key =
            p256::ecdsa::SigningKey::from_slice(&[9; 32]).expect("the bytes are a valid P-256 key");
        let spki = SubjectPublicKeyInfoOwned::from_der(
            key.verifying_key()
                .to_public_key_der()
                .expect("the intermediate's key encodes")
                .as_bytes(),
        )
        .expect("the intermediate's key decodes");
        let der = sign_ed25519(root, builder(root_name, INTERMEDIATE, spki, profile));
        Intermediate { der, key }
    }

    /// An intermediate CA issued by this PKI's root as `profile` says.
    fn intermediate_with(&self, profile: Profile) -> Intermediate {
        Self::intermediate(&self.root, self.root_name, profile)
    }

    /// The chain of an end entity named `subject` with key `spki`, through
    /// the PKI's intermediate.
    fn chain(&self, subject: &str, spki: SubjectPublicKeyInfoOwned) -> Vec<Vec<u8>> {
        self.chain_with(subject, spki, Profile::end_entity())
    }

    /// The chain of an end entity as `profile` says, through the PKI's
    /// intermediate.
    fn chain_with(
        &self,
        subject: &str,
        spki: SubjectPublicKeyInfoOwned,
        profile: Profile,
    ) -> Vec<Vec<u8>> {
        issue(&self.intermediate, subject, spki, profile)
    }

    /// The chain of an end entity through `intermediate`.
    fn chain_via(
        &self,
        intermediate: &Intermediate,
        subject: &str,
        spki: SubjectPublicKeyInfoOwned,
    ) -> Vec<Vec<u8>> {
        issue(intermediate, subject, spki, Profile::end_entity())
    }

    /// The built-in rules trusting the root, with `grace` seconds of
    /// grace.
    fn rules(&self, grace: u64) -> Arc<CredentialRules> {
        CredentialRules::x509(vec![self.root_der.clone()], grace)
            .expect("the root is a valid anchor")
    }
}

/// The end entity's certificate from `intermediate`, as `profile` says,
/// followed by the intermediate's.
fn issue(
    intermediate: &Intermediate,
    subject: &str,
    spki: SubjectPublicKeyInfoOwned,
    profile: Profile,
) -> Vec<Vec<u8>> {
    vec![
        sign_p256(
            &intermediate.key,
            builder(INTERMEDIATE, subject, spki, profile),
        ),
        intermediate.der.clone(),
    ]
}

/// Randomness for groups these tests make with the emls core directly.
struct OsRandom;

impl emls_crypto::RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), emls_crypto::RandomError> {
        getrandom::fill(buf).map_err(|_| emls_crypto::RandomError)
    }
}

/// Returns the Welcome a group made with the emls core directly, as another
/// implementation would, sends `joiner` when it adds the KeyPackage
/// `key_package`: the creator, `creator`, presents `credential` and lists
/// one external sender with the basic credential `intruder`. The bindings
/// cannot set `external_senders` themselves.
fn welcome_with_basic_external_sender(
    creator: &Client,
    credential: emls::messages::Credential,
    key_package: &[u8],
) -> Vec<u8> {
    let sender = emls::messages::ExternalSender {
        signature_key: KeySigner::generate(DEFAULT_CIPHER_SUITE)
            .expect("the suite is supported")
            .signature_key(),
        credential: emls::messages::Credential::Basic {
            identity: b"intruder".to_vec(),
        },
    };
    welcome_with_external_sender(creator, credential, sender, key_package)
}

/// The creator of a group made with the emls core directly, as another
/// implementation would make it: the bindings cannot set
/// `external_senders` themselves. It checks nothing beyond the core.
struct CoreCreator {
    /// The creator's group, in its latest epoch.
    group: emls::group::Group,
    /// The creator's signature private key.
    key: emls_crypto::SignaturePrivateKey,
}

impl CoreCreator {
    /// Creates a group in which `creator` presents `credential` and lists
    /// `senders` as its external senders, if any.
    fn new(
        creator: &Client,
        credential: emls::messages::Credential,
        senders: &[emls::messages::ExternalSender],
    ) -> Self {
        use emls::group::{CreateParams, Group as CoreGroup};
        use emls::messages::{Capabilities, CredentialType, Extensions};

        let key = emls_crypto::SignaturePrivateKey::from(creator.signer.private_key());
        let registry = emls::registry::Registry::new();
        let env = core_env(&registry);
        let suite = emls::messages::CipherSuite(DEFAULT_CIPHER_SUITE);
        let step = CoreGroup::create(
            &env,
            &mut OsRandom,
            CreateParams {
                group_id: b"group".to_vec(),
                cipher_suite: suite,
                credential,
                signature_key: creator.signer.signature_key(),
                capabilities: Capabilities {
                    credentials: vec![CredentialType::X509],
                    ..Capabilities::default()
                },
                lifetime: emls::messages::Lifetime {
                    not_before: NOW - 3600,
                    not_after: NOW + 30 * 86_400,
                },
                leaf_extensions: Extensions::default(),
                extensions: if senders.is_empty() {
                    Extensions::default()
                } else {
                    senders_extension(senders)
                },
                policy: emls::state::Policy::default(),
            },
        )
        .expect("an empty registry accepts any group parameters");
        let group = drive_core(step, &env, &key)
            .expect("the creator's own key signs")
            .group;
        Self { group, key }
    }

    /// Commits `proposals` and moves to the epoch the commit makes.
    /// Returns the commit and the Welcome, if it adds anyone.
    fn commit(&mut self, proposals: Vec<emls::messages::Proposal>) -> (Vec<u8>, Option<Vec<u8>>) {
        use emls::emls_codec::Encode as _;
        use emls::group::{CommitOptions as CoreCommitOptions, NoPsks};

        let registry = emls::registry::Registry::new();
        let env = core_env(&registry);
        let step = self
            .group
            .commit(
                &env,
                &mut OsRandom,
                CoreCommitOptions {
                    proposals,
                    ..CoreCommitOptions::default()
                },
                &NoPsks,
            )
            .expect("the tests commit only proposals valid in the group");
        let out = drive_core(step, &env, &self.key).expect("the creator's own key signs");
        // The creator keeps no store, so there are no erased parts to delete.
        let _ = self
            .group
            .merge(out.staged)
            .expect("a commit the creator just made applies to its group");
        (
            out.message.to_bytes().expect("a commit encodes"),
            out.welcome
                .map(|w| w.to_bytes().expect("a Welcome encodes")),
        )
    }

    /// Adds the KeyPackage (`MLSMessage`) `key_package` and returns the
    /// Welcome for it.
    fn add(&mut self, key_package: &[u8]) -> Vec<u8> {
        use emls::messages::{MlsMessage, MlsMessageBody, Proposal};

        let message: MlsMessage =
            emls::emls_codec::decode_exact(key_package).expect("the bindings encode KeyPackages");
        let MlsMessageBody::KeyPackage(key_package) = message.body else {
            panic!("not a KeyPackage message")
        };
        self.commit(vec![Proposal::Add(Box::new(key_package))])
            .1
            .expect("an Add makes a Welcome")
    }
}

/// The environment a [`CoreCreator`] runs in, at [`NOW`].
fn core_env(registry: &emls::registry::Registry) -> emls::Env<'_> {
    emls::Env {
        crypto: &emls_crypto_rustcrypto::RustCryptoProvider,
        registry,
        now: NOW,
    }
}

/// Drives `step` to its end, signing with `key`.
///
/// # Errors
///
/// Returns the step's error.
fn drive_core<P: emls::step::Resume>(
    step: emls::step::Step<P, P::Output>,
    env: &emls::Env<'_>,
    key: &emls_crypto::SignaturePrivateKey,
) -> emls::Result<P::Output> {
    let suite = emls::messages::CipherSuite(DEFAULT_CIPHER_SUITE);
    let ops = env.crypto.suite(suite).expect("the suite is supported");
    emls::step::drive(
        step,
        env,
        &mut OsRandom,
        &emls::step::KeySigner { ops, key },
    )
}

/// A GroupContextExtensions list holding only `external_senders` with
/// `senders`.
fn senders_extension(senders: &[emls::messages::ExternalSender]) -> emls::messages::Extensions {
    use emls::emls_codec::Encode as _;
    use emls::messages::{Extension, ExtensionType, Extensions};

    Extensions(vec![Extension {
        extension_type: ExtensionType::EXTERNAL_SENDERS,
        extension_data: senders
            .to_vec()
            .to_bytes()
            .expect("external senders encode"),
    }])
}

/// Returns the Welcome a group made with the emls core directly, whose
/// creator `creator` presents `credential` and lists `sender` as its one
/// external sender, sends the joiner of the KeyPackage `key_package`.
fn welcome_with_external_sender(
    creator: &Client,
    credential: emls::messages::Credential,
    sender: emls::messages::ExternalSender,
    key_package: &[u8],
) -> Vec<u8> {
    CoreCreator::new(creator, credential, &[sender]).add(key_package)
}

/// Under the built-in X.509 rules, a client refuses to join a group that
/// lists an external sender with a basic credential: no certificate
/// stands behind the proposals that sender could send.
#[test]
fn x509_rules_refuse_a_basic_external_sender() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let alice = Client::x509(|spki| pki.chain("CN=alice", spki));
    let bob = Client::x509(|spki| pki.chain("CN=bob", spki));
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let welcome = welcome_with_basic_external_sender(&alice, core_x509(&alice), &kp.key_package);
    let refused = add_on_refusal(join_group(
        NOW,
        welcome,
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    ));
    assert!(
        refused.contains("external sender that is not x509"),
        "{refused}"
    );
}

/// A foreign verifier is asked about an external sender with a basic
/// credential, with the origin of a sender in a group joined, and its
/// refusal refuses the join.
#[test]
fn a_foreign_verifier_sees_a_basic_external_sender() {
    let verifier = Arc::new(RecordingVerifier {
        refused: Some(b"intruder".to_vec()),
        ..RecordingVerifier::default()
    });
    let rules = CredentialRules::with_verifier(verifier.clone());
    let alice = Client::basic("alice");
    let bob = Client::basic("bob");
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let credential = emls::messages::Credential::Basic {
        identity: b"alice".to_vec(),
    };
    let welcome = welcome_with_basic_external_sender(&alice, credential, &kp.key_package);
    let refused = add_on_refusal(join_group(
        NOW,
        welcome,
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    ));
    assert!(refused.contains("the directory does not know"), "{refused}");
    let verified = verifier.verified.lock().unwrap();
    assert!(verified.iter().any(|(credential, _, check)| {
        check.origin == LeafOrigin::ReceivedExternalSender
            && *credential
                == Credential::Basic {
                    identity: b"intruder".to_vec(),
                }
    }));
}

/// A foreign verifier is asked about an external sender of a type the
/// bindings do not model as `Other`, carrying only its type, and its
/// refusal refuses the join.
#[test]
fn a_foreign_verifier_sees_an_unmodelled_external_sender_as_its_type() {
    let verifier = Arc::new(RefusingOthers::default());
    let rules = CredentialRules::with_verifier(verifier.clone());
    let alice = Client::basic("alice");
    let bob = Client::basic("bob");
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let sender = emls::messages::ExternalSender {
        signature_key: KeySigner::generate(DEFAULT_CIPHER_SUITE)
            .expect("the suite is supported")
            .signature_key(),
        credential: emls::messages::Credential::Other {
            credential_type: emls::messages::CredentialType(0xf0f0),
            // One vector of three octets, as every credential body is.
            body: vec![3, 1, 2, 3],
        },
    };
    let welcome = CoreCreator::new(
        &alice,
        emls::messages::Credential::Basic {
            identity: b"alice".to_vec(),
        },
        &[sender],
    )
    .add(&kp.key_package);
    let refused = add_on_refusal(join_group(
        NOW,
        welcome,
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    ));
    assert_eq!(refused, "a credential type this verifier does not know");
    assert_eq!(
        *verifier.others.lock().unwrap(),
        vec![(0xf0f0, LeafOrigin::ReceivedExternalSender)]
    );
}

/// A verifier that accepts `Basic` credentials and refuses `Other` ones,
/// recording the type and origin of each it refuses.
#[derive(Default)]
struct RefusingOthers {
    /// The type and origin of each `Other` credential refused.
    others: Mutex<Vec<(u16, LeafOrigin)>>,
}

impl CredentialVerifier for RefusingOthers {
    fn verify(
        &self,
        credential: Credential,
        _signature_key: Vec<u8>,
        check: LeafCheck,
    ) -> Result<(), CallbackError> {
        match credential {
            Credential::Other { credential_type } => {
                self.others
                    .lock()
                    .unwrap()
                    .push((credential_type, check.origin));
                Err(CallbackError::Failed {
                    reason: "a credential type this verifier does not know".into(),
                })
            }
            _ => Ok(()),
        }
    }

    fn successor(
        &self,
        _old: Credential,
        _new: Credential,
        _check: LeafCheck,
    ) -> Result<(), CallbackError> {
        Ok(())
    }
}

/// A member checking a commit that changes the `external_senders` list
/// asks the verifier only about the entries the commit adds, with the
/// origin of a sender being introduced: the entry the list already had
/// was checked when it was introduced.
#[test]
fn a_changed_sender_list_asks_only_about_the_added_senders() {
    let verifier = Arc::new(RecordingVerifier::default());
    let rules = CredentialRules::with_verifier(verifier.clone());
    let alice = Client::basic("alice");
    let bob = Client::basic("bob");
    let sender = |identity: &[u8]| emls::messages::ExternalSender {
        signature_key: KeySigner::generate(DEFAULT_CIPHER_SUITE)
            .expect("the suite is supported")
            .signature_key(),
        credential: emls::messages::Credential::Basic {
            identity: identity.to_vec(),
        },
    };
    let first = sender(b"first");
    let second = sender(b"second");
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let mut creator = CoreCreator::new(
        &alice,
        emls::messages::Credential::Basic {
            identity: b"alice".to_vec(),
        },
        std::slice::from_ref(&first),
    );
    let welcome = creator.add(&kp.key_package);
    let group = join_group(
        NOW,
        welcome,
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    )
    .expect("the recording verifier accepts every credential")
    .group;
    verifier.verified.lock().unwrap().clear();
    let (commit, _) = creator.commit(vec![emls::messages::Proposal::GroupContextExtensions(
        senders_extension(&[first, second.clone()]),
    )]);
    group
        .process(NOW, commit, writer())
        .expect("the recording verifier accepts every credential");
    let senders: Vec<_> = verifier
        .verified
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, _, check)| {
            matches!(
                check.origin,
                LeafOrigin::ExternalSender | LeafOrigin::ReceivedExternalSender
            )
        })
        .cloned()
        .collect();
    assert_eq!(
        senders,
        vec![(
            Credential::Basic {
                identity: b"second".to_vec()
            },
            second.signature_key,
            LeafCheck {
                origin: LeafOrigin::ExternalSender,
                now: NOW
            }
        )]
    );
}

/// A chain may end with any copy of the anchor's root: a re-issued one,
/// with the anchor's subject and key but other dates, is the anchor too,
/// even expired, so members holding different copies of one root agree.
#[test]
fn x509_rules_match_an_anchor_copy_in_a_chain_by_subject_and_key() {
    let pki = Pki::new();
    let reissued = sign_ed25519(
        &pki.root,
        builder(
            pki.root_name,
            pki.root_name,
            ed25519_spki(pki.root.verifying_key().as_bytes()),
            Profile {
                not_after: NOW - 10,
                ..Profile::ca()
            },
        ),
    );
    assert_ne!(reissued, pki.root_der);
    let alice = Client::x509(|spki| {
        let mut chain = pki.chain("CN=alice", spki);
        chain.push(reissued.clone());
        chain
    });
    alice
        .key_package(NOW, &pki.rules(0))
        .expect("the re-issued root is the anchor");
}

/// A chain of more than eight certificates is refused for its length,
/// before any of its names or signatures is checked, so made-up CA
/// certificates cost nothing to refuse.
#[test]
fn x509_rules_refuse_a_chain_longer_than_eight_certificates() {
    let pki = Pki::new();
    let long = Client::x509(|spki| {
        let mut chain = pki.chain("CN=alice", spki);
        chain.extend(std::iter::repeat_n(pki.intermediate.der.clone(), 7));
        chain
    });
    let refused = add_on_refusal(long.key_package(NOW, &pki.rules(0)));
    assert!(
        refused.contains("longer than this verifier accepts"),
        "{refused}"
    );
}

/// `client`'s x509 credential as the emls core models it.
fn core_x509(client: &Client) -> emls::messages::Credential {
    let Credential::X509 { certificates } = client.credential.clone() else {
        unreachable!("the client presents an x509 credential")
    };
    emls::messages::Credential::X509 {
        certificates: certificates
            .into_iter()
            .map(|cert_data| emls::messages::Certificate { cert_data })
            .collect(),
    }
}

/// The notary of `pki`, whose certificate expired before [`NOW`].
fn expired_notary(pki: &Pki) -> Client {
    Client::x509(|spki| {
        pki.chain_with(
            "CN=notary",
            spki,
            Profile {
                not_after: NOW - 10,
                ..Profile::end_entity()
            },
        )
    })
}

/// A client joins, under the built-in X.509 rules, a group whose x509
/// external sender's certificate has expired since it was listed: a
/// sender in a group joined is not checked for validity, so the group
/// stays joinable.
#[test]
fn x509_rules_let_a_client_join_a_group_whose_external_sender_expired() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let alice = Client::x509(|spki| pki.chain("CN=alice", spki));
    let bob = Client::x509(|spki| pki.chain("CN=bob", spki));
    let notary = expired_notary(&pki);
    let sender = emls::messages::ExternalSender {
        signature_key: notary.signer.signature_key(),
        credential: core_x509(&notary),
    };
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let welcome = welcome_with_external_sender(&alice, core_x509(&alice), sender, &kp.key_package);
    join_group(
        NOW,
        welcome,
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    )
    .expect("Bob joins although the sender's certificate expired");
}

/// Under the built-in X.509 rules, a member refuses a commit that lists
/// an external sender whose certificate has already expired: a sender
/// being introduced must be valid now, and the member stays in its epoch.
#[test]
fn x509_rules_refuse_a_commit_introducing_an_expired_external_sender() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let alice = Client::x509(|spki| pki.chain("CN=alice", spki));
    let bob = Client::x509(|spki| pki.chain("CN=bob", spki));
    let notary = expired_notary(&pki);
    let sender = emls::messages::ExternalSender {
        signature_key: notary.signer.signature_key(),
        credential: core_x509(&notary),
    };
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let mut creator = CoreCreator::new(&alice, core_x509(&alice), &[]);
    let welcome = creator.add(&kp.key_package);
    let (commit, _) = creator.commit(vec![emls::messages::Proposal::GroupContextExtensions(
        senders_extension(&[sender]),
    )]);
    let group = join_group(
        NOW,
        welcome,
        kp.key_package,
        kp.private,
        None,
        default_policy(),
        rules,
        writer(),
    )
    .expect("Bob's rules accept the group before it lists the sender")
    .group;
    let refused = add_on_refusal(group.process(NOW, commit, writer()));
    assert!(refused.contains("validity"), "{refused}");
    assert_eq!(group.epoch(), 1, "the member stays in its epoch");
}

/// Returns the DER of a certificate made of `certificate`'s
/// tbsCertificate and signature under the outer signatureAlgorithm
/// `algorithm`, which x509-cert's builder cannot make differ.
fn with_outer_algorithm(certificate: &[u8], algorithm: ObjectIdentifier) -> Vec<u8> {
    let certificate = Certificate::from_der(certificate).expect("the certificate decodes");
    let mut body = certificate
        .tbs_certificate()
        .to_der()
        .expect("the tbsCertificate encodes");
    body.extend(
        AlgorithmIdentifierOwned {
            oid: algorithm,
            parameters: None,
        }
        .to_der()
        .expect("the algorithm encodes"),
    );
    body.extend(
        certificate
            .signature()
            .to_der()
            .expect("the signature encodes"),
    );
    tlv(0x30, &body)
}

/// Returns the DER encoding of the value with identifier octet `tag` and
/// contents `contents`, of at most 65 535 octets.
fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let len = u16::try_from(contents.len()).expect("the contents fit in 65 535 octets");
    let mut der = vec![tag];
    match len {
        0..=0x7f => der.push(len as u8),
        0x80..=0xff => der.extend([0x81, len as u8]),
        _ => {
            der.push(0x82);
            der.extend(len.to_be_bytes());
        }
    }
    der.extend(contents);
    der
}

/// Returns `certificate` (DER) encoded again as a certificate of version
/// `version` (0 for v1, which omits the field; 1 for v2), keeping its
/// extensions if `extensions`, with a subjectUniqueID if `unique_id`, and
/// signed again by `sign`, whose signature algorithm is `algorithm`.
fn reencoded(
    certificate: &[u8],
    version: u8,
    extensions: bool,
    unique_id: bool,
    algorithm: ObjectIdentifier,
    sign: impl Fn(&[u8]) -> Vec<u8>,
) -> Vec<u8> {
    let certificate = Certificate::from_der(certificate).expect("the certificate decodes");
    let t = certificate.tbs_certificate();
    let mut tbs = Vec::new();
    if version > 0 {
        tbs.extend(tlv(0xa0, &[0x02, 0x01, version]));
    }
    let algorithm = AlgorithmIdentifierOwned {
        oid: algorithm,
        parameters: None,
    };
    tbs.extend(
        t.serial_number()
            .to_der()
            .expect("the serial number encodes"),
    );
    tbs.extend(algorithm.to_der().expect("the algorithm encodes"));
    tbs.extend(t.issuer().to_der().expect("the issuer encodes"));
    tbs.extend(t.validity().to_der().expect("the validity encodes"));
    tbs.extend(t.subject().to_der().expect("the subject encodes"));
    tbs.extend(
        t.subject_public_key_info()
            .to_der()
            .expect("the public key info encodes"),
    );
    if unique_id {
        // [2] IMPLICIT BIT STRING: no unused bits, one octet.
        tbs.extend(tlv(0x82, &[0x00, 0x01]));
    }
    if extensions && let Some(list) = t.extensions() {
        tbs.extend(tlv(0xa3, &list.to_der().expect("the extensions encode")));
    }
    let tbs = tlv(0x30, &tbs);
    let signature = BitString::from_bytes(&sign(&tbs)).expect("the signature fits a bit string");
    let mut body = tbs;
    body.extend(algorithm.to_der().expect("the algorithm encodes"));
    body.extend(signature.to_der().expect("the signature encodes"));
    tlv(0x30, &body)
}

/// The built-in rules refuse, each with its reason: a certificate whose
/// outer and inner signature algorithms differ, one signed with an
/// algorithm its issuer's key does not sign with, and a chain whose
/// issuer and subject names do not match.
#[test]
fn x509_rules_refuse_mismatched_algorithms_and_names() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let refusal = |client: Client| add_on_refusal(client.key_package(NOW, &rules));

    let differing = Client::x509(|spki| {
        let mut chain = pki.chain("CN=eve", spki);
        chain[0] = with_outer_algorithm(&chain[0], ObjectIdentifier::new_unwrap("1.3.101.112"));
        chain
    });
    assert!(refusal(differing).contains("two signature algorithms differ"));

    // The P-256 intermediate's name, but an Ed25519 signature.
    let wrong_algorithm = Client::x509(|spki| {
        let other = ed25519_dalek::SigningKey::from_bytes(&[12; 32]);
        let ee = sign_ed25519(
            &other,
            builder(INTERMEDIATE, "CN=eve", spki, Profile::end_entity()),
        );
        vec![ee, pki.intermediate.der.clone()]
    });
    assert!(refusal(wrong_algorithm).contains("does not sign with"));

    let wrong_issuer = Client::x509(|spki| {
        let ee = sign_p256(
            &pki.intermediate.key,
            builder("CN=Someone Else", "CN=eve", spki, Profile::end_entity()),
        );
        vec![ee, pki.intermediate.der.clone()]
    });
    assert!(refusal(wrong_issuer).contains("names do not match"));
}

/// A certificate is accepted from its notBefore less the grace period,
/// and refused before.
#[test]
fn x509_rules_check_not_before_with_grace() {
    let pki = Pki::new();
    let future = Profile {
        not_before: NOW + 100,
        ..Profile::end_entity()
    };
    let early = Client::x509(|spki| pki.chain_with("CN=a", spki, future));
    assert!(add_on_refusal(early.key_package(NOW, &pki.rules(99))).contains("validity period"));
    early
        .key_package(NOW, &pki.rules(100))
        .expect("the early certificate is within the grace period");
}

/// A well-formed trust anchor whose key the verifier cannot use is
/// refused when the rules are built.
#[test]
fn x509_rules_refuse_an_anchor_with_an_unsupported_key() {
    let pki = Pki::new();
    // rsaEncryption, with a placeholder key: the anchor's own signature
    // is never checked, only its key's algorithm.
    let rsa = SubjectPublicKeyInfoOwned {
        algorithm: AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1"),
            parameters: None,
        },
        subject_public_key: BitString::from_bytes(&[0; 16])
            .expect("the placeholder key fits a bit string"),
    };
    let anchor = sign_ed25519(
        &pki.root,
        builder("CN=RSA Root", "CN=RSA Root", rsa, Profile::ca()),
    );
    match CredentialRules::x509(vec![anchor], 0) {
        Err(EmlsError::InvalidArgument { reason }) => {
            assert!(reason.contains("not Ed25519"), "{reason}");
        }
        other => panic!("expected InvalidArgument, got {other:?}"),
    }
}

/// A member rejoining by external commit with a new key may present a
/// certificate with the same subject alternative names, but not one with
/// others: the x509 rules' successor check refuses it.
#[test]
fn x509_rules_allow_a_successor_only_with_the_same_names() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let alice = Client::x509(|spki| pki.chain("CN=alice", spki));
    let bob = Client::x509(|spki| pki.chain("CN=bob", spki));
    let group = alice.create(NOW, &rules).expect("Alice creates her group");
    let kp = bob
        .key_package(NOW, &rules)
        .expect("Bob's KeyPackage is created");
    let commit = group
        .commit(NOW, adding(vec![kp.key_package]), alice.signer(), writer())
        .expect("Alice commits Bob's Add");
    group
        .merge(commit.staged, writer())
        .expect("Alice merges her commit");
    let group_info = group
        .group_info(true, alice.signer())
        .expect("Alice signs a GroupInfo");
    let bob_leaf = group
        .members()
        .into_iter()
        .find(|m| m.credential == bob.credential)
        .expect("Bob is a member")
        .leaf;

    let rejoin = |client: &Client| {
        join_group_external(
            NOW,
            group_info.clone(),
            None,
            ExternalJoinParams {
                credential: client.credential.clone(),
                signature_key: client.signer.signature_key(),
                capabilities: client.leaf().capabilities,
                resync_leaf: Some(bob_leaf),
                authenticated_data: Vec::new(),
                policy: default_policy(),
            },
            rules.clone(),
            client.signer(),
        )
    };
    rejoin(&Client::x509(|spki| pki.chain("CN=bob", spki)))
        .expect("a successor with the same names is allowed");
    let refused = add_on_refusal(rejoin(&Client::x509(|spki| pki.chain("CN=mallory", spki))));
    assert!(refused.contains("other identifiers"), "{refused}");
}

/// Every CA certificate in a chain must be within its validity period,
/// as the end entity's must; the trust anchor's own validity period is
/// not used, so an expired root certificate still anchors its chains.
#[test]
fn x509_rules_check_ca_validity_but_not_the_anchors() {
    let pki = Pki::new();
    let short_lived = pki.intermediate_with(Profile {
        not_after: NOW + 100,
        ..Profile::ca()
    });
    let alice = Client::x509(|spki| pki.chain_via(&short_lived, "CN=alice", spki));
    assert!(
        add_on_refusal(alice.key_package(NOW + 200, &pki.rules(0))).contains("validity period")
    );
    alice
        .key_package(NOW + 200, &pki.rules(100))
        .expect("the intermediate is within its grace period");

    let expired_root = sign_ed25519(
        &pki.root,
        builder(
            pki.root_name,
            pki.root_name,
            ed25519_spki(pki.root.verifying_key().as_bytes()),
            Profile {
                not_after: NOW - 10,
                ..Profile::ca()
            },
        ),
    );
    let rules = CredentialRules::x509(vec![expired_root], 0)
        .expect("the expired root is a well-formed anchor");
    Client::x509(|spki| pki.chain("CN=bob", spki))
        .key_package(NOW, &rules)
        .expect("the anchor's validity period is not used");
}

/// The grace period is in seconds and at most 30 days: one longer, such
/// as a value in milliseconds or `u64::MAX`, is refused when the rules
/// are built, rather than all but disabling the validity check.
#[test]
fn x509_rules_refuse_a_grace_period_over_30_days() {
    let pki = Pki::new();
    let anchors = || vec![pki.root_der.clone()];
    CredentialRules::x509(anchors(), 30 * 86_400).expect("30 days is allowed");
    for grace in [30 * 86_400 + 1, 5 * 60 * 1000 * 1000, u64::MAX] {
        match CredentialRules::x509(anchors(), grace) {
            Err(EmlsError::InvalidArgument { reason }) => {
                assert!(reason.contains("expiry grace"), "{reason}");
            }
            other => panic!("expected InvalidArgument for {grace}, got {other:?}"),
        }
    }
}

/// A refusal names the certificate that failed by its place in the chain,
/// gives a validity refusal's period and time, and, for a chain whose
/// last issuer is named as an anchor, why the anchor's signature failed.
#[test]
fn x509_refusals_say_which_certificate_failed_and_why() {
    let pki = Pki::new();
    let short_lived = pki.intermediate_with(Profile {
        not_after: NOW + 100,
        ..Profile::ca()
    });
    let alice = Client::x509(|spki| pki.chain_via(&short_lived, "CN=alice", spki));
    let refused = add_on_refusal(alice.key_package(NOW + 200, &pki.rules(0)));
    assert!(refused.contains("certificate 1 of the chain"), "{refused}");
    assert!(refused.contains(&format!("to {}", NOW + 100)), "{refused}");
    assert!(refused.contains(&format!("at {}", NOW + 200)), "{refused}");

    let impostor = Pki::impostor();
    let eve = Client::x509(|spki| impostor.chain("CN=eve", spki));
    let refused = add_on_refusal(eve.key_package(NOW, &pki.rules(0)));
    assert!(refused.contains("certificate 1 of the chain"), "{refused}");
    assert!(refused.contains("named as a trust anchor"), "{refused}");
    assert!(refused.contains("does not verify"), "{refused}");
}

/// Extensions belong only in v3 certificates and unique identifiers in no
/// v1 one (RFC 5280 §4.1.2.1): a v2 intermediate whose basicConstraints
/// would make it a CA is refused, and so is a v1 end entity with a
/// unique identifier, though the same end entity without one is accepted.
#[test]
fn x509_rules_refuse_extensions_and_unique_ids_their_version_forbids() {
    use ed25519_dalek::Signer as _;
    let pki = Pki::new();
    let rules = pki.rules(0);
    let ed25519 = ObjectIdentifier::new_unwrap("1.3.101.112");
    let ecdsa_sha256 = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");

    let v2_ca = reencoded(&pki.intermediate.der, 1, true, false, ed25519, |tbs| {
        pki.root.sign(tbs).to_bytes().to_vec()
    });
    let alice = Client::x509(|spki| {
        let mut chain = pki.chain("CN=alice", spki);
        chain[1] = v2_ca.clone();
        chain
    });
    let refused = add_on_refusal(alice.key_package(NOW, &rules));
    assert!(
        refused.contains("older than v3 with extensions"),
        "{refused}"
    );

    let v1_end_entity = |unique_id| {
        Client::x509(|spki| {
            let mut chain = pki.chain("CN=bob", spki);
            chain[0] = reencoded(&chain[0], 0, false, unique_id, ecdsa_sha256, |tbs| {
                let signature: p256::ecdsa::DerSignature = pki.intermediate.key.sign(tbs);
                signature.to_bytes().to_vec()
            });
            chain
        })
    };
    v1_end_entity(false)
        .key_package(NOW, &rules)
        .expect("a v1 end entity without extensions or unique identifiers is accepted");
    let refused = add_on_refusal(v1_end_entity(true).key_package(NOW, &rules));
    assert!(
        refused.contains("v1 certificate with unique identifiers"),
        "{refused}"
    );
}

/// No extension may appear twice in a certificate (RFC 5280 §4.2): an
/// intermediate with two basicConstraints and an end entity with two
/// subjectAltNames are refused.
#[test]
fn x509_rules_refuse_a_repeated_extension() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let constraints = BasicConstraints {
        ca: true,
        path_len_constraint: None,
    };
    let mut twice = builder(
        pki.root_name,
        INTERMEDIATE,
        Certificate::from_der(&pki.intermediate.der)
            .expect("the intermediate certificate decodes")
            .tbs_certificate()
            .subject_public_key_info()
            .clone(),
        Profile::ca(),
    );
    twice
        .add_extension(&constraints)
        .expect("the extension encodes");
    let doubled = Intermediate {
        der: sign_ed25519(&pki.root, twice),
        key: pki.intermediate.key.clone(),
    };
    let alice = Client::x509(|spki| pki.chain_via(&doubled, "CN=alice", spki));
    let refused = add_on_refusal(alice.key_package(NOW, &rules));
    assert!(refused.contains("repeated extension"), "{refused}");

    let bob = Client::x509(|spki| {
        let mut ee = builder(INTERMEDIATE, "CN=bob", spki, Profile::end_entity());
        ee.add_extension(&SubjectAltName(vec![
            GeneralName::UniformResourceIdentifier(
                Ia5String::new("mls:mallory").expect("the URI is ASCII"),
            ),
        ]))
        .expect("the extension encodes");
        vec![
            sign_p256(&pki.intermediate.key, ee),
            pki.intermediate.der.clone(),
        ]
    });
    let refused = add_on_refusal(bob.key_package(NOW, &rules));
    assert!(refused.contains("repeated extension"), "{refused}");
}

/// With several trust anchors, a chain to any of them is accepted, and a
/// chain to none is refused.
#[test]
fn x509_rules_accept_a_chain_to_any_of_several_anchors() {
    let pki = Pki::new();
    let impostor = Pki::impostor();
    let third = Pki::build("CN=Third Root CA", [13; 32]);
    let rules = CredentialRules::x509(vec![impostor.root_der.clone(), pki.root_der.clone()], 0)
        .expect("both roots are valid anchors");
    for (name, ca) in [("CN=alice", &pki), ("CN=eve", &impostor)] {
        Client::x509(|spki| ca.chain(name, spki))
            .key_package(NOW, &rules)
            .expect("a chain to either anchor is accepted");
    }
    let refused = add_on_refusal(
        Client::x509(|spki| third.chain("CN=mallory", spki)).key_package(NOW, &rules),
    );
    assert!(refused.contains("trust anchor"), "{refused}");
}

/// keyUsage is optional: a CA without it may issue certificates, and an
/// end entity without it may sign.
#[test]
fn x509_rules_accept_certificates_without_key_usage() {
    let pki = Pki::new();
    let rules = pki.rules(0);
    let no_usage_ca = pki.intermediate_with(Profile {
        key_usage: None,
        ..Profile::ca()
    });
    Client::x509(|spki| pki.chain_via(&no_usage_ca, "CN=alice", spki))
        .key_package(NOW, &rules)
        .expect("a CA without keyUsage is accepted");
    let no_usage_ee = Profile {
        key_usage: None,
        ..Profile::end_entity()
    };
    Client::x509(|spki| pki.chain_with("CN=bob", spki, no_usage_ee))
        .key_package(NOW, &rules)
        .expect("an end entity without keyUsage is accepted");
}

/// A path length constraint does not count self-issued certificates
/// (RFC 5280 §4.2.1.9): a CA allowing no intermediate below it may still
/// sign a link to its own new key, which then issues end entities.
#[test]
fn x509_path_length_ignores_a_self_issued_key_rollover_link() {
    let pki = Pki::new();
    let no_sub_ca = pki.intermediate_with(Profile {
        ca: Some(Some(0)),
        ..Profile::ca()
    });
    let new_key = ed25519_dalek::SigningKey::from_bytes(&[14; 32]);
    let link = sign_p256(
        &no_sub_ca.key,
        builder(
            INTERMEDIATE,
            INTERMEDIATE,
            ed25519_spki(new_key.verifying_key().as_bytes()),
            Profile::ca(),
        ),
    );
    let alice = Client::x509(|spki| {
        let ee = sign_ed25519(
            &new_key,
            builder(INTERMEDIATE, "CN=alice", spki, Profile::end_entity()),
        );
        vec![ee, link.clone(), no_sub_ca.der.clone()]
    });
    alice
        .key_package(NOW, &pki.rules(0))
        .expect("the self-issued link is not counted");
}

/// Every issuer key kind the verifier supports issues certificates: an
/// intermediate with an Ed448, or ECDSA P-256, P-384 or P-521 key, signing
/// with its own algorithm (for ECDSA, the hash MLS pairs with the curve),
/// is accepted, and for ECDSA one signing with another hash is refused.
#[test]
fn x509_rules_accept_every_supported_issuer_key_kind() {
    use emls::messages::CipherSuite as Suite;
    use emls_crypto::CryptoProvider as _;
    let oid = ObjectIdentifier::new_unwrap;
    let (ed448, ec_public_key) = (oid("1.3.101.113"), oid("1.2.840.10045.2.1"));
    let (sha256, sha384, sha512) = (
        oid("1.2.840.10045.4.3.2"),
        oid("1.2.840.10045.4.3.3"),
        oid("1.2.840.10045.4.3.4"),
    );
    // (suite, key algorithm, curve, signature algorithm, a wrong one)
    let kinds = [
        (
            Suite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
            ed448,
            None,
            ed448,
            None,
        ),
        (
            Suite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
            ec_public_key,
            Some(oid("1.2.840.10045.3.1.7")),
            sha256,
            Some(sha384),
        ),
        (
            Suite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
            ec_public_key,
            Some(oid("1.3.132.0.34")),
            sha384,
            Some(sha512),
        ),
        (
            Suite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
            ec_public_key,
            Some(oid("1.3.132.0.35")),
            sha512,
            Some(sha384),
        ),
    ];
    let pki = Pki::new();
    let rules = pki.rules(0);
    for (suite, key_algorithm, curve, signature_algorithm, wrong) in kinds {
        let ops = emls_crypto_rustcrypto::RustCryptoProvider
            .suite(suite)
            .expect("the suite is built in");
        let (private, public) = ops
            .signature_key_pair(&mut OsRandom)
            .expect("the suite generates a key pair");
        let spki = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: key_algorithm,
                parameters: curve
                    .map(|c| x509_cert::der::Any::encode_from(&c).expect("the curve encodes")),
            },
            subject_public_key: BitString::from_bytes(&public)
                .expect("the public key fits a bit string"),
        };
        let ca = sign_ed25519(
            &pki.root,
            builder(pki.root_name, "CN=Kind CA", spki, Profile::ca()),
        );
        let client = |algorithm| {
            Client::x509(|spki| {
                // The builder needs a signer of its own; the end entity is
                // then signed again with the intermediate's key.
                let ee = sign_ed25519(
                    &pki.root,
                    builder("CN=Kind CA", "CN=alice", spki, Profile::end_entity()),
                );
                let ee = reencoded(&ee, 2, true, false, algorithm, |tbs| {
                    ops.sign(&private, tbs).expect("the suite signs")
                });
                vec![ee, ca.clone()]
            })
        };
        client(signature_algorithm)
            .key_package(NOW, &rules)
            .unwrap_or_else(|e| panic!("{suite:?}: {e:?}"));
        if let Some(wrong) = wrong {
            let refused = add_on_refusal(client(wrong).key_package(NOW, &rules));
            assert!(
                refused.contains("does not sign with"),
                "{suite:?}: {refused}"
            );
        }
    }
}
