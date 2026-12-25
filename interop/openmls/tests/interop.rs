//! emls and OpenMLS members share groups: each side creates groups the
//! other joins by Welcome and by external commit, both send commits with
//! paths, removals and application data, and every member of a group agrees
//! on the epoch authenticator and exported secrets after every step. A
//! member also moves from one to the other, and resyncs, by an external
//! commit that removes its old leaf (RFC 9420 §12.4.3.2).
//!
//! OpenMLS is not treated as a reference: a disagreement is adjudicated
//! against RFC 9420, and a suspected OpenMLS deviation is recorded as a
//! finding rather than matched.
//!
//! OpenMLS stamps KeyPackage lifetimes from its own clock, so the emls side
//! skips lifetime checks here rather than read a clock itself.

use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, LeafChange, NoPsks, Received,
};
use emls::key_package::{KeyPackageParams, LifetimePolicy, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, CredentialType, Extensions, GroupInfo, LeafNode,
    Lifetime, MlsMessage, MlsMessageBody, Proposal, ProtocolVersion, WireFormat,
};
use emls::registry::{ExtensionHandler, LeafCheck, Registry};
use emls::state::Policy;
use emls::step::{KeySigner, Keyring, Signer, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use openmls::prelude::{
    BasicCredential, Ciphersuite, CredentialWithKey, KeyPackage,
    MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig,
    MlsMessageBodyIn, MlsMessageIn, MlsMessageOut, NewSignerBundle, OpenMlsProvider,
    ProcessedMessageContent, StagedWelcome,
};
use openmls::treesync::LeafNodeParameters;
use openmls_basic_credential::SignatureKeyPair;
use openmls_rust_crypto::OpenMlsRustCrypto;
use tls_codec::{Deserialize as _, Serialize as _};

/// The cipher suite both sides use (RFC 9420 §17.1 suite 1).
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The OpenMLS name of [`SUITE`].
const OPENMLS_SUITE: Ciphersuite = Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519;

/// A lifetime that never expires, so OpenMLS's clock always falls inside it.
const FOREVER: Lifetime = Lifetime {
    not_before: 0,
    not_after: u64::MAX,
};

/// The emls policy: OpenMLS's lifetimes follow its clock, which emls does
/// not read.
fn policy() -> Policy {
    Policy {
        lifetime: LifetimePolicy::Skip,
        ..Policy::default()
    }
}

/// The emls suite operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// Converts an OpenMLS message to emls by its encoding.
fn to_emls(m: &MlsMessageOut) -> MlsMessage {
    decode_exact(&m.tls_serialize_detached().expect("OpenMLS encodes"))
        .expect("emls decodes OpenMLS's encoding")
}

/// Converts an emls message to OpenMLS by its encoding.
fn to_openmls(m: &MlsMessage) -> MlsMessageIn {
    MlsMessageIn::tls_deserialize_exact(m.to_bytes().expect("emls encodes"))
        .expect("OpenMLS decodes emls's encoding")
}

/// Wraps an emls body as an MLSMessage.
fn message(body: MlsMessageBody) -> MlsMessage {
    MlsMessage {
        version: ProtocolVersion::MLS10,
        body,
    }
}

/// An OpenMLS client: its provider, signature keys and credential.
struct Openmls {
    /// Crypto, randomness and storage.
    provider: OpenMlsRustCrypto,
    /// The signature key pair.
    signer: SignatureKeyPair,
    /// The credential and signature public key.
    credential: CredentialWithKey,
}

impl Openmls {
    /// A new OpenMLS client named `name`.
    fn new(name: &str) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = SignatureKeyPair::new(OPENMLS_SUITE.signature_algorithm()).expect("keys");
        signer.store(provider.storage()).expect("stores");
        let credential = CredentialWithKey {
            credential: BasicCredential::new(name.as_bytes().to_vec()).into(),
            signature_key: signer.to_public_vec().into(),
        };
        Self {
            provider,
            signer,
            credential,
        }
    }

    /// A KeyPackage, as an emls message.
    fn key_package(&self) -> MlsMessage {
        let bundle = KeyPackage::builder()
            .build(
                OPENMLS_SUITE,
                &self.provider,
                &self.signer,
                self.credential.clone(),
            )
            .expect("OpenMLS creates a KeyPackage");
        to_emls(&MlsMessageOut::from(bundle.key_package().clone()))
    }

    /// Creates a group that puts the ratchet tree in Welcomes.
    fn create(&self) -> MlsGroup {
        let config = MlsGroupCreateConfig::builder()
            .ciphersuite(OPENMLS_SUITE)
            .use_ratchet_tree_extension(true)
            .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .build();
        MlsGroup::new(
            &self.provider,
            &self.signer,
            &config,
            self.credential.clone(),
        )
        .expect("OpenMLS creates")
    }

    /// Joins from an emls Welcome.
    fn join(&self, welcome: &MlsMessage) -> MlsGroup {
        let MlsMessageBodyIn::Welcome(welcome) = to_openmls(welcome).extract() else {
            panic!("expected a Welcome")
        };
        StagedWelcome::new_from_welcome(&self.provider, &join_config(), welcome, None)
            .expect("OpenMLS stages the Welcome")
            .into_group(&self.provider)
            .expect("OpenMLS joins")
    }

    /// The same member as a new client instance: a fresh provider, with
    /// none of this one's group state, and this client's signature keys
    /// and credential.
    fn restart(&self) -> Self {
        let provider = OpenMlsRustCrypto::default();
        let signer = self.signer.clone();
        signer.store(provider.storage()).expect("stores");
        Self {
            provider,
            signer,
            credential: self.credential.clone(),
        }
    }

    /// Commits Adds of the members whose KeyPackages, as emls messages,
    /// are `key_packages`, merges at once, and returns the Welcome.
    fn add(&self, group: &mut MlsGroup, key_packages: &[MlsMessage]) -> MlsMessage {
        let key_packages: Vec<KeyPackage> = key_packages
            .iter()
            .map(|m| {
                let MlsMessageBodyIn::KeyPackage(kp) = to_openmls(m).extract() else {
                    panic!("expected a KeyPackage")
                };
                kp.validate(
                    self.provider.crypto(),
                    openmls::prelude::ProtocolVersion::Mls10,
                )
                .expect("OpenMLS accepts the KeyPackage")
            })
            .collect();
        let (_, welcome, _) = group
            .add_members(&self.provider, &self.signer, &key_packages)
            .expect("OpenMLS adds");
        group.merge_pending_commit(&self.provider).expect("merges");
        to_emls(&welcome)
    }

    /// A GroupInfo for the group's current epoch, with the ratchet tree.
    fn group_info(&self, group: &MlsGroup) -> GroupInfo {
        let info = group
            .export_group_info(self.provider.crypto(), &self.signer, true)
            .expect("GroupInfo");
        let MlsMessageBody::GroupInfo(gi) = to_emls(&info).body else {
            panic!("expected a GroupInfo")
        };
        gi
    }

    /// Commits a self-update with a path, merges at once, and returns the
    /// commit.
    fn self_update(&self, group: &mut MlsGroup) -> MlsMessage {
        let bundle = group
            .self_update(&self.provider, &self.signer, LeafNodeParameters::default())
            .expect("OpenMLS commits");
        group.merge_pending_commit(&self.provider).expect("merges");
        to_emls(bundle.commit())
    }

    /// Encrypts application data.
    fn send(&self, group: &mut MlsGroup, data: &[u8]) -> MlsMessage {
        to_emls(
            &group
                .create_message(&self.provider, &self.signer, data)
                .expect("encrypts"),
        )
    }

    /// Processes an emls message, merging a commit; returns the content
    /// kind.
    fn process(&self, group: &mut MlsGroup, m: &MlsMessage) -> Kind {
        let protocol = to_openmls(m)
            .try_into_protocol_message()
            .expect("a protocol message");
        let processed = group
            .process_message(&self.provider, protocol)
            .expect("OpenMLS processes");
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(a) => Kind::Application(a.into_bytes()),
            ProcessedMessageContent::StagedCommitMessage(c) => {
                group
                    .merge_staged_commit(&self.provider, *c)
                    .expect("OpenMLS merges");
                Kind::Commit
            }
            ProcessedMessageContent::ProposalMessage(p) => {
                group
                    .store_pending_proposal(self.provider.storage(), *p)
                    .expect("OpenMLS stores the proposal");
                Kind::Proposal
            }
            _ => Kind::Other,
        }
    }
}

/// What OpenMLS made of a message.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// Application data.
    Application(Vec<u8>),
    /// A commit, now merged.
    Commit,
    /// A proposal, now stored.
    Proposal,
    /// Anything else.
    Other,
}

/// The OpenMLS join configuration. OpenMLS by default refuses handshake
/// messages sent as PublicMessages, a local policy RFC 9420 permits; emls
/// sends them by default, so OpenMLS is told to accept both and to send
/// ciphertext itself.
fn join_config() -> MlsGroupJoinConfig {
    MlsGroupJoinConfig::builder()
        .use_ratchet_tree_extension(true)
        .wire_format_policy(MIXED_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build()
}

/// An emls member and its signature key.
struct Emls {
    /// The group, once created or joined.
    group: Option<Group>,
    /// The member's signature key.
    sig: SignaturePrivateKey,
    /// The member's signature public key.
    public: Vec<u8>,
    /// The member's name.
    name: &'static str,
    /// The key pair of a rotation in flight: sent in an Update, and the
    /// member's once a commit includes it.
    next: Option<(SignaturePrivateKey, Vec<u8>)>,
}

impl Emls {
    /// A new emls client named `name`.
    fn new(rng: &mut TestRng, name: &'static str) -> Self {
        let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
        Self {
            group: None,
            sig,
            public,
            name,
            next: None,
        }
    }

    /// Sends an Update proposal that rotates the member's signature key
    /// to a new one, kept until [`Self::take_new_key`]: the new leaf is
    /// signed by the new key, the proposal by the current one.
    fn rotate_in_update(&mut self, env: &Env<'_>, rng: &mut TestRng) -> MlsMessage {
        let (new_sig, new_public) = ops().signature_key_pair(rng).expect("key generation");
        let old = KeySigner {
            ops: ops(),
            key: &self.sig,
        };
        let new = KeySigner {
            ops: ops(),
            key: &new_sig,
        };
        let signers: [(&[u8], &dyn Signer); 2] = [(&self.public, &old), (&new_public, &new)];
        let keyring = Keyring { signers: &signers };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .frame_update(
                env,
                rng,
                LeafChange {
                    signature_key: Some(new_public.clone()),
                    ..LeafChange::default()
                },
                WireFormat::PUBLIC_MESSAGE,
                vec![],
            )
            .expect("frames");
        let unsigned = drive(step, env, rng, &keyring).expect("signs the leaf");
        let signature = keyring.sign_request(unsigned.request()).expect("signs");
        let message = group
            .send(env, rng, unsigned, signature, 0)
            .expect("sends")
            .message;
        self.next = Some((new_sig, new_public));
        message
    }

    /// Makes the key of the rotation in flight the member's, once a
    /// commit has included its Update.
    fn take_new_key(&mut self) {
        let (sig, public) = self.next.take().expect("a rotation in flight");
        let group = self.group.as_ref().expect("the member is in a group");
        assert_eq!(
            group.signature_key_in(group.state().epoch(), group.own_leaf()),
            Some(&public[..])
        );
        self.sig = sig;
        self.public = public;
    }

    /// Commits with `options`, rotating the member's signature key in the
    /// commit's path, merges at once, and returns the commit and Welcome.
    fn commit_rotating(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        mut options: CommitOptions,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let (new_sig, new_public) = ops().signature_key_pair(rng).expect("key generation");
        options.leaf = Some(LeafChange {
            signature_key: Some(new_public.clone()),
            ..LeafChange::default()
        });
        let old = KeySigner {
            ops: ops(),
            key: &self.sig,
        };
        let new = KeySigner {
            ops: ops(),
            key: &new_sig,
        };
        let signers: [(&[u8], &dyn Signer); 2] = [(&self.public, &old), (&new_public, &new)];
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, &NoPsks)
            .expect("commit starts");
        let out = drive(step, env, rng, &Keyring { signers: &signers }).expect("commit completes");
        let _ = group.merge(out.staged).expect("merges");
        self.sig = new_sig;
        self.public = new_public;
        (out.message, out.welcome)
    }

    /// The member's group.
    fn group(&mut self) -> &mut Group {
        self.group.as_mut().expect("the member is in a group")
    }

    /// Signs with the member's key.
    fn signer(&self) -> KeySigner<'_> {
        KeySigner {
            ops: ops(),
            key: &self.sig,
        }
    }

    /// The member's credential.
    fn credential(&self) -> Credential {
        Credential::Basic {
            identity: self.name.as_bytes().to_vec(),
        }
    }

    /// Creates a group.
    fn create(&mut self, env: &Env<'_>, rng: &mut TestRng, group_id: &[u8]) {
        let step = Group::create(
            env,
            rng,
            CreateParams {
                group_id: group_id.to_vec(),
                cipher_suite: SUITE,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: Capabilities::default(),
                lifetime: FOREVER,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
                policy: policy(),
            },
        )
        .expect("starts");
        self.group = Some(
            drive(step, env, rng, &self.signer())
                .expect("creates")
                .group,
        );
    }

    /// A KeyPackage for this member.
    fn key_package(&self, env: &Env<'_>, rng: &mut TestRng) -> NewKeyPackage {
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: Capabilities::default(),
                lifetime: FOREVER,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("starts");
        drive(step, env, rng, &self.signer()).expect("creates a KeyPackage")
    }

    /// Joins from `welcome` with `kp`.
    fn join(&mut self, env: &Env<'_>, welcome: &MlsMessage, kp: &NewKeyPackage) {
        let MlsMessageBody::Welcome(w) = &welcome.body else {
            panic!("expected a Welcome")
        };
        let joined = Group::join(
            env,
            w,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: policy(),
            },
            &NoPsks,
        )
        .expect("emls joins");
        self.group = Some(joined.group);
    }

    /// Commits with `options`, merges at once, and returns the commit and
    /// Welcome.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        options: CommitOptions,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let signer = KeySigner {
            ops: ops(),
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, &NoPsks)
            .expect("commit starts");
        let out = drive(step, env, rng, &signer).expect("commit completes");
        let _ = group.merge(out.staged).expect("merges");
        (out.message, out.welcome)
    }

    /// Encrypts application data.
    fn send(&mut self, env: &Env<'_>, rng: &mut TestRng, data: &[u8]) -> MlsMessage {
        let sig = self.sig.clone();
        let group = self.group();
        let unsigned = group
            .frame_application(env, data.to_vec(), vec![])
            .expect("frames");
        let signature = ops()
            .sign(&sig, &unsigned.request().content)
            .expect("signs");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("sends")
            .message
    }

    /// Sends an Update proposal for the member's own leaf, with a fresh
    /// encryption key and no other change.
    fn update(&mut self, env: &Env<'_>, rng: &mut TestRng) -> MlsMessage {
        let signer = KeySigner {
            ops: ops(),
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .frame_update(
                env,
                rng,
                LeafChange::default(),
                WireFormat::PUBLIC_MESSAGE,
                vec![],
            )
            .expect("frames");
        let unsigned = drive(step, env, rng, &signer).expect("signs the leaf");
        let signature = ops()
            .sign(&self.sig, &unsigned.request().content)
            .expect("signs");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("sends")
            .message
    }

    /// A signed GroupInfo for the group's current epoch, with the ratchet
    /// tree.
    fn group_info(&mut self, env: &Env<'_>, rng: &mut TestRng) -> GroupInfo {
        let step = self
            .group
            .as_ref()
            .expect("the member is in a group")
            .frame_group_info(env, emls::group::RatchetTreeExtension::Included)
            .expect("frames");
        drive(step, env, rng, &self.signer()).expect("signs")
    }

    /// Joins from `group_info` by external commit, removing the leaf
    /// `resync` in the same commit if given (RFC 9420 §12.4.3.2), and
    /// returns the commit. The member's group is the joined one once the
    /// commit is built.
    ///
    /// # Errors
    ///
    /// Returns the error of [`Group::join_external`] or of its signing
    /// step, such as a [`Check::AddOnRule`] from a successor rule that
    /// refuses this member's leaf as the successor of `resync`.
    fn rejoin(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        group_info: &GroupInfo,
        resync: Option<LeafIndex>,
    ) -> emls::Result<MlsMessage> {
        let step = Group::join_external(
            env,
            rng,
            group_info,
            None,
            ExternalJoinParams {
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync,
                authenticated_data: vec![],
                policy: policy(),
                pending: Vec::new(),
                psks: Vec::new(),
                encryption_key_seed: None,
                first_path_secret: None,
                external_init: None,
                proposals: Vec::new(),
            },
            &NoPsks,
        )?;
        let joined = drive(step, env, rng, &self.signer())?;
        self.group = Some(joined.group);
        Ok(joined.message)
    }

    /// Processes a message.
    fn process(&mut self, env: &Env<'_>, m: &MlsMessage) -> Received {
        self.group()
            .process(env, m, &NoPsks)
            .expect("emls processes")
            .0
    }
}

/// An application rule that a member keeps its identity: a leaf may
/// replace another only with the same credential, so a resync, like an
/// Update, must present the identity of the leaf it removes (RFC 9420
/// §5.3.1, §12.4.3.2).
#[derive(Debug)]
struct SameIdentity;

impl ExtensionHandler for SameIdentity {
    fn validate_successor(
        &self,
        old: &LeafNode,
        new: &LeafNode,
        _check: &LeafCheck<'_>,
    ) -> core::result::Result<(), emls::error::Refusal> {
        if old.credential == new.credential {
            Ok(())
        } else {
            Err("a member's identity changed".into())
        }
    }
}

/// A registry with the [`SameIdentity`] rule for basic credentials.
fn same_identity() -> Registry {
    let mut registry = Registry::new();
    registry.register_credential_handler(CredentialType::BASIC, std::sync::Arc::new(SameIdentity));
    registry
}

/// The emls environment. Lifetimes are not checked, so the time is moot.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 0,
    }
}

/// Asserts that an emls member and OpenMLS members agree on the epoch.
#[track_caller]
fn agree(emls: &mut Emls, others: &[(&Openmls, &MlsGroup)]) {
    let registry = Registry::new();
    let env = env(&registry);
    let group = emls.group();
    for (client, other) in others {
        assert_eq!(group.state().epoch(), other.epoch().as_u64(), "epoch");
        assert_eq!(
            group.epoch_authenticator(),
            other.epoch_authenticator().as_slice(),
            "epoch authenticator"
        );
        assert_eq!(
            group
                .export(&env, b"interop", b"ctx", 32)
                .expect("emls exports")
                .as_bytes(),
            other
                .export_secret(client.provider.crypto(), "interop", b"ctx", 32)
                .expect("OpenMLS exports")
                .as_slice(),
            "exporter"
        );
    }
}

/// emls creates the group; an OpenMLS member joins by Welcome; both send
/// data and commits with paths; emls removes the OpenMLS member.
#[test]
fn emls_creates_openmls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-first");
    let bob = Openmls::new("bob");

    let MlsMessageBody::KeyPackage(kp) = bob.key_package().body else {
        panic!("expected a KeyPackage")
    };
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp))],
            ..CommitOptions::default()
        },
    );
    let mut bob_group = bob.join(&welcome.expect("a Welcome"));
    agree(&mut alice, &[(&bob, &bob_group)]);

    let m = alice.send(&env, rng, b"from emls");
    assert_eq!(
        bob.process(&mut bob_group, &m),
        Kind::Application(b"from emls".to_vec())
    );
    let m = bob_group
        .create_message(&bob.provider, &bob.signer, b"from openmls")
        .expect("encrypts");
    assert!(
        matches!(alice.process(&env, &to_emls(&m)), Received::Application { ref data, .. } if data == b"from openmls")
    );

    // OpenMLS commits a self-update with a path; emls follows.
    let bundle = bob_group
        .self_update(&bob.provider, &bob.signer, LeafNodeParameters::default())
        .expect("OpenMLS commits");
    bob_group
        .merge_pending_commit(&bob.provider)
        .expect("merges");
    alice.process(&env, &to_emls(bundle.commit()));
    agree(&mut alice, &[(&bob, &bob_group)]);

    // emls commits with a path in a PrivateMessage; OpenMLS follows.
    let (m, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    assert_eq!(bob.process(&mut bob_group, &m), Kind::Commit);
    agree(&mut alice, &[(&bob, &bob_group)]);

    // emls removes the OpenMLS member.
    let (m, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(1))],
            ..CommitOptions::default()
        },
    );
    assert_eq!(bob.process(&mut bob_group, &m), Kind::Commit);
    assert!(!bob_group.is_active());
}

/// OpenMLS creates the group and adds an emls member and another OpenMLS
/// member; the emls member commits, and removes the other OpenMLS member.
#[test]
fn openmls_creates_emls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let alice = Openmls::new("alice");
    let carol = Openmls::new("carol");
    let mut bob = Emls::new(rng, "bob");
    let mut alice_group = alice.create();

    let bob_kp = bob.key_package(&env, rng);
    let to_kp = |m: MlsMessage| {
        let MlsMessageBodyIn::KeyPackage(kp) = to_openmls(&m).extract() else {
            panic!("expected a KeyPackage")
        };
        kp.validate(
            alice.provider.crypto(),
            openmls::prelude::ProtocolVersion::Mls10,
        )
        .expect("OpenMLS accepts the KeyPackage")
    };
    let (_, welcome, _) = alice_group
        .add_members(
            &alice.provider,
            &alice.signer,
            &[
                to_kp(message(MlsMessageBody::KeyPackage(
                    bob_kp.key_package.clone(),
                ))),
                to_kp(carol.key_package()),
            ],
        )
        .expect("OpenMLS adds");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merges");
    let welcome = to_emls(&welcome);
    bob.join(&env, &welcome, &bob_kp);
    let mut carol_group = carol.join(&welcome);
    agree(&mut bob, &[(&alice, &alice_group), (&carol, &carol_group)]);

    let (m, _) = bob.commit(&env, rng, CommitOptions::default());
    assert_eq!(alice.process(&mut alice_group, &m), Kind::Commit);
    assert_eq!(carol.process(&mut carol_group, &m), Kind::Commit);
    agree(&mut bob, &[(&alice, &alice_group), (&carol, &carol_group)]);

    let m = carol_group
        .create_message(&carol.provider, &carol.signer, b"hi bob")
        .expect("encrypts");
    assert!(
        matches!(bob.process(&env, &to_emls(&m)), Received::Application { ref data, .. } if data == b"hi bob")
    );

    let carol_leaf = carol_group.own_leaf_index().u32();
    let (m, _) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(carol_leaf))],
            ..CommitOptions::default()
        },
    );
    alice.process(&mut alice_group, &m);
    carol.process(&mut carol_group, &m);
    assert!(!carol_group.is_active());
    agree(&mut bob, &[(&alice, &alice_group)]);

    // OpenMLS proposes an update; emls commits it by reference.
    let (proposal, _) = alice_group
        .propose_self_update(
            &alice.provider,
            &alice.signer,
            LeafNodeParameters::default(),
        )
        .expect("proposes");
    assert!(matches!(
        bob.process(&env, &to_emls(&proposal)),
        Received::Proposal { .. }
    ));
    let (m, _) = bob.commit(&env, rng, CommitOptions::default());
    assert_eq!(alice.process(&mut alice_group, &m), Kind::Commit);
    agree(&mut bob, &[(&alice, &alice_group)]);

    // emls proposes an update; OpenMLS commits it by reference, and emls
    // decrypts the commit's path with its new leaf key.
    let update = bob.update(&env, rng);
    assert_eq!(alice.process(&mut alice_group, &update), Kind::Proposal);
    let (m, _, _) = alice_group
        .commit_to_pending_proposals(&alice.provider, &alice.signer)
        .expect("OpenMLS commits");
    alice_group
        .merge_pending_commit(&alice.provider)
        .expect("merges");
    assert!(matches!(
        bob.process(&env, &to_emls(&m)),
        Received::Commit { .. }
    ));
    agree(&mut bob, &[(&alice, &alice_group)]);
}

/// Each side joins the other's group by external commit.
#[test]
fn external_joins_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);

    // emls joins an OpenMLS group.
    let alice = Openmls::new("alice");
    let mut alice_group = alice.create();
    let info = alice_group
        .export_group_info(alice.provider.crypto(), &alice.signer, true)
        .expect("GroupInfo");
    let MlsMessageBody::GroupInfo(gi) = to_emls(&info).body else {
        panic!("expected a GroupInfo")
    };
    let mut bob = Emls::new(rng, "bob");
    let step = Group::join_external(
        &env,
        rng,
        &gi,
        None,
        ExternalJoinParams {
            credential: bob.credential(),
            signature_key: bob.public.clone(),
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: vec![],
            policy: policy(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )
    .expect("starts");
    let joined = drive(step, &env, rng, &bob.signer()).expect("emls joins externally");
    bob.group = Some(joined.group);
    assert_eq!(
        alice.process(&mut alice_group, &joined.message),
        Kind::Commit
    );
    agree(&mut bob, &[(&alice, &alice_group)]);

    // OpenMLS joins an emls group.
    let mut dave = Emls::new(rng, "dave");
    dave.create(&env, rng, b"emls-external");
    let gi = drive(
        dave.group()
            .frame_group_info(&env, emls::group::RatchetTreeExtension::Included)
            .expect("frames"),
        &env,
        rng,
        &dave.signer(),
    )
    .expect("signs");
    let erin = Openmls::new("erin");
    let MlsMessageBodyIn::GroupInfo(verifiable) =
        to_openmls(&message(MlsMessageBody::GroupInfo(gi))).extract()
    else {
        panic!("expected a GroupInfo")
    };
    let (mut erin_group, bundle) = MlsGroup::external_commit_builder()
        .with_config(join_config())
        .build_group(&erin.provider, verifiable, erin.credential.clone())
        .expect("OpenMLS accepts emls's GroupInfo")
        .load_psks(erin.provider.storage())
        .expect("no PSKs")
        .build(
            erin.provider.rand(),
            erin.provider.crypto(),
            &erin.signer,
            |_| true,
        )
        .expect("OpenMLS builds the external commit")
        .finalize(&erin.provider)
        .expect("OpenMLS joins externally");
    erin_group
        .merge_pending_commit(&erin.provider)
        .expect("merges");
    dave.process(&env, &to_emls(bundle.commit()));
    agree(&mut dave, &[(&erin, &erin_group)]);
    let m = dave.send(&env, rng, b"welcome erin");
    assert_eq!(
        erin.process(&mut erin_group, &m),
        Kind::Application(b"welcome erin".to_vec())
    );
}

/// After a rejoin, emls Bob and OpenMLS Alice and Carol exchange data
/// both ways and a commit each way, agreeing on the epoch after each.
fn exchange_after_rejoin(
    env: &Env<'_>,
    rng: &mut TestRng,
    bob: &mut Emls,
    (alice, alice_group): (&Openmls, &mut MlsGroup),
    (carol, carol_group): (&Openmls, &mut MlsGroup),
) {
    let m = bob.send(env, rng, b"bob, rejoined");
    for (client, group) in [(alice, &mut *alice_group), (carol, &mut *carol_group)] {
        assert_eq!(
            client.process(group, &m),
            Kind::Application(b"bob, rejoined".to_vec())
        );
    }
    for (client, group) in [(alice, &mut *alice_group), (carol, &mut *carol_group)] {
        let m = client.send(group, b"hi bob");
        assert!(
            matches!(bob.process(env, &m), Received::Application { ref data, .. } if data == b"hi bob")
        );
    }

    let (m, _) = bob.commit(env, rng, CommitOptions::default());
    assert_eq!(alice.process(alice_group, &m), Kind::Commit);
    assert_eq!(carol.process(carol_group, &m), Kind::Commit);
    agree(bob, &[(alice, alice_group), (carol, carol_group)]);

    let m = alice.self_update(alice_group);
    assert!(matches!(bob.process(env, &m), Received::Commit { .. }));
    assert_eq!(carol.process(carol_group, &m), Kind::Commit);
    agree(bob, &[(alice, alice_group), (carol, carol_group)]);
}

/// The migration of `docs/migrating-from-openmls.md`: Bob's application
/// moves from OpenMLS to emls. With fresh keys and the same identity, emls
/// Bob joins by external commit from a GroupInfo OpenMLS Alice exports,
/// removing his OpenMLS leaf in the same commit (RFC 9420 §12.4.3.2).
/// OpenMLS Alice and Carol follow it, the OpenMLS client finds itself
/// removed, and the group goes on with data and commits both ways.
#[test]
fn openmls_member_moves_to_emls() {
    // The joiner checks its own leaf as the successor of the one it
    // removes, so the rule is in force for the only emls member.
    let registry = same_identity();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let alice = Openmls::new("alice");
    let old_bob = Openmls::new("bob");
    let carol = Openmls::new("carol");
    let mut alice_group = alice.create();
    let welcome = alice.add(
        &mut alice_group,
        &[old_bob.key_package(), carol.key_package()],
    );
    let mut old_bob_group = old_bob.join(&welcome);
    let mut carol_group = carol.join(&welcome);
    let old_leaf = LeafIndex(old_bob_group.own_leaf_index().u32());

    let mut bob = Emls::new(rng, "bob");
    let commit = bob
        .rejoin(&env, rng, &alice.group_info(&alice_group), Some(old_leaf))
        .expect("emls rejoins");
    assert_eq!(alice.process(&mut alice_group, &commit), Kind::Commit);
    assert_eq!(carol.process(&mut carol_group, &commit), Kind::Commit);
    assert_eq!(old_bob.process(&mut old_bob_group, &commit), Kind::Commit);
    assert!(!old_bob_group.is_active());
    // The Remove blanks the old leaf, the leftmost blank, where the
    // joiner's leaf then goes (§12.3, §12.4.3.2), with the new keys.
    assert_eq!(bob.group().own_leaf(), old_leaf);
    let at_old_leaf = alice_group
        .members()
        .find(|m| m.index.u32() == old_leaf.0)
        .expect("a member at the old leaf");
    assert_eq!(at_old_leaf.signature_key, bob.public);
    assert_eq!(at_old_leaf.credential, old_bob.credential.credential);
    agree(&mut bob, &[(&alice, &alice_group), (&carol, &carol_group)]);

    exchange_after_rejoin(
        &env,
        rng,
        &mut bob,
        (&alice, &mut alice_group),
        (&carol, &mut carol_group),
    );
}

/// An emls member among OpenMLS members loses its state and resyncs:
/// with fresh keys it joins by external commit from OpenMLS Alice's
/// GroupInfo, removing its old leaf. OpenMLS Alice and Carol follow it,
/// and the old emls client finds itself removed.
#[test]
fn emls_member_resyncs_among_openmls() {
    let registry = same_identity();
    let env = env(&registry);
    let rng = &mut TestRng::new(5);
    let alice = Openmls::new("alice");
    let carol = Openmls::new("carol");
    let mut old_bob = Emls::new(rng, "bob");
    let mut alice_group = alice.create();
    let kp = old_bob.key_package(&env, rng);
    let welcome = alice.add(
        &mut alice_group,
        &[
            message(MlsMessageBody::KeyPackage(kp.key_package.clone())),
            carol.key_package(),
        ],
    );
    old_bob.join(&env, &welcome, &kp);
    let mut carol_group = carol.join(&welcome);
    let old_leaf = old_bob.group().own_leaf();

    let mut bob = Emls::new(rng, "bob");
    let commit = bob
        .rejoin(&env, rng, &alice.group_info(&alice_group), Some(old_leaf))
        .expect("emls resyncs");
    assert_eq!(alice.process(&mut alice_group, &commit), Kind::Commit);
    assert_eq!(carol.process(&mut carol_group, &commit), Kind::Commit);
    assert!(matches!(
        old_bob.process(&env, &commit),
        Received::Removed { .. }
    ));
    assert_eq!(bob.group().own_leaf(), old_leaf);
    agree(&mut bob, &[(&alice, &alice_group), (&carol, &carol_group)]);

    exchange_after_rejoin(
        &env,
        rng,
        &mut bob,
        (&alice, &mut alice_group),
        (&carol, &mut carol_group),
    );
}

/// An OpenMLS member resyncs into a group with emls members, the other
/// way round: a new OpenMLS client instance with the member's keys joins
/// by external commit, and OpenMLS removes the leaf with the same
/// signature key in the same commit. emls members, holding to the
/// [`SameIdentity`] rule, accept the new leaf as the old one's successor.
#[test]
fn openmls_member_resyncs_among_emls() {
    let registry = same_identity();
    let env = env(&registry);
    let rng = &mut TestRng::new(6);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"openmls-resync");
    let old_bob = Openmls::new("bob");
    let mut carol = Emls::new(rng, "carol");
    let MlsMessageBody::KeyPackage(bob_kp) = old_bob.key_package().body else {
        panic!("expected a KeyPackage")
    };
    let carol_kp = carol.key_package(&env, rng);
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![
                Proposal::Add(Box::new(bob_kp)),
                Proposal::Add(Box::new(carol_kp.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    );
    let welcome = welcome.expect("a Welcome");
    let mut old_bob_group = old_bob.join(&welcome);
    carol.join(&env, &welcome, &carol_kp);
    let old_leaf = old_bob_group.own_leaf_index();

    let bob = old_bob.restart();
    let gi = alice.group_info(&env, rng);
    let MlsMessageBodyIn::GroupInfo(verifiable) =
        to_openmls(&message(MlsMessageBody::GroupInfo(gi))).extract()
    else {
        panic!("expected a GroupInfo")
    };
    let (mut bob_group, bundle) = MlsGroup::external_commit_builder()
        .with_config(join_config())
        .build_group(&bob.provider, verifiable, bob.credential.clone())
        .expect("OpenMLS accepts emls's GroupInfo")
        .load_psks(bob.provider.storage())
        .expect("no PSKs")
        .build(
            bob.provider.rand(),
            bob.provider.crypto(),
            &bob.signer,
            |_| true,
        )
        .expect("OpenMLS builds the external commit")
        .finalize(&bob.provider)
        .expect("OpenMLS resyncs");
    bob_group
        .merge_pending_commit(&bob.provider)
        .expect("merges");
    let commit = to_emls(bundle.commit());
    assert!(matches!(
        alice.process(&env, &commit),
        Received::Commit { .. }
    ));
    assert!(matches!(
        carol.process(&env, &commit),
        Received::Commit { .. }
    ));
    assert_eq!(old_bob.process(&mut old_bob_group, &commit), Kind::Commit);
    assert!(!old_bob_group.is_active());
    assert_eq!(bob_group.own_leaf_index(), old_leaf);
    agree(&mut alice, &[(&bob, &bob_group)]);
    agree(&mut carol, &[(&bob, &bob_group)]);

    let m = bob.send(&mut bob_group, b"bob, resynced");
    assert!(
        matches!(alice.process(&env, &m), Received::Application { ref data, .. } if data == b"bob, resynced")
    );
    let m = alice.send(&env, rng, b"hi bob");
    assert_eq!(
        bob.process(&mut bob_group, &m),
        Kind::Application(b"hi bob".to_vec())
    );
    let m = bob.self_update(&mut bob_group);
    assert!(matches!(alice.process(&env, &m), Received::Commit { .. }));
    assert!(matches!(carol.process(&env, &m), Received::Commit { .. }));
    let (m, _) = alice.commit(&env, rng, CommitOptions::default());
    assert_eq!(bob.process(&mut bob_group, &m), Kind::Commit);
    assert!(matches!(carol.process(&env, &m), Received::Commit { .. }));
    agree(&mut alice, &[(&bob, &bob_group)]);
    agree(&mut carol, &[(&bob, &bob_group)]);
}

/// RFC 9420 §12.4.3.2: a resync's new leaf must meet the criteria of an
/// Update for the leaf it removes, its credential acceptable to the
/// application for the removed member. By default, and under the
/// [`SameIdentity`] rule, an emls joiner refuses to build a resync of
/// Bob's leaf presenting another identity, and an emls member refuses
/// such a commit built where identity changes are allowed, keeping its
/// epoch.
///
/// OpenMLS 0.9.2 and 0.10.0-rc.2 leave this check to the application
/// (`validate_external_commit`: "This MUST be checked by the
/// application") and stage the commit; as RFC 9420 leaves the rule to the
/// application, OpenMLS's result is not asserted. Where OpenMLS stages
/// it, the application sees in the staged commit what it needs to refuse
/// it before merging, and this test checks that it does.
#[test]
fn resync_must_be_a_successor() {
    let strict = same_identity();
    let env = env(&strict);
    let default = Registry::new();
    let default_env = self::env(&default);
    let mut plain = Registry::new();
    plain.allow_identity_changes();
    let plain_env = self::env(&plain);
    let rng = &mut TestRng::new(7);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"successor");
    let bob = Openmls::new("bob");
    let carol = Openmls::new("carol");
    let key_package = |client: &Openmls| {
        let MlsMessageBody::KeyPackage(kp) = client.key_package().body else {
            panic!("expected a KeyPackage")
        };
        Proposal::Add(Box::new(kp))
    };
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![key_package(&bob), key_package(&carol)],
            ..CommitOptions::default()
        },
    );
    let welcome = welcome.expect("a Welcome");
    let bob_group = bob.join(&welcome);
    let mut carol_group = carol.join(&welcome);
    let bob_leaf = LeafIndex(bob_group.own_leaf_index().u32());
    let gi = alice.group_info(&env, rng);

    let mut mallory = Emls::new(rng, "mallory");
    assert!(matches!(
        mallory.rejoin(&env, rng, &gi, Some(bob_leaf)),
        Err(Error::Check(Check::AddOnRule(_)))
    ));
    assert!(matches!(
        mallory.rejoin(&default_env, rng, &gi, Some(bob_leaf)),
        Err(Error::Check(Check::IdentityChanged))
    ));
    let commit = mallory
        .rejoin(&plain_env, rng, &gi, Some(bob_leaf))
        .expect("where identity changes are allowed, emls builds the resync");
    assert!(matches!(
        alice.group().process(&env, &commit, &NoPsks),
        Err(Error::Check(Check::AddOnRule(_)))
    ));
    assert!(matches!(
        alice.group().process(&default_env, &commit, &NoPsks),
        Err(Error::Check(Check::IdentityChanged))
    ));
    agree(&mut alice, &[(&bob, &bob_group)]);

    let protocol = to_openmls(&commit)
        .try_into_protocol_message()
        .expect("a protocol message");
    if let Ok(processed) = carol_group.process_message(&carol.provider, protocol) {
        let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() else {
            panic!("expected a commit")
        };
        let removed = staged
            .remove_proposals()
            .next()
            .expect("a Remove")
            .remove_proposal()
            .removed();
        let old = carol_group
            .members()
            .find(|m| m.index == removed)
            .expect("the removed member");
        let new = staged.update_path_leaf_node().expect("a path");
        assert_eq!(removed.u32(), bob_leaf.0);
        assert_ne!(new.credential(), &old.credential, "the identity changed");
    }
}

/// Signature keys rotate both ways (RFC 9420 §7.3, §12.1.2; OpenMLS
/// #2008, #2009). emls rotates its key in an Update that OpenMLS commits,
/// then in its own commit that adds an OpenMLS member, whose Welcome
/// GroupInfo the new key signs; OpenMLS follows both and reads emls's
/// data signed by the newest key. OpenMLS rotates in its own commit and in
/// an Update that emls commits; emls follows both and reads OpenMLS's data
/// signed by its newest key.
#[test]
fn signature_keys_rotate_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(8);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"rotation");
    let mut bob = Openmls::new("bob");
    let MlsMessageBody::KeyPackage(kp) = bob.key_package().body else {
        panic!("expected a KeyPackage")
    };
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp))],
            ..CommitOptions::default()
        },
    );
    let mut bob_group = bob.join(&welcome.expect("a Welcome"));

    // emls rotates in an Update; OpenMLS commits it.
    let update = alice.rotate_in_update(&env, rng);
    assert_eq!(bob.process(&mut bob_group, &update), Kind::Proposal);
    let (commit, _, _) = bob_group
        .commit_to_pending_proposals(&bob.provider, &bob.signer)
        .expect("OpenMLS commits the Update");
    bob_group
        .merge_pending_commit(&bob.provider)
        .expect("merges");
    alice.process(&env, &to_emls(&commit));
    alice.take_new_key();
    agree(&mut alice, &[(&bob, &bob_group)]);
    let m = alice.send(&env, rng, b"new key");
    assert_eq!(
        bob.process(&mut bob_group, &m),
        Kind::Application(b"new key".to_vec())
    );

    // emls rotates in its own commit, which adds Carol.
    let carol = Openmls::new("carol");
    let MlsMessageBody::KeyPackage(kp) = carol.key_package().body else {
        panic!("expected a KeyPackage")
    };
    let (commit, welcome) = alice.commit_rotating(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp))],
            ..CommitOptions::default()
        },
    );
    assert_eq!(bob.process(&mut bob_group, &commit), Kind::Commit);
    let mut carol_group = carol.join(&welcome.expect("a Welcome"));
    agree(&mut alice, &[(&bob, &bob_group), (&carol, &carol_group)]);
    let m = alice.send(&env, rng, b"newer key");
    for (client, group) in [(&bob, &mut bob_group), (&carol, &mut carol_group)] {
        assert_eq!(
            client.process(group, &m),
            Kind::Application(b"newer key".to_vec())
        );
    }

    // OpenMLS rotates in its own commit; emls and Carol follow.
    let new_signer = SignatureKeyPair::new(OPENMLS_SUITE.signature_algorithm()).expect("keys");
    let credential_with_key = CredentialWithKey {
        credential: bob.credential.credential.clone(),
        signature_key: new_signer.to_public_vec().into(),
    };
    let bundle = bob_group
        .self_update_with_new_signer(
            &bob.provider,
            &bob.signer,
            NewSignerBundle {
                signer: &new_signer,
                credential_with_key: credential_with_key.clone(),
            },
            LeafNodeParameters::default(),
        )
        .expect("OpenMLS commits its rotation");
    bob_group
        .merge_pending_commit(&bob.provider)
        .expect("merges");
    bob.signer = new_signer;
    bob.credential = credential_with_key;
    alice.process(&env, &to_emls(bundle.commit()));
    assert_eq!(
        carol.process(&mut carol_group, &to_emls(bundle.commit())),
        Kind::Commit
    );
    agree(&mut alice, &[(&bob, &bob_group), (&carol, &carol_group)]);
    let m = bob.send(&mut bob_group, b"OpenMLS's new key");
    assert!(matches!(
        alice.process(&env, &m),
        Received::Application { ref data, .. } if data == b"OpenMLS's new key"
    ));

    // OpenMLS rotates in an Update; emls commits it.
    let new_signer = SignatureKeyPair::new(OPENMLS_SUITE.signature_algorithm()).expect("keys");
    let credential_with_key = CredentialWithKey {
        credential: bob.credential.credential.clone(),
        signature_key: new_signer.to_public_vec().into(),
    };
    new_signer.store(bob.provider.storage()).expect("stores");
    let (proposal, _) = bob_group
        .propose_self_update_with_new_signer(
            &bob.provider,
            &bob.signer,
            NewSignerBundle {
                signer: &new_signer,
                credential_with_key: credential_with_key.clone(),
            },
            LeafNodeParameters::default(),
        )
        .expect("OpenMLS proposes its rotation");
    let proposal = to_emls(&proposal);
    assert!(matches!(
        alice.process(&env, &proposal),
        Received::Proposal { .. }
    ));
    assert_eq!(carol.process(&mut carol_group, &proposal), Kind::Proposal);
    let (commit, _) = alice.commit(&env, rng, CommitOptions::default());
    for (client, group) in [(&bob, &mut bob_group), (&carol, &mut carol_group)] {
        assert_eq!(client.process(group, &commit), Kind::Commit);
    }
    bob.signer = new_signer;
    bob.credential = credential_with_key;
    agree(&mut alice, &[(&bob, &bob_group), (&carol, &carol_group)]);
    let m = bob.send(&mut bob_group, b"OpenMLS's newer key");
    assert!(matches!(
        alice.process(&env, &m),
        Received::Application { ref data, .. } if data == b"OpenMLS's newer key"
    ));
}
