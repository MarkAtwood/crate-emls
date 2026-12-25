//! The harness the interop tests share: emls members, mls-rs clients over
//! any mls-rs crypto provider, conversions by encoding, and the agreement
//! check every scenario makes after every step.
//!
//! Neither implementation is the reference: a disagreement is adjudicated
//! against RFC 9420, not settled by matching the other side.

// Each test file is its own crate and uses part of the harness.
#![allow(dead_code)]

use emls::Env;
use emls::group::{
    CommitOptions, CommitOutput, CreateParams, ExternalJoinParams, Group, JoinInput, LeafChange,
    PskStore, Received,
};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Bytes, Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal, ProtocolVersion, RatchetTree, WireFormat,
};
use emls::padding::Padding;
use emls::registry::Registry;
use emls::state::{GroupState, Policy};
use emls::step::{KeySigner, Keyring, Signer, drive};
use emls::tree::LeafIndex;
use emls_codec::{Encode, decode_exact};
use emls_crypto::{CryptoProvider as _, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use mls_rs::client_builder::MlsConfig;
use mls_rs::crypto::SignatureSecretKey;
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::{BasicCredential, BasicIdentityProvider};
use mls_rs::mls_rs_codec::MlsDecode;
use mls_rs::mls_rules::{DefaultMlsRules, EncryptionOptions};
use mls_rs::storage_provider::in_memory::InMemoryPreSharedKeyStorage;
use mls_rs::time::MlsTime;
use mls_rs::{CipherSuiteProvider, Client, CryptoProvider, ExtensionList};
use std::collections::BTreeMap;

/// RFC 9420 §17.1 suite 1, MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519.
pub const SUITE_1: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;
/// Suite 2, MLS_128_DHKEMP256_AES128GCM_SHA256_P256.
pub const SUITE_2: CipherSuite = CipherSuite(2);
/// Suite 3, MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519.
pub const SUITE_3: CipherSuite = CipherSuite(3);
/// Suite 5, MLS_256_DHKEMP521_AES256GCM_SHA512_P521.
pub const SUITE_5: CipherSuite = CipherSuite(5);
/// Suite 7, MLS_256_DHKEMP384_AES256GCM_SHA384_P384.
pub const SUITE_7: CipherSuite = CipherSuite(7);

/// The fixed "current time" both sides are given, in seconds since the
/// epoch. Neither side reads a clock.
pub const NOW: u64 = 1_700_000_000;

/// A lifetime covering [`NOW`].
pub const LIFETIME: Lifetime = Lifetime {
    not_before: NOW - 3600,
    not_after: NOW + 30 * 86_400,
};

/// The mls-rs time for [`NOW`].
pub fn mls_rs_now() -> Option<MlsTime> {
    Some(MlsTime::from(NOW))
}

/// The emls environment over `registry`.
pub fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: NOW,
    }
}

/// The emls operations of `suite`.
pub fn ops(suite: CipherSuite) -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(suite)
        .expect("emls implements every RFC 9420 suite")
}

/// The mls-rs code of `suite`.
pub fn mls_rs_suite(suite: CipherSuite) -> mls_rs::CipherSuite {
    mls_rs::CipherSuite::from(suite.0)
}

/// Converts an mls-rs message to emls by its encoding.
pub fn to_emls(m: &mls_rs::MlsMessage) -> MlsMessage {
    decode_exact(&m.to_bytes().expect("mls-rs encodes")).expect("emls decodes mls-rs's encoding")
}

/// Converts an mls-rs message to emls by its encoding, decoding the
/// add-on types `registry` knows.
pub fn to_emls_with(registry: &Registry, m: &mls_rs::MlsMessage) -> MlsMessage {
    registry
        .decode(&m.to_bytes().expect("mls-rs encodes"))
        .expect("emls decodes mls-rs's encoding")
}

/// Converts an emls message to mls-rs by its encoding.
pub fn to_mls_rs(m: &MlsMessage) -> mls_rs::MlsMessage {
    mls_rs::MlsMessage::from_bytes(&m.to_bytes().expect("emls encodes"))
        .expect("mls-rs decodes emls's encoding")
}

/// Converts emls extensions to mls-rs by their encoding.
pub fn to_mls_rs_extensions(e: &Extensions) -> ExtensionList {
    ExtensionList::mls_decode(&mut e.to_bytes().expect("emls encodes").as_slice())
        .expect("mls-rs decodes emls's extensions")
}

/// Converts an mls-rs exported ratchet tree to emls by its encoding.
pub fn tree_to_emls(tree: &mls_rs::group::ExportedTree<'_>) -> RatchetTree {
    decode_exact(&tree.to_bytes().expect("mls-rs encodes")).expect("emls decodes mls-rs's tree")
}

/// An emls member's ratchet tree as mls-rs reads it.
pub fn tree_to_mls_rs(group: &Group) -> mls_rs::group::ExportedTree<'static> {
    let bytes = group
        .state()
        .tree()
        .to_message()
        .to_bytes()
        .expect("emls encodes");
    mls_rs::group::ExportedTree::from_bytes(&bytes).expect("mls-rs decodes emls's tree")
}

/// Wraps an emls body as an MLSMessage.
pub fn message(body: MlsMessageBody) -> MlsMessage {
    MlsMessage {
        version: ProtocolVersion::MLS10,
        body,
    }
}

/// The RustCrypto provider for mls-rs.
pub fn rustcrypto() -> mls_rs_crypto_rustcrypto::RustCryptoProvider {
    mls_rs_crypto_rustcrypto::RustCryptoProvider::default()
}

/// How an mls-rs client is configured.
#[derive(Clone)]
pub struct MlsRsOptions {
    /// The client's suite.
    pub suite: CipherSuite,
    /// Whether proposals and commits are sent as PrivateMessages
    /// (`EncryptionOptions::encrypt_control_messages`).
    pub encrypt_handshakes: bool,
    /// The commit options (path, tree in the Welcome, one Welcome per
    /// joiner).
    pub commit: mls_rs::mls_rules::CommitOptions,
    /// Extension types beyond the defaults, listed in the client's
    /// capabilities.
    pub extension_types: Vec<u16>,
    /// Custom proposal types, listed in the client's capabilities.
    pub custom_proposals: Vec<u16>,
    /// The custom proposal types whose commits need a path.
    pub custom_proposals_requiring_path: Vec<u16>,
    /// The external PSKs the client holds; clones share the store.
    pub psks: InMemoryPreSharedKeyStorage,
}

impl Default for MlsRsOptions {
    /// Suite 1, PublicMessage handshakes, mls-rs's default commit options
    /// and padding, no extension or proposal types of its own, no PSKs.
    fn default() -> Self {
        Self {
            suite: SUITE_1,
            encrypt_handshakes: false,
            commit: mls_rs::mls_rules::CommitOptions::default(),
            extension_types: Vec::new(),
            custom_proposals: Vec::new(),
            custom_proposals_requiring_path: Vec::new(),
            psks: InMemoryPreSharedKeyStorage::default(),
        }
    }
}

/// A fresh mls-rs signature key pair in `suite`, with a basic credential
/// for `name`.
pub fn mls_rs_identity<P: CryptoProvider>(
    crypto: &P,
    suite: CipherSuite,
    name: &str,
) -> (SignatureSecretKey, SigningIdentity) {
    let cs = crypto
        .cipher_suite_provider(mls_rs_suite(suite))
        .expect("the provider implements the suite");
    let (secret, public) = cs.signature_key_generate().expect("key generation");
    let identity = SigningIdentity::new(
        BasicCredential::new(name.as_bytes().to_vec()).into_credential(),
        public,
    );
    (secret, identity)
}

/// An mls-rs client named `name` over `crypto`, configured by `options`.
pub fn mls_rs_client_with<P>(
    crypto: P,
    name: &str,
    options: &MlsRsOptions,
) -> Client<impl MlsConfig + use<P>>
where
    P: CryptoProvider + Clone + 'static,
{
    let (secret, identity) = mls_rs_identity(&crypto, options.suite, name);
    let padding = EncryptionOptions::default().padding_mode;
    let rules = DefaultMlsRules::new()
        .with_commit_options(options.commit)
        .with_encryption_options(EncryptionOptions::new(options.encrypt_handshakes, padding))
        .with_custom_proposals_that_require_update_path(
            options
                .custom_proposals_requiring_path
                .iter()
                .map(|&t| t.into())
                .collect(),
        );
    Client::builder()
        .identity_provider(BasicIdentityProvider)
        .crypto_provider(crypto)
        .mls_rules(rules)
        .psk_store(options.psks.clone())
        .extension_types(options.extension_types.iter().map(|&t| t.into()))
        .custom_proposal_types(options.custom_proposals.iter().map(|&t| t.into()))
        .signing_identity(identity, secret, mls_rs_suite(options.suite))
        .build()
}

/// An mls-rs client named `name` on suite 1 with RustCrypto and the
/// default options.
pub fn mls_rs_client(name: &str) -> Client<impl MlsConfig + use<>> {
    mls_rs_client_with(rustcrypto(), name, &MlsRsOptions::default())
}

/// An mls-rs client's KeyPackage, as an emls message.
pub fn mls_rs_key_package(client: &Client<impl MlsConfig>) -> MlsMessage {
    let kp = client
        .generate_key_package_message(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates a KeyPackage");
    to_emls(&kp)
}

/// An mls-rs client's KeyPackage, as an emls Add proposal.
pub fn mls_rs_add(client: &Client<impl MlsConfig>) -> Proposal {
    let MlsMessageBody::KeyPackage(kp) = mls_rs_key_package(client).body else {
        panic!("expected a KeyPackage")
    };
    Proposal::Add(Box::new(kp))
}

/// mls-rs processes an emls message.
#[track_caller]
pub fn mls_rs_receive<C: MlsConfig>(
    group: &mut mls_rs::Group<C>,
    m: &MlsMessage,
) -> ReceivedMessage {
    group
        .process_incoming_message(to_mls_rs(m))
        .expect("mls-rs processes")
}

/// mls-rs decrypts application data and returns it.
#[track_caller]
pub fn mls_rs_read<C: MlsConfig>(group: &mut mls_rs::Group<C>, m: &MlsMessage) -> Vec<u8> {
    match mls_rs_receive(group, m) {
        ReceivedMessage::ApplicationMessage(got) => got.data().to_vec(),
        other => panic!("expected application data, got {other:?}"),
    }
}

/// mls-rs encrypts application data, as an emls message.
pub fn mls_rs_send<C: MlsConfig>(group: &mut mls_rs::Group<C>, data: &[u8]) -> MlsMessage {
    to_emls(
        &group
            .encrypt_application_message(data, vec![])
            .expect("mls-rs encrypts"),
    )
}

/// mls-rs commits whatever it has cached, merges at once, and returns the
/// commit and the Welcomes, as emls messages.
pub fn mls_rs_commit<C: MlsConfig>(group: &mut mls_rs::Group<C>) -> (MlsMessage, Vec<MlsMessage>) {
    let out = group
        .commit_builder()
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("mls-rs commits");
    group.apply_pending_commit().expect("mls-rs merges");
    (
        to_emls(&out.commit_message),
        out.welcome_messages.iter().map(to_emls).collect(),
    )
}

/// Whether a commit sent as a PublicMessage carries an UpdatePath.
#[track_caller]
pub fn has_path(m: &MlsMessage) -> bool {
    let MlsMessageBody::PublicMessage(pm) = &m.body else {
        panic!("expected a PublicMessage")
    };
    let emls::messages::Content::Commit(commit) = &pm.content.content else {
        panic!("expected a commit")
    };
    commit.path.is_some()
}

/// Whether mls-rs reports that a commit removed its member.
pub fn removed(received: ReceivedMessage) -> bool {
    matches!(
        received,
        ReceivedMessage::Commit(d) if matches!(d.effect, mls_rs::group::CommitEffect::Removed { .. })
    )
}

/// A [`PskStore`] over external PSKs and, while a group is created from
/// another by reinitialization or branching, the old group (§11).
pub struct Psks<'a> {
    /// External PSKs by ID.
    pub external: &'a BTreeMap<Bytes, Bytes>,
    /// The group a new one is reinitialized or branched from.
    pub old: Option<&'a Group>,
}

impl PskStore for Psks<'_> {
    fn external(&self, psk_id: &[u8]) -> Option<&[u8]> {
        self.external.get(psk_id).map(Vec::as_slice)
    }

    fn resumption(&self, group_id: &[u8], epoch: u64) -> Option<&[u8]> {
        self.old.and_then(|g| g.resumption(group_id, epoch))
    }

    fn group(&self, group_id: &[u8]) -> Option<&GroupState> {
        self.old.and_then(|g| PskStore::group(g, group_id))
    }
}

/// An emls member and its keys.
pub struct Emls {
    /// The group, once created or joined.
    pub group: Option<Group>,
    /// The member's signature key.
    pub sig: SignaturePrivateKey,
    /// The member's signature public key.
    pub public: Vec<u8>,
    /// The member's name, its basic credential's identity.
    pub name: &'static str,
    /// The member's suite.
    pub suite: CipherSuite,
    /// The policy its groups start with.
    pub policy: Policy,
    /// The capabilities of its KeyPackages and new groups.
    pub capabilities: Capabilities,
    /// The leaf extensions of its KeyPackages and new groups.
    pub leaf_extensions: Extensions,
    /// The lifetime of its KeyPackages and new groups' leaves.
    pub lifetime: Lifetime,
    /// The external PSKs it holds, by ID.
    pub psks: BTreeMap<Bytes, Bytes>,
    /// Its credential, if not a basic one with its name.
    pub other_credential: Option<Credential>,
}

impl Emls {
    /// A new emls client named `name` in suite 1.
    pub fn new(rng: &mut TestRng, name: &'static str) -> Self {
        Self::new_in(rng, name, SUITE_1)
    }

    /// A new emls client named `name` in `suite`.
    pub fn new_in(rng: &mut TestRng, name: &'static str, suite: CipherSuite) -> Self {
        let (sig, public) = ops(suite).signature_key_pair(rng).expect("key generation");
        Self {
            group: None,
            sig,
            public,
            name,
            suite,
            policy: Policy::default(),
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            lifetime: LIFETIME,
            psks: BTreeMap::new(),
            other_credential: None,
        }
    }

    /// Gives the member's KeyPackages a lifetime from [`NOW`] to a century
    /// later, and lifts the policy's bound on leaf lifetimes to allow it.
    ///
    /// WORKAROUND: mls-rs 0.58's `Group::branch` and
    /// `ReinitClient::commit` take a timestamp but do not pass it to the
    /// commit that adds the KeyPackages, which then checks their lifetimes
    /// against the system clock (`MlsTime::now()`,
    /// `mls-rs/src/group/resumption.rs:272`, `commit.rs:521`). A KeyPackage
    /// those commits add must therefore cover both [`NOW`] and the real
    /// time. Remove when mls-rs passes the timestamp on.
    pub fn outlive_the_clock(&mut self) {
        self.lifetime = Lifetime {
            not_before: NOW - 3600,
            not_after: NOW + 100 * 366 * 86_400,
        };
        self.policy.max_leaf_lifetime = u64::MAX;
    }

    /// The member's group.
    pub fn group(&mut self) -> &mut Group {
        self.group.as_mut().expect("the member is in a group")
    }

    /// The member's group, read-only.
    pub fn state(&self) -> &Group {
        self.group.as_ref().expect("the member is in a group")
    }

    /// The member's leaf.
    pub fn leaf(&self) -> u32 {
        self.state().own_leaf().0
    }

    /// Signs with the member's key.
    pub fn signer(&self) -> KeySigner<'_> {
        KeySigner {
            ops: ops(self.suite),
            key: &self.sig,
        }
    }

    /// The member's credential: a basic one with its name, unless it
    /// has another.
    pub fn credential(&self) -> Credential {
        self.other_credential
            .clone()
            .unwrap_or_else(|| Credential::Basic {
                identity: self.name.as_bytes().to_vec(),
            })
    }

    /// Creates a group with no group context extensions.
    pub fn create(&mut self, env: &Env<'_>, rng: &mut TestRng, group_id: &[u8]) {
        self.create_with(env, rng, group_id, Extensions::default());
    }

    /// Creates a group with group context `extensions`.
    pub fn create_with(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        group_id: &[u8],
        extensions: Extensions,
    ) {
        let step = Group::create(
            env,
            rng,
            CreateParams {
                group_id: group_id.to_vec(),
                cipher_suite: self.suite,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: self.capabilities.clone(),
                lifetime: self.lifetime,
                leaf_extensions: self.leaf_extensions.clone(),
                extensions,
                policy: self.policy,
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
    pub fn key_package(&self, env: &Env<'_>, rng: &mut TestRng) -> NewKeyPackage {
        self.key_package_with(env, rng, Extensions::default())
    }

    /// A KeyPackage for this member with KeyPackage `extensions`.
    pub fn key_package_with(
        &self,
        env: &Env<'_>,
        rng: &mut TestRng,
        extensions: Extensions,
    ) -> NewKeyPackage {
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: self.suite,
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: self.capabilities.clone(),
                lifetime: self.lifetime,
                leaf_extensions: self.leaf_extensions.clone(),
                extensions,
            },
        )
        .expect("starts");
        drive(step, env, rng, &self.signer()).expect("creates a KeyPackage")
    }

    /// A KeyPackage for this member, as an mls-rs message.
    pub fn mls_rs_key_package(
        &self,
        env: &Env<'_>,
        rng: &mut TestRng,
    ) -> (mls_rs::MlsMessage, NewKeyPackage) {
        let kp = self.key_package(env, rng);
        (
            to_mls_rs(&message(MlsMessageBody::KeyPackage(kp.key_package.clone()))),
            kp,
        )
    }

    /// Joins from `welcome` with `kp`, the tree in the Welcome.
    pub fn join(&mut self, env: &Env<'_>, welcome: &MlsMessage, kp: &NewKeyPackage) {
        self.join_with(env, welcome, kp, None, None);
    }

    /// Joins from `welcome` with `kp`, given the tree if the Welcome lacks
    /// it, and the group a reinitialized or branched group comes from.
    pub fn join_with(
        &mut self,
        env: &Env<'_>,
        welcome: &MlsMessage,
        kp: &NewKeyPackage,
        tree: Option<&RatchetTree>,
        old: Option<&Group>,
    ) {
        let MlsMessageBody::Welcome(w) = &welcome.body else {
            panic!("expected a Welcome")
        };
        let joined = Group::join(
            env,
            w,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: tree,
                policy: self.policy,
            },
            &Psks {
                external: &self.psks,
                old,
            },
        )
        .expect("emls joins");
        self.group = Some(joined.group);
    }

    /// Joins the group of `group_info` by external commit, resyncing from
    /// leaf `resync` if given, and returns the commit.
    pub fn join_external(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        group_info: &MlsMessage,
        resync: Option<u32>,
    ) -> MlsMessage {
        let MlsMessageBody::GroupInfo(gi) = &group_info.body else {
            panic!("expected a GroupInfo")
        };
        let step = Group::join_external(
            env,
            rng,
            gi,
            None,
            ExternalJoinParams {
                credential: self.credential(),
                signature_key: self.public.clone(),
                capabilities: self.capabilities.clone(),
                leaf_extensions: self.leaf_extensions.clone(),
                resync: resync.map(LeafIndex),
                authenticated_data: vec![],
                policy: self.policy,
                pending: Vec::new(),
                psks: Vec::new(),
                encryption_key_seed: None,
                first_path_secret: None,
                external_init: None,
                proposals: Vec::new(),
            },
            &self.psks,
        )
        .expect("starts");
        let joined = drive(step, env, rng, &self.signer()).expect("emls joins externally");
        self.group = Some(joined.group);
        joined.message
    }

    /// A signed GroupInfo of the member's group, with the tree and the
    /// external public key, as an mls-rs message.
    pub fn group_info(&mut self, env: &Env<'_>, rng: &mut TestRng) -> mls_rs::MlsMessage {
        let step = self
            .state()
            .frame_group_info(env, emls::group::RatchetTreeExtension::Included)
            .expect("frames a GroupInfo");
        let gi = drive(step, env, rng, &self.signer()).expect("signs");
        to_mls_rs(&message(MlsMessageBody::GroupInfo(gi)))
    }

    /// Starts a commit with `options` and returns it unmerged; the
    /// member's group is unchanged until it merges or drops it.
    pub fn commit_pending(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        options: CommitOptions,
        old: Option<&Group>,
    ) -> CommitOutput {
        let signer = KeySigner {
            ops: ops(self.suite),
            key: &self.sig,
        };
        let psks = Psks {
            external: &self.psks,
            old,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, &psks)
            .expect("commit starts");
        let out = drive(step, env, rng, &signer).expect("commit completes");
        let _ = group.stage(&out.staged).expect("stages");
        out
    }

    /// Commits with `options`, merges at once, and returns the commit and
    /// Welcome.
    pub fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        options: CommitOptions,
    ) -> (MlsMessage, Option<MlsMessage>) {
        self.commit_from(env, rng, options, None)
    }

    /// Commits as [`Self::commit`] does, with `old` the group a
    /// reinitialized or branched group comes from.
    pub fn commit_from(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        options: CommitOptions,
        old: Option<&Group>,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let out = self.commit_pending(env, rng, options, old);
        let _ = self.group().merge(out.staged).expect("merges");
        (out.message, out.welcome)
    }

    /// Commits `proposals` by value, with the cached ones and a path, and
    /// merges at once.
    pub fn commit_proposals(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposals: Vec<Proposal>,
    ) -> (MlsMessage, Option<MlsMessage>) {
        self.commit(
            env,
            rng,
            CommitOptions {
                proposals,
                ..CommitOptions::default()
            },
        )
    }

    /// Encrypts application data.
    pub fn send(&mut self, env: &Env<'_>, rng: &mut TestRng, data: &[u8]) -> MlsMessage {
        self.send_padded(env, rng, data, 0)
    }

    /// Encrypts application data with the zero padding `padding` chooses.
    pub fn send_padded(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        data: &[u8],
        padding: impl Into<Padding>,
    ) -> MlsMessage {
        let sig = self.sig.clone();
        let suite = self.suite;
        let group = self.group();
        let unsigned = group
            .frame_application(env, data.to_vec(), vec![])
            .expect("frames");
        let signature = ops(suite)
            .sign(&sig, &unsigned.request().content)
            .expect("signs");
        group
            .send(env, rng, unsigned, signature, padding)
            .expect("sends")
            .message
    }

    /// Sends `proposal` in `wire_format`; emls caches it as sent.
    pub fn propose(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposal: Proposal,
        wire_format: WireFormat,
    ) -> MlsMessage {
        let sig = self.sig.clone();
        let suite = self.suite;
        let group = self.group();
        let unsigned = group
            .frame_proposal(env, proposal, wire_format, vec![])
            .expect("frames");
        let signature = ops(suite)
            .sign(&sig, &unsigned.request().content)
            .expect("signs");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("sends")
            .message
    }

    /// Sends an Update proposal of the member's leaf with `change`, with
    /// the current signature key, in `wire_format`.
    pub fn propose_update(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        change: LeafChange,
        wire_format: WireFormat,
    ) -> MlsMessage {
        let signer = KeySigner {
            ops: ops(self.suite),
            key: &self.sig,
        };
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .frame_update(env, rng, change, wire_format, vec![])
            .expect("frames");
        let unsigned = drive(step, env, rng, &signer).expect("signs the leaf");
        let signature = signer
            .ops
            .sign(signer.key, &unsigned.request().content)
            .expect("signs");
        group
            .send(env, rng, unsigned, signature, 0)
            .expect("sends")
            .message
    }

    /// Sends an Update proposal rotating the member's signature key to a
    /// new key pair, which it returns: the new leaf is signed by the new
    /// key, the proposal by the current one. The member keeps signing
    /// with the current key until a commit includes the Update.
    pub fn rotate_in_update(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
    ) -> (MlsMessage, (SignaturePrivateKey, Vec<u8>)) {
        let ops = ops(self.suite);
        let (new_sig, new_public) = ops.signature_key_pair(rng).expect("key generation");
        let old = KeySigner {
            ops,
            key: &self.sig,
        };
        let new = KeySigner { ops, key: &new_sig };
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
                WireFormat::PRIVATE_MESSAGE,
                vec![],
            )
            .expect("frames");
        let unsigned = drive(step, env, rng, &keyring).expect("signs the leaf");
        let signature = keyring.sign_request(unsigned.request()).expect("signs");
        let message = group
            .send(env, rng, unsigned, signature, 0)
            .expect("sends")
            .message;
        (message, (new_sig, new_public))
    }

    /// Commits with `options`, rotating the member's signature key in the
    /// commit's path, merges at once, and returns the commit and Welcome.
    pub fn commit_rotating(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        mut options: CommitOptions,
    ) -> (MlsMessage, Option<MlsMessage>) {
        let ops = ops(self.suite);
        let (new_sig, new_public) = ops.signature_key_pair(rng).expect("key generation");
        options.leaf = Some(LeafChange {
            signature_key: Some(new_public.clone()),
            ..LeafChange::default()
        });
        let old = KeySigner {
            ops,
            key: &self.sig,
        };
        let new = KeySigner { ops, key: &new_sig };
        let signers: [(&[u8], &dyn Signer); 2] = [(&self.public, &old), (&new_public, &new)];
        let group = self.group.as_mut().expect("the member is in a group");
        let step = group
            .commit(env, rng, options, &self.psks)
            .expect("commit starts");
        let out = drive(step, env, rng, &Keyring { signers: &signers }).expect("commit completes");
        let _ = group.merge(out.staged).expect("merges");
        self.sig = new_sig;
        self.public = new_public;
        (out.message, out.welcome)
    }

    /// Processes a message.
    #[track_caller]
    pub fn process(&mut self, env: &Env<'_>, m: &MlsMessage) -> Received {
        self.try_process(env, m).expect("emls processes")
    }

    /// Processes a message, returning emls's error.
    pub fn try_process(&mut self, env: &Env<'_>, m: &MlsMessage) -> emls::Result<Received> {
        let psks = &self.psks;
        let group = self.group.as_mut().expect("the member is in a group");
        group
            .process(env, m, psks)
            .map(|(received, _changes)| received)
    }

    /// Decrypts application data and returns it.
    #[track_caller]
    pub fn read(&mut self, env: &Env<'_>, m: &MlsMessage) -> Vec<u8> {
        match self.process(env, m) {
            Received::Application { data, .. } => data,
            other => panic!("expected application data, got {other:?}"),
        }
    }
}

/// A group member whose epoch secrets can be compared.
pub trait Member {
    /// The current epoch.
    fn epoch(&self) -> u64;
    /// The epoch authenticator (RFC 9420 §8.7).
    fn authenticator(&self) -> Vec<u8>;
    /// `MLS-Exporter("interop", "ctx", 32)` (§8.5).
    fn exporter(&self) -> Vec<u8>;
    /// The member's name, for failure messages.
    fn name(&self) -> String;
}

impl Member for Emls {
    fn epoch(&self) -> u64 {
        self.state().state().epoch()
    }

    fn authenticator(&self) -> Vec<u8> {
        self.state().epoch_authenticator().to_vec()
    }

    fn exporter(&self) -> Vec<u8> {
        let registry = Registry::new();
        self.state()
            .export(&env(&registry), b"interop", b"ctx", 32)
            .expect("emls exports")
            .as_bytes()
            .to_vec()
    }

    fn name(&self) -> String {
        format!("emls {}", self.name)
    }
}

impl<C: MlsConfig> Member for mls_rs::Group<C> {
    fn epoch(&self) -> u64 {
        self.current_epoch()
    }

    fn authenticator(&self) -> Vec<u8> {
        self.epoch_authenticator()
            .expect("mls-rs authenticator")
            .as_bytes()
            .to_vec()
    }

    fn exporter(&self) -> Vec<u8> {
        self.export_secret(b"interop", b"ctx", 32)
            .expect("mls-rs exports")
            .as_bytes()
            .to_vec()
    }

    fn name(&self) -> String {
        let identity = self
            .current_member_signing_identity()
            .expect("mls-rs has an identity");
        let name = identity
            .credential
            .as_basic()
            .map(|b| String::from_utf8_lossy(b.identifier()).into_owned())
            .unwrap_or_default();
        format!("mls-rs {name}")
    }
}

/// Asserts that every member agrees on the epoch, the epoch authenticator
/// and an exported secret.
#[track_caller]
pub fn agree(members: &[&dyn Member]) {
    let (first, rest) = members.split_first().expect("at least one member");
    for other in rest {
        assert_eq!(
            first.epoch(),
            other.epoch(),
            "epoch of {} and {}",
            first.name(),
            other.name()
        );
        assert_eq!(
            first.authenticator(),
            other.authenticator(),
            "epoch authenticator of {} and {}",
            first.name(),
            other.name()
        );
        assert_eq!(
            first.exporter(),
            other.exporter(),
            "exporter of {} and {}",
            first.name(),
            other.name()
        );
    }
}

/// The scenario each suite and provider runs: emls creates a group and
/// adds an mls-rs member by Welcome; data flows both ways; each side
/// commits with a path, emls as a PrivateMessage; the mls-rs member adds
/// an emls member and another mls-rs member; an emls client joins by
/// external commit; emls removes an mls-rs member. Every member agrees
/// after every step.
pub fn round_trip<P>(crypto: P, suite: CipherSuite, seed: u64)
where
    P: CryptoProvider + Clone + 'static,
{
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(seed);
    let options = MlsRsOptions {
        suite,
        ..MlsRsOptions::default()
    };
    let mut alice = Emls::new_in(rng, "alice", suite);
    alice.create(&env, rng, b"round-trip");
    let bob = mls_rs_client_with(crypto.clone(), "bob", &options);
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins emls's group");
    agree(&[&alice, &bob_group]);

    let m = alice.send(&env, rng, b"from emls");
    assert_eq!(mls_rs_read(&mut bob_group, &m), b"from emls");
    let m = mls_rs_send(&mut bob_group, b"from mls-rs");
    assert_eq!(alice.read(&env, &m), b"from mls-rs");

    let (commit, _) = mls_rs_commit(&mut bob_group);
    alice.process(&env, &commit);
    agree(&[&alice, &bob_group]);

    let (m, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut bob_group, &m);
    agree(&[&alice, &bob_group]);

    // mls-rs adds an emls member and another mls-rs member.
    let mut carol = Emls::new_in(rng, "carol", suite);
    let (carol_kp, carol_private) = carol.mls_rs_key_package(&env, rng);
    let dave = mls_rs_client_with(crypto.clone(), "dave", &options);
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
        .expect("mls-rs commits");
    bob_group.apply_pending_commit().expect("merges");
    alice.process(&env, &to_emls(&out.commit_message));
    let welcome = &out.welcome_messages[0];
    carol.join(&env, &to_emls(welcome), &carol_private);
    let (mut dave_group, _) = dave.join_group(None, welcome, mls_rs_now()).expect("joins");
    agree(&[&alice, &carol, &bob_group, &dave_group]);

    // An emls client joins by external commit from mls-rs's GroupInfo.
    let info = bob_group
        .group_info_message_allowing_ext_commit(true)
        .expect("GroupInfo");
    let mut erin = Emls::new_in(rng, "erin", suite);
    let commit = erin.join_external(&env, rng, &to_emls(&info), None);
    alice.process(&env, &commit);
    carol.process(&env, &commit);
    mls_rs_receive(&mut bob_group, &commit);
    mls_rs_receive(&mut dave_group, &commit);
    agree(&[&alice, &carol, &erin, &bob_group, &dave_group]);

    // emls removes an mls-rs member.
    let dave_leaf = dave_group.current_member_index();
    let (m, _) = alice.commit_proposals(&env, rng, vec![Proposal::Remove(LeafIndex(dave_leaf))]);
    carol.process(&env, &m);
    erin.process(&env, &m);
    mls_rs_receive(&mut bob_group, &m);
    assert!(removed(mls_rs_receive(&mut dave_group, &m)));
    agree(&[&alice, &carol, &erin, &bob_group]);
    let m = erin.send(&env, rng, b"from the joiner");
    assert_eq!(mls_rs_read(&mut bob_group, &m), b"from the joiner");
    assert_eq!(alice.read(&env, &m), b"from the joiner");
}
