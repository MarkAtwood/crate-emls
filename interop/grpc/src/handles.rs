//! The client's state and the operations behind each RPC.
//!
//! The test runner names state by 32-bit handles: a group state, a
//! "transaction" (a KeyPackage waiting for its Welcome), a reinitialization
//! in progress, or an external signer. [`Handles`] holds them all in one
//! numbering, starting at 1 (the runner sends 0 when it has no handle).
//!
//! A group is held only as its stored parts: each operation rebuilds the
//! [`Group`] from them with [`Group::from_parts`], acts, applies the
//! [`Changes`] emls returns, and checks that the parts rebuild exactly the
//! group the operation produced. So every step of every script also tests
//! that emls reports complete changes.
//!
//! The runner delivers a proposal only with the commit that covers it: the
//! committer gets the proposals to include by reference in `Commit`, the
//! other members in `HandleCommit`. Each member therefore processes those
//! proposals first, except the ones it sent itself, which emls cached when
//! it sent them and which it could not decrypt again.

use std::collections::{BTreeMap, BTreeSet};

use emls::{
    Env,
    group::{
        CommitOptions, CommitOutput, CreateParams, ExternalJoinParams, Group, JoinInput,
        LeafChange, PskStore, Received, StagedCommit,
    },
    hub::HubGroup,
    key_package::{KeyPackageParams, LifetimePolicy, NewKeyPackage, create_key_package},
    messages::{
        Bytes, Capabilities, CipherSuite, Content, Credential, Extension, ExtensionType,
        Extensions, ExternalSender, FramedContent, FramedContentAuthData, GroupContext, GroupInfo,
        KeyPackage, Lifetime, MlsMessage, MlsMessageBody, PreSharedKeyId, Proposal,
        ProtocolVersion, Psk, RatchetTree, ReInit, ResumptionPskUsage, Sender, WireFormat,
    },
    protect,
    registry::Registry,
    state::{Changes, GroupState, PartKey, Policy},
    step::{KeySigner, drive},
    tree::{LeafIndex, PublicTree},
};
use emls_codec::{DecodeError, Encode, EncodeError, decode_exact};
use emls_crypto::{CryptoError, CryptoProvider as _, RandomError, RandomSource, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;

use crate::pb;

/// The RFC 9420 cipher suites offered to the runner, when the backend
/// implements them. The backend's post-quantum suites are left out: their
/// code points are provisional, so no other client would share them.
const OFFERED_SUITES: [CipherSuite; 7] = [
    CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
    CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
    CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519,
    CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
    CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
    CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448,
    CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
];

/// The lifetime of every leaf this client creates: the widest the proto
/// lets us choose, so no peer's clock falls outside it.
const FOREVER: Lifetime = Lifetime {
    not_before: 0,
    not_after: u64::MAX,
};

/// Why an RPC failed.
#[derive(Debug, thiserror::Error)]
pub enum Failure {
    /// The operation needs something emls does not offer.
    #[error("not supported by emls: {0}")]
    Unsupported(&'static str),
    /// No handle with this ID, or one of another kind.
    #[error("no {kind} with id {id}")]
    UnknownHandle {
        /// The kind of handle the RPC needs.
        kind: &'static str,
        /// The ID the request named.
        id: u32,
    },
    /// The request is malformed or inconsistent.
    #[error("invalid request: {0}")]
    InvalidRequest(String),
    /// A field of the request does not decode.
    #[error("cannot decode {what}: {source}")]
    Decode {
        /// The field.
        what: &'static str,
        /// The decoder's error.
        #[source]
        source: DecodeError,
    },
    /// emls refused the operation.
    #[error("emls: {0:?}")]
    Emls(#[from] emls::Error),
    /// A value does not encode.
    #[error("encoding failed: {0}")]
    Encode(#[from] EncodeError),
    /// A cryptographic operation outside emls's group API failed.
    #[error("crypto: {0:?}")]
    Crypto(#[from] CryptoError),
    /// A message processed for the runner was not of the expected kind.
    #[error("expected {expected}, got {got}")]
    UnexpectedMessage {
        /// What the RPC needed.
        expected: &'static str,
        /// What emls made of the message.
        got: String,
    },
    /// The parts emls reported do not rebuild the group it returned: a
    /// suspected emls bug in [`Changes`].
    #[error("emls's changes do not rebuild the group after {0}")]
    PartsMismatch(&'static str),
}

/// Shorthand for an RPC result.
type Result<T> = std::result::Result<T, Failure>;

/// Randomness from the operating system.
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill(&mut self, buf: &mut [u8]) -> std::result::Result<(), RandomError> {
        getrandom::fill(buf).map_err(|_| RandomError)
    }
}

/// The environment for every operation. Lifetimes are not checked (see
/// [`policy`]), so the time is never consulted and is left at 0: this
/// client reads no clock.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 0,
    }
}

/// The policy of every group.
///
/// Leaf lifetimes are not checked: peers stamp them from their own clocks,
/// which this client does not read. A new member's own Add proposal is
/// accepted, as the `joiner_signed_add` script requires (RFC 9420
/// §12.1.8 leaves that to the application). Eight past epochs are kept, so
/// resumption PSKs from the epochs the scripts name stay available.
fn policy() -> Policy {
    Policy {
        lifetime: LifetimePolicy::Skip,
        past_epochs: 8,
        new_member_proposals: true,
        ..Policy::default()
    }
}

/// Returns the operations of `suite`.
///
/// # Errors
///
/// Returns [`Failure::Emls`] with [`emls::Error::UnsupportedCipherSuite`]
/// for a suite the backend lacks.
fn suite(suite: CipherSuite) -> Result<&'static dyn SuiteOps> {
    RustCryptoProvider
        .suite(suite)
        .ok_or(Failure::Emls(emls::Error::UnsupportedCipherSuite(suite)))
}

/// Converts the proto's 32-bit cipher suite field.
///
/// # Errors
///
/// Returns [`Failure::InvalidRequest`] if it does not fit 16 bits.
fn cipher_suite(value: u32) -> Result<CipherSuite> {
    u16::try_from(value)
        .map(CipherSuite)
        .map_err(|_| Failure::InvalidRequest(format!("cipher suite {value} exceeds 16 bits")))
}

/// Decodes `bytes` as an `MLSMessage`.
///
/// # Errors
///
/// Returns [`Failure::Decode`] naming `what`.
fn decode_message(what: &'static str, bytes: &[u8]) -> Result<MlsMessage> {
    decode_exact(bytes).map_err(|source| Failure::Decode { what, source })
}

/// Decodes an optional ratchet tree; empty bytes mean none.
///
/// # Errors
///
/// Returns [`Failure::Decode`] if non-empty bytes do not decode.
fn decode_tree(bytes: &[u8]) -> Result<Option<RatchetTree>> {
    if bytes.is_empty() {
        return Ok(None);
    }
    decode_exact(bytes)
        .map(Some)
        .map_err(|source| Failure::Decode {
            what: "ratchet_tree",
            source,
        })
}

/// Decodes `bytes` as an `MLSMessage` carrying a KeyPackage.
///
/// # Errors
///
/// Returns [`Failure::Decode`] or [`Failure::UnexpectedMessage`].
fn decode_key_package(bytes: &[u8]) -> Result<KeyPackage> {
    let message = decode_message("key_package", bytes)?;
    let wire_format = message.wire_format();
    match message.body {
        MlsMessageBody::KeyPackage(kp) => Ok(kp),
        _ => Err(Failure::UnexpectedMessage {
            expected: "a KeyPackage",
            got: format!("{wire_format:?}"),
        }),
    }
}

/// Decodes `bytes` as an `MLSMessage` carrying a Welcome.
///
/// # Errors
///
/// Returns [`Failure::Decode`] or [`Failure::UnexpectedMessage`].
fn decode_welcome(bytes: &[u8]) -> Result<emls::messages::Welcome> {
    let message = decode_message("welcome", bytes)?;
    let wire_format = message.wire_format();
    match message.body {
        MlsMessageBody::Welcome(w) => Ok(w),
        _ => Err(Failure::UnexpectedMessage {
            expected: "a Welcome",
            got: format!("{wire_format:?}"),
        }),
    }
}

/// Decodes `bytes` as an `MLSMessage` carrying a GroupInfo.
///
/// # Errors
///
/// Returns [`Failure::Decode`] or [`Failure::UnexpectedMessage`].
fn decode_group_info(bytes: &[u8]) -> Result<GroupInfo> {
    let message = decode_message("group_info", bytes)?;
    let wire_format = message.wire_format();
    match message.body {
        MlsMessageBody::GroupInfo(gi) => Ok(gi),
        _ => Err(Failure::UnexpectedMessage {
            expected: "a GroupInfo",
            got: format!("{wire_format:?}"),
        }),
    }
}

/// Encodes a message body as an `MLSMessage`.
///
/// # Errors
///
/// Returns [`Failure::Encode`] if it is too large.
fn encode_message(body: MlsMessageBody) -> Result<Bytes> {
    Ok(MlsMessage {
        version: ProtocolVersion::MLS10,
        body,
    }
    .to_bytes()?)
}

/// The wire format of handshake messages for a group created or joined
/// with `encrypt_handshake`.
const fn handshake_format(encrypt: bool) -> WireFormat {
    if encrypt {
        WireFormat::PRIVATE_MESSAGE
    } else {
        WireFormat::PUBLIC_MESSAGE
    }
}

/// A basic credential for the runner's identity bytes.
fn basic(identity: &[u8]) -> Credential {
    Credential::Basic {
        identity: identity.to_vec(),
    }
}

/// Returns the leaf of `tree` whose credential is the basic credential
/// `identity`: the runner names members by identity.
///
/// # Errors
///
/// Returns [`Failure::InvalidRequest`] if no leaf has it.
fn leaf_of(tree: &PublicTree, identity: &[u8]) -> Result<LeafIndex> {
    let wanted = basic(identity);
    tree.leaves()
        .find(|(_, leaf)| leaf.credential == wanted)
        .map(|(index, _)| index)
        .ok_or_else(|| {
            Failure::InvalidRequest(format!(
                "no member with identity {:?}",
                String::from_utf8_lossy(identity)
            ))
        })
}

/// Returns `len` random bytes.
///
/// # Errors
///
/// Returns [`Failure::Crypto`] if the operating system's source fails.
fn random(len: usize) -> Result<Bytes> {
    let mut bytes = vec![0; len];
    OsRandom.fill(&mut bytes).map_err(CryptoError::from)?;
    Ok(bytes)
}

/// The proto's extensions as an emls extension list.
///
/// # Errors
///
/// Returns [`Failure::InvalidRequest`] for a type beyond 16 bits.
fn extensions(list: &[pb::Extension]) -> Result<Extensions> {
    list.iter()
        .map(|e| {
            let ty = u16::try_from(e.extension_type).map_err(|_| {
                Failure::InvalidRequest(format!(
                    "extension type {} exceeds 16 bits",
                    e.extension_type
                ))
            })?;
            Ok(Extension {
                extension_type: ExtensionType(ty),
                extension_data: e.extension_data.clone(),
            })
        })
        .collect::<Result<_>>()
        .map(Extensions)
}

/// Builds the proposal a [`pb::ProposalDescription`] describes, for the
/// group with `context` and `tree`. PSK proposals get a fresh nonce of
/// the suite's hash length (§8.4).
///
/// # Errors
///
/// Returns [`Failure::InvalidRequest`] for an unknown type or member,
/// and the decoding errors of a KeyPackage.
fn describe(
    description: &pb::ProposalDescription,
    context: &GroupContext,
    tree: &PublicTree,
) -> Result<Proposal> {
    let nonce = || random(suite(context.cipher_suite)?.hash_len());
    Ok(match description.proposal_type.as_slice() {
        b"add" => Proposal::Add(Box::new(decode_key_package(&description.key_package)?)),
        b"remove" => Proposal::Remove(leaf_of(tree, &description.removed_id)?),
        b"externalPSK" => Proposal::Psk(PreSharedKeyId {
            psk: Psk::External {
                psk_id: description.psk_id.clone(),
            },
            psk_nonce: nonce()?,
        }),
        b"resumptionPSK" => Proposal::Psk(PreSharedKeyId {
            psk: Psk::Resumption {
                usage: ResumptionPskUsage::Application,
                psk_group_id: context.group_id.clone(),
                psk_epoch: description.epoch_id,
            },
            psk_nonce: nonce()?,
        }),
        b"groupContextExtensions" => {
            Proposal::GroupContextExtensions(extensions(&description.extensions)?)
        }
        b"reinit" => Proposal::ReInit(ReInit {
            group_id: description.group_id.clone(),
            version: ProtocolVersion::MLS10,
            cipher_suite: cipher_suite(description.cipher_suite)?,
            extensions: extensions(&description.extensions)?,
        }),
        other => {
            return Err(Failure::InvalidRequest(format!(
                "unknown proposal type {:?}",
                String::from_utf8_lossy(other)
            )));
        }
    })
}

/// A [`PskStore`] over a client's external PSKs and, while a group is
/// created from it by reinitialization or branching, the old group.
struct Psks<'a> {
    /// External PSKs by ID.
    external: &'a BTreeMap<Bytes, Bytes>,
    /// The group a new one is reinitialized or branched from.
    old: Option<&'a Group>,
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

/// A signature key pair.
#[derive(Clone)]
struct SigningKey {
    /// The private key.
    private: emls_crypto::SignaturePrivateKey,
    /// The public key.
    public: Bytes,
}

impl SigningKey {
    /// Generates a key pair for `ops`'s signature scheme.
    ///
    /// # Errors
    ///
    /// Returns [`Failure::Crypto`] if generation fails.
    fn generate(ops: &dyn SuiteOps) -> Result<Self> {
        let (private, public) = ops.signature_key_pair(&mut OsRandom)?;
        Ok(Self { private, public })
    }

    /// A signer for `ops`'s scheme.
    fn signer<'a>(&'a self, ops: &'a dyn SuiteOps) -> KeySigner<'a> {
        KeySigner {
            ops,
            key: &self.private,
        }
    }
}

/// Creates a KeyPackage for `identity` in `suite` with a fresh signature
/// key.
///
/// # Errors
///
/// Returns emls's errors.
fn new_key_package(
    env: &Env<'_>,
    suite_id: CipherSuite,
    identity: &[u8],
) -> Result<(NewKeyPackage, SigningKey)> {
    let ops = suite(suite_id)?;
    let key = SigningKey::generate(ops)?;
    let step = create_key_package(
        env,
        &mut OsRandom,
        KeyPackageParams {
            cipher_suite: suite_id,
            credential: basic(identity),
            signature_key: key.public.clone(),
            capabilities: Capabilities::default(),
            lifetime: FOREVER,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )?;
    let kp = drive(step, env, &mut OsRandom, &key.signer(ops))?;
    Ok((kp, key))
}

/// Creates a one-member group for `identity` with `key`.
///
/// # Errors
///
/// Returns emls's errors.
fn create_group(
    env: &Env<'_>,
    group_id: Bytes,
    suite_id: CipherSuite,
    credential: Credential,
    key: &SigningKey,
    group_extensions: Extensions,
) -> Result<(Group, Changes)> {
    let ops = suite(suite_id)?;
    let step = Group::create(
        env,
        &mut OsRandom,
        CreateParams {
            group_id,
            cipher_suite: suite_id,
            credential,
            signature_key: key.public.clone(),
            capabilities: Capabilities::default(),
            lifetime: FOREVER,
            leaf_extensions: Extensions::default(),
            extensions: group_extensions,
            policy: policy(),
        },
    )?;
    let created = drive(step, env, &mut OsRandom, &key.signer(ops))?;
    Ok((created.group, created.changes))
}

/// A KeyPackage waiting for the Welcome that uses it.
struct Transaction {
    /// The KeyPackage and its private keys.
    key_package: NewKeyPackage,
    /// Its signature key.
    key: SigningKey,
    /// External PSKs stored for the join.
    psks: BTreeMap<Bytes, Bytes>,
}

/// A member's state in one group.
struct Member {
    /// The group's parts, as emls reported them.
    parts: BTreeMap<PartKey, Bytes>,
    /// The member's signature key.
    key: SigningKey,
    /// Whether handshake messages are sent as PrivateMessages.
    encrypt_handshake: bool,
    /// External PSKs by ID.
    psks: BTreeMap<Bytes, Bytes>,
    /// The encoded proposals this member sent in the current epoch, with
    /// their references; emls cached them when sending, so they are not
    /// processed again.
    sent: BTreeMap<Bytes, Bytes>,
    /// The commit this member made and has not merged.
    pending: Option<Box<StagedCommit>>,
}

impl Member {
    /// A member with no parts yet.
    fn new(key: SigningKey, encrypt_handshake: bool, psks: BTreeMap<Bytes, Bytes>) -> Self {
        Self {
            parts: BTreeMap::new(),
            key,
            encrypt_handshake,
            psks,
            sent: BTreeMap::new(),
            pending: None,
        }
    }

    /// Rebuilds the group from its parts.
    ///
    /// # Errors
    ///
    /// Returns emls's error if the parts do not make a member's group.
    fn load(&self, registry: &Registry) -> Result<Group> {
        Ok(Group::from_parts(
            self.parts.iter().map(|(k, v)| (k, v.as_slice())),
            registry,
        )?)
    }

    /// Applies `changes` to the parts and checks that they rebuild `group`,
    /// the group the operation `what` produced.
    ///
    /// # Errors
    ///
    /// Returns [`Failure::PartsMismatch`] if they do not.
    fn persist(
        &mut self,
        registry: &Registry,
        group: &Group,
        changes: &Changes,
        what: &'static str,
    ) -> Result<()> {
        changes.apply_to(&mut self.parts);
        match self.load(registry) {
            Ok(rebuilt) if rebuilt == *group => Ok(()),
            _ => Err(Failure::PartsMismatch(what)),
        }
    }

    /// A PSK store over this member's external PSKs.
    fn psks<'a>(&'a self, old: Option<&'a Group>) -> Psks<'a> {
        Psks {
            external: &self.psks,
            old,
        }
    }

    /// Returns the signer and suite operations of `group`.
    ///
    /// # Errors
    ///
    /// Returns emls's error for an unsupported suite.
    fn ops(group: &Group) -> Result<&'static dyn SuiteOps> {
        suite(group.state().context().cipher_suite)
    }

    /// Signs and sends framed content and persists the result. Returns the
    /// message, and remembers it as sent if it is a proposal.
    ///
    /// # Errors
    ///
    /// Returns emls's and signing errors.
    fn send(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        unsigned: emls::group::Unsigned,
        what: &'static str,
    ) -> Result<Bytes> {
        let ops = Self::ops(group)?;
        let signature = ops.sign(&self.key.private, &unsigned.request().content)?;
        let sent = group.send(env, &mut OsRandom, unsigned, signature, 0)?;
        self.persist(env.registry, group, &sent.changes, what)?;
        let message = sent.message.to_bytes()?;
        if let Some(reference) = sent.proposal_ref {
            self.sent.insert(message.clone(), reference.0);
        }
        Ok(message)
    }

    /// Frames, signs and sends `proposal`, remembering it as sent.
    ///
    /// # Errors
    ///
    /// Returns emls's and signing errors.
    fn propose(&mut self, env: &Env<'_>, proposal: Proposal) -> Result<Bytes> {
        let mut group = self.load(env.registry)?;
        let unsigned = group.frame_proposal(
            env,
            proposal,
            handshake_format(self.encrypt_handshake),
            Vec::new(),
        )?;
        self.send(env, &mut group, unsigned, "sending a proposal")
    }

    /// Processes the proposals the runner hands over with a commit, except
    /// the ones this member sent, and returns the references of all of
    /// them.
    ///
    /// # Errors
    ///
    /// Returns emls's error for a proposal it refuses, and
    /// [`Failure::UnexpectedMessage`] for anything but a proposal.
    fn receive_proposals(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        proposals: &[Bytes],
    ) -> Result<BTreeSet<Bytes>> {
        let mut references = BTreeSet::new();
        for bytes in proposals {
            if let Some(reference) = self.sent.get(bytes) {
                references.insert(reference.clone());
                continue;
            }
            let message = decode_message("proposal", bytes)?;
            let (received, changes) = group.process(env, &message, &self.psks(None))?;
            let Received::Proposal { reference, .. } = received else {
                return Err(Failure::UnexpectedMessage {
                    expected: "a proposal",
                    got: format!("{received:?}"),
                });
            };
            self.persist(env.registry, group, &changes, "processing a proposal")?;
            references.insert(reference.0);
        }
        Ok(references)
    }

    /// Commits the cached proposals and `by_value`, stages the commit and
    /// keeps it for [`Self::merge_pending`]. `old` is the group this one is
    /// created from, for a reinitialization or branch.
    ///
    /// # Errors
    ///
    /// Returns emls's errors.
    fn commit(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        by_value: Vec<Proposal>,
        force_path: bool,
        external_tree: bool,
        old: Option<&Group>,
    ) -> Result<CommitOutput> {
        let ops = Self::ops(group)?;
        let options = CommitOptions {
            proposals: by_value,
            include_cached: true,
            force_path,
            wire_format: handshake_format(self.encrypt_handshake),
            ratchet_tree_in_welcome: !external_tree,
            ..CommitOptions::default()
        };
        let step = group.commit(env, &mut OsRandom, options, &self.psks(old))?;
        let out = drive(step, env, &mut OsRandom, &self.key.signer(ops))?;
        let changes = group.stage(&out.staged)?;
        self.persist(env.registry, group, &changes, "staging a commit")?;
        self.pending = Some(Box::new(out.staged.clone()));
        Ok(out)
    }

    /// Merges the pending commit.
    ///
    /// # Errors
    ///
    /// Returns [`Failure::InvalidRequest`] if there is none, and emls's
    /// errors.
    fn merge_pending(&mut self, env: &Env<'_>, group: &mut Group) -> Result<Received> {
        let staged = self
            .pending
            .take()
            .ok_or_else(|| Failure::InvalidRequest("no pending commit".into()))?;
        let (received, changes) = group.merge(*staged)?;
        self.persist(env.registry, group, &changes, "merging a commit")?;
        self.sent.clear();
        Ok(received)
    }

    /// Processes the proposals and then the commit of a `HandleCommit`.
    ///
    /// # Errors
    ///
    /// Returns emls's errors, and [`Failure::UnexpectedMessage`] if the
    /// commit is not one.
    fn handle_commit(
        &mut self,
        env: &Env<'_>,
        group: &mut Group,
        proposals: &[Bytes],
        commit: &[u8],
    ) -> Result<Received> {
        self.receive_proposals(env, group, proposals)?;
        let message = decode_message("commit", commit)?;
        let (received, changes) = group.process(env, &message, &self.psks(None))?;
        match received {
            Received::Commit { .. } => {
                self.persist(env.registry, group, &changes, "processing a commit")?;
                self.sent.clear();
            }
            Received::Removed { .. } => {}
            other => {
                return Err(Failure::UnexpectedMessage {
                    expected: "a commit",
                    got: format!("{other:?}"),
                });
            }
        }
        Ok(received)
    }
}

/// The new tree after `staged`, for a runner that wants it outside the
/// Welcome.
///
/// # Errors
///
/// Returns emls's errors.
fn tree_after(staged: &StagedCommit) -> Result<Bytes> {
    Ok(staged.tree().to_message().to_bytes()?)
}

/// A member whose group was reinitialized, waiting for the new group.
struct ReInitState {
    /// The member of the old group, now closed.
    old: Member,
    /// The new group's parameters.
    reinit: ReInit,
    /// The KeyPackage for the new group.
    key_package: NewKeyPackage,
    /// Its signature key, of the new suite.
    key: SigningKey,
}

/// An external sender (§12.1.8.1).
struct ExternalSigner {
    /// Its signature key.
    key: SigningKey,
}

/// What a handle names.
enum Entry {
    /// A KeyPackage waiting for a Welcome.
    Transaction(Box<Transaction>),
    /// A member's group.
    Member(Member),
    /// A reinitialization in progress.
    ReInit(Box<ReInitState>),
    /// An external sender.
    Signer(ExternalSigner),
}

/// Every handle the runner holds.
#[derive(Default)]
pub struct Handles {
    /// The last handle given out.
    last: u32,
    /// The state behind each handle.
    entries: BTreeMap<u32, Entry>,
}

/// Generates an accessor for one kind of entry.
macro_rules! accessor {
    ($name:ident, $variant:ident, $ty:ty, $kind:literal) => {
        #[doc = concat!("Returns the ", $kind, " with handle `id`.")]
        ///
        /// # Errors
        ///
        /// Returns [`Failure::UnknownHandle`] if there is none.
        fn $name(&mut self, id: u32) -> Result<&mut $ty> {
            match self.entries.get_mut(&id) {
                Some(Entry::$variant(e)) => Ok(e),
                _ => Err(Failure::UnknownHandle { kind: $kind, id }),
            }
        }
    };
}

impl Handles {
    accessor!(member, Member, Member, "group state");
    accessor!(transaction, Transaction, Box<Transaction>, "transaction");
    accessor!(reinit_state, ReInit, Box<ReInitState>, "reinit");
    accessor!(signer, Signer, ExternalSigner, "external signer");

    /// Stores `entry` under a new handle.
    fn insert(&mut self, entry: Entry) -> u32 {
        self.last += 1;
        self.entries.insert(self.last, entry);
        self.last
    }

    /// The suites the client offers.
    pub fn supported_suites() -> Vec<u32> {
        OFFERED_SUITES
            .iter()
            .filter(|s| RustCryptoProvider.suite(**s).is_some())
            .map(|s| u32::from(s.0))
            .collect()
    }

    /// `CreateGroup`.
    pub fn create_group(&mut self, req: pb::CreateGroupRequest) -> Result<pb::CreateGroupResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let suite_id = cipher_suite(req.cipher_suite)?;
        let key = SigningKey::generate(suite(suite_id)?)?;
        let (group, changes) = create_group(
            &env,
            req.group_id,
            suite_id,
            basic(&req.identity),
            &key,
            Extensions::default(),
        )?;
        let mut member = Member::new(key, req.encrypt_handshake, BTreeMap::new());
        member.persist(&registry, &group, &changes, "creating a group")?;
        Ok(pb::CreateGroupResponse {
            state_id: self.insert(Entry::Member(member)),
        })
    }

    /// `CreateKeyPackage`.
    pub fn create_key_package(
        &mut self,
        req: pb::CreateKeyPackageRequest,
    ) -> Result<pb::CreateKeyPackageResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let (key_package, key) =
            new_key_package(&env, cipher_suite(req.cipher_suite)?, &req.identity)?;
        let response = pb::CreateKeyPackageResponse {
            transaction_id: 0,
            key_package: encode_message(MlsMessageBody::KeyPackage(
                key_package.key_package.clone(),
            ))?,
            init_priv: key_package.private.init_key.as_bytes().to_vec(),
            encryption_priv: key_package.private.encryption_key.as_bytes().to_vec(),
            signature_priv: key.private.as_bytes().to_vec(),
        };
        let transaction_id = self.insert(Entry::Transaction(Box::new(Transaction {
            key_package,
            key,
            psks: BTreeMap::new(),
        })));
        Ok(pb::CreateKeyPackageResponse {
            transaction_id,
            ..response
        })
    }

    /// `JoinGroup`.
    pub fn join_group(&mut self, req: pb::JoinGroupRequest) -> Result<pb::JoinGroupResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let welcome = decode_welcome(&req.welcome)?;
        let tree = decode_tree(&req.ratchet_tree)?;
        let tx = self.transaction(req.transaction_id)?;
        let joined = Group::join(
            &env,
            &welcome,
            JoinInput {
                key_package: &tx.key_package.key_package,
                private: &tx.key_package.private,
                ratchet_tree: tree.as_ref(),
                policy: policy(),
            },
            &Psks {
                external: &tx.psks,
                old: None,
            },
        )?;
        let mut member = Member::new(tx.key.clone(), req.encrypt_handshake, tx.psks.clone());
        member.persist(&registry, &joined.group, &joined.changes, "joining")?;
        self.entries.remove(&req.transaction_id);
        Ok(pb::JoinGroupResponse {
            epoch_authenticator: joined.group.epoch_authenticator().to_vec(),
            state_id: self.insert(Entry::Member(member)),
        })
    }

    /// `ExternalJoin`.
    pub fn external_join(
        &mut self,
        req: pb::ExternalJoinRequest,
    ) -> Result<pb::ExternalJoinResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let group_info = decode_group_info(&req.group_info)?;
        let tree = decode_tree(&req.ratchet_tree)?;
        let suite_id = group_info.group_context.cipher_suite;
        let ops = suite(suite_id)?;
        let resync = if req.remove_prior {
            let (observed, _) =
                HubGroup::from_group_info(&env, &group_info, tree.as_ref(), policy())?;
            Some(leaf_of(observed.state().tree(), &req.identity)?)
        } else {
            None
        };
        let key = SigningKey::generate(ops)?;
        // Each PSK goes into the external commit as a PreSharedKey
        // proposal by value (RFC 9420 §12.4.3.2), with a fresh nonce, and
        // stays in the member's store.
        let mut psks = BTreeMap::new();
        let mut psk_ids = Vec::new();
        for psk in req.psks {
            psk_ids.push(PreSharedKeyId {
                psk: Psk::External {
                    psk_id: psk.psk_id.clone(),
                },
                psk_nonce: random(ops.hash_len())?,
            });
            psks.insert(psk.psk_id, psk.psk_secret);
        }
        let step = Group::join_external(
            &env,
            &mut OsRandom,
            &group_info,
            tree.as_ref(),
            ExternalJoinParams {
                credential: basic(&req.identity),
                signature_key: key.public.clone(),
                capabilities: Capabilities::default(),
                leaf_extensions: Extensions::default(),
                resync,
                authenticated_data: Vec::new(),
                policy: policy(),
                pending: Vec::new(),
                psks: psk_ids,
                encryption_key_seed: None,
                first_path_secret: None,
                external_init: None,
                proposals: Vec::new(),
            },
            &Psks {
                external: &psks,
                old: None,
            },
        )?;
        let joined = drive(step, &env, &mut OsRandom, &key.signer(ops))?;
        let mut member = Member::new(key, req.encrypt_handshake, psks);
        member.persist(
            &registry,
            &joined.group,
            &joined.changes,
            "joining externally",
        )?;
        Ok(pb::ExternalJoinResponse {
            commit: joined.message.to_bytes()?,
            epoch_authenticator: joined.group.epoch_authenticator().to_vec(),
            state_id: self.insert(Entry::Member(member)),
        })
    }

    /// `GroupInfo`: signed, with `external_pub`, and the tree inside unless
    /// it is asked for separately.
    pub fn group_info(&mut self, req: pb::GroupInfoRequest) -> Result<pb::GroupInfoResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let group = member.load(&registry)?;
        let step = group.frame_group_info(
            &env,
            if req.external_tree {
                emls::group::RatchetTreeExtension::Omitted
            } else {
                emls::group::RatchetTreeExtension::Included
            },
        )?;
        let ops = Member::ops(&group)?;
        let group_info = drive(step, &env, &mut OsRandom, &member.key.signer(ops))?;
        Ok(pb::GroupInfoResponse {
            group_info: encode_message(MlsMessageBody::GroupInfo(group_info))?,
            ratchet_tree: if req.external_tree {
                group.state().tree().to_message().to_bytes()?
            } else {
                Vec::new()
            },
        })
    }

    /// `StateAuth`: the epoch authenticator (§8.7).
    pub fn state_auth(&mut self, req: pb::StateAuthRequest) -> Result<pb::StateAuthResponse> {
        let group = self.member(req.state_id)?.load(&Registry::new())?;
        Ok(pb::StateAuthResponse {
            state_auth_secret: group.epoch_authenticator().to_vec(),
        })
    }

    /// `Export`: `MLS-Exporter` (§8.5).
    pub fn export(&mut self, req: pb::ExportRequest) -> Result<pb::ExportResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let group = self.member(req.state_id)?.load(&registry)?;
        let len = usize::try_from(req.key_length)
            .map_err(|_| Failure::InvalidRequest("key_length too large".into()))?;
        let secret = group.export(&env, req.label.as_bytes(), &req.context, len)?;
        Ok(pb::ExportResponse {
            exported_secret: secret.as_bytes().to_vec(),
        })
    }

    /// `Protect`: application data as a PrivateMessage.
    pub fn protect(&mut self, req: pb::ProtectRequest) -> Result<pb::ProtectResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        let unsigned = group.frame_application(&env, req.plaintext, req.authenticated_data)?;
        Ok(pb::ProtectResponse {
            ciphertext: member.send(&env, &mut group, unsigned, "protecting")?,
        })
    }

    /// `Unprotect`.
    pub fn unprotect(&mut self, req: pb::UnprotectRequest) -> Result<pb::UnprotectResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        let message = decode_message("ciphertext", &req.ciphertext)?;
        let (received, changes) = group.process(&env, &message, &member.psks(None))?;
        let Received::Application {
            data,
            authenticated_data,
            ..
        } = received
        else {
            return Err(Failure::UnexpectedMessage {
                expected: "application data",
                got: format!("{received:?}"),
            });
        };
        member.persist(&registry, &group, &changes, "unprotecting")?;
        Ok(pb::UnprotectResponse {
            authenticated_data,
            plaintext: data,
        })
    }

    /// `StorePSK`, for a group state, a transaction or a reinitialization.
    pub fn store_psk(&mut self, req: pb::StorePskRequest) -> Result<pb::StorePskResponse> {
        let id = req.state_or_transaction_id;
        let psks = match self.entries.get_mut(&id) {
            Some(Entry::Member(m)) => &mut m.psks,
            Some(Entry::Transaction(t)) => &mut t.psks,
            Some(Entry::ReInit(r)) => &mut r.old.psks,
            _ => {
                return Err(Failure::UnknownHandle {
                    kind: "group state or transaction",
                    id,
                });
            }
        };
        psks.insert(req.psk_id, req.psk_secret);
        Ok(pb::StorePskResponse {})
    }

    /// Builds a proposal for member `state_id` with `make` and sends it.
    fn propose(
        &mut self,
        state_id: u32,
        make: impl FnOnce(&Group) -> Result<Proposal>,
    ) -> Result<pb::ProposalResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(state_id)?;
        let proposal = make(&member.load(&registry)?)?;
        Ok(pb::ProposalResponse {
            proposal: member.propose(&env, proposal)?,
        })
    }

    /// `AddProposal`.
    pub fn add_proposal(&mut self, req: pb::AddProposalRequest) -> Result<pb::ProposalResponse> {
        self.propose(req.state_id, |_| {
            Ok(Proposal::Add(Box::new(decode_key_package(
                &req.key_package,
            )?)))
        })
    }

    /// `RemoveProposal`.
    pub fn remove_proposal(
        &mut self,
        req: pb::RemoveProposalRequest,
    ) -> Result<pb::ProposalResponse> {
        self.propose(req.state_id, |g| {
            Ok(Proposal::Remove(leaf_of(
                g.state().tree(),
                &req.removed_id,
            )?))
        })
    }

    /// Sends the proposal `description` describes from member `state_id`.
    fn propose_described(
        &mut self,
        state_id: u32,
        description: &pb::ProposalDescription,
    ) -> Result<pb::ProposalResponse> {
        self.propose(state_id, |g| {
            describe(description, g.state().context(), g.state().tree())
        })
    }

    /// `ExternalPSKProposal`.
    pub fn external_psk_proposal(
        &mut self,
        req: pb::ExternalPskProposalRequest,
    ) -> Result<pb::ProposalResponse> {
        let description = pb::ProposalDescription {
            proposal_type: b"externalPSK".to_vec(),
            psk_id: req.psk_id,
            ..Default::default()
        };
        self.propose_described(req.state_id, &description)
    }

    /// `ResumptionPSKProposal`.
    pub fn resumption_psk_proposal(
        &mut self,
        req: pb::ResumptionPskProposalRequest,
    ) -> Result<pb::ProposalResponse> {
        let description = pb::ProposalDescription {
            proposal_type: b"resumptionPSK".to_vec(),
            epoch_id: req.epoch_id,
            ..Default::default()
        };
        self.propose_described(req.state_id, &description)
    }

    /// `GroupContextExtensionsProposal`.
    pub fn group_context_extensions_proposal(
        &mut self,
        req: pb::GroupContextExtensionsProposalRequest,
    ) -> Result<pb::ProposalResponse> {
        let description = pb::ProposalDescription {
            proposal_type: b"groupContextExtensions".to_vec(),
            extensions: req.extensions,
            ..Default::default()
        };
        self.propose_described(req.state_id, &description)
    }

    /// `ReInitProposal`.
    pub fn reinit_proposal(
        &mut self,
        req: pb::ReInitProposalRequest,
    ) -> Result<pb::ProposalResponse> {
        let description = pb::ProposalDescription {
            proposal_type: b"reinit".to_vec(),
            group_id: req.group_id,
            cipher_suite: req.cipher_suite,
            extensions: req.extensions,
            ..Default::default()
        };
        self.propose_described(req.state_id, &description)
    }

    /// `UpdateProposal`: the member's leaf with a fresh encryption key.
    pub fn update_proposal(
        &mut self,
        req: pb::UpdateProposalRequest,
    ) -> Result<pb::ProposalResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        let ops = Member::ops(&group)?;
        let step = group.frame_update(
            &env,
            &mut OsRandom,
            LeafChange::default(),
            handshake_format(member.encrypt_handshake),
            Vec::new(),
        )?;
        let unsigned = drive(step, &env, &mut OsRandom, &member.key.signer(ops))?;
        Ok(pb::ProposalResponse {
            proposal: member.send(&env, &mut group, unsigned, "sending an Update")?,
        })
    }

    /// `AddExternalSigner`: a GroupContextExtensions proposal adding the
    /// signer to `external_senders`, keeping the other extensions.
    pub fn add_external_signer(
        &mut self,
        req: pb::AddExternalSignerRequest,
    ) -> Result<pb::ProposalResponse> {
        let sender: ExternalSender =
            decode_exact(&req.external_sender).map_err(|source| Failure::Decode {
                what: "external_sender",
                source,
            })?;
        self.propose(req.state_id, |g| {
            let mut list = g.state().context().extensions.clone();
            let mut senders: Vec<ExternalSender> = list
                .decode_ext(ExtensionType::EXTERNAL_SENDERS)
                .map_err(|source| Failure::Decode {
                    what: "the group's external_senders",
                    source,
                })?
                .unwrap_or_default();
            senders.push(sender);
            let data = senders.to_bytes()?;
            match list
                .0
                .iter_mut()
                .find(|e| e.extension_type == ExtensionType::EXTERNAL_SENDERS)
            {
                Some(e) => e.extension_data = data,
                None => list.0.push(Extension {
                    extension_type: ExtensionType::EXTERNAL_SENDERS,
                    extension_data: data,
                }),
            }
            Ok(Proposal::GroupContextExtensions(list))
        })
    }

    /// `Commit` and `ReInitCommit`: processes the proposals named by
    /// reference, then commits them with the ones given by value. The
    /// commit is staged; `HandlePendingCommit` merges it.
    ///
    /// emls commits every proposal it has cached (except the committer's
    /// own Updates and self-removals, RFC 9420 §12.2), so a cached proposal
    /// the runner did not list would be committed too; this is refused
    /// rather than silently done.
    pub fn commit(&mut self, req: pb::CommitRequest) -> Result<pb::CommitResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        let listed = member.receive_proposals(&env, &mut group, &req.by_reference)?;
        let own = Sender::Member(group.own_leaf());
        for (reference, cached) in group.state().proposals() {
            let own_update = cached.sender == own && matches!(cached.proposal, Proposal::Update(_));
            if listed.contains(&reference.0) == own_update {
                // A cached proposal not listed would be committed anyway,
                // and a listed own Update left out (§12.2 forbids
                // committing it).
                return Err(Failure::Unsupported(
                    "committing other than the cached proposals (less the committer's own Updates)",
                ));
            }
        }
        let by_value = req
            .by_value
            .iter()
            .map(|d| describe(d, group.state().context(), group.state().tree()))
            .collect::<Result<Vec<_>>>()?;
        let out = member.commit(
            &env,
            &mut group,
            by_value,
            req.force_path,
            req.external_tree,
            None,
        )?;
        Ok(pb::CommitResponse {
            commit: out.message.to_bytes()?,
            welcome: out
                .welcome
                .map(|w| w.to_bytes())
                .transpose()?
                .unwrap_or_default(),
            ratchet_tree: if req.external_tree {
                tree_after(&out.staged)?
            } else {
                Vec::new()
            },
        })
    }

    /// `HandlePendingCommit`.
    pub fn handle_pending_commit(
        &mut self,
        req: pb::HandlePendingCommitRequest,
    ) -> Result<pb::HandleCommitResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        member.merge_pending(&env, &mut group)?;
        Ok(pb::HandleCommitResponse {
            state_id: req.state_id,
            epoch_authenticator: group.epoch_authenticator().to_vec(),
        })
    }

    /// `HandleCommit`. A member the commit removes gets an empty epoch
    /// authenticator and its state is dropped.
    pub fn handle_commit(
        &mut self,
        req: pb::HandleCommitRequest,
    ) -> Result<pb::HandleCommitResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        let received = member.handle_commit(&env, &mut group, &req.proposal, &req.commit)?;
        if matches!(received, Received::Removed { .. }) {
            self.entries.remove(&req.state_id);
            return Ok(pb::HandleCommitResponse {
                state_id: req.state_id,
                epoch_authenticator: Vec::new(),
            });
        }
        Ok(pb::HandleCommitResponse {
            state_id: req.state_id,
            epoch_authenticator: group.epoch_authenticator().to_vec(),
        })
    }

    /// Finishes the ReInit commit `received` for member `state_id`: makes a
    /// KeyPackage for the new group, in its suite with a fresh signature
    /// key, and moves the member under a reinit handle.
    fn begin_reinit(
        &mut self,
        state_id: u32,
        group: &Group,
        received: Received,
    ) -> Result<pb::HandleReInitCommitResponse> {
        let Received::Commit {
            reinit: Some(reinit),
            ..
        } = received
        else {
            return Err(Failure::UnexpectedMessage {
                expected: "a commit with a ReInit",
                got: format!("{received:?}"),
            });
        };
        let registry = Registry::new();
        let env = env(&registry);
        let identity = match &group
            .state()
            .tree()
            .leaf(group.own_leaf())
            .expect("a member's own leaf is in its tree")
            .credential
        {
            Credential::Basic { identity } => identity.clone(),
            _ => return Err(Failure::Unsupported("credentials other than basic")),
        };
        let (key_package, key) = new_key_package(&env, reinit.cipher_suite, &identity)?;
        let response_kp =
            encode_message(MlsMessageBody::KeyPackage(key_package.key_package.clone()))?;
        let Some(Entry::Member(old)) = self.entries.remove(&state_id) else {
            unreachable!("the caller found a member under this handle");
        };
        let reinit_id = self.insert(Entry::ReInit(Box::new(ReInitState {
            old,
            reinit,
            key_package,
            key,
        })));
        Ok(pb::HandleReInitCommitResponse {
            reinit_id,
            key_package: response_kp,
            epoch_authenticator: group.epoch_authenticator().to_vec(),
        })
    }

    /// `HandlePendingReInitCommit`.
    pub fn handle_pending_reinit_commit(
        &mut self,
        req: pb::HandlePendingCommitRequest,
    ) -> Result<pb::HandleReInitCommitResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        let received = member.merge_pending(&env, &mut group)?;
        self.begin_reinit(req.state_id, &group, received)
    }

    /// `HandleReInitCommit`.
    pub fn handle_reinit_commit(
        &mut self,
        req: pb::HandleCommitRequest,
    ) -> Result<pb::HandleReInitCommitResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let member = self.member(req.state_id)?;
        let mut group = member.load(&registry)?;
        let received = member.handle_commit(&env, &mut group, &req.proposal, &req.commit)?;
        self.begin_reinit(req.state_id, &group, received)
    }

    /// Creates the group `old` is reinitialized or branched into, adds
    /// `key_packages` with a resumption PSK of `usage` (§11.2, §11.3), and
    /// merges the commit at once.
    #[allow(clippy::too_many_arguments)]
    fn create_subgroup(
        &mut self,
        old: &Member,
        key: SigningKey,
        group_id: Bytes,
        suite_id: CipherSuite,
        group_extensions: Extensions,
        usage: ResumptionPskUsage,
        key_packages: &[Bytes],
        force_path: bool,
        external_tree: bool,
    ) -> Result<pb::CreateSubgroupResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let old_group = old.load(&registry)?;
        let credential = old_group
            .state()
            .tree()
            .leaf(old_group.own_leaf())
            .expect("a member's own leaf is in its tree")
            .credential
            .clone();
        let (mut group, changes) =
            create_group(&env, group_id, suite_id, credential, &key, group_extensions)?;
        let mut member = Member::new(key, old.encrypt_handshake, old.psks.clone());
        member.persist(&registry, &group, &changes, "creating a subgroup")?;
        let psk = old_group.resumption_psk_id(&env, &mut OsRandom, usage)?;
        let mut proposals = vec![Proposal::Psk(psk)];
        for kp in key_packages {
            proposals.push(Proposal::Add(Box::new(decode_key_package(kp)?)));
        }
        let out = member.commit(
            &env,
            &mut group,
            proposals,
            force_path,
            external_tree,
            Some(&old_group),
        )?;
        member.merge_pending(&env, &mut group)?;
        Ok(pb::CreateSubgroupResponse {
            epoch_authenticator: group.epoch_authenticator().to_vec(),
            welcome: out
                .welcome
                .map(|w| w.to_bytes())
                .transpose()?
                .unwrap_or_default(),
            ratchet_tree: if external_tree {
                group.state().tree().to_message().to_bytes()?
            } else {
                Vec::new()
            },
            state_id: self.insert(Entry::Member(member)),
        })
    }

    /// `ReInitWelcome`: the welcomer creates the new group with the
    /// ReInit's parameters and becomes its member.
    pub fn reinit_welcome(
        &mut self,
        req: pb::ReInitWelcomeRequest,
    ) -> Result<pb::CreateSubgroupResponse> {
        let Some(Entry::ReInit(state)) = self.entries.remove(&req.reinit_id) else {
            return Err(Failure::UnknownHandle {
                kind: "reinit",
                id: req.reinit_id,
            });
        };
        let result = self.create_subgroup(
            &state.old,
            state.key.clone(),
            state.reinit.group_id.clone(),
            state.reinit.cipher_suite,
            state.reinit.extensions.clone(),
            ResumptionPskUsage::Reinit,
            &req.key_package,
            req.force_path,
            req.external_tree,
        );
        self.entries.insert(req.reinit_id, Entry::ReInit(state));
        result
    }

    /// `HandleReInitWelcome`.
    pub fn handle_reinit_welcome(
        &mut self,
        req: pb::HandleReInitWelcomeRequest,
    ) -> Result<pb::JoinGroupResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let welcome = decode_welcome(&req.welcome)?;
        let tree = decode_tree(&req.ratchet_tree)?;
        let state = self.reinit_state(req.reinit_id)?;
        let old_group = state.old.load(&registry)?;
        let joined = Group::join(
            &env,
            &welcome,
            JoinInput {
                key_package: &state.key_package.key_package,
                private: &state.key_package.private,
                ratchet_tree: tree.as_ref(),
                policy: policy(),
            },
            &state.old.psks(Some(&old_group)),
        )?;
        let mut member = Member::new(
            state.key.clone(),
            state.old.encrypt_handshake,
            state.old.psks.clone(),
        );
        member.persist(
            &registry,
            &joined.group,
            &joined.changes,
            "joining a reinit",
        )?;
        self.entries.remove(&req.reinit_id);
        Ok(pb::JoinGroupResponse {
            epoch_authenticator: joined.group.epoch_authenticator().to_vec(),
            state_id: self.insert(Entry::Member(member)),
        })
    }

    /// `CreateBranch`: a subgroup of the same suite with the given members
    /// (§11.3). The old group stays under its handle.
    pub fn create_branch(
        &mut self,
        req: pb::CreateBranchRequest,
    ) -> Result<pb::CreateSubgroupResponse> {
        let Some(Entry::Member(old)) = self.entries.remove(&req.state_id) else {
            return Err(Failure::UnknownHandle {
                kind: "group state",
                id: req.state_id,
            });
        };
        let result = (|| {
            let group = old.load(&Registry::new())?;
            let group_extensions = extensions(&req.extensions)?;
            self.create_subgroup(
                &old,
                old.key.clone(),
                req.group_id.clone(),
                group.state().context().cipher_suite,
                group_extensions,
                ResumptionPskUsage::Branch,
                &req.key_packages,
                req.force_path,
                req.external_tree,
            )
        })();
        self.entries.insert(req.state_id, Entry::Member(old));
        result
    }

    /// `HandleBranch`: joins the branch with the transaction's KeyPackage,
    /// checking it against the old group.
    pub fn handle_branch(
        &mut self,
        req: pb::HandleBranchRequest,
    ) -> Result<pb::HandleBranchResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let welcome = decode_welcome(&req.welcome)?;
        let tree = decode_tree(&req.ratchet_tree)?;
        let Some(Entry::Transaction(tx)) = self.entries.remove(&req.transaction_id) else {
            return Err(Failure::UnknownHandle {
                kind: "transaction",
                id: req.transaction_id,
            });
        };
        let result = (|| {
            let old = self.member(req.state_id)?;
            let old_group = old.load(&registry)?;
            let joined = Group::join(
                &env,
                &welcome,
                JoinInput {
                    key_package: &tx.key_package.key_package,
                    private: &tx.key_package.private,
                    ratchet_tree: tree.as_ref(),
                    policy: policy(),
                },
                &old.psks(Some(&old_group)),
            )?;
            let mut member = Member::new(tx.key.clone(), old.encrypt_handshake, old.psks.clone());
            member.persist(
                &registry,
                &joined.group,
                &joined.changes,
                "joining a branch",
            )?;
            Ok((joined.group.epoch_authenticator().to_vec(), member))
        })();
        match result {
            Ok((epoch_authenticator, member)) => Ok(pb::HandleBranchResponse {
                epoch_authenticator,
                state_id: self.insert(Entry::Member(member)),
            }),
            Err(e) => {
                self.entries
                    .insert(req.transaction_id, Entry::Transaction(tx));
                Err(e)
            }
        }
    }

    /// `NewMemberAddProposal`: a would-be member's Add of itself, signed
    /// with its new KeyPackage's key (§12.1.8). The GroupInfo is used for
    /// the group ID, epoch and context only; its signature is not checked,
    /// as the request may not carry the tree to check it with.
    pub fn new_member_add_proposal(
        &mut self,
        req: pb::NewMemberAddProposalRequest,
    ) -> Result<pb::NewMemberAddProposalResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let context = decode_group_info(&req.group_info)?.group_context;
        let ops = suite(context.cipher_suite)?;
        let (key_package, key) = new_key_package(&env, context.cipher_suite, &req.identity)?;
        let framed = FramedContent {
            group_id: context.group_id.clone(),
            epoch: context.epoch,
            sender: Sender::NewMemberProposal,
            authenticated_data: Vec::new(),
            content: Content::Proposal(Proposal::Add(Box::new(key_package.key_package.clone()))),
        };
        let to_sign = protect::signature_content(WireFormat::PUBLIC_MESSAGE, &framed, &context)?;
        let signature = ops.sign(&key.private, &to_sign)?;
        let message = protect::protect_public(
            ops,
            framed,
            FramedContentAuthData {
                signature,
                confirmation_tag: None,
            },
            &context,
            &[],
        )?;
        let response = pb::NewMemberAddProposalResponse {
            transaction_id: 0,
            proposal: encode_message(MlsMessageBody::PublicMessage(message))?,
            init_priv: key_package.private.init_key.as_bytes().to_vec(),
            encryption_priv: key_package.private.encryption_key.as_bytes().to_vec(),
            signature_priv: key.private.as_bytes().to_vec(),
        };
        let transaction_id = self.insert(Entry::Transaction(Box::new(Transaction {
            key_package,
            key,
            psks: BTreeMap::new(),
        })));
        Ok(pb::NewMemberAddProposalResponse {
            transaction_id,
            ..response
        })
    }

    /// `CreateExternalSigner`: a key pair and its `ExternalSender` entry.
    pub fn create_external_signer(
        &mut self,
        req: pb::CreateExternalSignerRequest,
    ) -> Result<pb::CreateExternalSignerResponse> {
        let key = SigningKey::generate(suite(cipher_suite(req.cipher_suite)?)?)?;
        let external_sender = ExternalSender {
            signature_key: key.public.clone(),
            credential: basic(&req.identity),
        }
        .to_bytes()?;
        Ok(pb::CreateExternalSignerResponse {
            signer_id: self.insert(Entry::Signer(ExternalSigner { key })),
            external_sender,
        })
    }

    /// `ExternalSignerProposal`: follows the group from its GroupInfo as a
    /// hub and frames the proposal as the external sender whose key is the
    /// signer's. The request's `signer_index` is not used: the runner
    /// leaves it 0, and the index is found by the signer's key instead.
    pub fn external_signer_proposal(
        &mut self,
        req: pb::ExternalSignerProposalRequest,
    ) -> Result<pb::ProposalResponse> {
        let registry = Registry::new();
        let env = env(&registry);
        let group_info = decode_group_info(&req.group_info)?;
        let tree = decode_tree(&req.ratchet_tree)?;
        let description = req
            .description
            .ok_or_else(|| Failure::InvalidRequest("no proposal description".into()))?;
        let signer = self.signer(req.signer_id)?;
        let (hub, _) = HubGroup::from_group_info(&env, &group_info, tree.as_ref(), policy())?;
        let context = hub.state().context();
        let senders: Vec<ExternalSender> = context
            .extensions
            .decode_ext(ExtensionType::EXTERNAL_SENDERS)
            .map_err(|source| Failure::Decode {
                what: "the group's external_senders",
                source,
            })?
            .unwrap_or_default();
        let index = senders
            .iter()
            .position(|s| s.signature_key == signer.key.public)
            .ok_or_else(|| {
                Failure::InvalidRequest("the signer is not in the group's external_senders".into())
            })?;
        let index = u32::try_from(index).expect("an extension holds fewer than 2^32 senders");
        let proposal = describe(&description, context, hub.state().tree())?;
        let ops = suite(context.cipher_suite)?;
        let (framed, request) = hub.frame_proposal(&env, index, proposal, Vec::new())?;
        let signature = ops.sign(&signer.key.private, &request.content)?;
        Ok(pb::ProposalResponse {
            proposal: hub.finish_proposal(&env, framed, signature)?.to_bytes()?,
        })
    }

    /// `Free`. An unknown handle is not an error: the runner frees every
    /// handle it remembers, including ones this client already retired
    /// (a removed member, a member that moved into a reinitialization).
    pub fn free(&mut self, req: pb::FreeRequest) -> pb::FreeResponse {
        self.entries.remove(&req.state_id);
        pb::FreeResponse {}
    }
}
