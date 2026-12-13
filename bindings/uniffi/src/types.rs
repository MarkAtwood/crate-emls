//! Records and enums that cross the FFI boundary, and their conversions
//! to and from emls's types.

use crate::{EmlsError, registry};
use emls::{
    group::Received as CoreReceived,
    key_package::LifetimePolicy,
    messages::{
        Capabilities as CoreCapabilities, Certificate, CipherSuite, Credential as CoreCredential,
        CredentialType, ExtensionType, KeyPackage, Lifetime as CoreLifetime, MlsMessage,
        MlsMessageBody, ProposalType, ProtocolVersion, RatchetTree, Sender as CoreSender,
        WireFormat as CoreWireFormat,
    },
    padding::Padding as CorePadding,
    secret_tree::RatchetConfig,
    state::{Changes, PartKey, Policy},
};
use emls_codec::Encode;

/// One stored part of a group's state, as loaded from the caller's store.
/// Its `Debug` shows the value's length only: values hold secrets.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct Part {
    /// The part's key. Keys sort in the order emls needs; a store may treat
    /// them as opaque.
    pub key: Vec<u8>,
    /// The part's encoded value.
    pub value: Vec<u8>,
}

/// One change to a stored part: write `value` under `key`, or delete `key`
/// when `value` is absent. Its `Debug`, and so a [`ChangeSet`]'s, shows the
/// value's length only: values hold secrets.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct PartChange {
    /// The part's key.
    pub key: Vec<u8>,
    /// The new value, or `None` to delete the part. Deleting is mandatory:
    /// a deleted part holds secrets that forward secrecy requires gone.
    pub value: Option<Vec<u8>>,
}

impl core::fmt::Debug for Part {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Part")
            .field("key", &self.key)
            .field("value_len", &self.value.len())
            .finish()
    }
}

impl core::fmt::Debug for PartChange {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PartChange")
            .field("key", &self.key)
            .field("value_len", &self.value.as_ref().map(Vec::len))
            .finish()
    }
}

/// The changes one operation makes to a group's stored parts, to write in
/// one transaction.
///
/// Apply them in this order: if `create`, refuse the whole write if any
/// part is stored for `group_id`; if `replace`, delete every part stored
/// for it; then apply `changes` in list order (deletions come before
/// writes).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ChangeSet {
    /// The group whose parts change.
    pub group_id: Vec<u8>,
    /// Whether the changes are a new group's whole state (created,
    /// joined, or joined by external commit). A store that holds any part
    /// for `group_id` refuses the write, in the same transaction, with
    /// [`CallbackError::AlreadyExists`](crate::CallbackError::AlreadyExists)
    /// and stores nothing: a Welcome or GroupInfo naming the ID of a group
    /// the member is in would otherwise replace that group with another.
    /// To replace a group, delete it first.
    pub create: bool,
    /// Whether every part stored for the group is deleted: set, with no
    /// changes, when this member has been removed and the group is to be
    /// deleted.
    pub replace: bool,
    /// The version the group's stored version part (key `[12]`, value 8
    /// big-endian bytes) must hold for the changes to apply; `None` for a
    /// whole state. A deletion has one, so that a stale copy cannot delete
    /// a group rejoined since. A store that more than one process
    /// writes for a group refuses, in the same transaction, changes whose
    /// version is not the stored one: two operations made from the same
    /// stored state would otherwise both be written, and the second would
    /// make the group reuse a key and nonce.
    pub base_version: Option<u64>,
    /// The parts to write or delete.
    pub changes: Vec<PartChange>,
}

impl ChangeSet {
    /// Converts emls's `changes` for `group_id`.
    pub(crate) fn new(group_id: Vec<u8>, changes: &Changes) -> Self {
        let erased = changes.erase.iter().map(|k| PartChange {
            key: k.to_bytes(),
            value: None,
        });
        let put = changes.put.iter().map(|(k, v)| PartChange {
            key: k.to_bytes(),
            value: Some(v.clone()),
        });
        Self {
            group_id,
            create: changes.replace,
            replace: false,
            base_version: changes.base_version,
            changes: erased.chain(put).collect(),
        }
    }

    /// Returns the change set that deletes every stored part of
    /// `group_id` if the stored version is `base_version`.
    pub(crate) const fn delete_all(group_id: Vec<u8>, base_version: Option<u64>) -> Self {
        Self {
            group_id,
            create: false,
            replace: true,
            base_version,
            changes: Vec::new(),
        }
    }
}

/// Decodes stored parts into the form `Group::from_parts` takes.
pub(crate) fn decode_parts(parts: &[Part]) -> Result<Vec<(PartKey, &[u8])>, EmlsError> {
    parts
        .iter()
        .map(|p| Ok((PartKey::from_bytes(&p.key)?, p.value.as_slice())))
        .collect()
}

/// A member's credential (RFC 9420 §5.3).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Credential {
    /// An identity whose meaning the application defines.
    Basic {
        /// The identity.
        identity: Vec<u8>,
    },
    /// An X.509 chain, leaf certificate first, each DER-encoded.
    X509 {
        /// The certificates.
        certificates: Vec<Vec<u8>>,
    },
    /// A credential of a type these bindings do not model, of which only
    /// the type is given: one emls's registry knows, in a group's members,
    /// or any type at all in a group's `external_senders`, which is not
    /// decoded. Returned only, never accepted.
    Other {
        /// The credential type.
        credential_type: u16,
    },
}

impl Credential {
    /// Converts to emls's credential.
    pub(crate) fn into_core(self) -> Result<CoreCredential, EmlsError> {
        match self {
            Self::Basic { identity } => Ok(CoreCredential::Basic { identity }),
            Self::X509 { certificates } => Ok(CoreCredential::X509 {
                certificates: certificates
                    .into_iter()
                    .map(|cert_data| Certificate { cert_data })
                    .collect(),
            }),
            Self::Other { .. } => Err(EmlsError::invalid_argument(
                "only Basic and X509 credentials can be supplied",
            )),
        }
    }

    /// Converts from emls's credential.
    pub(crate) fn from_core(c: &CoreCredential) -> Self {
        match c {
            CoreCredential::Basic { identity } => Self::Basic {
                identity: identity.clone(),
            },
            CoreCredential::X509 { certificates } => Self::X509 {
                certificates: certificates.iter().map(|c| c.cert_data.clone()).collect(),
            },
            other => Self::Other {
                credential_type: other.credential_type().0,
            },
        }
    }
}

/// What a client supports beyond what emls adds itself: the protocol
/// version, the cipher suite in use and the credential's type are always
/// listed.
#[derive(Debug, Clone, Default, PartialEq, Eq, uniffi::Record)]
pub struct Capabilities {
    /// Further cipher suites.
    #[uniffi(default)]
    pub cipher_suites: Vec<u16>,
    /// Extension types beyond RFC 9420's.
    #[uniffi(default)]
    pub extensions: Vec<u16>,
    /// Proposal types beyond RFC 9420's, such as SelfRemove (0x000a,
    /// [`SELF_REMOVE_PROPOSAL`](crate::SELF_REMOVE_PROPOSAL)), which every
    /// member of a group must list before any member can send one.
    #[uniffi(default)]
    pub proposals: Vec<u16>,
    /// Further credential types.
    #[uniffi(default)]
    pub credentials: Vec<u16>,
}

impl From<Capabilities> for CoreCapabilities {
    fn from(c: Capabilities) -> Self {
        Self {
            versions: vec![ProtocolVersion::MLS10],
            cipher_suites: c.cipher_suites.into_iter().map(CipherSuite).collect(),
            extensions: c.extensions.into_iter().map(ExtensionType).collect(),
            proposals: c.proposals.into_iter().map(ProposalType).collect(),
            credentials: c.credentials.into_iter().map(CredentialType).collect(),
        }
    }
}

/// The period a leaf is valid, in seconds since the Unix epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct Lifetime {
    /// The first second the leaf is valid.
    pub not_before: u64,
    /// The last second the leaf is valid.
    pub not_after: u64,
}

impl From<Lifetime> for CoreLifetime {
    fn from(l: Lifetime) -> Self {
        Self {
            not_before: l.not_before,
            not_after: l.not_after,
        }
    }
}

/// Who a client is and what it supports: what a KeyPackage or a new
/// group's first leaf is made from.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct LeafParams {
    /// The cipher suite, as its RFC 9420 code point (0x0001 is
    /// [`DEFAULT_CIPHER_SUITE`](crate::DEFAULT_CIPHER_SUITE)).
    pub cipher_suite: u16,
    /// The client's credential.
    pub credential: Credential,
    /// The signature public key, matching the signer's private key
    /// ([`KeySigner::signature_key`](crate::KeySigner::signature_key) for a
    /// built-in signer).
    pub signature_key: Vec<u8>,
    /// What the client supports.
    #[uniffi(default)]
    pub capabilities: Capabilities,
    /// The leaf's validity period.
    pub lifetime: Lifetime,
}

/// Caller choices that are part of a group's stored state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct GroupPolicy {
    /// Whether leaves' lifetimes are checked: against the `now` the caller
    /// passes, and against `max_leaf_lifetime`.
    pub enforce_lifetimes: bool,
    /// The longest total lifetime, `not_after - not_before` in seconds,
    /// of a KeyPackage leaf (RFC 9420 §7.2), when lifetimes are enforced.
    /// The default is 366 days.
    pub max_leaf_lifetime: u64,
    /// How many past epochs keep their secrets, for late application
    /// messages. Each costs storage and keeps keys alive longer.
    pub past_epochs: u32,
    /// How many seconds a past epoch keeps its secrets after it ended, on
    /// top of `past_epochs`, by the `now` the caller passes; `None`, the
    /// default, keeps them by count alone.
    pub past_epoch_max_age: Option<u64>,
    /// Whether to accept Add proposals a would-be member sends about
    /// itself; the application must then authorize each before committing
    /// it.
    pub new_member_proposals: bool,
    /// The most proposals cached in one epoch.
    pub max_cached_proposals: u32,
    /// How many skipped message keys a sender ratchet keeps for
    /// out-of-order messages.
    pub out_of_order_tolerance: u32,
    /// How far ahead of the ratchet a message may be.
    pub maximum_forward_distance: u32,
    /// The most members the group may have; `None`, the default, sets no
    /// limit. A direct conversation sets 2, so that it never quietly
    /// becomes a group: a commit, proposal, Welcome or external join that
    /// would leave more members fails with the check `MemberCap`. Only
    /// this member enforces it; if another member's client commits a
    /// third member anyway, this member refuses the commit and stops
    /// following the group, which is the intended outcome.
    #[uniffi(default)]
    pub max_members: Option<u32>,
}

impl From<Policy> for GroupPolicy {
    fn from(p: Policy) -> Self {
        Self {
            enforce_lifetimes: p.lifetime == LifetimePolicy::Enforce,
            max_leaf_lifetime: p.max_leaf_lifetime,
            past_epochs: p.past_epochs,
            past_epoch_max_age: p.past_epoch_max_age,
            new_member_proposals: p.new_member_proposals,
            max_cached_proposals: p.max_cached_proposals,
            out_of_order_tolerance: p.ratchet.out_of_order_tolerance,
            maximum_forward_distance: p.ratchet.maximum_forward_distance,
            max_members: p.max_members,
        }
    }
}

impl From<GroupPolicy> for Policy {
    fn from(p: GroupPolicy) -> Self {
        Self {
            lifetime: if p.enforce_lifetimes {
                LifetimePolicy::Enforce
            } else {
                LifetimePolicy::Skip
            },
            max_leaf_lifetime: p.max_leaf_lifetime,
            ratchet: RatchetConfig {
                out_of_order_tolerance: p.out_of_order_tolerance,
                maximum_forward_distance: p.maximum_forward_distance,
            },
            past_epochs: p.past_epochs,
            past_epoch_max_age: p.past_epoch_max_age,
            new_member_proposals: p.new_member_proposals,
            max_cached_proposals: p.max_cached_proposals,
            max_members: p.max_members,
        }
    }
}

/// How a handshake message is sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum WireFormat {
    /// Signed but not encrypted: a delivery service or hub can validate
    /// it.
    PublicMessage,
    /// Encrypted for the group.
    PrivateMessage,
}

impl From<WireFormat> for CoreWireFormat {
    fn from(w: WireFormat) -> Self {
        match w {
            WireFormat::PublicMessage => Self::PUBLIC_MESSAGE,
            WireFormat::PrivateMessage => Self::PRIVATE_MESSAGE,
        }
    }
}

/// The zero padding of a PrivateMessage, which hides the length of what it
/// carries: an exact byte count, or a scheme that derives the count from
/// the length (see emls's `Padding`). Where it is optional, absent means
/// no padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Padding {
    /// Exactly this many zero bytes.
    Bytes {
        /// The number of zero bytes.
        count: u32,
    },
    /// Pads to one of four sizes per power of two, and to a multiple of
    /// 32 bytes below 256: mls-rs's default.
    StepFunction,
    /// Padmé: reveals O(log log L) bits of a length L, for at most 11.11%
    /// more bytes.
    Padme,
}

/// Converts the padding a caller chose, if any, to emls's.
///
/// # Errors
///
/// Returns [`EmlsError::InvalidArgument`] for a byte count that does not
/// fit in a `usize`.
pub(crate) fn core_padding(padding: Option<Padding>) -> Result<CorePadding, EmlsError> {
    Ok(match padding {
        None => CorePadding::NONE,
        Some(Padding::Bytes { count }) => CorePadding::Bytes(
            usize::try_from(count)
                .map_err(|_| EmlsError::invalid_argument("padding exceeds the address space"))?,
        ),
        Some(Padding::StepFunction) => CorePadding::StepFunction,
        Some(Padding::Padme) => CorePadding::Padme,
    })
}

/// The private keys of a KeyPackage, which the caller stores until a
/// Welcome for it arrives, and then deletes.
#[derive(Clone, PartialEq, Eq, uniffi::Record)]
pub struct KeyPackagePrivate {
    /// The init key's private key, which decrypts the Welcome.
    pub init_key: Vec<u8>,
    /// The leaf encryption key's private key.
    pub encryption_key: Vec<u8>,
}

impl core::fmt::Debug for KeyPackagePrivate {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("KeyPackagePrivate(..)")
    }
}

/// A new KeyPackage, its reference and its private keys.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct NewKeyPackage {
    /// The KeyPackage as an `MLSMessage`, to publish.
    pub key_package: Vec<u8>,
    /// Its reference, under which a Welcome names it.
    pub reference: Vec<u8>,
    /// Its private keys, to store until it is used.
    pub private: KeyPackagePrivate,
}

/// The sender of a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Sender {
    /// A member, by leaf index.
    Member {
        /// The leaf.
        leaf: u32,
    },
    /// An external sender, by index into the group's `external_senders`.
    External {
        /// The index.
        index: u32,
    },
    /// A client proposing its own addition.
    NewMemberProposal,
    /// A client joining by external commit.
    NewMemberCommit,
}

impl Sender {
    /// Converts from emls's sender.
    pub(crate) const fn from_core(s: CoreSender) -> Self {
        match s {
            CoreSender::Member(leaf) => Self::Member { leaf: leaf.0 },
            CoreSender::External(index) => Self::External { index },
            CoreSender::NewMemberProposal => Self::NewMemberProposal,
            CoreSender::NewMemberCommit => Self::NewMemberCommit,
        }
    }
}

/// What processing a message, or merging an own commit, produced.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum Received {
    /// Application data from a member.
    Application {
        /// The epoch it was sent in: the current one, or a kept past one.
        epoch: u64,
        /// The sender's leaf in that epoch.
        sender: u32,
        /// The generation of the sender's application ratchet key that
        /// protected the message, as the sender's
        /// [`SentApplication::generation`](crate::SentApplication::generation)
        /// reported it. A sender's generations count up from 0 in each
        /// epoch, one per message, so a gap in one sender's generations
        /// means messages were lost or withheld (RFC 9420 §16.9). `None`
        /// only for an add-on wire format that does not key messages from
        /// the secret tree.
        generation: Option<u32>,
        /// The data.
        data: Vec<u8>,
        /// The message's authenticated data.
        authenticated_data: Vec<u8>,
    },
    /// A proposal, now cached for a later commit.
    Proposal {
        /// Its reference.
        reference: Vec<u8>,
        /// Its sender.
        sender: Sender,
    },
    /// A commit, now applied: the group is in a new epoch.
    Commit {
        /// The new epoch.
        epoch: u64,
        /// The committer's leaf in the new epoch; for an external commit,
        /// the joiner's new leaf.
        committer: u32,
        /// Whether the commit was an external commit: the committer joined
        /// by it, possibly replacing its own old leaf, which is then in
        /// `removed`.
        external: bool,
        /// The commit message's authenticated data.
        authenticated_data: Vec<u8>,
        /// Every proposal the commit applied, in its order, with its
        /// sender: the committer for proposals it carried itself, the
        /// original sender for those it named by reference.
        proposals: Vec<AppliedProposal>,
        /// Leaves of the members added.
        added: Vec<u32>,
        /// Leaves removed.
        removed: Vec<u32>,
        /// Whether the commit reinitialized the group: it must not be used
        /// to send any more, and a Welcome to the new group follows.
        reinit: bool,
        /// The proposals cached in the old epoch that the commit did not
        /// cover, in reference order. The epoch change discarded them; a
        /// member that still wants one of its own (its sender is the
        /// member's leaf) sends it again in the new epoch.
        uncommitted: Vec<UncommittedProposal>,
    },
    /// A commit removed this member; the writer was asked to delete the
    /// group's parts.
    Removed {
        /// The sender of the proposal that removed this member: the
        /// member who proposed or committed the Remove, an external
        /// sender, a joiner whose external commit replaced this member's
        /// leaf, or this member itself for its SelfRemove.
        remover: Sender,
        /// The commit's sender.
        committer: Sender,
        /// The commit message's authenticated data.
        authenticated_data: Vec<u8>,
    },
}

/// A proposal a commit applied.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct AppliedProposal {
    /// Who sent it.
    pub sender: Sender,
    /// The proposal, encoded as an RFC 9420 `Proposal`.
    pub proposal: Vec<u8>,
}

/// A cached proposal that a commit did not cover.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct UncommittedProposal {
    /// Its reference in the old epoch.
    pub reference: Vec<u8>,
    /// Who sent it.
    pub sender: Sender,
    /// The proposal, encoded as an RFC 9420 `Proposal`.
    pub proposal: Vec<u8>,
}

impl Received {
    /// Converts from emls's result.
    pub(crate) fn from_core(r: &CoreReceived) -> Result<Self, EmlsError> {
        Ok(match r {
            CoreReceived::Application {
                epoch,
                sender,
                generation,
                data,
                authenticated_data,
                ..
            } => Self::Application {
                epoch: *epoch,
                sender: sender.0,
                generation: *generation,
                data: data.clone(),
                authenticated_data: authenticated_data.clone(),
            },
            CoreReceived::Proposal {
                reference, sender, ..
            } => Self::Proposal {
                reference: reference.0.clone(),
                sender: Sender::from_core(*sender),
            },
            CoreReceived::Commit {
                epoch,
                committer,
                external,
                authenticated_data,
                proposals,
                added,
                removed,
                reinit,
                uncommitted,
                ..
            } => Self::Commit {
                epoch: *epoch,
                committer: committer.0,
                external: *external,
                authenticated_data: authenticated_data.clone(),
                proposals: proposals
                    .iter()
                    .map(|p| {
                        Ok(AppliedProposal {
                            sender: Sender::from_core(p.sender),
                            proposal: p.proposal.to_bytes()?,
                        })
                    })
                    .collect::<Result<_, EmlsError>>()?,
                added: added.iter().map(|l| l.0).collect(),
                removed: removed.iter().map(|l| l.0).collect(),
                reinit: reinit.is_some(),
                uncommitted: uncommitted
                    .iter()
                    .map(|(reference, cached)| {
                        Ok(UncommittedProposal {
                            reference: reference.0.clone(),
                            sender: Sender::from_core(cached.sender),
                            proposal: cached.proposal.to_bytes()?,
                        })
                    })
                    .collect::<Result<_, EmlsError>>()?,
            },
            CoreReceived::Removed {
                remover,
                committer,
                authenticated_data,
                ..
            } => Self::Removed {
                remover: Sender::from_core(*remover),
                committer: Sender::from_core(*committer),
                authenticated_data: authenticated_data.clone(),
            },
            other => {
                return Err(EmlsError::Protocol {
                    reason: format!("a result these bindings do not model: {other:?}"),
                });
            }
        })
    }
}

/// What an operation did, passed to the
/// [`ChangeWriter`](crate::ChangeWriter) with its changes so that the
/// caller can store it in the same transaction: a received message's
/// plaintext, or a message to send placed in an outbox.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Enum)]
pub enum GroupEvent {
    /// A new group was created.
    GroupCreated,
    /// The member joined from a Welcome.
    GroupJoined {
        /// The reference of the KeyPackage used: delete it and its private
        /// keys once this write is durable.
        consumed_key_package: Option<Vec<u8>>,
    },
    /// The member's external commit was accepted and the group is stored.
    ExternalJoinAccepted,
    /// A message was processed.
    MessageProcessed {
        /// What it was.
        received: Received,
    },
    /// Application data or a proposal is ready; send `message` only once
    /// this write is durable.
    MessageSent {
        /// The message to send.
        message: Vec<u8>,
        /// The generation of the ratchet key that protected it, as in
        /// [`SentApplication::generation`](crate::SentApplication::generation);
        /// `None` for a PublicMessage.
        generation: Option<u32>,
    },
    /// A commit was staged; send `commit` only once this write is durable,
    /// and `welcome` only once the delivery service accepted the commit.
    CommitStaged {
        /// The commit.
        commit: Vec<u8>,
        /// The Welcome for added members, if any.
        welcome: Option<Vec<u8>>,
        /// One Welcome per added member, with
        /// `CommitOptions::welcome_per_joiner`.
        joiner_welcomes: Vec<JoinerWelcome>,
    },
    /// An own commit was merged.
    CommitMerged {
        /// The commit's effect.
        received: Received,
    },
    /// Past epochs that outlived the policy's age bound were erased.
    PastEpochsExpired,
    /// The past epochs of the member's group before it rejoined were
    /// adopted.
    PastEpochsAdopted,
}

/// A member of a group.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct Member {
    /// Its leaf index.
    pub leaf: u32,
    /// Its credential.
    pub credential: Credential,
    /// Its signature public key.
    pub signature_key: Vec<u8>,
}

/// Decodes an `MLSMessage` with the bindings' registry.
pub(crate) fn decode_message(bytes: &[u8]) -> Result<MlsMessage, EmlsError> {
    Ok(registry().decode::<MlsMessage>(bytes)?)
}

/// Decodes an `MLSMessage` that must carry a KeyPackage.
pub(crate) fn decode_key_package(bytes: &[u8]) -> Result<KeyPackage, EmlsError> {
    match decode_message(bytes)?.body {
        MlsMessageBody::KeyPackage(kp) => Ok(kp),
        _ => Err(EmlsError::invalid_argument(
            "expected an MLSMessage carrying a KeyPackage",
        )),
    }
}

/// Decodes an optional ratchet tree (the `ratchet_tree` extension's body).
pub(crate) fn decode_tree(bytes: Option<&[u8]>) -> Result<Option<RatchetTree>, EmlsError> {
    bytes
        .map(|b| registry().decode::<RatchetTree>(b))
        .transpose()
        .map_err(EmlsError::from)
}

/// Encodes `body` as an MLS 1.0 `MLSMessage`.
pub(crate) fn encode_message(body: MlsMessageBody) -> Result<Vec<u8>, EmlsError> {
    Ok(MlsMessage {
        version: ProtocolVersion::MLS10,
        body,
    }
    .to_bytes()?)
}

/// Encodes an `MLSMessage`.
pub(crate) fn encode(message: &MlsMessage) -> Result<Vec<u8>, EmlsError> {
    Ok(message.to_bytes()?)
}

/// A Welcome for one added member, made with
/// [`CommitOptions::welcome_per_joiner`](crate::CommitOptions::welcome_per_joiner).
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct JoinerWelcome {
    /// The leaf the member joins at.
    pub leaf: u32,
    /// The reference of the KeyPackage that added it, by which the
    /// Welcome is delivered.
    pub key_package_ref: Vec<u8>,
    /// The Welcome (`MLSMessage`), holding only this member's secrets.
    pub welcome: Vec<u8>,
}
