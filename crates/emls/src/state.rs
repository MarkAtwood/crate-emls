//! The group state as an owned value, and the keyed parts it is stored as
//! (design §5).
//!
//! A [`GroupState`] is a plain value. Operations compute a new value and a
//! [`Changes`] naming exactly the parts that differ, so a caller with a
//! key-value store writes only those parts and deletes the erased ones,
//! while a caller that snapshots the whole value can ignore `Changes`.
//! [`GroupState::from_parts`] rebuilds the value from the stored parts.
//!
//! # Transactions
//!
//! The two-phase form of an operation (`prepare_process`, `prepare_send`
//! and the like on [`Group`](crate::group::Group) and
//! [`HubGroup`](crate::hub::HubGroup)) computes the new state without
//! touching the group and returns a [`Transaction`]: the [`Changes`] to
//! persist, and the operation's result once [applied](Transaction::apply).
//! A caller that persists through a fallible store writes the changes
//! first and applies the transaction only once the write succeeded;
//! dropping the transaction instead leaves the group as it was. The
//! transaction mutably borrows the group, so nothing else can change the
//! group between computing the changes and applying them.
//!
//! # Part encoding and upgrades
//!
//! Every part value starts with a format byte, [`PART_FORMAT`], followed by
//! a TLS-style encoding of our own design, never serde of internal
//! structures. When an encoding changes, `PART_FORMAT` is incremented and
//! the decoder keeps an arm for every earlier format. A part is rewritten
//! in the current format the next time it changes, so a store may hold
//! parts of several formats at once and needs no migration step.
//!
//! # Private keys and suites
//!
//! HPKE private keys (the `PrivatePath` parts, and the leaf keys of
//! pending Updates) and the path seeds of staged commits are stored
//! without their cipher suite. Each belongs to one group's parts, whose `Core` part names the
//! suite, and a group's suite never changes: a ReInit makes a new group
//! with its own state and keys, and
//! [`adopt_past_epochs`](crate::group::Group::adopt_past_epochs) takes
//! epochs only from a group of the same ID and suite. A tag would repeat
//! the `Core` part's suite in every key, and a mismatch could only come
//! from a store that mixes two groups' parts, which a tag would not make
//! safe either. A KeyPackage's private keys are the caller's to store,
//! with the KeyPackage, which names its suite; joining checks the leaf
//! key against the tree under that suite.

use crate::messages::ProposalRef;
use crate::{
    error::{Check, Error, Result},
    export_tree::{ExportNode, ExportTree},
    key_package::LifetimePolicy,
    messages::{
        Bytes, ComponentId, Credential, GroupContext, GroupInfo, LeafNode, Node, Proposal, ReInit,
        Sender,
    },
    protect::AuthenticatedContent,
    registry::Registry,
    schedule::EpochSecrets,
    secret_tree::{
        KeyNonce, RatchetConfig, RatchetKind, SecretTree, SecretTreeUpdate, SenderRatchet,
    },
    tree::{LeafIndex, NodeIndex, PublicTree, TreeSize},
    treekem::PathSeed,
    treekem::PrivateTree,
    vec_map::VecMap,
};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};
use emls_codec::{Decode, DecodeError, DecodeErrorKind, Encode, EncodeError, Reader, Writer};
use emls_crypto::{HpkePrivateKey, PreparedVerifyingKey, Secret, SuiteOps};

/// The current format byte of every part value.
///
/// - 1: the first format.
/// - 2: an `UnmergedCommit` part keeps, for a commit sent encrypted, the
///   key and nonce that protected it instead of the message and its
///   content; an `Epoch` part keeps of a past epoch's signature keys only
///   those that differ from the next epoch's. Every other part reads the
///   same as in format 1.
/// - 3: the policy in the `Core` part ends with the maximum total leaf
///   lifetime and the optional maximum age of a past epoch; a part of an
///   earlier format reads with [`DEFAULT_MAX_LEAF_LIFETIME`] and no age
///   bound. An `Epoch` part ends with the optional time the epoch ended;
///   one of an earlier format reads with none. Every other part reads the
///   same as in format 2.
/// - 4: a `Proposal` part ends with the proposal's
///   [`CachedProposal::arrival`]; one of an earlier format reads with 0.
///   Every other part reads the same as in format 3.
/// - 5: the policy in the `Core` part ends with the optional
///   [`Policy::max_members`]; a part of an earlier format reads with none.
///   Every other part reads the same as in format 4.
/// - 6: an `Epoch` part ends with what a past epoch keeps of its members'
///   credentials, those that differ from the next epoch's; one of an
///   earlier format reads as not knowing them. Every other part reads the
///   same as in format 5.
/// - 7: an `Epoch` part's external secret is optional, and a past epoch
///   has none; a past epoch's part of an earlier format reads without it.
///   Every other part reads the same as in format 6.
pub const PART_FORMAT: u8 = 8;

/// The key of one stored part of a group's state.
///
/// [`PartKey::to_bytes`] gives an encoding whose byte order matches the
/// key order, and in which all the parts of one epoch's secret tree share
/// a prefix, so a store can delete an epoch's parts by range.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum PartKey {
    /// The group context, own leaf, transcript state and policy.
    Core,
    /// One non-blank node of the public ratchet tree.
    TreeNode(NodeIndex),
    /// The member's private key for a node: its leaf, or a parent on its
    /// direct path.
    PrivatePath(NodeIndex),
    /// An epoch's retained secrets.
    Epoch(u64),
    /// An underived node secret of an epoch's secret tree.
    SecretTreeNode(u64, NodeIndex),
    /// One sender ratchet of an epoch's secret tree.
    Ratchet(u64, LeafIndex, RatchetKind),
    /// A cached proposal, by its reference.
    Proposal(ProposalRef),
    /// The latest signed GroupInfo, as a hub keeps it.
    GroupInfo,
    /// The secrets of the commits the member staged in the current epoch
    /// and has not merged.
    UnmergedCommit,
    /// An underived node of an epoch's exporter tree.
    ExportNode(u64, ExportNode),
    /// The leaf keys of the Update proposals the member sent in the
    /// current epoch, waiting for a commit to include one.
    PendingUpdate,
    /// The version [`Changes::base_version`] names, as 8 big-endian
    /// bytes: a value taken from the tree hash when the group's parts are
    /// written whole, so that two memberships under one group ID do not
    /// share versions, plus one for each transaction written since.
    Version,
}

/// The tag bytes of the part kinds, in key order.
mod tag {
    /// [`super::PartKey::Core`].
    pub(super) const CORE: u8 = 1;
    /// [`super::PartKey::TreeNode`].
    pub(super) const TREE_NODE: u8 = 2;
    /// [`super::PartKey::PrivatePath`].
    pub(super) const PRIVATE_PATH: u8 = 3;
    /// [`super::PartKey::Epoch`].
    pub(super) const EPOCH: u8 = 4;
    /// [`super::PartKey::SecretTreeNode`].
    pub(super) const SECRET_TREE_NODE: u8 = 5;
    /// [`super::PartKey::Ratchet`].
    pub(super) const RATCHET: u8 = 6;
    /// [`super::PartKey::Proposal`].
    pub(super) const PROPOSAL: u8 = 7;
    /// [`super::PartKey::GroupInfo`].
    pub(super) const GROUP_INFO: u8 = 8;
    /// [`super::PartKey::UnmergedCommit`].
    pub(super) const UNMERGED_COMMIT: u8 = 9;
    /// [`super::PartKey::ExportNode`].
    pub(super) const EXPORT_NODE: u8 = 10;
    /// [`super::PartKey::PendingUpdate`].
    pub(super) const PENDING_UPDATE: u8 = 11;
    /// [`super::PartKey::Version`].
    pub(super) const VERSION: u8 = 12;
}

impl PartKey {
    /// Encodes the key for use as a storage key: a tag byte, then the
    /// fields as fixed-width big-endian integers, then a proposal
    /// reference's raw bytes.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(16);
        match self {
            Self::Core => out.push(tag::CORE),
            Self::TreeNode(n) => {
                out.push(tag::TREE_NODE);
                out.extend(n.0.to_be_bytes());
            }
            Self::PrivatePath(n) => {
                out.push(tag::PRIVATE_PATH);
                out.extend(n.0.to_be_bytes());
            }
            Self::Epoch(e) => {
                out.push(tag::EPOCH);
                out.extend(e.to_be_bytes());
            }
            Self::SecretTreeNode(e, n) => {
                out.push(tag::SECRET_TREE_NODE);
                out.extend(e.to_be_bytes());
                out.extend(n.0.to_be_bytes());
            }
            Self::Ratchet(e, l, k) => {
                out.push(tag::RATCHET);
                out.extend(e.to_be_bytes());
                out.extend(l.0.to_be_bytes());
                out.push(k.code());
            }
            Self::Proposal(r) => {
                out.push(tag::PROPOSAL);
                out.extend_from_slice(r);
            }
            Self::GroupInfo => out.push(tag::GROUP_INFO),
            Self::UnmergedCommit => out.push(tag::UNMERGED_COMMIT),
            Self::ExportNode(e, n) => {
                out.push(tag::EXPORT_NODE);
                out.extend(e.to_be_bytes());
                out.push(n.depth);
                out.extend(n.prefix.to_be_bytes());
            }
            Self::PendingUpdate => out.push(tag::PENDING_UPDATE),
            Self::Version => out.push(tag::VERSION),
        }
        out
    }

    /// Decodes a key encoded by [`Self::to_bytes`].
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] for an unknown tag or a wrong length.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut r = Reader::new(bytes);
        let key = match r.u8()? {
            tag::CORE => Self::Core,
            tag::TREE_NODE => Self::TreeNode(NodeIndex(r.u32()?)),
            tag::PRIVATE_PATH => Self::PrivatePath(NodeIndex(r.u32()?)),
            tag::EPOCH => Self::Epoch(r.u64()?),
            tag::SECRET_TREE_NODE => Self::SecretTreeNode(r.u64()?, NodeIndex(r.u32()?)),
            tag::RATCHET => {
                let (e, l) = (r.u64()?, LeafIndex(r.u32()?));
                let k = RatchetKind::from_code(r.u8()?).ok_or_else(|| r.invalid("ratchet kind"))?;
                Self::Ratchet(e, l, k)
            }
            tag::PROPOSAL => return Ok(Self::Proposal(ProposalRef(bytes[1..].to_vec()))),
            tag::GROUP_INFO => Self::GroupInfo,
            tag::UNMERGED_COMMIT => Self::UnmergedCommit,
            tag::EXPORT_NODE => Self::ExportNode(r.u64()?, ExportNode::decode(&mut r)?),
            tag::PENDING_UPDATE => Self::PendingUpdate,
            tag::VERSION => Self::Version,
            code => {
                return Err(r.error(DecodeErrorKind::Unsupported {
                    what: "part key",
                    code: u16::from(code),
                }));
            }
        };
        r.finish()?;
        Ok(key)
    }
}

/// Parts to write and parts to delete. Deleting the erased parts is
/// mandatory: they hold secrets that forward secrecy requires gone.
/// `Debug` prints each written part's key and length, not its value,
/// which may be a secret.
#[derive(Clone, PartialEq, Eq, Default)]
#[must_use = "erased parts must be deleted for forward secrecy"]
pub struct Changes {
    /// Parts to write, with their encoded values.
    pub put: Vec<(PartKey, Bytes)>,
    /// Parts to delete.
    pub erase: Vec<PartKey>,
    /// Whether every part already stored for the group is deleted first,
    /// in the same transaction: for a whole state, as from a create or
    /// join, and, with nothing put, for a member that a commit removed,
    /// whose group is deleted.
    ///
    /// With no [`base_version`](Self::base_version), the state is a new
    /// group, and no group may be stored under its ID: RFC 9420 §12.4.3.1
    /// has a joiner refuse a group ID it already holds, and the core
    /// cannot see the store. The caller checks before writing, and a store
    /// written by more than one task refuses such a write in its
    /// transaction if any part is stored. A rejoin that replaces the
    /// member's own stored group (an external commit's resync) sets the
    /// base version to the stored one.
    pub replace: bool,
    /// The version the stored [`PartKey::Version`] part must hold for
    /// these changes to apply; `None` for a new group or changes that
    /// change nothing. A removed member's deletion has one, so that a
    /// stale copy cannot delete a group rejoined since. A group stored
    /// with parts but no `Version` part, from before that part existed,
    /// is at version 0. Each set of changes also writes the next version.
    /// A store that more than one process or task writes for a group
    /// refuses a write whose base version is not the stored one: two
    /// operations prepared from the same state would otherwise both be
    /// written, the second undoing the first, and the group's next message
    /// would reuse a key and nonce.
    pub base_version: Option<u64>,
}

impl core::fmt::Debug for Changes {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        /// A written part, shown by its key and the length of its value.
        struct Put<'a>(&'a PartKey, usize);
        impl core::fmt::Debug for Put<'_> {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, "{:?} ({} bytes)", self.0, self.1)
            }
        }
        let put: Vec<Put<'_>> = self.put.iter().map(|(k, v)| Put(k, v.len())).collect();
        f.debug_struct("Changes")
            .field("put", &put)
            .field("erase", &self.erase)
            .field("replace", &self.replace)
            .field("base_version", &self.base_version)
            .finish()
    }
}

impl Changes {
    /// Returns `true` if nothing changed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        !self.replace && self.put.is_empty() && self.erase.is_empty()
    }

    /// Applies the changes to a map of parts, as a key-value store would.
    pub fn apply_to(&self, store: &mut BTreeMap<PartKey, Bytes>) {
        if self.replace {
            store.clear();
        }
        for k in &self.erase {
            store.remove(k);
        }
        for (k, v) in &self.put {
            store.insert(k.clone(), v.clone());
        }
    }

    /// Records `key` as written with `value`.
    fn put(&mut self, key: PartKey, value: &impl EncodePart) -> Result<()> {
        self.put.push((key, encode_part(value)?));
        Ok(())
    }
}

/// A value stored as a part body (after the format byte).
trait EncodePart {
    /// Writes the part body.
    fn encode_part(&self, w: &mut Writer) -> Result<(), EncodeError>;
}

impl<T: Encode> EncodePart for T {
    fn encode_part(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.encode(w)
    }
}

/// A slice stored as a part body, encoded as a `Vec` of its items is.
struct List<'a, T>(&'a [T]);

impl<T: Encode> EncodePart for List<'_, T> {
    fn encode_part(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.vector(|w| self.0.iter().try_for_each(|item| item.encode(w)))
    }
}

/// Encodes a part value: the format byte, then the body.
fn encode_part(value: &impl EncodePart) -> Result<Bytes> {
    let mut w = Writer::new();
    w.u8(PART_FORMAT);
    value.encode_part(&mut w)?;
    Ok(w.into_bytes())
}

/// Decodes a part value whose body reads the same in every format with
/// `body`, after checking its format byte.
fn decode_part<T>(
    bytes: &[u8],
    registry: &Registry,
    body: impl FnOnce(&mut Reader<'_>) -> Result<T, DecodeError>,
) -> Result<T, DecodeError> {
    decode_versioned_part(bytes, registry, |r, _| body(r))
}

/// Decodes a part value with `body`, which is given the format byte,
/// after checking that the format is one this version reads: 1 to
/// [`PART_FORMAT`].
fn decode_versioned_part<T>(
    bytes: &[u8],
    registry: &Registry,
    body: impl FnOnce(&mut Reader<'_>, u8) -> Result<T, DecodeError>,
) -> Result<T, DecodeError> {
    let mut r = Reader::with_context(bytes, registry);
    let format = r.u8()?;
    if !(1..=PART_FORMAT).contains(&format) {
        return Err(r.error(DecodeErrorKind::Unsupported {
            what: "part format",
            code: u16::from(format),
        }));
    }
    let v = body(&mut r, format)?;
    r.finish()?;
    Ok(v)
}

/// The default [`Policy::max_leaf_lifetime`]: 366 days, in seconds.
///
/// RFC 9420 §7.2 leaves the bound to the application. A year and a day
/// admits the KeyPackages that other implementations make by default,
/// OpenMLS's (12 weeks and an hour) and mls-rs's (365 days), so that
/// mixed groups work without configuration, and the extra day absorbs a
/// `not_before` set back for clock skew. It refuses unbounded lifetimes
/// such as MLS++'s default (0 to 2^64 − 1), which the RFC's rule exists to
/// refuse: a KeyPackage's private keys must not stay usable forever if
/// they leak. An application whose KeyPackages live for days, as most
/// should, lowers the bound to match.
pub const DEFAULT_MAX_LEAF_LIFETIME: u64 = 366 * 24 * 60 * 60;

/// Caller choices that are part of a group's persisted state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Policy {
    /// Whether leaves' lifetimes are checked: against the time the caller
    /// gives ([`Env::now`](crate::Env::now)) and against
    /// [`Self::max_leaf_lifetime`].
    pub lifetime: LifetimePolicy,
    /// The longest total lifetime, `not_after - not_before` in seconds, of
    /// a KeyPackage leaf (RFC 9420 §7.2): an Add's KeyPackage sent,
    /// received or committed, a KeyPackage given to
    /// [`validate_key_package`](crate::key_package::validate_key_package),
    /// and the creator's own leaf, wherever the lifetime is checked against
    /// the current time. Not checked under [`LifetimePolicy::Skip`].
    /// [`u64::MAX`] admits every lifetime.
    pub max_leaf_lifetime: u64,
    /// Limits on out-of-order decryption.
    pub ratchet: RatchetConfig,
    /// How many epochs before the current one keep their secrets, for
    /// resumption PSKs and late messages. Each kept epoch costs storage
    /// and keeps its keys alive longer.
    pub past_epochs: u32,
    /// How long, in seconds, a past epoch keeps its secrets after it
    /// ended, on top of [`Self::past_epochs`]; `None` keeps them by count
    /// alone. A past epoch ends when the member processes or merges the
    /// commit that ends it (for its own commit, at the time it made it),
    /// by the caller's clock ([`Env::now`](crate::Env::now)). One that
    /// has outlived the bound, and every epoch before it, is refused to
    /// late messages at once, and erased when the next epoch starts or
    /// when the caller calls
    /// [`Group::expire_past_epochs`](crate::group::Group::expire_past_epochs).
    /// An epoch stored before part format 3 has no recorded end, and
    /// is kept by count until a later epoch outlives the bound.
    pub past_epoch_max_age: Option<u64>,
    /// Whether to accept Add proposals a would-be member sends about
    /// itself (`new_member_proposal` senders). They are signed only by the
    /// key in their own KeyPackage, so the application must want them
    /// and authorize each before committing it (§12.1.8).
    pub new_member_proposals: bool,
    /// The most proposals cached in one epoch; more are refused until the
    /// epoch ends. Bounds what senders, members or not, can make a member
    /// or hub store. The member's own proposals count too, and it cannot
    /// send one once the cache is full. A peer with a lower cap refuses
    /// proposals this member accepts, and then a commit naming them, so
    /// a group's members and hub should share one value.
    pub max_cached_proposals: u32,
    /// The most members the group may have, counting every non-blank
    /// leaf; `None`, the default, sets no limit. A security rule, not a
    /// resource limit: a direct conversation sets 2, so that it never
    /// quietly becomes a group.
    ///
    /// A change that would leave more members is refused with
    /// [`Check::MemberCap`] and changes nothing: a commit, made or
    /// received, whose proposals leave more members once the whole list
    /// applies (an external commit counts its joiner), so a Remove and an
    /// Add in one commit stay within the cap; an Add proposal framed or
    /// received, from a member or not, while the group is already at the
    /// cap; joining from a Welcome, or starting to follow a group as a
    /// hub, when the tree already exceeds the cap; and joining by
    /// external commit a group already at the cap, unless the joiner
    /// replaces its own old leaf. A member making a commit leaves out
    /// cached Adds that would exceed the cap and reports them in
    /// [`CommitOutput::skipped`](crate::group::CommitOutput::skipped).
    ///
    /// The cap is this member's own rule, not part of the protocol: a
    /// member of another implementation, or one with another policy, may
    /// commit a third member to a direct conversation. This member then
    /// refuses the commit and is left behind in the epoch before it,
    /// which is the intended, visible failure: the conversation stops
    /// rather than gaining a member unnoticed.
    pub max_members: Option<u32>,
}

impl Policy {
    /// Sets [`Self::lifetime`], whether leaves' lifetimes are checked:
    /// against the time the caller gives ([`Env::now`](crate::Env::now))
    /// and against [`Self::max_leaf_lifetime`].
    #[must_use]
    pub const fn with_lifetime(mut self, lifetime: LifetimePolicy) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// Sets [`Self::max_leaf_lifetime`], the longest total lifetime,
    /// `not_after - not_before` in seconds, of a KeyPackage leaf (RFC 9420
    /// §7.2): an Add's KeyPackage sent, received or committed, a KeyPackage
    /// given to
    /// [`validate_key_package`](crate::key_package::validate_key_package),
    /// and the creator's own leaf, wherever the lifetime is checked against
    /// the current time.
    #[must_use]
    pub const fn with_max_leaf_lifetime(mut self, max_leaf_lifetime: u64) -> Self {
        self.max_leaf_lifetime = max_leaf_lifetime;
        self
    }

    /// Sets [`Self::ratchet`], limits on out-of-order decryption.
    #[must_use]
    pub const fn with_ratchet(mut self, ratchet: RatchetConfig) -> Self {
        self.ratchet = ratchet;
        self
    }

    /// Sets [`Self::past_epochs`], how many epochs before the current one
    /// keep their secrets, for resumption PSKs and late messages.
    #[must_use]
    pub const fn with_past_epochs(mut self, past_epochs: u32) -> Self {
        self.past_epochs = past_epochs;
        self
    }

    /// Sets [`Self::past_epoch_max_age`], how long, in seconds, a past
    /// epoch keeps its secrets after it ended, on top of
    /// [`Self::past_epochs`]; `None` keeps them by count alone.
    #[must_use]
    pub const fn with_past_epoch_max_age(mut self, past_epoch_max_age: Option<u64>) -> Self {
        self.past_epoch_max_age = past_epoch_max_age;
        self
    }

    /// Sets [`Self::new_member_proposals`], whether to accept Add proposals
    /// a would-be member sends about itself (`new_member_proposal`
    /// senders).
    #[must_use]
    pub const fn with_new_member_proposals(mut self, new_member_proposals: bool) -> Self {
        self.new_member_proposals = new_member_proposals;
        self
    }

    /// Sets [`Self::max_cached_proposals`], the most proposals cached in
    /// one epoch; more are refused until the epoch ends.
    #[must_use]
    pub const fn with_max_cached_proposals(mut self, max_cached_proposals: u32) -> Self {
        self.max_cached_proposals = max_cached_proposals;
        self
    }

    /// Sets [`Self::max_members`], the most members the group may have,
    /// counting every non-blank leaf; `None`, the default, sets no limit.
    #[must_use]
    pub const fn with_max_members(mut self, max_members: Option<u32>) -> Self {
        self.max_members = max_members;
        self
    }
}

impl Default for Policy {
    /// Enforces lifetimes, with total leaf lifetimes bounded by
    /// [`DEFAULT_MAX_LEAF_LIFETIME`], uses the default ratchet limits,
    /// keeps two past epochs whatever their age, refuses new members' own
    /// Add proposals, caches at most 256 proposals an epoch and does not
    /// limit the number of members.
    fn default() -> Self {
        Self {
            lifetime: LifetimePolicy::default(),
            max_leaf_lifetime: DEFAULT_MAX_LEAF_LIFETIME,
            ratchet: RatchetConfig::default(),
            past_epochs: 2,
            past_epoch_max_age: None,
            new_member_proposals: false,
            max_cached_proposals: 256,
            max_members: None,
        }
    }
}

impl Encode for Policy {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(match self.lifetime {
            LifetimePolicy::Enforce => 0,
            LifetimePolicy::Skip => 1,
        });
        w.u32(self.ratchet.out_of_order_tolerance);
        w.u32(self.ratchet.maximum_forward_distance);
        w.u32(self.past_epochs);
        w.u8(u8::from(self.new_member_proposals));
        w.u32(self.max_cached_proposals);
        w.u64(self.max_leaf_lifetime);
        encode_time(w, self.past_epoch_max_age);
        match self.max_members {
            None => w.u8(0),
            Some(n) => {
                w.u8(1);
                w.u32(n);
            }
        }
        Ok(())
    }
}

impl Decode for Policy {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode_format(r, PART_FORMAT)
    }
}

impl Policy {
    /// Returns the time to check KeyPackage leaf lifetimes against under
    /// this policy: `now`, or `None` under [`LifetimePolicy::Skip`].
    pub(crate) const fn lifetime_now(&self, now: u64) -> Option<u64> {
        match self.lifetime {
            LifetimePolicy::Enforce => Some(now),
            LifetimePolicy::Skip => None,
        }
    }

    /// Checks that a group of `members` members is within
    /// [`Self::max_members`]. `members` is called only when there is a
    /// cap, so a policy without one costs nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Check::MemberCap`] if the group would exceed the cap.
    pub(crate) fn check_members(&self, members: impl FnOnce() -> usize) -> Result<()> {
        match self.max_members {
            Some(max) if members() > max as usize => Err(Check::MemberCap.into()),
            _ => Ok(()),
        }
    }

    /// Returns the longest total KeyPackage leaf lifetime this policy
    /// allows, or `None` under [`LifetimePolicy::Skip`].
    pub(crate) const fn lifetime_bound(&self) -> Option<u64> {
        match self.lifetime {
            LifetimePolicy::Enforce => Some(self.max_leaf_lifetime),
            LifetimePolicy::Skip => None,
        }
    }

    /// Decodes a policy as part format `format` stored it. Formats before
    /// 3 stored no maximum total leaf lifetime and no maximum past epoch
    /// age, and read with [`DEFAULT_MAX_LEAF_LIFETIME`] and none; formats
    /// before 5 stored no member cap, and read with none.
    fn decode_format(r: &mut Reader<'_>, format: u8) -> Result<Self, DecodeError> {
        let lifetime = match r.u8()? {
            0 => LifetimePolicy::Enforce,
            1 => LifetimePolicy::Skip,
            _ => return Err(r.invalid("lifetime policy")),
        };
        Ok(Self {
            lifetime,
            ratchet: RatchetConfig {
                out_of_order_tolerance: r.u32()?,
                maximum_forward_distance: r.u32()?,
            },
            past_epochs: r.u32()?,
            new_member_proposals: match r.u8()? {
                0 => false,
                1 => true,
                _ => return Err(r.invalid("new member proposal policy")),
            },
            max_cached_proposals: r.u32()?,
            max_leaf_lifetime: match format {
                1 | 2 => DEFAULT_MAX_LEAF_LIFETIME,
                _ => r.u64()?,
            },
            past_epoch_max_age: match format {
                1 | 2 => None,
                _ => decode_time(r)?,
            },
            max_members: match format {
                1..=4 => None,
                _ => match r.u8()? {
                    0 => None,
                    1 => Some(r.u32()?),
                    _ => return Err(r.invalid("member cap")),
                },
            },
        })
    }
}

/// Writes an optional time or duration in seconds: a presence byte, then
/// the value.
fn encode_time(w: &mut Writer, t: Option<u64>) {
    match t {
        None => w.u8(0),
        Some(t) => {
            w.u8(1);
            w.u64(t);
        }
    }
}

/// Reads what [`encode_time`] writes.
fn decode_time(r: &mut Reader<'_>) -> Result<Option<u64>, DecodeError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(r.u64()?)),
        _ => Err(r.invalid("optional time")),
    }
}

/// The `Core` part: what changes once per epoch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Core {
    /// The current group context.
    pub(crate) context: GroupContext,
    /// The number of leaves of the ratchet tree, blank ones included.
    pub(crate) tree_size: TreeSize,
    /// The member's own leaf; `None` for a hub, which holds no keys.
    pub(crate) own_leaf: Option<LeafIndex>,
    /// The interim transcript hash of the current epoch.
    pub(crate) interim_transcript_hash: Bytes,
    /// The confirmation tag of the commit that started the epoch.
    pub(crate) confirmation_tag: Bytes,
    /// The caller's persisted choices.
    pub(crate) policy: Policy,
    /// The ReInit the commit that started this epoch covered. The group is
    /// then closed to further handshakes and lives on as the new group
    /// the ReInit describes (§11.2).
    pub(crate) reinit: Option<ReInit>,
    /// Whether the member has forgotten what would take it past this
    /// epoch: the epoch's init and external secrets and its own private
    /// keys, erased by
    /// [`forget_later_epochs`](crate::group::Group::forget_later_epochs).
    /// A forgotten member keeps no [`GroupState::private`], which for
    /// any other member would be a corrupt state; this tells the two
    /// apart. Always false for a hub, which never held private keys.
    pub(crate) forgotten: bool,
}

impl Encode for Core {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.context.encode(w)?;
        w.u32(self.tree_size.leaves());
        self.own_leaf.encode(w)?;
        w.opaque(&self.interim_transcript_hash)?;
        w.opaque(&self.confirmation_tag)?;
        self.policy.encode(w)?;
        self.reinit.encode(w)?;
        w.u8(u8::from(self.forgotten));
        Ok(())
    }
}

impl Core {
    /// Decodes a `Core` part body in part format `format`, which decides
    /// how its policy reads and whether it carries `forgotten`.
    fn decode_format(r: &mut Reader<'_>, format: u8) -> Result<Self, DecodeError> {
        let context = GroupContext::decode(r)?;
        let tree_size = TreeSize::new(r.u32()?).ok_or_else(|| r.invalid("tree size"))?;
        Ok(Self {
            context,
            tree_size,
            own_leaf: Option::decode(r)?,
            interim_transcript_hash: r.opaque()?.to_vec(),
            confirmation_tag: r.opaque()?.to_vec(),
            policy: Policy::decode_format(r, format)?,
            reinit: Option::decode(r)?,
            // Formats before 8 predate forgetting, so nothing stored in
            // one had forgotten.
            forgotten: match format {
                1..=7 => false,
                _ => match r.u8()? {
                    0 => false,
                    1 => true,
                    _ => return Err(r.invalid("forgotten flag")),
                },
            },
        })
    }
}

/// The secrets kept from an epoch's key schedule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EpochKeys {
    /// The init secret for the next epoch; only the current epoch has it.
    pub(crate) init_secret: Option<Secret>,
    /// Protects the sender data of PrivateMessages.
    pub(crate) sender_data_secret: Secret,
    /// Authenticates PublicMessages from members.
    pub(crate) membership_key: Secret,
    /// Source of exported secrets.
    pub(crate) exporter_secret: Secret,
    /// The resumption PSK of the epoch.
    pub(crate) resumption_psk: Secret,
    /// The epoch authenticator.
    pub(crate) epoch_authenticator: Secret,
    /// Source of the external HPKE key pair; only the current epoch has
    /// it. With a past epoch's, the ExternalInit of the commit that ended
    /// the epoch would give the next epoch's init secret again, and with
    /// it every key of that epoch, already-read messages included.
    pub(crate) external_secret: Option<Secret>,
}

impl EpochKeys {
    /// Keeps what an epoch's secrets must retain, consuming the rest, and
    /// returns them with the roots of the epoch's secret tree and
    /// exporter tree.
    pub(crate) fn retain(secrets: EpochSecrets) -> (Self, Secret, ExportTree) {
        (
            Self {
                init_secret: Some(secrets.init_secret),
                sender_data_secret: secrets.sender_data_secret,
                membership_key: secrets.membership_key,
                exporter_secret: secrets.exporter_secret,
                resumption_psk: secrets.resumption_psk,
                epoch_authenticator: secrets.epoch_authenticator,
                external_secret: Some(secrets.external_secret),
            },
            secrets.encryption_secret,
            ExportTree::new(secrets.application_export_secret),
        )
    }
}

/// The `Epoch` part: an epoch's retained secrets and its secret tree size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EpochState {
    /// The retained secrets.
    pub(crate) keys: EpochKeys,
    /// The epoch's secret tree.
    pub(crate) secret_tree: SecretTree,
    /// The epoch's exporter tree.
    pub(crate) export_tree: ExportTree,
    /// The epoch's group context, kept once the epoch is past to verify
    /// late messages' signatures; the current epoch's is in `Core`.
    pub(crate) context: Option<GroupContext>,
    /// What a past epoch keeps of its members' signature keys: a late
    /// message is verified with its sender's key in that epoch's tree
    /// (§6.1), since a leaf may since hold someone else. Nothing for the
    /// current epoch, whose tree is the group's.
    pub(crate) signature_keys: PastSignatureKeys,
    /// What a past epoch keeps of its members' credentials, to check a
    /// group branched from that epoch against the members it had then
    /// (§11.3); `None` for a past epoch stored before part format 6, which
    /// kept none. Nothing for the current epoch, whose tree is the
    /// group's.
    pub(crate) credentials: Option<PastCredentials>,
    /// When a past epoch ended, in seconds since the Unix epoch by the
    /// caller's clock, for [`Policy::past_epoch_max_age`]; `None` for the
    /// current epoch and for a past epoch stored before part format 3.
    pub(crate) ended: Option<u64>,
}

/// A value of each leaf of a past epoch: what [`PastSignatureKeys`] and
/// [`PastCredentials`] keep.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PastLeaves<V> {
    /// The leaves whose value differs from the next epoch's, with their
    /// value in this epoch, or `None` for a leaf blank in this epoch;
    /// every other leaf held the value it holds in the next epoch. A
    /// commit changes few leaves, so this is usually small.
    Changed(VecMap<LeafIndex, Option<V>>),
    /// The value of every member of the epoch; a leaf not named was
    /// blank. What part format 1 stored of signature keys, and what an
    /// epoch adopted from a group the member had before rejoining keeps,
    /// since the epoch after it is not kept.
    All(VecMap<LeafIndex, V>),
}

/// A past epoch's signature keys, by leaf.
pub(crate) type PastSignatureKeys = PastLeaves<Bytes>;

/// A past epoch's members' credentials, by leaf.
pub(crate) type PastCredentials = PastLeaves<Credential>;

impl<V> Default for PastLeaves<V> {
    /// No change from the next epoch, as for the current epoch.
    fn default() -> Self {
        Self::Changed(VecMap::new())
    }
}

impl<V: Clone + PartialEq> PastLeaves<V> {
    /// Returns the values that change from `after` back to `before`: the
    /// [`Self::Changed`] form of `before`'s values, given the tree of the
    /// epoch after it, where `value` picks a leaf's value. Compares the
    /// two trees leaf by leaf and copies only the values that differ.
    fn between_by(
        before: &PublicTree,
        after: &PublicTree,
        value: impl Fn(&LeafNode) -> &V,
    ) -> Self {
        /// Returns the value of `leaf` in `tree`, as `value` picks it.
        fn at<'t, V>(
            tree: &'t PublicTree,
            leaf: LeafIndex,
            value: &impl Fn(&LeafNode) -> &V,
        ) -> Option<&'t V> {
            tree.leaf(leaf).map(value)
        }
        let leaves = before.size().leaves().max(after.size().leaves());
        let at = |tree, leaf| at(tree, leaf, &value);
        Self::Changed(
            (0..leaves)
                .map(LeafIndex)
                .filter(|l| at(before, *l) != at(after, *l))
                .map(|l| (l, at(before, l).cloned()))
                .collect(),
        )
    }

    /// Returns the value of every member of `tree`: the [`Self::All`] form,
    /// where `value` picks a leaf's value.
    fn all_of(tree: &PublicTree, value: impl Fn(&LeafNode) -> &V) -> Self {
        Self::All(
            tree.leaves()
                .map(|(l, leaf)| (l, value(leaf).clone()))
                .collect(),
        )
    }

    /// Returns what the values say of `leaf`: `Some(Some(value))` for its
    /// value in the epoch, or `Some(None)` if the leaf was blank; `None`
    /// if the leaf held the value it holds in the next epoch.
    fn get(&self, leaf: LeafIndex) -> Option<Option<&V>> {
        match self {
            Self::Changed(values) => values.get(&leaf).map(Option::as_ref),
            Self::All(values) => Some(values.get(&leaf)),
        }
    }
}

impl PastSignatureKeys {
    /// Returns how `before`'s signature keys differ from those of
    /// `after`, the tree of the epoch after it.
    pub(crate) fn between(before: &PublicTree, after: &PublicTree) -> Self {
        Self::between_by(before, after, |l| &l.signature_key)
    }
}

impl PastCredentials {
    /// Returns how `before`'s credentials differ from those of `after`,
    /// the tree of the epoch after it.
    pub(crate) fn between(before: &PublicTree, after: &PublicTree) -> Self {
        Self::between_by(before, after, |l| &l.credential)
    }
}

impl<V: Encode> Encode for PastLeaves<V> {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        match self {
            Self::Changed(values) => {
                w.u8(0);
                w.vector(|w| {
                    values.iter().try_for_each(|(l, v)| {
                        w.u32(l.0);
                        v.encode(w)
                    })
                })
            }
            Self::All(values) => {
                w.u8(1);
                w.vector(|w| {
                    values.iter().try_for_each(|(l, v)| {
                        w.u32(l.0);
                        v.encode(w)
                    })
                })
            }
        }
    }
}

impl<V: Decode> Decode for PastLeaves<V> {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.u8()? {
            0 => Ok(Self::Changed(decode_leaf_map(r, Option::<V>::decode)?)),
            1 => Ok(Self::All(decode_leaf_map(r, V::decode)?)),
            _ => Err(r.invalid("past leaf values")),
        }
    }
}

/// Reads a vector of leaf indices, each followed by a value `value` reads,
/// refusing a leaf named twice.
fn decode_leaf_map<V>(
    r: &mut Reader<'_>,
    value: impl Fn(&mut Reader<'_>) -> Result<V, DecodeError>,
) -> Result<VecMap<LeafIndex, V>, DecodeError> {
    r.with_vector(|r| {
        let mut map = VecMap::new();
        while !r.is_empty() {
            let leaf = LeafIndex(r.u32()?);
            if map.insert(leaf, value(r)?).is_some() {
                return Err(r.invalid("a leaf named twice"));
            }
        }
        Ok(map)
    })
}

/// The fields stored in an `Epoch` part.
struct EpochPart<'a> {
    /// The size of the epoch's secret tree.
    size: TreeSize,
    /// The retained secrets.
    keys: &'a EpochKeys,
    /// The init secret, which replaces `keys.init_secret`: an ending
    /// epoch is stored without it before its keys are changed.
    init_secret: Option<&'a Secret>,
    /// The external secret, which replaces `keys.external_secret`, as
    /// `init_secret` does.
    external_secret: Option<&'a Secret>,
    /// The epoch's context, once it is past.
    context: Option<&'a GroupContext>,
    /// The epoch's signature keys, once it is past.
    signature_keys: &'a PastSignatureKeys,
    /// The epoch's credentials, once it is past, if known.
    credentials: Option<&'a PastCredentials>,
    /// When the epoch ended, once it is past.
    ended: Option<u64>,
}

impl<'a> EpochPart<'a> {
    /// Returns the stored fields of `epoch`.
    fn of(epoch: &'a EpochState) -> Self {
        Self {
            size: epoch.secret_tree.size(),
            keys: &epoch.keys,
            init_secret: epoch.keys.init_secret.as_ref(),
            external_secret: epoch.keys.external_secret.as_ref(),
            context: epoch.context.as_ref(),
            signature_keys: &epoch.signature_keys,
            credentials: epoch.credentials.as_ref(),
            ended: epoch.ended,
        }
    }
}

impl EncodePart for EpochPart<'_> {
    fn encode_part(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let k = self.keys;
        w.u32(self.size.leaves());
        self.init_secret.encode(w)?;
        for s in [
            &k.sender_data_secret,
            &k.membership_key,
            &k.exporter_secret,
            &k.resumption_psk,
            &k.epoch_authenticator,
        ] {
            s.encode(w)?;
        }
        self.external_secret.encode(w)?;
        self.context.encode(w)?;
        self.signature_keys.encode(w)?;
        encode_time(w, self.ended);
        self.credentials.encode(w)?;
        Ok(())
    }
}

/// An `Epoch` part body: the secret tree size, the keys, and a past
/// epoch's context, signature keys, end and credentials.
type EpochFields = (
    TreeSize,
    EpochKeys,
    Option<GroupContext>,
    PastSignatureKeys,
    Option<u64>,
    Option<PastCredentials>,
);

/// Decodes an `Epoch` part body in part format `format`. Format 1 kept
/// every member's signature key; formats 1 and 2 kept no end time;
/// formats before 6 kept no credentials; formats before 7 kept every
/// epoch's external secret, which a past epoch drops as it is read.
fn decode_epoch(r: &mut Reader<'_>, format: u8) -> Result<EpochFields, DecodeError> {
    let size = TreeSize::new(r.u32()?).ok_or_else(|| r.invalid("secret tree size"))?;
    let mut keys = EpochKeys {
        init_secret: Option::decode(r)?,
        sender_data_secret: Secret::decode(r)?,
        membership_key: Secret::decode(r)?,
        exporter_secret: Secret::decode(r)?,
        resumption_psk: Secret::decode(r)?,
        epoch_authenticator: Secret::decode(r)?,
        external_secret: None,
    };
    keys.external_secret = match format {
        1..=6 => {
            let external = Secret::decode(r)?;
            keys.init_secret.is_some().then_some(external)
        }
        _ => Option::decode(r)?,
    };
    let context = Option::decode(r)?;
    let signature_keys = match format {
        1 => PastSignatureKeys::All(decode_leaf_map(r, Bytes::decode)?),
        _ => PastSignatureKeys::decode(r)?,
    };
    let ended = match format {
        1 | 2 => None,
        _ => decode_time(r)?,
    };
    let credentials = match format {
        1..=5 => None,
        _ => Option::decode(r)?,
    };
    Ok((size, keys, context, signature_keys, ended, credentials))
}

/// A proposal received or sent in the current epoch, kept until a commit
/// consumes it or the epoch ends.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CachedProposal {
    /// Who sent it.
    pub sender: Sender,
    /// The proposal.
    pub proposal: Proposal,
    /// The order the proposal entered the cache in: one cached later in
    /// the epoch has a higher number. A committer choosing among
    /// conflicting proposals prefers the most recent Update (RFC 9420
    /// §12.2) by it. A proposal cached under part format 3 or earlier
    /// reads as 0, before every proposal cached since.
    pub arrival: u32,
}

impl Encode for CachedProposal {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.sender.encode(w)?;
        self.proposal.encode(w)?;
        w.u32(self.arrival);
        Ok(())
    }
}

impl Decode for CachedProposal {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Self::decode_format(r, PART_FORMAT)
    }
}

impl CachedProposal {
    /// Decodes a cached proposal as part format `format` stored it.
    /// Formats before 4 stored no arrival number, and read with 0.
    fn decode_format(r: &mut Reader<'_>, format: u8) -> Result<Self, DecodeError> {
        Ok(Self {
            sender: Sender::decode(r)?,
            proposal: Proposal::decode(r)?,
            arrival: if format < 4 { 0 } else { r.u32()? },
        })
    }
}

/// A group's whole state as one owned value.
///
/// Invariant: the private tree, when present, belongs to `core.own_leaf`,
/// and the public tree has `core.tree_size` leaves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupState {
    /// The `Core` part.
    pub(crate) core: Core,
    /// The public ratchet tree.
    pub(crate) tree: PublicTree,
    /// The member's private keys; `None` for a hub.
    pub(crate) private: Option<PrivateTree>,
    /// Retained epochs, by epoch number; the current one has the init
    /// secret.
    pub(crate) epochs: VecMap<u64, Box<EpochState>>,
    /// Cached proposals of the current epoch, by reference.
    pub(crate) proposals: VecMap<ProposalRef, CachedProposal>,
    /// The latest signed GroupInfo of the current epoch, if kept. Boxed
    /// because only a hub keeps one, and a member's state should not
    /// carry its inline size.
    pub(crate) group_info: Option<Box<GroupInfo>>,
    /// The member's own commits of the current epoch, staged and not yet
    /// merged: a retried commit does not hide the first, which the
    /// delivery service may still have accepted.
    pub(crate) unmerged: Vec<UnmergedCommit>,
    /// The leaf keys of the Update proposals the member sent in the
    /// current epoch. A commit that includes one of them gives the member
    /// that leaf; the rest lapse with the epoch.
    pub(crate) pending_updates: Vec<PendingUpdate>,
    /// The current epoch's leaf signature keys the group has verified
    /// with, prepared; derived from the tree and never stored.
    pub(crate) verifying_keys: VerifyingKeys,
    /// The version of the stored parts: the `Version` part.
    pub(crate) version: u64,
}

/// The signature keys of the current epoch's leaves, each prepared by
/// the backend ([`SuiteOps::prepare_verifying_key`]) the first time a
/// signature is verified with it, so that later signatures by the same
/// member skip decoding the key: the member's own key when it sends, and
/// a sender's key when the member receives.
///
/// The keys are derived from the tree and are not part of the group's
/// value: they are never stored, a state rebuilt from its parts starts
/// without them, and they do not take part in comparisons. A key is
/// added only by applying a transaction that verified with it, and every
/// new epoch's state starts empty, so every key is the prepared form of
/// its leaf's key in the current tree.
///
/// Preparing lazily keeps only the keys of members who send: a member of
/// a group of 1000 that hears from a few keeps a few. The number kept is
/// bounded as well, by [`MAX_PREPARED_KEYS`], because a prepared key can
/// be large: the RustCrypto backend's take 192 bytes for Ed25519 but
/// 25 to 74 KB for ML-DSA, whose verifying key carries its expanded
/// matrix.
#[derive(Default)]
pub(crate) struct VerifyingKeys(VecMap<LeafIndex, PreparedVerifyingKey>);

/// The most prepared keys of other members a state keeps in an epoch,
/// besides the member's own. The keys of the first members heard from
/// are kept; the key of a member heard from after that is prepared again
/// for each of its messages.
pub(crate) const MAX_PREPARED_KEYS: usize = 32;

impl VerifyingKeys {
    /// Returns the prepared key of `leaf`, if it was prepared in this
    /// epoch.
    fn get(&self, leaf: LeafIndex) -> Option<&PreparedVerifyingKey> {
        self.0.get(&leaf)
    }

    /// Keeps `key`, the prepared signature key of `leaf` in the current
    /// tree, if `leaf` is `own`, the member's leaf, or fewer than
    /// [`MAX_PREPARED_KEYS`] keys of other members are kept.
    fn insert(&mut self, leaf: LeafIndex, key: PreparedVerifyingKey, own: Option<LeafIndex>) {
        let kept_own = own.is_some_and(|own| self.0.contains_key(&own));
        let others = self.0.len() - usize::from(kept_own);
        if own == Some(leaf) || others < MAX_PREPARED_KEYS {
            self.0.insert(leaf, key);
        }
    }
}

/// A copy starts without prepared keys, which a backend's opaque keys
/// cannot be copied as, and prepares them again as it verifies.
impl Clone for VerifyingKeys {
    fn clone(&self) -> Self {
        Self::default()
    }
}

/// Prepared keys are derived state, so two states are equal whichever
/// keys each has prepared.
impl PartialEq for VerifyingKeys {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for VerifyingKeys {}

impl core::fmt::Debug for VerifyingKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "VerifyingKeys({} prepared)", self.0.len())
    }
}

/// The prepared signature key of a leaf in the current epoch: kept by
/// the state, or prepared now, for the operation's transaction to keep.
#[derive(Debug)]
pub(crate) enum MemberKey<'a> {
    /// The state's prepared key.
    Kept(&'a PreparedVerifyingKey),
    /// A key prepared now, of the leaf named.
    New(LeafIndex, PreparedVerifyingKey),
}

impl MemberKey<'_> {
    /// Returns the prepared key.
    pub(crate) const fn key(&self) -> &PreparedVerifyingKey {
        match self {
            Self::Kept(key) => key,
            Self::New(_, key) => key,
        }
    }

    /// Returns the key and its leaf if it was prepared now, for
    /// [`Delta::verifying_key`].
    pub(crate) fn into_new(self) -> Option<(LeafIndex, PreparedVerifyingKey)> {
        match self {
            Self::Kept(_) => None,
            Self::New(leaf, key) => Some((leaf, key)),
        }
    }
}

/// The new leaf key of an Update proposal the member sent, kept until a
/// commit includes the proposal or the epoch ends (RFC 9420 §12.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PendingUpdate {
    /// The leaf's public encryption key, which identifies the Update in
    /// a commit's resulting tree.
    pub(crate) encryption_key: Bytes,
    /// The matching private key.
    pub(crate) private: HpkePrivateKey,
}

impl Encode for PendingUpdate {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.encryption_key.encode(w)?;
        self.private.encode(w)
    }
}

impl Decode for PendingUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        Ok(Self {
            encryption_key: Bytes::decode(r)?,
            private: HpkePrivateKey::decode(r)?,
        })
    }
}

/// What a member keeps of a commit it sent so that it can follow the
/// commit when the group echoes it, even after a restart. Everything else
/// is recomputed from the commit itself, whose confirmation tag proves the
/// recomputation right.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UnmergedCommit {
    /// The commit's confirmation tag, which identifies it among the
    /// commits the member staged in the epoch.
    pub(crate) confirmation_tag: Bytes,
    /// The randomness of the commit's UpdatePath, if it has one.
    pub(crate) seed: Option<PathSeed>,
    /// How to read the echo of a commit that was not sent as a
    /// PublicMessage: staging consumed its handshake key, so the member's
    /// secret tree no longer decrypts it.
    pub(crate) echo: Option<Echo>,
}

/// How a member reads the echo of a commit it sent encrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Echo {
    /// The handshake key and nonce that protected the commit, which
    /// decrypt the echo again.
    Key(KeyNonce),
    /// The encoded message, to recognize the echo, and its content: what
    /// part format 1 recorded. Read from older stores only; a member
    /// records [`Self::Key`].
    Recorded(Bytes, alloc::boxed::Box<AuthenticatedContent>),
}

/// The encoding of an [`UnmergedCommit`] in part format 1: `echo` was
/// either absent or [`Echo::Recorded`].
struct UnmergedCommitV1(UnmergedCommit);

impl Encode for UnmergedCommit {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        self.confirmation_tag.encode(w)?;
        encode_seed(self.seed.as_ref(), w)?;
        match &self.echo {
            None => w.u8(0),
            Some(Echo::Key(key)) => {
                w.u8(1);
                key.encode(w)?;
            }
            Some(Echo::Recorded(message, content)) => {
                w.u8(2);
                message.encode(w)?;
                content.encode(w)?;
            }
        }
        Ok(())
    }
}

impl Decode for UnmergedCommit {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let confirmation_tag = Bytes::decode(r)?;
        let seed = decode_seed(r)?;
        let echo = match r.u8()? {
            0 => None,
            1 => Some(Echo::Key(KeyNonce::decode(r)?)),
            2 => Some(Echo::Recorded(
                Bytes::decode(r)?,
                alloc::boxed::Box::new(AuthenticatedContent::decode(r)?),
            )),
            _ => return Err(r.invalid("unmerged commit echo")),
        };
        Ok(Self {
            confirmation_tag,
            seed,
            echo,
        })
    }
}

impl Decode for UnmergedCommitV1 {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let confirmation_tag = Bytes::decode(r)?;
        let seed = decode_seed(r)?;
        let echo = match r.u8()? {
            0 => None,
            1 => Some(Echo::Recorded(
                Bytes::decode(r)?,
                alloc::boxed::Box::new(AuthenticatedContent::decode(r)?),
            )),
            _ => return Err(r.invalid("unmerged commit")),
        };
        Ok(Self(UnmergedCommit {
            confirmation_tag,
            seed,
            echo,
        }))
    }
}

/// Writes an optional path seed: a presence byte, then its two secrets.
fn encode_seed(seed: Option<&PathSeed>, w: &mut Writer) -> Result<(), EncodeError> {
    match seed {
        None => w.u8(0),
        Some(seed) => {
            w.u8(1);
            seed.leaf_secret.encode(w)?;
            seed.first.encode(w)?;
        }
    }
    Ok(())
}

/// Reads an optional path seed written by [`encode_seed`].
fn decode_seed(r: &mut Reader<'_>) -> Result<Option<PathSeed>, DecodeError> {
    match r.u8()? {
        0 => Ok(None),
        1 => Ok(Some(PathSeed {
            leaf_secret: Secret::decode(r)?,
            first: Secret::decode(r)?,
        })),
        _ => Err(r.invalid("unmerged commit seed")),
    }
}

impl GroupState {
    /// Returns the current group context.
    #[must_use]
    pub const fn context(&self) -> &GroupContext {
        &self.core.context
    }

    /// Returns whether the member has forgotten what would take it past
    /// the current epoch
    /// ([`Group::forget_later_epochs`](crate::group::Group::forget_later_epochs)).
    /// Such a member still reads this epoch and can process the commit
    /// that removes it, but it holds no private keys and cannot reach
    /// another epoch. Always false for a hub.
    #[must_use]
    pub const fn forgotten(&self) -> bool {
        self.core.forgotten
    }

    /// Returns the confirmation tag of the commit that started the current
    /// epoch, which the epoch's GroupInfo carries.
    #[must_use]
    pub fn confirmation_tag(&self) -> &[u8] {
        &self.core.confirmation_tag
    }

    /// Returns the parameters of the ReInit the commit that started the
    /// current epoch covered, or `None` if it covered none. A group with
    /// one has ended (§11.2): it accepts no further handshakes, and the
    /// successor group has exactly these group ID, version, cipher suite
    /// and extensions. Stored with the group, so a member that crashed
    /// before acting on [`Received::Commit`](crate::group::Received::Commit)'s
    /// `reinit` can still read them.
    #[must_use]
    pub const fn reinit(&self) -> Option<&ReInit> {
        self.core.reinit.as_ref()
    }

    /// Returns the current epoch number.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.core.context.epoch
    }

    /// Returns the public ratchet tree.
    #[must_use]
    pub const fn tree(&self) -> &PublicTree {
        &self.tree
    }

    /// Returns the member's own leaf, or `None` for a hub.
    #[must_use]
    pub const fn own_leaf(&self) -> Option<LeafIndex> {
        self.core.own_leaf
    }

    /// Returns the persisted caller choices.
    #[must_use]
    pub const fn policy(&self) -> Policy {
        self.core.policy
    }

    /// Returns the cached proposals of the current epoch, with their
    /// references, in reference order.
    pub fn proposals(&self) -> impl ExactSizeIterator<Item = (&ProposalRef, &CachedProposal)> + '_ {
        self.proposals.iter()
    }

    /// Returns the cached proposals of the current epoch, with their
    /// references, in the order they arrived: the lowest
    /// [`arrival`](CachedProposal::arrival) first. Proposals stored by a
    /// part format before arrival numbers existed all have 0, and are
    /// ordered by reference among themselves.
    pub fn proposals_in_arrival_order(
        &self,
    ) -> impl ExactSizeIterator<Item = (&ProposalRef, &CachedProposal)> + '_ {
        let mut proposals: Vec<_> = self.proposals.iter().collect();
        proposals.sort_unstable_by(|(a_ref, a), (b_ref, b)| {
            a.arrival.cmp(&b.arrival).then_with(|| a_ref.cmp(b_ref))
        });
        proposals.into_iter()
    }

    /// Returns [`Self::proposals_in_arrival_order`].
    pub fn proposals_by_arrival(
        &self,
    ) -> impl ExactSizeIterator<Item = (&ProposalRef, &CachedProposal)> + '_ {
        self.proposals_in_arrival_order()
    }

    /// Returns the cached proposal with reference `reference`, if any.
    #[must_use]
    pub fn proposal(&self, reference: &[u8]) -> Option<&CachedProposal> {
        self.proposals.get(reference)
    }

    /// Returns the [arrival number](CachedProposal::arrival) for the next
    /// proposal to enter the cache: one more than any cached, and 1 for
    /// the first, after those an earlier format stored as 0. The cache is
    /// bounded by [`Policy::max_cached_proposals`], so the number does not
    /// overflow; if it did, it would stay at the maximum.
    #[must_use]
    pub(crate) fn next_arrival(&self) -> u32 {
        self.proposals
            .values()
            .map(|c| c.arrival)
            .max()
            .unwrap_or(0)
            .saturating_add(1)
    }

    /// Returns the latest signed GroupInfo of the current epoch, if kept.
    #[must_use]
    pub const fn group_info(&self) -> Option<&GroupInfo> {
        match &self.group_info {
            Some(gi) => Some(gi),
            None => None,
        }
    }

    /// Returns the prepared signature key of the member at `leaf` in the
    /// current tree: the kept one, or one prepared now with `ops`.
    ///
    /// # Errors
    ///
    /// Returns [`Check::SenderLeaf`] for a blank leaf or one outside the
    /// tree, and [`Check::Signature`] for a key the backend cannot
    /// decode, which no signature verifies with.
    pub(crate) fn member_key(&self, ops: &dyn SuiteOps, leaf: LeafIndex) -> Result<MemberKey<'_>> {
        if let Some(key) = self.verifying_keys.get(leaf) {
            return Ok(MemberKey::Kept(key));
        }
        let encoded = &self.tree.leaf(leaf).ok_or(Check::SenderLeaf)?.signature_key;
        let key = ops
            .prepare_verifying_key(encoded)
            .map_err(|_| Check::Signature)?;
        Ok(MemberKey::New(leaf, key))
    }

    /// Returns the newest past epoch that has outlived the policy's
    /// [`Policy::past_epoch_max_age`] at `now`, which with every epoch
    /// before it is no longer to be used; `None` if none has, or the
    /// policy sets no bound. Past epochs are dropped oldest first, so an
    /// epoch with no recorded end, the current one among them, expires
    /// only with a later one.
    pub(crate) fn expired_epochs(&self, now: u64) -> Option<u64> {
        newest_outlived(&self.epochs, self.core.policy.past_epoch_max_age, now)
    }

    /// Erases the past epochs that have outlived the policy's
    /// [`Policy::past_epoch_max_age`] at `now`, and returns the erasures.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a part key cannot be encoded.
    pub(crate) fn expire_past_epochs(&mut self, now: u64) -> Result<Changes> {
        Ok(self.prepare_expire_past_epochs(now)?.apply_with_changes().1)
    }

    /// Returns the transaction that erases the past epochs that have
    /// outlived the policy's [`Policy::past_epoch_max_age`] at `now`; it
    /// changes nothing if none has.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a part key cannot be encoded.
    pub(crate) fn prepare_expire_past_epochs(&mut self, now: u64) -> Result<Transaction<'_, ()>> {
        let effect = match self.expired_epochs(now) {
            Some(through) => Effect::Expire(through),
            None => Effect::Delta(Delta::default()),
        };
        Transaction::new(self, effect, ())
    }

    /// Adopts the epochs of `previous`, the state the member had before it
    /// rejoined this group by external commit, as past epochs: those its
    /// policy would keep at `now`, all before the oldest epoch this state
    /// keeps. `previous`'s current epoch becomes a past epoch that ends at
    /// `now`. Returns the parts to write.
    ///
    /// # Errors
    ///
    /// Returns [`Check::GroupId`] if `previous` is another group (group ID
    /// or cipher suite), [`Check::PreviousEpochs`] if its current epoch is
    /// not before every epoch this state keeps, [`Check::PreviousLeafRemains`]
    /// if its member's leaf is still in this state's tree, and
    /// [`Error::Encode`] if a part cannot be encoded. The state is then
    /// unchanged.
    pub(crate) fn adopt_past_epochs(&mut self, previous: Self, now: u64) -> Result<Changes> {
        Ok(self
            .prepare_adopt_past_epochs(previous, now)?
            .apply_with_changes()
            .1)
    }

    /// Returns the transaction that adopts the epochs of `previous` as
    /// [`Self::adopt_past_epochs`] describes, after its checks.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::adopt_past_epochs`]; the state is
    /// unchanged.
    pub(crate) fn prepare_adopt_past_epochs(
        &mut self,
        previous: Self,
        now: u64,
    ) -> Result<Transaction<'_, ()>> {
        let context = self.context();
        let old = previous.context();
        if old.group_id != context.group_id || old.cipher_suite != context.cipher_suite {
            return Err(Check::GroupId.into());
        }
        let oldest = self.epochs.keys().next().copied().unwrap_or(self.epoch());
        if previous.epoch() >= oldest {
            return Err(Check::PreviousEpochs.into());
        }
        // The member's old leaf must be gone, removed by the rejoin or
        // before it; the new leaf may sit at its index.
        if let Some(at) = previous.core.own_leaf
            && self.core.own_leaf != Some(at)
            && let (Some(was), Some(is)) = (previous.tree.leaf(at), self.tree.leaf(at))
            && was.signature_key == is.signature_key
        {
            return Err(Check::PreviousLeafRemains.into());
        }

        let ending = previous.epoch();
        let ending_context = previous.core.context;
        let ending_keys = PastSignatureKeys::all_of(&previous.tree, |l| &l.signature_key);
        let ending_credentials = PastCredentials::all_of(&previous.tree, |l| &l.credential);
        let mut epochs = previous.epochs;
        if let Some(last) = epochs.get_mut(&ending) {
            last.keys.init_secret = None;
            last.keys.external_secret = None;
            last.context = Some(ending_context);
            last.signature_keys = ending_keys;
            last.credentials = Some(ending_credentials);
            last.ended = Some(now);
        }
        let current = self.epoch();
        let window = u64::from(self.core.policy.past_epochs);
        let expired = newest_outlived(&epochs, self.core.policy.past_epoch_max_age, now);
        epochs
            .retain(|e, _| current.saturating_sub(*e) <= window && expired.is_none_or(|x| *e > x));
        Transaction::new(self, Effect::Adopt(epochs), ())
    }

    /// Returns the signature key of the member at `leaf` in `epoch`: the
    /// current tree's for the current epoch, and for a kept past epoch the
    /// key that leaf held then (§6.1). `None` for a blank leaf, an epoch
    /// not kept, or a future one.
    pub(crate) fn signature_key_in(&self, epoch: u64, leaf: LeafIndex) -> Option<&[u8]> {
        let current = self.epoch();
        if epoch > current {
            return None;
        }
        // Each past epoch keeps how its keys differ from the next epoch's,
        // so the first epoch from `epoch` on that names the leaf knows its
        // key then; if none does, the leaf holds the same key now.
        let mut next = epoch;
        for (e, kept) in self.epochs.range(epoch..current) {
            if *e != next {
                return None;
            }
            if let Some(key) = kept.signature_keys.get(leaf) {
                return key.map(Vec::as_slice);
            }
            next += 1;
        }
        if next != current {
            return None;
        }
        self.tree.leaf(leaf).map(|l| l.signature_key.as_slice())
    }

    /// Returns the credentials of the members of `epoch`, by leaf: the
    /// current tree's for the current epoch, and for a kept past epoch
    /// those of the members it had then. `None` for an epoch not kept, a
    /// future one, or one whose past epochs from `epoch` on include one
    /// stored before part format 6, which kept no credentials.
    pub(crate) fn credentials_in(&self, epoch: u64) -> Option<VecMap<LeafIndex, &Credential>> {
        let current = self.epoch();
        if epoch > current {
            return None;
        }
        // Each past epoch keeps how its credentials differ from the next
        // epoch's, or all of them; so the members of `epoch` are those of
        // the first epoch from it on that keeps all, or else of the
        // current tree, with the differences of the epochs between undone
        // from the newest back.
        let mut changes = Vec::new();
        let mut members = None;
        for e in epoch..current {
            match self.epochs.get(&e)?.credentials.as_ref()? {
                PastLeaves::Changed(changed) => changes.push(changed),
                PastLeaves::All(all) => {
                    members = Some(all.iter().map(|(l, c)| (*l, c)).collect());
                    break;
                }
            }
        }
        let mut members: VecMap<LeafIndex, &Credential> = members.unwrap_or_else(|| {
            self.tree
                .leaves()
                .map(|(l, leaf)| (l, &leaf.credential))
                .collect()
        });
        for changed in changes.into_iter().rev() {
            for (l, was) in changed.iter() {
                match was {
                    Some(c) => members.insert(*l, c),
                    None => members.remove(l),
                };
            }
        }
        Some(members)
    }

    /// Returns every part of the state, for an initial write or a full
    /// snapshot, marked to [replace](Changes::replace) whatever the group
    /// has stored.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a part is too large to encode.
    pub fn to_parts(&self) -> Result<Changes> {
        let mut out = Changes {
            replace: true,
            ..Changes::default()
        };
        diff_into(None, self, &mut out)?;
        out.put
            .push((PartKey::Version, self.version.to_be_bytes().to_vec()));
        Ok(out)
    }

    /// Returns the changes that turn `self` into `new`, without a
    /// version: [`Self::stamp`] adds it.
    pub(crate) fn diff(&self, new: &Self) -> Result<Changes> {
        let mut out = Changes::default();
        diff_into(Some(self), new, &mut out)?;
        Ok(out)
    }

    /// Makes `changes`, if they change anything, apply only over this
    /// state's version and write the next one.
    pub(crate) fn stamp(&self, changes: &mut Changes) {
        if !changes.is_empty() && !changes.replace {
            changes.base_version = Some(self.version);
            changes.put.push((
                PartKey::Version,
                self.version.wrapping_add(1).to_be_bytes().to_vec(),
            ));
        }
    }

    /// Sets the policy, and returns the change to persist: the `Core`
    /// part, if the policy differs. Copies only `Core`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if the part cannot be encoded.
    /// Erases what would take the member past the current epoch and
    /// returns the parts to write, as
    /// [`Group::forget_later_epochs`](crate::group::Group::forget_later_epochs)
    /// describes.
    ///
    /// # Errors
    ///
    /// Returns [`Check::UnmergedCommit`] if a commit of the member's is
    /// staged and not merged, and [`Error::Encode`] if a part cannot be
    /// encoded. The state is then unchanged.
    pub(crate) fn forget_later_epochs(&mut self) -> Result<Changes> {
        Ok(self.prepare_forget_later_epochs()?.apply_with_changes().1)
    }

    /// Returns the transaction that erases what would take the member
    /// past the current epoch, as [`Self::forget_later_epochs`] does. It
    /// changes nothing if the member has already forgotten.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::forget_later_epochs`].
    pub(crate) fn prepare_forget_later_epochs(&mut self) -> Result<Transaction<'_, ()>> {
        if self.core.forgotten {
            return Transaction::new(self, Effect::Delta(Delta::default()), ());
        }
        // Merging it would reach the next epoch, which is what this
        // erasure is for; the member must finish or abandon it first.
        if !self.unmerged.is_empty() {
            return Err(Check::UnmergedCommit.into());
        }
        Transaction::new(self, Effect::Forget, ())
    }

    /// Applies [`Effect::Forget`]: drops the current epoch's init and
    /// external secrets, the member's private keys and its pending
    /// Update keys, and records that the member has forgotten.
    fn forget(&mut self) {
        self.core.forgotten = true;
        self.private = None;
        self.pending_updates = Vec::new();
        let current = self.epoch();
        if let Some(epoch) = self.epochs.get_mut(&current) {
            epoch.keys.init_secret = None;
            epoch.keys.external_secret = None;
        }
    }

    pub(crate) fn set_policy(&mut self, policy: Policy) -> Result<Changes> {
        Ok(self.prepare_set_policy(policy)?.apply_with_changes().1)
    }

    /// Returns the transaction that replaces the state's policy, as
    /// [`Self::set_policy`] does.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if the `Core` part cannot be encoded.
    pub(crate) fn prepare_set_policy(&mut self, policy: Policy) -> Result<Transaction<'_, ()>> {
        Transaction::new(self, Effect::Policy(policy), ())
    }

    /// Returns the transaction that exports `component_id`'s secret from
    /// `epoch`'s exporter tree, which the state keeps, and consumes it: its
    /// output is the secret, and its changes those to the exporter tree.
    /// Copies only that epoch's exporter tree.
    ///
    /// # Errors
    ///
    /// Returns the export's error, and [`Error::Encode`] if a part cannot
    /// be encoded.
    ///
    /// # Panics
    ///
    /// Panics if the state does not keep `epoch`.
    pub(crate) fn prepare_safe_export_in(
        &mut self,
        ops: &dyn SuiteOps,
        epoch: u64,
        component_id: ComponentId,
    ) -> Result<Transaction<'_, Secret>> {
        let kept = self
            .epochs
            .get(&epoch)
            .expect("the caller checked that the epoch is kept");
        let mut export_tree = kept.export_tree.clone();
        let secret = export_tree.export(ops, component_id.0)?;
        Transaction::new(self, Effect::Export(epoch, Box::new(export_tree)), secret)
    }

    /// Returns the state with the version a whole state starts at: the
    /// first 8 bytes of its tree hash, read big-endian. A new membership
    /// has a fresh leaf of its own, so its tree hash, and with it its
    /// versions, differ from an earlier membership's under the same group
    /// ID; a counter from 0 would let a stale copy of the earlier one pass
    /// a store's version check once the new one had made as many writes.
    pub(crate) fn with_initial_version(mut self) -> Self {
        self.version = self
            .core
            .context
            .tree_hash
            .iter()
            .take(8)
            .fold(0, |v, b| v << 8 | u64::from(*b));
        self
    }

    /// Returns the version a state has after `changes`, made over this
    /// state, are applied. A removed member's deletion, the one replace
    /// with a base version, writes no version and leaves it.
    pub(crate) fn version_after(&self, changes: &Changes) -> u64 {
        changes
            .base_version
            .filter(|_| !changes.replace)
            .map_or(self.version, |base| base.wrapping_add(1))
    }

    /// Rebuilds a state from its stored parts. `registry` decodes add-on
    /// proposals in cached proposals.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Decode`] for a malformed part or one of an unknown
    /// format, and [`Error::CorruptState`] if parts are missing or
    /// inconsistent.
    pub fn from_parts<'a>(
        parts: impl IntoIterator<Item = (&'a PartKey, &'a [u8])>,
        registry: &Registry,
    ) -> Result<Self> {
        let mut core = None;
        let mut tree_nodes = BTreeMap::new();
        let mut private = VecMap::new();
        let mut epochs = BTreeMap::new();
        let mut st_nodes: BTreeMap<u64, VecMap<NodeIndex, Secret>> = BTreeMap::new();
        let mut st_ratchets: BTreeMap<u64, VecMap<(LeafIndex, RatchetKind), Box<SenderRatchet>>> =
            BTreeMap::new();
        let mut proposals = VecMap::new();
        let mut group_info = None;
        let mut unmerged = Vec::new();
        let mut pending_updates = Vec::new();
        let mut export_nodes: BTreeMap<u64, VecMap<ExportNode, Secret>> = BTreeMap::new();
        let mut version = 0;
        for (key, bytes) in parts {
            match key {
                PartKey::Core => {
                    core = Some(decode_versioned_part(bytes, registry, Core::decode_format)?);
                }
                PartKey::TreeNode(n) => {
                    tree_nodes.insert(*n, decode_part(bytes, registry, Node::decode)?);
                }
                PartKey::PrivatePath(n) => {
                    private.insert(*n, decode_part(bytes, registry, HpkePrivateKey::decode)?);
                }
                PartKey::Epoch(e) => {
                    epochs.insert(*e, decode_versioned_part(bytes, registry, decode_epoch)?);
                }
                PartKey::SecretTreeNode(e, n) => {
                    let s = decode_part(bytes, registry, Secret::decode)?;
                    st_nodes.entry(*e).or_default().insert(*n, s);
                }
                PartKey::Ratchet(e, l, k) => {
                    let r = decode_part(bytes, registry, SenderRatchet::decode)?;
                    st_ratchets
                        .entry(*e)
                        .or_default()
                        .insert((*l, *k), Box::new(r));
                }
                PartKey::Proposal(r) => {
                    let p = decode_versioned_part(bytes, registry, CachedProposal::decode_format)?;
                    proposals.insert(r.clone(), p);
                }
                PartKey::GroupInfo => {
                    group_info = Some(Box::new(decode_part(bytes, registry, GroupInfo::decode)?));
                }
                PartKey::PendingUpdate => {
                    pending_updates = decode_part(bytes, registry, Vec::<PendingUpdate>::decode)?;
                }
                PartKey::UnmergedCommit => {
                    unmerged = decode_versioned_part(bytes, registry, |r, format| match format {
                        1 => Ok(Vec::<UnmergedCommitV1>::decode(r)?
                            .into_iter()
                            .map(|v1| v1.0)
                            .collect()),
                        _ => Vec::<UnmergedCommit>::decode(r),
                    })?;
                }
                PartKey::ExportNode(e, n) => {
                    let s = decode_part(bytes, registry, Secret::decode)?;
                    export_nodes.entry(*e).or_default().insert(*n, s);
                }
                PartKey::Version => {
                    version =
                        u64::from_be_bytes(bytes.try_into().map_err(|_| {
                            Error::CorruptState("a version part of the wrong length")
                        })?);
                }
            }
        }
        let core: Core = core.ok_or(Error::CorruptState("no core part"))?;

        // A stored tree is truncated: its size is the smallest that holds
        // its rightmost leaf, which is never blank. Checking this first
        // keeps a corrupt size from forcing a large allocation.
        let rightmost = tree_nodes
            .keys()
            .filter(|n| n.0 % 2 == 0)
            .map(|n| n.0 / 2)
            .max()
            .ok_or(Error::CorruptState("a tree without leaves"))?;
        if rightmost.checked_add(1).and_then(TreeSize::for_leaves) != Some(core.tree_size) {
            return Err(Error::CorruptState("a tree size its leaves do not fit"));
        }
        let mut nodes = alloc::vec![None; core.tree_size.nodes() as usize];
        for (n, node) in tree_nodes {
            *nodes
                .get_mut(n.0 as usize)
                .ok_or(Error::CorruptState("tree node outside the tree"))? = Some(node);
        }
        let tree = PublicTree::from_nodes(core.tree_size, nodes)?;

        let private = match core.own_leaf {
            None if core.forgotten => {
                return Err(Error::CorruptState("a hub that has forgotten"));
            }
            None if private.is_empty() => None,
            None => return Err(Error::CorruptState("private keys without an own leaf")),
            // A member that has forgotten erased every private key, so
            // their absence is the stored form of forgetting rather than
            // a store that lost them.
            Some(_) if core.forgotten => {
                if !private.is_empty() {
                    return Err(Error::CorruptState("private keys after forgetting"));
                }
                None
            }
            Some(leaf) => {
                let leaf_key = private
                    .remove(&leaf.node())
                    .ok_or(Error::CorruptState("no private key for the own leaf"))?;
                Some(PrivateTree::from_parts(leaf, leaf_key, private))
            }
        };

        let epochs: VecMap<u64, Box<EpochState>> = epochs
            .into_iter()
            .map(
                |(e, (size, keys, context, signature_keys, ended, credentials))| {
                    let tree = SecretTree::from_parts(
                        size,
                        st_nodes.remove(&e).unwrap_or_default(),
                        st_ratchets.remove(&e).unwrap_or_default(),
                    );
                    (
                        e,
                        Box::new(EpochState {
                            keys,
                            secret_tree: tree,
                            export_tree: ExportTree::from_nodes(
                                export_nodes.remove(&e).unwrap_or_default(),
                            ),
                            context,
                            signature_keys,
                            credentials,
                            ended,
                        }),
                    )
                },
            )
            .collect();
        if !st_nodes.is_empty() || !st_ratchets.is_empty() {
            return Err(Error::CorruptState("secret tree parts without their epoch"));
        }
        if epochs.values().any(|e| !e.secret_tree.is_complete()) {
            return Err(Error::CorruptState(
                "a secret tree that cannot give some leaf its ratchets",
            ));
        }
        if !export_nodes.is_empty() {
            return Err(Error::CorruptState(
                "exporter tree parts without their epoch",
            ));
        }
        Ok(Self {
            core,
            tree,
            private,
            epochs,
            proposals,
            group_info,
            unmerged,
            pending_updates,
            verifying_keys: VerifyingKeys::default(),
            version,
        })
    }
}

/// Records in `out` the changes that turn `old` (or nothing) into `new`.
fn diff_into(old: Option<&GroupState>, new: &GroupState, out: &mut Changes) -> Result<()> {
    diff_members(old, &new.core, &new.tree, new.private.as_ref(), out)?;

    let no_epochs = VecMap::new();
    let old_epochs = old.map_or(&no_epochs, |o| &o.epochs);
    for (e, before) in old_epochs {
        if !new.epochs.contains_key(e) {
            erase_epoch(*e, before, out)?;
        }
    }
    for (e, after) in &new.epochs {
        let before = old_epochs.get(e);
        if before.is_none_or(|b| {
            b.keys != after.keys
                || b.context != after.context
                || b.signature_keys != after.signature_keys
                || b.credentials != after.credentials
                || b.secret_tree.size() != after.secret_tree.size()
        }) {
            out.put(PartKey::Epoch(*e), &EpochPart::of(after))?;
        }
        diff_epoch_tree(
            *e,
            before.map(|b| &b.secret_tree),
            Some(&after.secret_tree),
            out,
        )?;
        diff_export_tree(
            *e,
            before.map(|b| &b.export_tree),
            Some(&after.export_tree),
            out,
        )?;
    }

    diff_epoch_cache(
        old,
        &new.proposals,
        new.group_info.as_deref(),
        &new.pending_updates,
        &new.unmerged,
        out,
    )
}

/// Records the changes to the parts that describe the members rather than
/// an epoch's secrets: the `Core` part, the public tree's nodes and the
/// member's private keys, from `old` (or nothing) to the given ones.
fn diff_members(
    old: Option<&GroupState>,
    core: &Core,
    tree: &PublicTree,
    private: Option<&PrivateTree>,
    out: &mut Changes,
) -> Result<()> {
    if old.is_none_or(|o| o.core != *core) {
        out.put(PartKey::Core, core)?;
    }

    let empty_nodes: &[Option<Node>] = &[];
    let old_nodes = old.map_or(empty_nodes, |o| o.tree.nodes());
    let new_nodes = tree.nodes();
    for i in 0..old_nodes.len().max(new_nodes.len()) {
        let before = old_nodes.get(i).and_then(Option::as_ref);
        let after = new_nodes.get(i).and_then(Option::as_ref);
        if before == after {
            continue;
        }
        let key = PartKey::TreeNode(NodeIndex(
            u32::try_from(i).expect("node indices of a valid tree fit in u32"),
        ));
        match after {
            Some(node) => out.put(key, node)?,
            None => out.erase.push(key),
        }
    }

    /// Returns the `PrivatePath` parts of `p` by node: its parent keys
    /// and, at its leaf's node, its leaf key.
    fn private_map(p: Option<&PrivateTree>) -> VecMap<NodeIndex, &HpkePrivateKey> {
        p.map(|p| {
            let mut m: VecMap<_, _> = p.path_keys().iter().map(|(n, k)| (*n, k)).collect();
            m.insert(p.leaf().node(), p.leaf_key());
            m
        })
        .unwrap_or_default()
    }
    diff_map(
        &private_map(old.and_then(|o| o.private.as_ref())),
        &private_map(private),
        |n| PartKey::PrivatePath(*n),
        out,
    )
}

/// Returns the newest of `epochs` that ended more than `max_age` seconds
/// before `now`, or `None` if none did or there is no `max_age`. An epoch
/// with no recorded end has not outlived any bound by itself.
fn newest_outlived(
    epochs: &VecMap<u64, Box<EpochState>>,
    max_age: Option<u64>,
    now: u64,
) -> Option<u64> {
    let max = max_age?;
    epochs
        .iter()
        .rev()
        .find(|(_, s)| s.ended.is_some_and(|t| now.saturating_sub(t) > max))
        .map(|(e, _)| *e)
}

/// Records the erasure of every part of epoch `e`, whose state is `epoch`.
fn erase_epoch(e: u64, epoch: &EpochState, out: &mut Changes) -> Result<()> {
    out.erase.push(PartKey::Epoch(e));
    diff_epoch_tree(e, Some(&epoch.secret_tree), None, out)?;
    diff_export_tree(e, Some(&epoch.export_tree), None, out)
}

/// Records the changes to what the group keeps for the current epoch
/// only: cached proposals, the GroupInfo, pending Updates and unmerged
/// commits, from `old` (or nothing) to the given ones.
fn diff_epoch_cache(
    old: Option<&GroupState>,
    proposals: &VecMap<ProposalRef, CachedProposal>,
    group_info: Option<&GroupInfo>,
    pending_updates: &[PendingUpdate],
    unmerged: &[UnmergedCommit],
    out: &mut Changes,
) -> Result<()> {
    let no_proposals = VecMap::new();
    diff_map(
        old.map_or(&no_proposals, |o| &o.proposals),
        proposals,
        |r| PartKey::Proposal(r.clone()),
        out,
    )?;

    let old_info = old.and_then(|o| o.group_info.as_deref());
    if old_info != group_info {
        match group_info {
            Some(gi) => out.put(PartKey::GroupInfo, gi)?,
            None => out.erase.push(PartKey::GroupInfo),
        }
    }

    let old_pending = old.map_or(&[][..], |o| o.pending_updates.as_slice());
    if old_pending != pending_updates {
        if pending_updates.is_empty() {
            out.erase.push(PartKey::PendingUpdate);
        } else {
            out.put(PartKey::PendingUpdate, &List(pending_updates))?;
        }
    }
    let old_unmerged = old.map_or(&[][..], |o| o.unmerged.as_slice());
    if old_unmerged != unmerged {
        if unmerged.is_empty() {
            out.erase.push(PartKey::UnmergedCommit);
        } else {
            out.put(PartKey::UnmergedCommit, &List(unmerged))?;
        }
    }
    Ok(())
}

/// Records the changes between two versions of epoch `e`'s secret tree.
fn diff_epoch_tree(
    e: u64,
    old: Option<&SecretTree>,
    new: Option<&SecretTree>,
    out: &mut Changes,
) -> Result<()> {
    let (no_nodes, no_ratchets) = (VecMap::new(), VecMap::new());
    diff_map(
        old.map_or(&no_nodes, SecretTree::nodes),
        new.map_or(&no_nodes, SecretTree::nodes),
        |n| PartKey::SecretTreeNode(e, *n),
        out,
    )?;
    diff_map(
        old.map_or(&no_ratchets, SecretTree::ratchets),
        new.map_or(&no_ratchets, SecretTree::ratchets),
        |(l, k)| PartKey::Ratchet(e, *l, *k),
        out,
    )
}

/// Records the changes between two versions of epoch `e`'s exporter tree.
fn diff_export_tree(
    e: u64,
    old: Option<&ExportTree>,
    new: Option<&ExportTree>,
    out: &mut Changes,
) -> Result<()> {
    let no_nodes = VecMap::new();
    diff_map(
        old.map_or(&no_nodes, ExportTree::nodes),
        new.map_or(&no_nodes, ExportTree::nodes),
        |n| PartKey::ExportNode(e, *n),
        out,
    )
}

/// Records the changes between two maps of parts, `old` and `new`, each
/// given as its entries in increasing key order with no key twice, as a
/// `BTreeMap` or a [`VecMap`] iterates. The erasures and the puts are each
/// recorded in key order.
fn diff_map<'a, K: Ord + 'a, V: PartialEq + Encode + 'a>(
    old: impl IntoIterator<Item = (&'a K, &'a V)>,
    new: impl IntoIterator<Item = (&'a K, &'a V)>,
    key: impl Fn(&K) -> PartKey,
    out: &mut Changes,
) -> Result<()> {
    let mut old = old.into_iter().peekable();
    for (k, v) in new {
        while let Some((gone, _)) = old.next_if(|(o, _)| *o < k) {
            out.erase.push(key(gone));
        }
        if old.next_if(|(o, _)| *o == k).map(|(_, was)| was) != Some(v) {
            out.put(key(k), v)?;
        }
    }
    out.erase.extend(old.map(|(gone, _)| key(gone)));
    Ok(())
}

/// A pending operation on a group's state: the [`Changes`] to persist,
/// and the effect and result it takes once applied.
///
/// Computing the operation has already run every check, and nothing about
/// the group has changed. [`Self::apply`] makes the change, infallibly;
/// dropping the transaction instead leaves the group unchanged. The
/// transaction mutably borrows the group, so the group cannot change
/// between the computation and the apply, and the changes always describe
/// the step from the state the group is in.
///
/// To persist the operation, write [`Self::changes`] and apply the
/// transaction once the write has succeeded; if the write fails, drop the
/// transaction. Messages the operation returns must not be sent before the
/// changes are persisted.
#[derive(Debug)]
#[must_use = "dropping a transaction discards the operation; apply it once its changes are persisted"]
pub struct Transaction<'g, O> {
    /// The state the operation changes.
    state: &'g mut GroupState,
    /// What applying the operation does to the state.
    effect: Effect,
    /// The parts the effect changes, to persist.
    changes: Changes,
    /// The operation's result.
    output: O,
}

impl<'g, O> Transaction<'g, O> {
    /// Returns a transaction, for a member that a commit removed, whose
    /// changes delete every stored part of the group if the store still
    /// holds `state`'s version, and that returns `output`. Applying it
    /// leaves `state` as it is.
    pub(crate) fn deleting(state: &'g mut GroupState, output: O) -> Self {
        let changes = Changes {
            replace: true,
            base_version: Some(state.version),
            ..Changes::default()
        };
        Self {
            state,
            effect: Effect::Delta(Delta::default()),
            changes,
            output,
        }
    }

    /// Returns a transaction that takes `state` through `effect` and
    /// returns `output`, with the changes the effect makes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a changed part cannot be encoded.
    pub(crate) fn new(state: &'g mut GroupState, effect: Effect, output: O) -> Result<Self> {
        let changes = match &effect {
            Effect::Delta(delta) => delta.changes(state)?,
            Effect::Replace(next) => state.diff(next)?,
            Effect::Advance(advance) => advance.changes(state)?,
            Effect::Expire(through) => {
                let mut changes = Changes::default();
                for (e, epoch) in state.epochs.range(..=*through) {
                    erase_epoch(*e, epoch, &mut changes)?;
                }
                changes
            }
            Effect::Adopt(epochs) => {
                let mut changes = Changes::default();
                for (e, epoch) in epochs {
                    changes.put(PartKey::Epoch(*e), &EpochPart::of(epoch))?;
                    diff_epoch_tree(*e, None, Some(&epoch.secret_tree), &mut changes)?;
                    diff_export_tree(*e, None, Some(&epoch.export_tree), &mut changes)?;
                }
                changes
            }
            Effect::Policy(policy) => {
                let mut changes = Changes::default();
                if *policy != state.core.policy {
                    let core = Core {
                        policy: *policy,
                        ..state.core.clone()
                    };
                    changes.put(PartKey::Core, &core)?;
                }
                changes
            }
            Effect::Export(epoch, tree) => {
                let mut changes = Changes::default();
                let old = state.epochs.get(epoch).map(|kept| &kept.export_tree);
                diff_export_tree(*epoch, old, Some(tree), &mut changes)?;
                changes
            }
            Effect::Forget => {
                let mut changes = Changes::default();
                changes.put(
                    PartKey::Core,
                    &Core {
                        forgotten: true,
                        ..state.core.clone()
                    },
                )?;
                let current = state.epoch();
                if let Some(epoch) = state.epochs.get(&current) {
                    // The epoch keeps its message secrets, so the member
                    // still reads what it is already able to read; only
                    // the two that reach the next epoch go.
                    changes.put(
                        PartKey::Epoch(current),
                        &EpochPart {
                            init_secret: None,
                            external_secret: None,
                            ..EpochPart::of(epoch)
                        },
                    )?;
                }
                if let Some(private) = &state.private {
                    changes
                        .erase
                        .push(PartKey::PrivatePath(private.leaf().node()));
                    changes.erase.extend(
                        private
                            .path_keys()
                            .iter()
                            .map(|(n, _)| PartKey::PrivatePath(*n)),
                    );
                }
                if !state.pending_updates.is_empty() {
                    changes.erase.push(PartKey::PendingUpdate);
                }
                changes
            }
        };
        let mut changes = changes;
        state.stamp(&mut changes);
        Ok(Self {
            state,
            effect,
            changes,
            output,
        })
    }

    /// Returns the group's state as it is before the transaction is
    /// applied: what the store holds when the changes are written.
    pub const fn state(&self) -> &GroupState {
        self.state
    }

    /// Returns the changes to persist before [applying](Self::apply) the
    /// transaction.
    pub const fn changes(&self) -> &Changes {
        &self.changes
    }

    /// Returns the result the operation will return when applied, so a
    /// caller can act on it before persisting. For a member that a commit
    /// removed the changes delete the group, and only if the store holds
    /// the version this state was loaded at: a stale copy of a group the
    /// member has since rejoined deletes nothing.
    pub const fn output(&self) -> &O {
        &self.output
    }

    /// Applies the operation to the group and returns its result.
    pub fn apply(self) -> O {
        self.apply_with_changes().0
    }

    /// Applies the operation to the group and returns its result and its
    /// changes, for the one-call forms of the operations, which return
    /// both.
    pub(crate) fn apply_with_changes(self) -> (O, Changes) {
        let version = self.state.version_after(&self.changes);
        match self.effect {
            Effect::Delta(delta) => delta.apply(self.state),
            Effect::Replace(next) => *self.state = *next,
            Effect::Advance(advance) => advance.apply(self.state),
            Effect::Expire(through) => self.state.epochs.retain(|e, _| *e > through),
            Effect::Adopt(epochs) => self.state.epochs.extend(epochs),
            Effect::Policy(policy) => self.state.core.policy = policy,
            Effect::Export(epoch, tree) => {
                if let Some(kept) = self.state.epochs.get_mut(&epoch) {
                    kept.export_tree = *tree;
                }
            }
            Effect::Forget => self.state.forget(),
        }
        self.state.version = version;
        (self.output, self.changes)
    }
}

/// What applying a [`Transaction`] does to the state.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "a transaction lives briefly on the stack; boxing the delta would allocate for every message"
)]
pub(crate) enum Effect {
    /// A change to a few parts of the state, which keeps the rest; the
    /// state is not copied.
    Delta(Delta),
    /// A new state, as a hub's commit makes.
    Replace(alloc::boxed::Box<GroupState>),
    /// A member's move to the next epoch, which keeps the state's past
    /// epochs without copying them.
    Advance(alloc::boxed::Box<Advance>),
    /// The erasure of every past epoch up to the one named, which have
    /// outlived the policy's age bound.
    Expire(u64),
    /// Past epochs of a former group of the member's, added to those the
    /// state keeps, all before them.
    Adopt(VecMap<u64, Box<EpochState>>),
    /// A new policy, the caller's choices kept in the `Core` part.
    Policy(Policy),
    /// A kept epoch's new exporter tree, after a safe export.
    Export(u64, Box<ExportTree>),
    /// The member's erasure of what would take it past the current
    /// epoch: the epoch's init and external secrets, its private keys
    /// and its pending Update keys.
    Forget,
}

/// A member's move to the epoch a commit starts: everything about the new
/// epoch, and what changes in the ending one. Applying it moves the epochs
/// the state keeps into the new state rather than copying them, so it can
/// be computed while the state is only borrowed and applied without
/// failing.
#[derive(Debug)]
pub(crate) struct Advance {
    /// The new `Core` part.
    pub(crate) core: Core,
    /// The new public tree.
    pub(crate) tree: PublicTree,
    /// The member's private keys after the commit.
    pub(crate) private: PrivateTree,
    /// The new epoch's secrets.
    pub(crate) epoch: EpochState,
    /// The ending epoch's context, kept to verify its late messages.
    pub(crate) ending_context: GroupContext,
    /// How the ending epoch's signature keys differ from the new epoch's.
    pub(crate) ending_signature_keys: PastSignatureKeys,
    /// How the ending epoch's credentials differ from the new epoch's.
    pub(crate) ending_credentials: PastCredentials,
    /// The update to apply to the ending epoch's secret tree, from
    /// protecting the member's own commit, if staging did not apply it.
    pub(crate) own_update: Option<SecretTreeUpdate>,
    /// When the ending epoch ends, by the caller's clock.
    pub(crate) now: u64,
    /// The newest past epoch that has outlived the policy's
    /// [`Policy::past_epoch_max_age`] at `now`; it and every epoch before
    /// it are dropped.
    pub(crate) expired: Option<u64>,
}

impl Advance {
    /// Returns whether the state keeps epoch `e` after the move: the new
    /// epoch and as many before it as the policy retains, none of them
    /// outlived.
    fn keeps(&self, e: u64) -> bool {
        // By subtraction: the sum could overflow near the largest epoch.
        self.core.context.epoch.saturating_sub(e) <= u64::from(self.core.policy.past_epochs)
            && self.expired.is_none_or(|x| e > x)
    }

    /// Returns the changes that applying the move to `state` makes: the
    /// changes [`GroupState::diff`] would find, without building the new
    /// state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a changed part cannot be encoded.
    fn changes(&self, state: &GroupState) -> Result<Changes> {
        let mut out = Changes::default();
        diff_members(
            Some(state),
            &self.core,
            &self.tree,
            Some(&self.private),
            &mut out,
        )?;
        let ending = state.epoch();
        for (e, before) in &state.epochs {
            if !self.keeps(*e) {
                erase_epoch(*e, before, &mut out)?;
            } else if *e == ending {
                out.put(
                    PartKey::Epoch(*e),
                    &EpochPart {
                        size: before.secret_tree.size(),
                        keys: &before.keys,
                        init_secret: None,
                        external_secret: None,
                        context: Some(&self.ending_context),
                        signature_keys: &self.ending_signature_keys,
                        credentials: Some(&self.ending_credentials),
                        ended: Some(self.now),
                    },
                )?;
                if let Some(update) = &self.own_update {
                    let tree = secret_tree_changes(*e, update)?;
                    out.put.extend(tree.put);
                    out.erase.extend(tree.erase);
                }
            }
        }
        let new = self.core.context.epoch;
        out.put(PartKey::Epoch(new), &EpochPart::of(&self.epoch))?;
        diff_epoch_tree(new, None, Some(&self.epoch.secret_tree), &mut out)?;
        diff_export_tree(new, None, Some(&self.epoch.export_tree), &mut out)?;
        diff_epoch_cache(Some(state), &VecMap::new(), None, &[], &[], &mut out)?;
        Ok(out)
    }

    /// Moves `state` into the new epoch. The ending epoch is kept as a
    /// past epoch without its init secret, epochs beyond the policy's
    /// retention are dropped, and what the group kept for the ending epoch
    /// only (cached proposals, the GroupInfo, pending Updates, unmerged
    /// commits) is cleared.
    pub(crate) fn apply(self, state: &mut GroupState) {
        let ending = state.epoch();
        let mut epochs = core::mem::take(&mut state.epochs);
        epochs.retain(|e, _| self.keeps(*e));
        if let Some(past) = epochs.get_mut(&ending) {
            past.keys.init_secret = None;
            past.keys.external_secret = None;
            past.context = Some(self.ending_context);
            past.signature_keys = self.ending_signature_keys;
            past.credentials = Some(self.ending_credentials);
            past.ended = Some(self.now);
            if let Some(update) = self.own_update {
                past.secret_tree.apply(update);
            }
        }
        epochs.insert(self.core.context.epoch, Box::new(self.epoch));
        *state = GroupState {
            core: self.core,
            tree: self.tree,
            private: Some(self.private),
            epochs,
            proposals: VecMap::new(),
            group_info: None,
            unmerged: Vec::new(),
            pending_updates: Vec::new(),
            verifying_keys: VerifyingKeys::default(),
            // Set by the transaction that applies the change.
            version: state.version,
        };
    }
}

/// A change to a few parts of a state, as one message within an epoch
/// makes. Each field set is one change; the default changes nothing.
#[derive(Debug, Default)]
pub(crate) struct Delta {
    /// An epoch and the update to apply to its secret tree, from
    /// protecting or unprotecting a message.
    pub(crate) secret_tree: Option<(u64, SecretTreeUpdate)>,
    /// A proposal to cache, by its reference.
    pub(crate) proposal: Option<(ProposalRef, CachedProposal)>,
    /// The new list of the member's pending Update leaf keys.
    pub(crate) pending_updates: Option<Vec<PendingUpdate>>,
    /// The new list of the member's unmerged commits.
    pub(crate) unmerged: Option<Vec<UnmergedCommit>>,
    /// A leaf signature key the operation prepared to verify with, to
    /// keep in [`GroupState::verifying_keys`]; not a stored part.
    pub(crate) verifying_key: Option<(LeafIndex, PreparedVerifyingKey)>,
}

impl Delta {
    /// Returns the changes that applying the delta to `state` makes: the
    /// changes [`GroupState::diff`] would find, without copying the state.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a changed part cannot be encoded.
    fn changes(&self, state: &GroupState) -> Result<Changes> {
        let mut out = match &self.secret_tree {
            Some((epoch, update)) => secret_tree_changes(*epoch, update)?,
            None => Changes::default(),
        };
        // A proposal already cached keeps its first arrival: the same
        // reference is the same proposal from the same sender.
        if let Some((reference, cached)) = &self.proposal
            && !state.proposals.contains_key(reference)
        {
            out.put(PartKey::Proposal(reference.clone()), cached)?;
        }
        if let Some(pending) = &self.pending_updates
            && *pending != state.pending_updates
        {
            if pending.is_empty() {
                out.erase.push(PartKey::PendingUpdate);
            } else {
                out.put(PartKey::PendingUpdate, pending)?;
            }
        }
        if let Some(unmerged) = &self.unmerged
            && *unmerged != state.unmerged
        {
            if unmerged.is_empty() {
                out.erase.push(PartKey::UnmergedCommit);
            } else {
                out.put(PartKey::UnmergedCommit, unmerged)?;
            }
        }
        Ok(out)
    }

    /// Applies the delta to `state`.
    ///
    /// # Panics
    ///
    /// Panics if the secret-tree update is for an epoch `state` does not
    /// keep; the operations that make a delta take the epoch from `state`.
    fn apply(self, state: &mut GroupState) {
        if let Some((epoch, update)) = self.secret_tree {
            state
                .epochs
                .get_mut(&epoch)
                .expect("a delta updates the secret tree of an epoch the state keeps")
                .secret_tree
                .apply(update);
        }
        if let Some((reference, cached)) = self.proposal
            && !state.proposals.contains_key(&reference)
        {
            state.proposals.insert(reference, cached);
        }
        if let Some(pending) = self.pending_updates {
            state.pending_updates = pending;
        }
        if let Some(unmerged) = self.unmerged {
            state.unmerged = unmerged;
        }
        if let Some((leaf, key)) = self.verifying_key {
            state.verifying_keys.insert(leaf, key, state.core.own_leaf);
        }
    }
}

/// Converts a secret-tree update of epoch `epoch` into changes, without
/// diffing the whole state: the path taken when a message is decrypted
/// or encrypted.
pub(crate) fn secret_tree_changes(epoch: u64, update: &SecretTreeUpdate) -> Result<Changes> {
    let mut out = Changes::default();
    for n in update.erased_nodes() {
        out.erase.push(PartKey::SecretTreeNode(epoch, *n));
    }
    for (n, s) in update.set_nodes() {
        out.put(PartKey::SecretTreeNode(epoch, *n), s)?;
    }
    for (l, k, r) in update.set_ratchet_states() {
        out.put(PartKey::Ratchet(epoch, *l, *k), r)?;
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
