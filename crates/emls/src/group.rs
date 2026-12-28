//! The member role: a group as seen by one of its members (RFC 9420 §11,
//! §12).
//!
//! A [`Group`] wraps a [`GroupState`] holding the member's private keys.
//! Every operation is transactional on the value: methods taking
//! `&mut self` replace the state only once every check has passed, and
//! return the [`Changes`] to persist. On error the group is unchanged and
//! there is nothing to write.
//!
//! The operations that change the group in response to a message, or to
//! send one, also have a two-phase form ([`Group::prepare_process`],
//! [`Group::prepare_send`], [`Group::prepare_stage`],
//! [`Group::prepare_merge`]) that returns a [`Transaction`]: the changes,
//! to persist first, and the result, which applying the transaction
//! returns. A caller whose store can fail drops the transaction on a
//! failed write and keeps the group as it was, without copying it.

pub use crate::engine::CommittedProposal;
use crate::messages::{KeyPackageRef, ProposalRef};
use crate::vec_map::VecMap;
use crate::{
    engine::{self, PublicCommit},
    env::Env,
    error::{Check, Error, KeyMaterialError, Result},
    key_package::{KeyPackagePrivate, key_package_ref},
    messages::{
        Bytes, ComponentId, Content, ExtensionType, FramedContent, KeyPackage, MlsMessage,
        MlsMessageBody, PreSharedKeyId, Proposal, ProposalOrRef, Psk, RatchetTree, ReInit,
        ResumptionPskUsage, Sender, Welcome, WireFormat,
    },
    protect::{self, AuthenticatedContent, Guard},
    registry::Registry,
    schedule,
    secret_tree::{SecretTree, SecretTreeError},
    seed::PathSeeds,
    state::{
        Advance, CachedProposal, Changes, Core, Delta, Echo, Effect, EpochKeys, EpochState,
        GroupState, PartKey, PastCredentials, PastSignatureKeys, Policy, Transaction,
        VerifyingKeys,
    },
    tree::{LeafIndex, PublicTree},
    treekem::{self, PathSeed, PrivateTree},
    welcome,
};
use alloc::{boxed::Box, collections::BTreeMap, vec::Vec};

pub(crate) mod external;
mod send;

pub use external::{
    ExternalFollow, ExternalInit, ExternalJoinParams, ExternalJoined, PendingExternalJoin,
    PendingGroupInfo, RatchetTreeExtension,
};

use emls_crypto::{Secret, SuiteOps};
pub use send::{
    CachedProposalMode, CommitOptions, CommitOutput, CreateParams, Created, JoinerWelcome,
    LeafChange, Outgoing, PendingCommit, PendingCreate, PendingUpdateProposal, Sent, StagedCommit,
    Unsigned,
};

/// Looks up pre-shared keys the caller holds (§8.4).
///
/// The store is synchronous and lends its keys, so an application whose
/// PSKs live in an asynchronous database loads them before the call. When
/// it cannot tell which a message needs (a PreSharedKey proposal in an
/// encrypted commit, or the PSKs a Welcome lists in its encrypted
/// secrets), a store that records the lookups it could not answer tells
/// it: on [`Check::PskUnknown`], load what was recorded and process the
/// message again, which a refused message leaves possible. The same error
/// is returned when [`Self::group`] has no old group for a reinitialized
/// or branched group's Welcome.
///
/// ```
/// use core::cell::RefCell;
/// use emls::group::PskStore;
///
/// /// The PSKs loaded so far, and the IDs asked for but not loaded.
/// #[derive(Default)]
/// struct Recording {
///     loaded: Vec<(Vec<u8>, Vec<u8>)>,
///     missed: RefCell<Vec<Vec<u8>>>,
/// }
///
/// impl PskStore for Recording {
///     fn external(&self, psk_id: &[u8]) -> Option<&[u8]> {
///         let found = self.loaded.iter().find(|(id, _)| id == psk_id);
///         if found.is_none() {
///             self.missed.borrow_mut().push(psk_id.to_vec());
///         }
///         found.map(|(_, psk)| psk.as_slice())
///     }
/// }
///
/// let store = Recording::default();
/// assert_eq!(store.external(b"id"), None);
/// assert_eq!(*store.missed.borrow(), [b"id".to_vec()]);
/// ```
pub trait PskStore {
    /// Returns the external PSK with ID `psk_id`, if known.
    fn external(&self, psk_id: &[u8]) -> Option<&[u8]>;

    /// Returns the resumption PSK of epoch `epoch` of group `group_id`, if
    /// known. A group's own retained epochs are consulted first.
    fn resumption(&self, group_id: &[u8], epoch: u64) -> Option<&[u8]> {
        let _ = (group_id, epoch);
        None
    }

    /// Returns the application PSK `psk_id` of component `component_id`
    /// (draft-ietf-mls-extensions §4.5), if known.
    fn application(&self, component_id: ComponentId, psk_id: &[u8]) -> Option<&[u8]> {
        let _ = (component_id, psk_id);
        None
    }

    /// Returns the state of group `group_id`, if the caller holds it. A
    /// group created by reinitializing or branching another is checked
    /// against the old group's state (§12.4.3.1).
    fn group(&self, group_id: &[u8]) -> Option<&GroupState> {
        let _ = group_id;
        None
    }
}

/// A borrowed store serves what it borrows, so code generic over a sized
/// store also takes `&dyn PskStore`.
impl<T: PskStore + ?Sized> PskStore for &T {
    fn external(&self, psk_id: &[u8]) -> Option<&[u8]> {
        (**self).external(psk_id)
    }

    fn resumption(&self, group_id: &[u8], epoch: u64) -> Option<&[u8]> {
        (**self).resumption(group_id, epoch)
    }

    fn application(&self, component_id: ComponentId, psk_id: &[u8]) -> Option<&[u8]> {
        (**self).application(component_id, psk_id)
    }

    fn group(&self, group_id: &[u8]) -> Option<&GroupState> {
        (**self).group(group_id)
    }
}

/// A group serves its own resumption PSKs and state, so the group a new
/// one is reinitialized or branched from can be passed as the PSK store.
impl PskStore for Group {
    fn external(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }

    fn resumption(&self, group_id: &[u8], epoch: u64) -> Option<&[u8]> {
        self.group(group_id)
            .and_then(|s| s.epochs.get(&epoch))
            .map(|e| e.keys.resumption_psk.as_bytes())
    }

    fn group(&self, group_id: &[u8]) -> Option<&GroupState> {
        (self.state.context().group_id == group_id).then_some(&self.state)
    }
}

/// A [`PskStore`] that knows no PSKs.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoPsks;

impl PskStore for NoPsks {
    fn external(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }
}

/// A [`PskStore`] backed by a map of external PSKs.
impl PskStore for BTreeMap<Bytes, Bytes> {
    fn external(&self, psk_id: &[u8]) -> Option<&[u8]> {
        self.get(psk_id).map(Vec::as_slice)
    }
}

/// What joining from a Welcome needs besides the Welcome.
#[derive(Debug, Clone, Copy)]
pub struct JoinInput<'a> {
    /// The KeyPackage the Welcome is for.
    pub key_package: &'a KeyPackage,
    /// Its private keys.
    pub private: &'a KeyPackagePrivate,
    /// The ratchet tree, when the GroupInfo does not carry it.
    pub ratchet_tree: Option<&'a RatchetTree>,
    /// The caller's persisted choices for the group.
    pub policy: Policy,
}

/// A successful join.
#[derive(Debug)]
#[non_exhaustive]
pub struct Joined {
    /// The group.
    pub group: Group,
    /// Every part of its state, to write. It replaces whatever is stored
    /// under the group's ID, so the caller first checks that nothing is
    /// (see [`Group::join`]).
    pub changes: Changes,
    /// The reference of the KeyPackage used, which the caller now deletes
    /// with its private keys; `None` for a last-resort KeyPackage (see
    /// [`is_last_resort`](crate::key_package::is_last_resort)), and for
    /// a group joined by following an external commit
    /// ([`Group::follow_external_commit`]), which uses none.
    pub consumed: Option<KeyPackageRef>,
}

/// What processing a message produced.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Received {
    /// Application data from a member.
    #[non_exhaustive]
    Application {
        /// The epoch the data was sent in: the current one, or a retained
        /// past one for a late message.
        epoch: u64,
        /// The sender's leaf in that epoch.
        sender: LeafIndex,
        /// The generation of the sender's application ratchet key that
        /// protected the message (RFC 9420 §9.1), as the sender's
        /// [`Sent::generation`] reported it. A sender's generations count
        /// up from 0 in each epoch, one per message, so a gap in the
        /// generations received from one sender means messages were lost
        /// or withheld; a missing generation that arrives later was only
        /// delayed. RFC 9420 §16.9 leaves detecting loss to the
        /// application, and this is the only signal MLS itself gives that
        /// a delivery service is dropping a member's messages. The
        /// generation of the last message of an epoch is not known, so
        /// loss at the end of an epoch shows only with the help of the
        /// application, for example a count the sender reports in the
        /// next epoch.
        ///
        /// `None` only for an add-on wire format that does not key
        /// messages from the secret tree; a PrivateMessage always has one.
        generation: Option<u32>,
        /// The PrivateMessage's reuse guard (RFC 9420 §6.3.1) and the
        /// key-schedule nonce it was applied to, for a receiver whose
        /// senders compute their guards from the nonce
        /// ([`ReuseGuard`](crate::protect::ReuseGuard)), as the emulators
        /// of a virtual client do to tell which of them sent a message
        /// (draft-ietf-mls-virtual-clients §5.6.2). `None` for an add-on
        /// wire format.
        guard: Option<Guard>,
        /// The data.
        data: Bytes,
        /// The message's authenticated data.
        authenticated_data: Bytes,
        /// The wire format the message came in, which the sender's
        /// signature covers.
        wire_format: WireFormat,
        /// The sender's signature over the message's content (§6.1),
        /// verified. With the other fields it is evidence of what the
        /// sender sent, which
        /// [`Group::application_evidence`] puts together for a third
        /// party.
        signature: Bytes,
    },
    /// The member's own application message, come back to it: a
    /// delivery service that fans a message out to every member sends
    /// the sender its own copy too. The key that protected it was
    /// consumed when it was sent (RFC 9420 §9.2), so the message is not
    /// decrypted and the group does not change; the sender already has
    /// what it sent, and nothing is left to deliver.
    ///
    /// Reported only for a PrivateMessage carrying application data. The
    /// echo of a handshake message is not this outcome: a commit the
    /// member staged is recognized from what staging kept and reported as
    /// [`Received::Commit`], and any other own handshake message is an
    /// error, as it was before.
    ///
    /// The message is identified by its sender data alone (§6.3.1), which
    /// is encrypted under a secret every member of the epoch holds, so
    /// another member could send a message that names this member's leaf.
    /// Nothing beyond that claim is checked, because without the key the
    /// content cannot be decrypted or its signature verified. Treat this
    /// as a message to drop, never as evidence of what the member sent;
    /// [`Group::application_evidence`] is that.
    #[non_exhaustive]
    OwnMessage {
        /// The epoch it was sent in: the current one, or a retained past
        /// one for an echo that arrives after a commit.
        epoch: u64,
        /// The generation its sender data claims (§9.1).
        generation: u32,
    },
    /// A proposal, now cached for a later commit.
    #[non_exhaustive]
    Proposal {
        /// Its reference.
        reference: ProposalRef,
        /// Its sender.
        sender: Sender,
    },
    /// A commit, now applied: the group is in a new epoch. Reported alike
    /// for a commit received and for the member's own commit merged.
    #[non_exhaustive]
    Commit {
        /// The new epoch.
        epoch: u64,
        /// The committer's leaf in the new epoch. For an external commit
        /// it is the joiner's new leaf, which is in neither `added` nor
        /// the old tree.
        committer: LeafIndex,
        /// Whether the commit was an external commit: the committer joined
        /// by it, possibly replacing its own old leaf, which is then in
        /// `removed` (RFC 9420 §12.4.3.2).
        external: bool,
        /// The commit message's authenticated data.
        authenticated_data: Bytes,
        /// Every proposal the commit applied, in its order, with its
        /// sender: the committer (or, for an external commit,
        /// [`Sender::NewMemberCommit`]) for a proposal carried by value,
        /// the original sender for one named by reference. Besides the
        /// Adds and Removes that `added` and `removed` summarize, this
        /// shows Updates, PreSharedKeys, GroupContextExtensions and add-on
        /// proposals, and who asked for each.
        proposals: Vec<CommittedProposal>,
        /// Members added, at their leaves.
        added: Vec<LeafIndex>,
        /// Leaves removed.
        removed: Vec<LeafIndex>,
        /// A ReInit's parameters: the group must not be used to send any
        /// more, and a Welcome for the new group follows. They are stored
        /// with the group too, and read back with
        /// [`GroupState::reinit`](crate::state::GroupState::reinit).
        reinit: Option<ReInit>,
        /// The proposals cached in the old epoch that the commit did not
        /// cover, by reference, as
        /// [`GroupState::proposals`](crate::state::GroupState::proposals)
        /// held them. The epoch change discarded them (RFC 9420 §12.4), so
        /// a member that still wants one of its own sends it again in the
        /// new epoch; its reference changes. Each carries its sender: the
        /// member's own are those whose sender is
        /// [`Sender::Member`] with the member's [`Group::own_leaf`].
        /// Others' are listed too, so the member can tell that a committer
        /// left them out, but only their senders can send them again.
        /// Each also carries the order it arrived in at this member, which
        /// other members need not share.
        ///
        /// A proposal the commit carries by value does not cover the same
        /// proposal cached by reference. Empty, without allocating, when
        /// nothing was left out.
        uncommitted: BTreeMap<ProposalRef, CachedProposal>,
    },
    /// A commit removed this member. The group state is unchanged and
    /// should be deleted.
    #[non_exhaustive]
    Removed {
        /// The sender of the proposal that removed the member: the
        /// member that proposed or committed a Remove of its leaf, an
        /// external sender, a joiner whose external commit replaced the
        /// leaf ([`Sender::NewMemberCommit`]), or the member itself for an
        /// add-on proposal that removes its sender, such as SelfRemove.
        remover: Sender,
        /// The commit's sender: a member at its leaf in the epoch the
        /// commit ended, or [`Sender::NewMemberCommit`].
        committer: Sender,
        /// The commit message's authenticated data.
        authenticated_data: Bytes,
    },
}

/// What [`Group::open`] found in a message.
#[expect(
    clippy::large_enum_variant,
    reason = "it lives briefly on the stack between open and its caller; boxing the content would allocate for every message"
)]
enum Opened {
    /// Authenticated content, with the update that consumes its
    /// secret-tree key and the reuse guard, if it had either.
    Content(
        AuthenticatedContent,
        Option<crate::secret_tree::SecretTreeUpdate>,
        Option<Guard>,
    ),
    /// The member's own application message, come back to it, at the
    /// generation its sender data names. Nothing was decrypted.
    Own { generation: u32 },
}

/// A group as seen by one member.
///
/// A `Group` is not `Clone`. It holds the member's sending ratchets and
/// private path keys, each of which may be used once: a copy that sent,
/// or processed and then sent, would reuse a key and nonce the original
/// had already used. Operations are transactional, so a failed one
/// leaves the group as it was without a backup copy; to compare states,
/// clone [`Self::state`]. [`Self::from_parts`] rebuilds a group from
/// stored parts, with the same rule: a group rebuilt from parts the
/// original has since moved past must not send.
///
/// ```compile_fail
/// fn copy(group: &emls::group::Group) -> emls::group::Group {
///     group.clone()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Group {
    /// The state; it always has an own leaf and private keys.
    state: GroupState,
}

impl Group {
    /// Returns the state.
    #[must_use]
    pub const fn state(&self) -> &GroupState {
        &self.state
    }

    /// Returns the member's leaf.
    #[must_use]
    pub fn own_leaf(&self) -> LeafIndex {
        self.state
            .own_leaf()
            .expect("a member's state has an own leaf")
    }

    /// Returns the private key of the member's leaf encryption key, for
    /// add-ons that encrypt to a member's leaf, such as targeted
    /// messages. `None` for a member that has called
    /// [`Self::forget_later_epochs`], which erased it.
    #[must_use]
    pub fn leaf_private_key(&self) -> Option<&emls_crypto::HpkePrivateKey> {
        self.state.private.as_ref().map(PrivateTree::leaf_key)
    }

    /// Rebuilds a group from stored parts.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`GroupState::from_parts`], and
    /// [`Error::CorruptState`] if the parts are a hub's, lack the current
    /// epoch or the member's own leaf, or hold a current secret tree of
    /// another size than the group's.
    pub fn from_parts<'a>(
        parts: impl IntoIterator<Item = (&'a PartKey, &'a [u8])>,
        registry: &Registry,
    ) -> Result<Self> {
        let state = GroupState::from_parts(parts, registry)?;
        if state.private.is_none() && !state.forgotten() {
            return Err(Error::CorruptState("no private keys"));
        }
        let current = state
            .epochs
            .get(&state.epoch())
            .ok_or(Error::CorruptState("no current epoch"))?;
        if current.secret_tree.size() != state.core.tree_size {
            return Err(Error::CorruptState(
                "a current epoch whose secret tree is not the group's size",
            ));
        }
        if state
            .core
            .own_leaf
            .and_then(|own| state.tree.leaf(own))
            .is_none()
        {
            return Err(Error::CorruptState("a blank own leaf"));
        }
        Ok(Self { state })
    }

    /// Returns the current epoch's retained secrets.
    fn keys(&self) -> &EpochKeys {
        &self.current().keys
    }

    /// Returns the current epoch's state.
    fn current(&self) -> &EpochState {
        self.state
            .epochs
            .get(&self.state.epoch())
            .expect("a member keeps the current epoch")
    }

    /// Returns the private tree.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Forgotten`] if the member has forgotten its
    /// keys, which is the only way a member's state holds none.
    fn private(&self) -> Result<&PrivateTree> {
        self.state.private.as_ref().ok_or(Error::Forgotten)
    }

    /// Replaces the group's persisted caller choices. The new limits apply
    /// to what arrives from now on; what the group already holds (cached
    /// proposals, kept epochs and keys) is trimmed only as it would be
    /// anyway, at the next epoch change or message.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if the state cannot be encoded.
    pub fn set_policy(&mut self, policy: Policy) -> Result<Changes> {
        self.state.set_policy(policy)
    }

    /// Returns the transaction that replaces the group's policy as
    /// [`Self::set_policy`] does; the group changes only when it is
    /// applied, so persisting its changes first keeps the store and the
    /// group in step. See [`Transaction`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if the state cannot be encoded.
    pub fn prepare_set_policy(&mut self, policy: Policy) -> Result<Transaction<'_, ()>> {
        self.state.prepare_set_policy(policy)
    }

    /// Erases the past epochs that have outlived the policy's
    /// [`Policy::past_epoch_max_age`] by `env.now`, with their secrets, and
    /// returns the erasures to persist. A commit erases them too when it
    /// starts the next epoch; this is for a group that sees no commit for
    /// a while, so that its old keys do not outlive the bound. Under a
    /// policy with no age bound it changes nothing.
    ///
    /// The group drops the epochs before the caller persists the
    /// erasures; if persisting fails, a group reloaded from the store
    /// holds them again until the next call.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a part key cannot be encoded.
    pub fn expire_past_epochs(&mut self, env: &Env<'_>) -> Result<Changes> {
        self.state.expire_past_epochs(env.now)
    }

    /// Returns the transaction that erases the past epochs
    /// [`Self::expire_past_epochs`] erases; the group changes only when
    /// the transaction is applied, so persisting the erasures first keeps
    /// the store and the group in step. See [`Transaction`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::Encode`] if a part key cannot be encoded.
    pub fn prepare_expire_past_epochs(&mut self, env: &Env<'_>) -> Result<Transaction<'_, ()>> {
        self.state.prepare_expire_past_epochs(env.now)
    }

    /// Erases what would let this member follow the group into any later
    /// epoch, and returns the parts to write. For a member whose removal
    /// is proposed and accepted but not yet committed: the leave is then
    /// real at once, rather than only when another member's commit lands.
    ///
    /// The next epoch's `joiner_secret` comes from an init secret and the
    /// commit's `commit_secret` (RFC 9420 §8), so two things go:
    ///
    /// - This epoch's init secret, which every member's commit builds on,
    ///   with an UpdatePath or without one (only Adds, PSKs or a ReInit,
    ///   §12.4, whose `commit_secret` is the zero vector). Its external
    ///   secret goes with it: an external commit brings its own init
    ///   secret, encapsulated to that key (§8.3).
    /// - The HPKE private keys of this member's leaf, of the parents on
    ///   its direct path, and of any Update it has proposed in this
    ///   epoch. An external commit always carries an UpdatePath, whose
    ///   path secret is encrypted to those keys (§12.4.2, §12.4.3.2).
    ///
    /// What processing the commit that removes this member needs stays:
    /// the ratchet tree, the cached proposals, and the epoch's message
    /// secrets, among them the `membership_key` a PublicMessage commit is
    /// checked with (§6.2). emls reports that commit as
    /// [`Received::Removed`] without deriving the next epoch, so it
    /// needs none of what went. This epoch's application messages and
    /// exported secrets also stay readable: the member already had them.
    ///
    /// Afterwards the member can still receive and send application
    /// messages in this epoch, export secrets, and propose anything but
    /// an Update. It cannot commit, stage or merge a commit of its own,
    /// propose an Update, or process a commit that does not remove it;
    /// each returns [`Error::Forgotten`]. There is no way back, and a
    /// group reloaded from the written parts has forgotten too
    /// ([`GroupState::forgotten`]). Call it only once the leave is
    /// settled.
    ///
    /// Calling it again changes nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Check::UnmergedCommit`] if a commit of this member's is
    /// staged and not merged, since merging it would reach the next
    /// epoch, and [`Error::Encode`] if a part cannot be encoded. The
    /// group is then unchanged.
    pub fn forget_later_epochs(&mut self) -> Result<Changes> {
        self.state.forget_later_epochs()
    }

    /// Returns the transaction that erases the member's later-epoch keys
    /// as [`Self::forget_later_epochs`] does; the group changes only when
    /// it is applied, so persisting its changes first keeps the store and
    /// the group in step. See [`Transaction`].
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::forget_later_epochs`]; the group is
    /// then unchanged.
    pub fn prepare_forget_later_epochs(&mut self) -> Result<Transaction<'_, ()>> {
        self.state.prepare_forget_later_epochs()
    }

    /// Adopts the past epochs of `previous`, the group this member had
    /// before it rejoined by external commit ([`Self::join_external`]),
    /// so that application messages sent in them still open (§15.2), as
    /// late messages do in any past epoch this group keeps. Returns the
    /// parts to write: persist them after the join's
    /// [`changes`](ExternalJoined::changes), whose
    /// [`replace`](crate::state::Changes::replace) erases the old group's
    /// parts.
    ///
    /// `previous`'s current epoch becomes a past epoch that ends now
    /// (`env.now`), and is kept, with its own past epochs, as this group's
    /// [`Policy`] keeps past epochs: by count from this group's current
    /// epoch, and by age. Its init secret, private keys and pending
    /// commits and proposals are dropped. Only the secrets of past
    /// epochs, for reading, are kept; nothing is ever sent in them.
    ///
    /// `previous` must be the member's own former group: the same group
    /// ID and cipher suite, every epoch before the oldest this group
    /// keeps, and its own leaf gone from this group, as a rejoin that
    /// removes it (with [`ExternalJoinParams::resync`]) leaves it.
    ///
    /// # Errors
    ///
    /// Returns [`Check::GroupId`] for another group,
    /// [`Check::PreviousEpochs`] if `previous` holds an epoch at or after
    /// the oldest this group keeps, [`Check::PreviousLeafRemains`] if the
    /// leaf of `previous`'s member is still in this group, and
    /// [`Error::Encode`] if a part cannot be encoded. The group is then
    /// unchanged.
    pub fn adopt_past_epochs(&mut self, env: &Env<'_>, previous: Self) -> Result<Changes> {
        self.state.adopt_past_epochs(previous.state, env.now)
    }

    /// Returns the transaction that adopts the past epochs of `previous`
    /// as [`Self::adopt_past_epochs`] does; the group changes only when
    /// the transaction is applied. See [`Transaction`]. The epochs move
    /// from `previous` into the group uncopied.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::adopt_past_epochs`]; the group is
    /// then unchanged.
    pub fn prepare_adopt_past_epochs(
        &mut self,
        env: &Env<'_>,
        previous: Self,
    ) -> Result<Transaction<'_, ()>> {
        self.state
            .prepare_adopt_past_epochs(previous.state, env.now)
    }

    /// Returns the generation of the application ratchet key that the
    /// member's next application message in this epoch will use: the
    /// generation [`Sent::generation`] will report for it, and receivers
    /// [`Received::Application::generation`]. Generations count up from 0
    /// in each epoch, one per application message sent (RFC 9420 §9.1).
    ///
    /// This lets a sender put the generation into a message's
    /// `authenticated_data`, which is fixed when the message is framed
    /// with [`Self::frame_application`], before the key is chosen when it
    /// is sent: a defence against forgery by other members of the group
    /// (IACR ePrint 2025/554). The value holds until the group changes:
    /// sending application data advances it, and a new epoch, by a
    /// commit sent or received, starts again at 0. Receiving messages and
    /// sending proposals, which use the handshake ratchet, leave it as it
    /// is. The group is a value the caller holds, so nothing else changes
    /// it in between.
    #[must_use]
    pub fn next_application_generation(&self) -> u32 {
        self.current()
            .secret_tree
            .next_generation(
                self.own_leaf(),
                crate::secret_tree::RatchetKind::Application,
            )
            .expect("a member's leaf is in its epoch's secret tree")
    }

    /// Returns the epoch authenticator of the current epoch (§8.7).
    #[must_use]
    pub fn epoch_authenticator(&self) -> &[u8] {
        self.keys().epoch_authenticator.as_bytes()
    }

    /// Returns `MLS-Exporter(label, context, len)` for the current epoch
    /// (§8.5).
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedCipherSuite`], or [`Error::Crypto`] if
    /// `len` is too large.
    pub fn export(
        &self,
        env: &Env<'_>,
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Secret> {
        let ops = env.suite(self.state.context().cipher_suite)?;
        Ok(schedule::export(
            ops,
            self.keys().exporter_secret.as_bytes(),
            label,
            context,
            len,
        )?)
    }

    /// Returns `MLS-Exporter(label, context, len)` for `epoch`: the current
    /// epoch, or a past one the group still keeps (`Policy::past_epochs`),
    /// so an add-on can process messages sent just before an epoch change
    /// (§15.2).
    ///
    /// # Errors
    ///
    /// Returns [`Check::FutureEpoch`] for an epoch not reached yet,
    /// [`Check::PastEpoch`] for one no longer kept or outlived at
    /// [`Env::now`] by [`Policy::past_epoch_max_age`](crate::state::Policy::past_epoch_max_age),
    /// as late messages are, [`Error::UnsupportedCipherSuite`], or
    /// [`Error::Crypto`] if `len` is too large.
    pub fn export_in(
        &self,
        env: &Env<'_>,
        epoch: u64,
        label: &[u8],
        context: &[u8],
        len: usize,
    ) -> Result<Secret> {
        self.check_usable_epoch(env, epoch)?;
        let kept = self.state.epochs.get(&epoch).ok_or(Check::PastEpoch)?;
        let ops = env.suite(self.state.context().cipher_suite)?;
        Ok(schedule::export(
            ops,
            kept.keys.exporter_secret.as_bytes(),
            label,
            context,
            len,
        )?)
    }

    /// Refuses `epoch` for the exporters as late messages are refused:
    /// [`Check::FutureEpoch`] if it is not reached yet, and
    /// [`Check::PastEpoch`] if it has outlived
    /// [`Policy::past_epoch_max_age`](crate::state::Policy::past_epoch_max_age)
    /// at [`Env::now`], though not yet erased.
    fn check_usable_epoch(&self, env: &Env<'_>, epoch: u64) -> Result<()> {
        if epoch > self.state.epoch() {
            return Err(Check::FutureEpoch.into());
        }
        if self
            .state
            .expired_epochs(env.now)
            .is_some_and(|x| epoch <= x)
        {
            return Err(Check::PastEpoch.into());
        }
        Ok(())
    }

    /// Returns the signature key of the member at `leaf` in `epoch`: the
    /// current tree's for the current epoch, and for a kept past epoch the
    /// key that leaf held then (§6.1), since the leaf may since be blank
    /// or someone else's. `None` for a blank leaf, an epoch not kept, or a
    /// future one.
    #[must_use]
    pub fn signature_key_in(&self, epoch: u64, leaf: LeafIndex) -> Option<&[u8]> {
        self.state.signature_key_in(epoch, leaf)
    }

    /// Returns the group context of `epoch`: the current one, or a past
    /// epoch's the group still keeps (`Policy::past_epochs`). `None` for an
    /// epoch not kept or not reached.
    #[must_use]
    pub fn context_in(&self, epoch: u64) -> Option<&crate::messages::GroupContext> {
        if epoch == self.state.epoch() {
            return Some(self.state.context());
        }
        self.state.epochs.get(&epoch)?.context.as_ref()
    }

    /// Returns the evidence of the application data `received` reports, for
    /// a third party to verify with
    /// [`verify_application_evidence`](protect::verify_application_evidence)
    /// given the sender's signature key ([`Self::signature_key_in`]) and the
    /// group context of the epoch it was sent in ([`Self::context_in`]).
    /// `None` for anything but [`Received::Application`].
    ///
    /// The evidence copies the data and the signature out of `received`;
    /// nothing is kept or copied until this is called.
    #[must_use]
    pub fn application_evidence(
        &self,
        received: &Received,
    ) -> Option<protect::ApplicationEvidence> {
        let Received::Application {
            epoch,
            sender,
            data,
            authenticated_data,
            wire_format,
            signature,
            ..
        } = received
        else {
            return None;
        };
        Some(protect::ApplicationEvidence {
            wire_format: *wire_format,
            content: crate::messages::FramedContent {
                group_id: self.state.context().group_id.clone(),
                epoch: *epoch,
                sender: Sender::Member(*sender),
                authenticated_data: authenticated_data.clone(),
                content: Content::Application(data.clone()),
            },
            signature: signature.clone(),
        })
    }

    /// Returns component `component_id`'s secret from the current epoch's
    /// exporter tree, `SafeExportSecret(ComponentID)`
    /// (draft-ietf-mls-extensions §4.4), and consumes it: unlike
    /// [`Group::export`], the secret can be had once per epoch, and the
    /// returned changes erase the key material it came from. Persist them
    /// before using the secret.
    ///
    /// # Errors
    ///
    /// Returns [`Check::SafeExportConsumed`] if the component's secret was
    /// already exported in this epoch, and [`Error::Crypto`] if a
    /// derivation fails. The group is then unchanged.
    pub fn safe_export(
        &mut self,
        env: &Env<'_>,
        component_id: ComponentId,
    ) -> Result<(Secret, Changes)> {
        self.safe_export_in(env, self.state.epoch(), component_id)
    }

    /// Returns the transaction that takes component `component_id`'s
    /// secret as [`Self::safe_export`] does: its output is the secret, and
    /// the group consumes it only when the transaction is applied, so a
    /// failed write of its changes leaves the secret to be taken again.
    /// See [`Transaction`].
    ///
    /// # Errors
    ///
    /// As [`Self::safe_export`].
    pub fn prepare_safe_export(
        &mut self,
        env: &Env<'_>,
        component_id: ComponentId,
    ) -> Result<Transaction<'_, Secret>> {
        self.prepare_safe_export_in(env, self.state.epoch(), component_id)
    }

    /// Returns component `component_id`'s secret from `epoch`'s exporter
    /// tree and consumes it, as [`Group::safe_export`] does for the current
    /// epoch: `epoch` is the current epoch or a past one the group still
    /// keeps (`Policy::past_epochs`), so a member that did not export in an
    /// epoch, offline during it say, can still take the secret it would
    /// have had then. Each component's secret can be had once per epoch,
    /// whichever of the two calls takes it. The returned changes erase the
    /// key material it came from; persist them before using the secret.
    ///
    /// # Errors
    ///
    /// Returns [`Check::FutureEpoch`] for an epoch not reached yet,
    /// [`Check::PastEpoch`] for one no longer kept or outlived at
    /// [`Env::now`] by [`Policy::past_epoch_max_age`](crate::state::Policy::past_epoch_max_age),
    /// [`Check::SafeExportConsumed`] if the component's secret was already
    /// exported in `epoch`, and [`Error::Crypto`] if a derivation fails.
    /// The group is then unchanged.
    pub fn safe_export_in(
        &mut self,
        env: &Env<'_>,
        epoch: u64,
        component_id: ComponentId,
    ) -> Result<(Secret, Changes)> {
        Ok(self
            .prepare_safe_export_in(env, epoch, component_id)?
            .apply_with_changes())
    }

    /// Returns the transaction that takes component `component_id`'s
    /// secret from `epoch` as [`Self::safe_export_in`] does; see
    /// [`Self::prepare_safe_export`].
    ///
    /// # Errors
    ///
    /// As [`Self::safe_export_in`].
    pub fn prepare_safe_export_in(
        &mut self,
        env: &Env<'_>,
        epoch: u64,
        component_id: ComponentId,
    ) -> Result<Transaction<'_, Secret>> {
        self.check_usable_epoch(env, epoch)?;
        if !self.state.epochs.contains_key(&epoch) {
            return Err(Check::PastEpoch.into());
        }
        let ops = env.suite(self.state.context().cipher_suite)?;
        self.state.prepare_safe_export_in(ops, epoch, component_id)
    }

    /// Joins a group from a Welcome (§12.4.3.1).
    ///
    /// Every check runs before anything is returned to persist: the
    /// Welcome's secrets and GroupInfo, the ratchet tree and its hash, the
    /// GroupInfo signature, the confirmation tag and the path secret. Only
    /// a join that passes them all reports the KeyPackage as consumed.
    ///
    /// One check is the caller's, since the core cannot see the store:
    /// RFC 9420 §12.4.3.1 has the joiner refuse a group whose ID matches
    /// one it is already in. Before writing [`Joined::changes`], which
    /// [replace](Changes::replace) whatever is stored under the group's
    /// ID, check that no group is stored there; otherwise anyone holding
    /// one of the member's KeyPackages could make a group with that ID and
    /// have the member's real group deleted.
    ///
    /// # Errors
    ///
    /// Returns the [`Check`], [`Error::Tree`] or [`Error::Crypto`] error of
    /// the first failed check, or [`Check::PskUnknown`] for a PSK the
    /// store lacks. Among them: [`Check::DuplicateExtension`] if the
    /// GroupInfo or its group context lists an extension type twice, and
    /// [`Check::ExtensionNotSupported`] if a group context extension is
    /// not listed by every leaf, or is not supported by the joiner, judging
    /// by its KeyPackage's capabilities without GREASE values (§13.4,
    /// §13.5); and [`Check::MemberCap`] if the group has more members than
    /// `input.policy` allows.
    pub fn join(
        env: &Env<'_>,
        welcome: &Welcome,
        input: JoinInput<'_>,
        psks: &dyn PskStore,
    ) -> Result<Joined> {
        let kp = input.key_package;
        let ops = env.suite(kp.cipher_suite)?;
        let kp_ref = key_package_ref(ops, kp)?;
        let group_secrets = welcome::decrypt_group_secrets(
            ops,
            welcome,
            kp.cipher_suite,
            &kp_ref,
            &input.private.init_key,
        )?;
        let psk = psk_secret(ops, &group_secrets.psks, psks, None)?;
        let group_info = welcome::decrypt_group_info(
            ops,
            welcome,
            &group_secrets.joiner_secret,
            psk.as_bytes(),
        )?;
        let context = &group_info.group_context;
        if context.version != crate::messages::ProtocolVersion::MLS10
            || kp.version != context.version
        {
            return Err(Check::Version.into());
        }
        if context.cipher_suite != kp.cipher_suite || context.version != kp.version {
            return Err(Check::WelcomeSuite.into());
        }
        check_group_info_extensions(&group_info)?;

        let from_info: Option<RatchetTree> = group_info
            .extensions
            .decode_ext_with(ExtensionType::RATCHET_TREE, env.registry)?;
        let mut tree = match from_info {
            Some(t) => PublicTree::from_message_owned(t)?,
            None => PublicTree::from_message(input.ratchet_tree.ok_or(Check::NoRatchetTree)?)?,
        };
        input.policy.check_members(|| tree.leaves().count())?;
        // RFC 9420 §13.4: "A client joining a group MUST verify that it
        // supports every extension in the GroupContext for the group.
        // Otherwise, it MUST treat the enclosing GroupInfo message as
        // invalid and not join the group."
        engine::check_own_support(&kp.leaf_node.capabilities, &context.extensions)?;
        external::check_received_tree(env, ops, &group_info, &mut tree)?;
        check_resumption(context, &tree, &group_secrets.psks, psks)?;
        let epoch_secrets = welcome::confirm_group_info(
            ops,
            &group_info,
            &group_secrets.joiner_secret,
            psk.as_bytes(),
        )?;

        let own = tree
            .leaves()
            .find(|(_, l)| {
                l.encryption_key == kp.leaf_node.encryption_key
                    && l.signature_key == kp.leaf_node.signature_key
            })
            .map(|(i, _)| i)
            .ok_or(Check::WelcomeNotForUs)?;
        let mut private = PrivateTree::new(own, input.private.encryption_key.clone());
        if let Some(ps) = &group_secrets.path_secret {
            let path = tree.filtered_direct_path(group_info.signer);
            let start = path
                .iter()
                .position(|n| n.covers(own.node()))
                .ok_or(Check::PathKeyMismatch)?;
            private.set_path_secret(ops, &path[start..], &ps.path_secret)?;
        }
        private.check(ops, &tree)?;

        let interim = protect::interim_transcript_hash(
            ops,
            &context.confirmed_transcript_hash,
            &group_info.confirmation_tag,
        )?;
        let (keys, encryption_secret, export_tree) = EpochKeys::retain(epoch_secrets);
        let mut epochs = VecMap::new();
        epochs.insert(
            context.epoch,
            Box::new(EpochState {
                keys,
                secret_tree: SecretTree::new(tree.size(), encryption_secret),
                export_tree,
                context: None,
                signature_keys: PastSignatureKeys::default(),
                credentials: Some(PastCredentials::default()),
                ended: None,
            }),
        );
        let state = GroupState {
            core: Core {
                context: context.clone(),
                tree_size: tree.size(),
                own_leaf: Some(own),
                interim_transcript_hash: interim,
                confirmation_tag: group_info.confirmation_tag.clone(),
                policy: input.policy,
                reinit: None,
                forgotten: false,
            },
            tree,
            private: Some(private),
            epochs,
            proposals: VecMap::new(),
            group_info: None,
            unmerged: Vec::new(),
            pending_updates: Vec::new(),
            verifying_keys: VerifyingKeys::default(),
            version: 0,
        }
        .with_initial_version();
        let changes = state.to_parts()?;
        let last_resort = crate::key_package::is_last_resort(kp);
        Ok(Joined {
            group: Self { state },
            changes,
            consumed: (!last_resort).then_some(kp_ref),
        })
    }

    /// Processes a received PublicMessage or PrivateMessage, and returns
    /// what it was and the changes to persist.
    ///
    /// This is [`Self::prepare_process`] with the transaction applied at
    /// once.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::prepare_process`]; the group is then
    /// unchanged.
    pub fn process(
        &mut self,
        env: &Env<'_>,
        message: &MlsMessage,
        psks: &dyn PskStore,
    ) -> Result<(Received, Changes)> {
        Ok(self
            .prepare_process(env, message, psks)?
            .apply_with_changes())
    }

    /// Checks and decrypts a received PublicMessage or PrivateMessage and
    /// returns the transaction that processes it; the group changes only
    /// when the transaction is applied. See [`Transaction`].
    ///
    /// Application data and proposals change a few parts of the group,
    /// which the transaction holds without copying the group; a commit
    /// holds the next epoch's tree and secrets, and the past epochs the
    /// group keeps move into the new state on apply. For a commit that
    /// removes the member the transaction changes nothing and returns
    /// [`Received::Removed`].
    ///
    /// A proposal is checked against the rules RFC 9420 §12.1 sets for it
    /// on its own before it is cached, as when it is framed; the rules that
    /// depend on the rest of a commit's list wait for the commit, which
    /// checks every rule again.
    ///
    /// # Errors
    ///
    /// Returns [`Check::WrongMessageType`] for other messages, and
    /// otherwise the error of the first failed check: for a proposal that
    /// breaks one of its own rules, the [`Check`] or [`Error::Tree`] that
    /// names it, such as [`Check::RemoveBlank`] for a Remove of a blank
    /// leaf or [`TreeError::LeafSignature`](crate::tree::TreeError::LeafSignature)
    /// for an Update whose leaf signature is bad; and
    /// [`Check::CommitPolicy`] for a proposal or commit the application's
    /// [`CommitPolicy`](crate::registry::CommitPolicy) refuses.
    pub fn prepare_process(
        &mut self,
        env: &Env<'_>,
        message: &MlsMessage,
        psks: &dyn PskStore,
    ) -> Result<Transaction<'_, Received>> {
        self.prepare_process_as(env, message, psks, None)
    }

    /// Follows a commit sent from the member's own leaf by another client
    /// that holds the same leaf, given the material the commit's path was
    /// derived from, and returns the changes to persist.
    ///
    /// This is [`Self::prepare_follow_own_commit`] with the transaction
    /// applied at once.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::prepare_follow_own_commit`]; the group
    /// is then unchanged.
    pub fn follow_own_commit(
        &mut self,
        env: &Env<'_>,
        message: &MlsMessage,
        psks: &dyn PskStore,
        seeds: Option<PathSeeds>,
    ) -> Result<(Received, Changes)> {
        Ok(self
            .prepare_follow_own_commit(env, message, psks, seeds)?
            .apply_with_changes())
    }

    /// Returns the transaction that follows a commit sent from the
    /// member's own leaf without the [`StagedCommit`] that made it; the
    /// group changes only when the transaction is applied. See
    /// [`Transaction`].
    ///
    /// [`Self::process`] refuses such a commit unless the member staged it
    /// ([`Check::OwnCommit`]): a member that did not make the commit
    /// cannot hold its path's private keys. Clients that act in a group as
    /// one, such as the emulators of a virtual client
    /// (draft-ietf-mls-virtual-clients §5.3), share the leaf and derive
    /// each commit's path from material they share. The one that did not
    /// send the commit passes that material here as `seeds`: the new leaf
    /// key's seed and the first path secret, as the committer passed them
    /// in [`LeafChange::encryption_key_seed`] and
    /// [`CommitOptions::first_path_secret`]. The path's keys are derived
    /// from them and must be the public keys the commit carries; the
    /// commit is then checked and applied as any other, and the member
    /// holds the path's private keys as the committer does. A commit
    /// without a path needs no material: pass `None`.
    ///
    /// # Errors
    ///
    /// Returns [`Check::WrongMessageType`] for anything but a commit from
    /// the member's own leaf, [`Check::OwnCommit`] if the commit has a path
    /// and `seeds` is `None`, [`Error::KeyMaterial`] with
    /// [`KeyMaterialError::UnusedPathSeeds`] if it has none and `seeds` is
    /// given, or with a length error for a seed the suite cannot use,
    /// [`Check::PathKeyMismatch`] if the keys derived from `seeds` are not
    /// the commit's, and the errors of [`Self::prepare_process`].
    pub fn prepare_follow_own_commit(
        &mut self,
        env: &Env<'_>,
        message: &MlsMessage,
        psks: &dyn PskStore,
        seeds: Option<PathSeeds>,
    ) -> Result<Transaction<'_, Received>> {
        let ops = env.suite(self.state.context().cipher_suite)?;
        let seed = seeds.map(|s| s.into_path_seed(ops)).transpose()?;
        self.prepare_process_as(env, message, psks, Some(seed))
    }

    /// [`Self::prepare_process`], or with `follow` set,
    /// [`Self::prepare_follow_own_commit`] with the seed `follow` holds.
    fn prepare_process_as(
        &mut self,
        env: &Env<'_>,
        message: &MlsMessage,
        psks: &dyn PskStore,
        follow: Option<Option<PathSeed>>,
    ) -> Result<Transaction<'_, Received>> {
        let context = self.state.context();
        if message.version != context.version {
            return Err(Check::Version.into());
        }
        let ops = env.suite(context.cipher_suite)?;
        let epoch = self.state.epoch();
        if let MlsMessageBody::PrivateMessage(pm) = &message.body
            && pm.epoch < epoch
            && pm.group_id == context.group_id
        {
            return self.process_late(env, ops, pm);
        }
        if let MlsMessageBody::PublicMessage(pm) = &message.body
            && pm.content.epoch < epoch
            && pm.content.group_id == context.group_id
        {
            return Err(self.past_public(env, ops, pm));
        }
        let (content, st_update, guard) = match self.open(env, ops, message)? {
            Opened::Content(content, st_update, guard) => (content, st_update, guard),
            // Following one's own commit takes a commit, and this is
            // application data.
            Opened::Own { .. } if follow.is_some() => {
                return Err(Check::WrongMessageType.into());
            }
            Opened::Own { generation } => {
                return Transaction::new(
                    &mut self.state,
                    Effect::Delta(Delta::default()),
                    Received::OwnMessage { epoch, generation },
                );
            }
        };
        // A member's key is verified with in its prepared form, which the
        // transaction keeps for the member's next message in the epoch.
        let prepared = match content.content.sender {
            Sender::Member(leaf) => {
                let key = self.state.member_key(ops, leaf)?;
                protect::verify_signature_prepared(ops, &content, context, key.key())?;
                key.into_new()
            }
            _ => {
                let signature_key =
                    engine::sender_signature_key(env.registry, &self.state, &content)?;
                protect::verify_signature(ops, &content, context, &signature_key)?;
                None
            }
        };
        env.registry.validate_authenticated_data(
            &context.extensions,
            &content.content.authenticated_data,
        )?;
        if follow.is_some()
            && (content.content.sender != Sender::Member(self.own_leaf())
                || !matches!(content.content.content, Content::Commit(_)))
        {
            return Err(Check::WrongMessageType.into());
        }

        match &content.content.content {
            Content::Application(_) => {
                self.receive_application(content, st_update, guard, prepared, epoch)
            }
            Content::Proposal(_) | Content::Commit(_) if self.state.core.reinit.is_some() => {
                Err(Check::Reinitialized.into())
            }
            Content::Proposal(proposal) => {
                self.receive_proposal(env, ops, &content, proposal, st_update, prepared, epoch)
            }
            Content::Commit(commit) => {
                self.receive_commit(env, psks, &content, commit, follow, st_update)
            }
        }
    }

    /// Which received content `message` is, with the update to the
    /// epoch's secret tree that consumes its key and its reuse guard:
    /// the recorded echo of a commit this member staged (part format 1),
    /// a PublicMessage checked against the membership key, or a
    /// PrivateMessage or add-on wire format decrypted with the epoch's
    /// tree, or with the record of a staged commit's consumed handshake
    /// key. The signature is not verified yet. The member's own
    /// application message come back to it is [`Opened::Own`], which
    /// decrypts nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Check::WrongMessageType`] for a message that carries no
    /// content, and the errors of unprotecting it.
    fn open(&self, env: &Env<'_>, ops: &dyn SuiteOps, message: &MlsMessage) -> Result<Opened> {
        let context = self.state.context();
        // The echo of a commit this member staged, as part format 1
        // recorded it: the message itself and its content.
        let recorded = if self
            .state
            .unmerged
            .iter()
            .any(|u| matches!(u.echo, Some(Echo::Recorded(..))))
            && !matches!(message.body, MlsMessageBody::PublicMessage(_))
        {
            let bytes = emls_codec::Encode::to_bytes(message)?;
            self.state.unmerged.iter().find_map(|u| match &u.echo {
                Some(Echo::Recorded(m, content)) if *m == bytes => Some((**content).clone()),
                _ => None,
            })
        } else {
            None
        };
        Ok(if let Some(content) = recorded {
            Opened::Content(content, None, None)
        } else {
            match &message.body {
                MlsMessageBody::PublicMessage(pm) => Opened::Content(
                    protect::unprotect_public(
                        ops,
                        pm,
                        context,
                        Some(self.keys().membership_key.as_bytes()),
                    )?,
                    None,
                    None,
                ),
                MlsMessageBody::PrivateMessage(_) | MlsMessageBody::Other { .. } => {
                    match self.unprotect(env, ops, &message.body, &self.current().secret_tree) {
                        Ok((content, update, guard)) => {
                            Opened::Content(content, Some(update), guard)
                        }
                        // The echo of a commit this member staged: staging
                        // consumed its handshake key, which the record keeps.
                        // The key is not in the stored tree, so there is no
                        // update to apply. Once the member has sent more
                        // handshake messages than the out-of-order tolerance,
                        // the tree reports the generation as too old instead.
                        Err(Error::SecretTree(
                            SecretTreeError::GenerationConsumed(_)
                            | SecretTreeError::GenerationTooOld(_),
                        )) if let Some(tree) = self.echo_tree()
                            && let Ok((content, _, _)) =
                                self.unprotect(env, ops, &message.body, &tree) =>
                        {
                            Opened::Content(content, None, None)
                        }
                        // The member's own application message, come back
                        // to it: its key was consumed when it was sent, so
                        // the lookup fails exactly as a replay's does. The
                        // sender data tells the two apart.
                        Err(
                            e @ Error::SecretTree(
                                SecretTreeError::GenerationConsumed(_)
                                | SecretTreeError::GenerationTooOld(_),
                            ),
                        ) => {
                            let MlsMessageBody::PrivateMessage(pm) = &message.body else {
                                return Err(e);
                            };
                            let secret = self.keys().sender_data_secret.as_bytes();
                            let Some(generation) = self.own_echo(ops, pm, secret) else {
                                return Err(e);
                            };
                            Opened::Own { generation }
                        }
                        Err(e) => return Err(e),
                    }
                }
                _ => return Err(Check::WrongMessageType.into()),
            }
        })
    }

    /// The generation `pm`'s sender data names if it names the member's
    /// own leaf and `pm` carries application data: the member's own
    /// message, come back to it. `None` for any other message, and for
    /// sender data that does not open under `sender_data_secret`, the
    /// secret of the epoch `pm` was sent in.
    ///
    /// The sender data is all that is read, so this says who the message
    /// claims to be from, not who it is from; see
    /// [`Received::OwnMessage`].
    fn own_echo(
        &self,
        ops: &dyn SuiteOps,
        pm: &crate::messages::PrivateMessage,
        sender_data_secret: &[u8],
    ) -> Option<u32> {
        if pm.content_type != crate::messages::ContentType::Application {
            return None;
        }
        let sender_data = protect::open_sender_data(
            ops,
            sender_data_secret,
            &pm.ciphertext,
            &pm.group_id,
            pm.epoch,
            pm.content_type,
            &pm.encrypted_sender_data,
        )
        .ok()?;
        (sender_data.leaf_index == self.own_leaf()).then_some(sender_data.generation)
    }

    /// Returns the transaction that delivers authenticated application
    /// `content`, consuming its key with `st_update` and keeping the
    /// sender's `prepared` key, in `epoch`.
    ///
    /// # Errors
    ///
    /// Returns [`Check::PrivateSender`] if a non-member sent it and
    /// [`Check::ApplicationInPublic`] if it was not encrypted.
    fn receive_application(
        &mut self,
        content: AuthenticatedContent,
        st_update: Option<crate::secret_tree::SecretTreeUpdate>,
        guard: Option<Guard>,
        prepared: Option<(LeafIndex, emls_crypto::PreparedVerifyingKey)>,
        epoch: u64,
    ) -> Result<Transaction<'_, Received>> {
        // The checks are done: the payload moves out of the
        // content, which is not needed again.
        let AuthenticatedContent {
            content:
                FramedContent {
                    sender: Sender::Member(sender),
                    authenticated_data,
                    content: Content::Application(data),
                    ..
                },
            auth,
            wire_format,
        } = content
        else {
            return Err(Check::PrivateSender.into());
        };
        let update = st_update.ok_or(Check::ApplicationInPublic)?;
        let received = Received::Application {
            epoch,
            sender,
            generation: update.generation(),
            guard,
            data,
            authenticated_data,
            wire_format,
            signature: auth.signature,
        };
        Transaction::new(
            &mut self.state,
            Effect::Delta(Delta {
                secret_tree: Some((epoch, update)),
                verifying_key: prepared,
                ..Delta::default()
            }),
            received,
        )
    }

    /// Returns the transaction that caches the authenticated `proposal`
    /// of `content`, once the proposal and its sender are checked and it
    /// is admitted to the cache.
    ///
    /// # Errors
    ///
    /// Returns the errors of the proposal's checks and admission.
    #[expect(
        clippy::too_many_arguments,
        reason = "the opened message's parts, each distinct"
    )]
    fn receive_proposal(
        &mut self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        content: &AuthenticatedContent,
        proposal: &Proposal,
        st_update: Option<crate::secret_tree::SecretTreeUpdate>,
        prepared: Option<(LeafIndex, emls_crypto::PreparedVerifyingKey)>,
        epoch: u64,
    ) -> Result<Transaction<'_, Received>> {
        check_proposal_sender(env, content.content.sender, proposal, content.wire_format)?;
        engine::check_proposal(env, &self.state, content.content.sender, proposal)?;
        let reference = engine::proposal_ref(ops, content)?;
        admit_proposal(&self.state, content.content.sender, &reference)?;
        let received = Received::Proposal {
            reference: reference.clone(),
            sender: content.content.sender,
        };
        let cached = CachedProposal {
            sender: content.content.sender,
            proposal: proposal.clone(),
            arrival: self.state.next_arrival(),
        };
        Transaction::new(
            &mut self.state,
            Effect::Delta(Delta {
                secret_tree: st_update.map(|u| (epoch, u)),
                proposal: Some((reference, cached)),
                verifying_key: prepared,
                ..Delta::default()
            }),
            received,
        )
    }

    /// Returns the transaction that takes the group into the epoch the
    /// authenticated `commit` of `content` makes, or, if it removes the
    /// member, deletes the group. `follow` is as in
    /// [`Self::prepare_process_as`].
    ///
    /// # Errors
    ///
    /// Returns [`Check::OwnCommit`] for the member's own commit that it
    /// neither staged nor has the path material of, and the errors of the
    /// commit's checks and of [`Self::next_epoch`].
    fn receive_commit(
        &mut self,
        env: &Env<'_>,
        psks: &dyn PskStore,
        content: &AuthenticatedContent,
        commit: &crate::messages::Commit,
        follow: Option<Option<PathSeed>>,
        st_update: Option<crate::secret_tree::SecretTreeUpdate>,
    ) -> Result<Transaction<'_, Received>> {
        // The member's own commit is followed only if it was staged,
        // or with the material its path came from; otherwise the
        // caller merges it from its StagedCommit.
        let own = match follow {
            Some(seed) => match (&commit.path, seed) {
                (Some(_), None) => return Err(Check::OwnCommit.into()),
                (None, Some(_)) => {
                    return Err(Error::KeyMaterial(KeyMaterialError::UnusedPathSeeds));
                }
                (_, seed) => Some(seed),
            },
            None if content.content.sender == Sender::Member(self.own_leaf()) => {
                let tag = content.auth.confirmation_tag.as_ref();
                Some(
                    self.state
                        .unmerged
                        .iter()
                        .find(|u| Some(&u.confirmation_tag) == tag)
                        .ok_or(Check::OwnCommit)?
                        .seed
                        .clone(),
                )
            }
            None => None,
        };
        let mut pc = engine::process_commit_public(env, &self.state, content)?;
        // The sender of the proposal that removes this member, if
        // one does; the engine has checked each proposal's
        // removal already.
        let own_leaf = self.own_leaf();
        let remover = pc
            .proposals
            .iter()
            .find(|p| {
                engine::removed_leaf(env.registry, p.sender, &p.proposal)
                    .is_ok_and(|at| at == Some(own_leaf))
            })
            .map(|p| p.sender);
        let proposals = core::mem::take(&mut pc.proposals);
        let received = Received::Commit {
            epoch: pc.context.epoch,
            committer: pc.committer,
            external: pc.external,
            authenticated_data: content.content.authenticated_data.clone(),
            proposals,
            added: pc.applied.added.iter().map(|(l, _)| *l).collect(),
            removed: pc.applied.removed.clone(),
            reinit: pc.applied.reinit.clone(),
            uncommitted: uncommitted_proposals(
                &self.state.proposals,
                commit.proposals.iter().filter_map(|p| match p {
                    ProposalOrRef::Reference(r) => Some(r),
                    ProposalOrRef::Proposal(_) => None,
                }),
            ),
        };
        let next = self.next_epoch(env, content, pc, psks, own, st_update)?;
        match next {
            None => Ok(Transaction::deleting(
                &mut self.state,
                Received::Removed {
                    remover: remover.expect("the member's leaf was removed by a proposal"),
                    committer: content.content.sender,
                    authenticated_data: content.content.authenticated_data.clone(),
                },
            )),
            Some(next) => Transaction::new(
                &mut self.state,
                Effect::Advance(alloc::boxed::Box::new(next)),
                received,
            ),
        }
    }

    /// Finishes a received commit with the member's keys: decrypts the
    /// path, runs the key schedule and checks the confirmation tag.
    /// Returns `None` if the commit removes this member. `pc` is taken by
    /// value so that its new tree moves into the new state uncopied.
    /// `own` is set for the member's own commit, with the seed of its
    /// path if it has one.
    fn next_epoch(
        &self,
        env: &Env<'_>,
        content: &AuthenticatedContent,
        pc: PublicCommit,
        psks: &dyn PskStore,
        own: Option<Option<PathSeed>>,
        st_update: Option<crate::secret_tree::SecretTreeUpdate>,
    ) -> Result<Option<Advance>> {
        let ops = env.suite(self.state.context().cipher_suite)?;
        // Every member, the removed one included, must hold the commit's
        // PSKs (§12.4.2); otherwise a commit every remaining member
        // refuses would remove this one.
        let psk = psk_secret(ops, &pc.applied.psks, psks, Some(&self.state))?;
        let own_leaf = self.own_leaf();
        if pc.applied.removed.contains(&own_leaf) {
            return Ok(None);
        }
        let Content::Commit(commit) = &content.content.content else {
            return Err(Check::ContentType.into());
        };
        let mut private = self.private()?.clone();
        private.prune(&pc.applied.tree);
        // An Update proposal of this member's that the commit includes
        // has given the leaf a key only the member's pending update holds.
        if let Some(leaf) = pc.applied.tree.leaf(own_leaf)
            && let Some(update) = self
                .state
                .pending_updates
                .iter()
                .find(|u| u.encryption_key == leaf.encryption_key)
        {
            private.set_leaf_key(update.private.clone());
        }
        let commit_secret = match (&commit.path, own) {
            // The member's own commit: its path keys come from the staged
            // or given seed, and must be the ones the commit carries.
            (Some(path), Some(seed)) => {
                let seed = seed.ok_or(Check::PathKeyMismatch)?;
                let derived = treekem::path_from_seed(
                    ops,
                    &pc.applied.tree,
                    own_leaf,
                    path.leaf_node.clone(),
                    seed,
                )?;
                if !derived.matches(&pc.tree) {
                    return Err(Check::PathKeyMismatch.into());
                }
                let (keys, commit_secret) = derived.into_keys();
                private.apply(&pc.tree, own_leaf, keys);
                commit_secret
            }
            (Some(path), None) => {
                let exclude: Vec<LeafIndex> = pc.applied.added.iter().map(|(l, _)| *l).collect();
                let received = treekem::decrypt_update_path(
                    ops,
                    &pc.applied.tree,
                    pc.committer,
                    path,
                    &private,
                    &pc.provisional_context,
                    &exclude,
                )?;
                private.apply(&pc.tree, pc.committer, received.keys);
                received.commit_secret
            }
            (None, _) => Secret::new(schedule::zero_secret(ops)),
        };
        let external_init;
        let init_secret = match &pc.applied.external_init {
            Some(kem_output) => {
                external_init = external::external_init_secret(
                    ops,
                    self.keys()
                        .external_secret
                        .as_ref()
                        .ok_or(Error::CorruptState(
                            "no external secret for the current epoch",
                        ))?
                        .as_bytes(),
                    kem_output,
                )?;
                &external_init
            }
            None => self
                .keys()
                .init_secret
                .as_ref()
                .ok_or(Error::CorruptState("no init secret for the current epoch"))?,
        };
        let (secrets, confirmation_tag) = protect::open_commit(
            ops,
            content,
            &pc.context,
            init_secret.as_bytes(),
            commit_secret.as_bytes(),
            psk.as_bytes(),
        )?;
        Ok(Some(advance(
            &self.state,
            NextEpoch {
                context: pc.context,
                tree: pc.tree,
                private,
                secrets,
                interim_transcript_hash: pc.interim_transcript_hash,
                confirmation_tag,
                reinit: pc.applied.reinit,
            },
            st_update,
            env.now,
        )))
    }

    /// Decrypts `body`, a PrivateMessage or a message in a registered wire
    /// format, for the current epoch with `secret_tree`: the epoch's tree,
    /// or a copy from [`Self::echo_tree`].
    ///
    /// # Errors
    ///
    /// Returns [`Check::UnsupportedWireFormat`] for a wire format with no
    /// handler, [`Check::FrameMismatch`] for a handler's content of another
    /// group, epoch or wire format, [`Check::WrongMessageType`] for any
    /// other message, and otherwise the decryption's error.
    fn unprotect(
        &self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        body: &MlsMessageBody,
        secret_tree: &SecretTree,
    ) -> Result<(
        AuthenticatedContent,
        crate::secret_tree::SecretTreeUpdate,
        Option<Guard>,
    )> {
        let context = self.state.context();
        match body {
            MlsMessageBody::PrivateMessage(pm) => protect::unprotect_private_guarded(
                ops,
                pm,
                context,
                secret_tree,
                self.keys().sender_data_secret.as_bytes(),
                self.state.policy().ratchet,
                env.registry,
            )
            .map(|(content, update, guard)| (content, update, Some(guard))),
            MlsMessageBody::Other { wire_format, body } => {
                let handler = env
                    .registry
                    .frame_handler(*wire_format)
                    .ok_or(Check::UnsupportedWireFormat)?;
                let keys = crate::registry::MemberFrameKeys {
                    context,
                    secret_tree,
                    sender_data_secret: self.keys().sender_data_secret.as_bytes(),
                    ratchet: self.state.policy().ratchet,
                };
                let (content, update) = handler.unprotect(ops, &keys, body, env.registry)?;
                check_framed(&content, *wire_format, context)?;
                Ok((content, update, None))
            }
            _ => Err(Check::WrongMessageType.into()),
        }
    }

    /// Returns a copy of the current epoch's secret tree that holds again
    /// the handshake keys of the commits the member staged in the epoch,
    /// to decrypt their echoes; `None` if no staged commit has one.
    fn echo_tree(&self) -> Option<SecretTree> {
        let mut keys = self
            .state
            .unmerged
            .iter()
            .filter_map(|u| match &u.echo {
                Some(Echo::Key(key)) => Some(key),
                _ => None,
            })
            .peekable();
        keys.peek()?;
        self.current().secret_tree.with_restored_keys(
            self.own_leaf(),
            crate::secret_tree::RatchetKind::Handshake,
            keys,
        )
    }

    /// Returns the proposal references that `message`, a commit for the
    /// current epoch, names and the member has not cached, so a caller
    /// whose delivery service can supply proposals can fetch them before
    /// processing the commit again (RFC 9750 §5.2.2). The member's state is
    /// unchanged; a PrivateMessage, or a message in a registered wire
    /// format, is decrypted and its key left unused.
    ///
    /// The commit is not authenticated: neither its signature nor a
    /// PublicMessage's membership tag is checked, nor that its sender is a
    /// member. Anyone who can deliver a message chooses the references
    /// returned, so treat them as untrusted until [`Self::process`]
    /// accepts the commit, and fetch them only from a source that serves
    /// proposals the group has seen.
    ///
    /// # Errors
    ///
    /// Returns [`Check::Version`], [`Check::GroupId`],
    /// [`Check::FutureEpoch`], [`Check::PastEpoch`], a decryption or
    /// secret-tree error, and [`Check::WrongMessageType`] for anything but
    /// a commit.
    pub fn missing_proposals(
        &self,
        env: &Env<'_>,
        message: &MlsMessage,
    ) -> Result<Vec<ProposalRef>> {
        let context = self.state.context();
        if message.version != context.version {
            return Err(Check::Version.into());
        }
        let ops = env.suite(context.cipher_suite)?;
        let commit = match &message.body {
            MlsMessageBody::PublicMessage(pm) => {
                if pm.content.group_id != context.group_id {
                    return Err(Check::GroupId.into());
                }
                protect::same_epoch(pm.content.epoch, context.epoch)?;
                pm.content.content.clone()
            }
            // Decrypted as process decrypts, in a registered wire format
            // too, with the key left unused.
            MlsMessageBody::PrivateMessage(_) | MlsMessageBody::Other { .. } => {
                self.unprotect(env, ops, &message.body, &self.current().secret_tree)?
                    .0
                    .content
                    .content
            }
            _ => return Err(Check::WrongMessageType.into()),
        };
        let Content::Commit(commit) = commit else {
            return Err(Check::WrongMessageType.into());
        };
        Ok(commit
            .proposals
            .into_iter()
            .filter_map(|p| match p {
                ProposalOrRef::Reference(r) if !self.state.proposals.contains_key(&r) => Some(r),
                _ => None,
            })
            .collect())
    }

    /// Classifies a PublicMessage from an epoch the group has left. The
    /// commit that ended the previous epoch, by confirmation tag, is a
    /// duplicate. Another commit for that epoch which verifies with the
    /// epoch's membership key and its sender's key in the epoch's tree is
    /// a conflicting commit; one that does not verify is refused by the
    /// check it fails. Anything else is from a past epoch.
    fn past_public(
        &self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        pm: &crate::messages::PublicMessage,
    ) -> Error {
        if !matches!(pm.content.content, Content::Commit(_))
            || pm.content.epoch.checked_add(1) != Some(self.state.epoch())
        {
            return Check::PastEpoch.into();
        }
        if pm.auth.confirmation_tag.as_deref() == Some(self.state.confirmation_tag()) {
            return Check::DuplicateCommit.into();
        }
        let Some(past) = self.state.epochs.get(&pm.content.epoch) else {
            return Check::PastEpoch.into();
        };
        let Some(context) = past.context.as_ref() else {
            return Check::PastEpoch.into();
        };
        let verified =
            protect::unprotect_public(ops, pm, context, Some(past.keys.membership_key.as_bytes()))
                .and_then(|content| {
                    let key = match content.content.sender {
                        Sender::Member(l) => self
                            .state
                            .signature_key_in(pm.content.epoch, l)
                            .map(<[u8]>::to_vec),
                        Sender::NewMemberCommit => {
                            engine::sender_signature_key(env.registry, &self.state, &content).ok()
                        }
                        _ => None,
                    }
                    .ok_or(Check::SenderLeaf)?;
                    protect::verify_signature(ops, &content, context, &key)
                });
        match verified {
            Ok(()) => Check::ConflictingCommit.into(),
            Err(e) => e,
        }
    }

    /// Decrypts application data sent in a retained past epoch (RFC 9420
    /// §15.2 lets members keep past epochs' keys for this). Handshake
    /// messages from past epochs are refused. The sender's signature key
    /// is its key in the epoch the message was sent in (§6.1), so a member
    /// that has since left is still recognized, and a member that has
    /// since taken its leaf cannot pass as it.
    fn process_late(
        &mut self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        pm: &crate::messages::PrivateMessage,
    ) -> Result<Transaction<'_, Received>> {
        if pm.content_type != crate::messages::ContentType::Application {
            return Err(Check::PastEpoch.into());
        }
        if self
            .state
            .expired_epochs(env.now)
            .is_some_and(|x| pm.epoch <= x)
        {
            return Err(Check::PastEpoch.into());
        }
        let past = self.state.epochs.get(&pm.epoch).ok_or(Check::PastEpoch)?;
        let context = past
            .context
            .as_ref()
            .ok_or(Error::CorruptState("a past epoch without its context"))?;
        let opened = protect::unprotect_private_guarded(
            ops,
            pm,
            context,
            &past.secret_tree,
            past.keys.sender_data_secret.as_bytes(),
            self.state.policy().ratchet,
            env.registry,
        );
        let (content, update, guard) = match opened {
            Ok(opened) => opened,
            // The member's own message, come back to it after a commit.
            Err(
                e @ Error::SecretTree(
                    SecretTreeError::GenerationConsumed(_) | SecretTreeError::GenerationTooOld(_),
                ),
            ) => {
                let secret = past.keys.sender_data_secret.as_bytes();
                let Some(generation) = self.own_echo(ops, pm, secret) else {
                    return Err(e);
                };
                return Transaction::new(
                    &mut self.state,
                    Effect::Delta(Delta::default()),
                    Received::OwnMessage {
                        epoch: pm.epoch,
                        generation,
                    },
                );
            }
            Err(e) => return Err(e),
        };
        let (Sender::Member(sender), Content::Application(_)) =
            (content.content.sender, &content.content.content)
        else {
            return Err(Check::PastEpoch.into());
        };
        let signature_key = self
            .state
            .signature_key_in(pm.epoch, sender)
            .ok_or(Check::SenderLeaf)?;
        protect::verify_signature(ops, &content, context, signature_key)?;
        env.registry.validate_authenticated_data(
            &context.extensions,
            &content.content.authenticated_data,
        )?;
        let AuthenticatedContent {
            content:
                FramedContent {
                    authenticated_data,
                    content: Content::Application(data),
                    ..
                },
            auth,
            wire_format,
        } = content
        else {
            return Err(Check::PastEpoch.into());
        };
        let received = Received::Application {
            epoch: pm.epoch,
            sender,
            generation: update.generation(),
            guard: Some(guard),
            data,
            authenticated_data,
            wire_format,
            signature: auth.signature,
        };
        Transaction::new(
            &mut self.state,
            Effect::Delta(Delta {
                secret_tree: Some((pm.epoch, update)),
                ..Delta::default()
            }),
            received,
        )
    }
}

/// Returns the proposals of `cached` whose references are not among
/// `covered`, the references a commit lists, for
/// [`Received::Commit::uncommitted`]. Allocates only for a proposal left
/// out. `covered` is searched once per cached proposal, and the cache is
/// bounded by [`Policy::max_cached_proposals`].
pub(crate) fn uncommitted_proposals<'a>(
    cached: &VecMap<ProposalRef, CachedProposal>,
    covered: impl Iterator<Item = &'a ProposalRef> + Clone,
) -> BTreeMap<ProposalRef, CachedProposal> {
    cached
        .iter()
        .filter(|(r, _)| !covered.clone().any(|c| c == *r))
        .map(|(r, p)| (r.clone(), p.clone()))
        .collect()
}

/// Checks a group created by reinitializing or branching another against
/// the old group (§11.2, §11.3, §12.4.3.1). `context` and `tree` are the new
/// group's at epoch 1, and `psks` the PSKs its first commit injects. A group
/// linked to no other passes.
///
/// The old group's members are those of the epoch the PSK names. For a
/// reinit PSK that is the old group's current epoch, which the ReInit
/// commit started and which no later commit can end. For a branch PSK it
/// may be a retained past epoch: the PSK proves only membership of that
/// epoch (§3: members agree on the key "if and only if they were members
/// of the group during the epoch from which the resumption key was
/// extracted"), so a member removed since may be in the branch, and one
/// added since may not.
///
/// Members are matched by identical credentials; RFC 9420 leaves the
/// matching to the application, and identity is the strictest choice.
///
/// # Errors
///
/// Returns [`Check::PskUsage`] for more than one linking PSK, one outside
/// epoch 1, or a reinit PSK for a group with no ReInit;
/// [`Check::PskUnknown`] if `store` lacks the old group, or does not keep
/// the members of the PSK's epoch; [`Check::ResumptionMismatch`] if the
/// parameters differ from the old group's or the ReInit's; and
/// [`Check::ResumptionMembers`] if the members do not match.
pub(crate) fn check_resumption(
    context: &crate::messages::GroupContext,
    tree: &PublicTree,
    psks: &[PreSharedKeyId],
    store: &dyn PskStore,
) -> Result<()> {
    let mut linking = psks.iter().filter_map(|id| match &id.psk {
        Psk::Resumption {
            usage,
            psk_group_id,
            psk_epoch,
        } if *usage != ResumptionPskUsage::Application => Some((*usage, psk_group_id, *psk_epoch)),
        _ => None,
    });
    let Some((usage, group_id, epoch)) = linking.next() else {
        return Ok(());
    };
    if linking.next().is_some() || context.epoch != 1 {
        return Err(Check::PskUsage.into());
    }
    let old = store.group(group_id).ok_or(Check::PskUnknown)?;
    let old_members: Vec<&crate::messages::Credential> = old
        .credentials_in(epoch)
        .ok_or(Check::PskUnknown)?
        .values()
        .copied()
        .collect();
    let new_members: Vec<&crate::messages::Credential> =
        tree.leaves().map(|(_, l)| &l.credential).collect();
    let (within, of) = if usage == ResumptionPskUsage::Reinit {
        let r = old.core.reinit.as_ref().ok_or(Check::PskUsage)?;
        if old.epoch() != epoch
            || r.group_id != context.group_id
            || r.version != context.version
            || r.cipher_suite != context.cipher_suite
            || r.extensions != context.extensions
        {
            return Err(Check::ResumptionMismatch.into());
        }
        (&old_members, &new_members)
    } else {
        let old_context = old.context();
        if old_context.version != context.version
            || old_context.cipher_suite != context.cipher_suite
        {
            return Err(Check::ResumptionMismatch.into());
        }
        (&new_members, &old_members)
    };
    let of: alloc::collections::BTreeSet<_> = of.iter().collect();
    if within.iter().all(|c| of.contains(c)) {
        Ok(())
    } else {
        Err(Check::ResumptionMembers.into())
    }
}

/// What a commit fixes about the epoch it starts. A staged commit keeps
/// one until it is merged.
#[derive(Debug, Clone)]
pub(crate) struct NextEpoch {
    /// The new group context.
    pub(crate) context: crate::messages::GroupContext,
    /// The new tree.
    pub(crate) tree: PublicTree,
    /// The member's private keys after the commit.
    pub(crate) private: PrivateTree,
    /// The new epoch's secrets.
    pub(crate) secrets: schedule::EpochSecrets,
    /// The new interim transcript hash.
    pub(crate) interim_transcript_hash: Bytes,
    /// The commit's confirmation tag.
    pub(crate) confirmation_tag: Bytes,
    /// The ReInit the commit covered, if any.
    pub(crate) reinit: Option<ReInit>,
}

/// Returns the move of `state` into the epoch `next` describes, to apply
/// with [`Advance::apply`] or in a transaction. `own_update`, from
/// protecting one's own commit, is applied to the ending epoch's secret
/// tree. `now`, by the caller's clock, is when the ending epoch ends. Only
/// the new epoch is built here; the epochs `state` keeps move into the new
/// state when the move is applied.
pub(crate) fn advance(
    state: &GroupState,
    next: NextEpoch,
    own_update: Option<crate::secret_tree::SecretTreeUpdate>,
    now: u64,
) -> Advance {
    let (keys, encryption_secret, export_tree) = EpochKeys::retain(next.secrets);
    Advance {
        core: Core {
            tree_size: next.tree.size(),
            own_leaf: state.own_leaf(),
            interim_transcript_hash: next.interim_transcript_hash,
            confirmation_tag: next.confirmation_tag,
            policy: state.policy(),
            reinit: next.reinit,
            context: next.context,
            // A new epoch is reached only by a member that had not
            // forgotten, since forgetting erases what reaches one.
            forgotten: false,
        },
        epoch: EpochState {
            keys,
            secret_tree: SecretTree::new(next.tree.size(), encryption_secret),
            export_tree,
            context: None,
            signature_keys: PastSignatureKeys::default(),
            credentials: Some(PastCredentials::default()),
            ended: None,
        },
        ending_context: state.context().clone(),
        ending_signature_keys: PastSignatureKeys::between(state.tree(), &next.tree),
        ending_credentials: PastCredentials::between(state.tree(), &next.tree),
        tree: next.tree,
        private: next.private,
        own_update,
        now,
        expired: state.expired_epochs(now),
    }
}

/// Checks that neither extension list of a received GroupInfo, its own
/// or its group context's, holds a type twice. RFC 9420 §13.4: "Any field
/// containing a list of extensions MUST NOT have more than one extension
/// of any given type."
///
/// # Errors
///
/// Returns [`Check::DuplicateExtension`].
pub(crate) fn check_group_info_extensions(group_info: &crate::messages::GroupInfo) -> Result<()> {
    if group_info.extensions.has_duplicates()
        || group_info.group_context.extensions.has_duplicates()
    {
        return Err(Check::DuplicateExtension.into());
    }
    Ok(())
}

/// Checks the extensions a caller adds to a GroupInfo emls builds,
/// published or in a Welcome, such as GREASE ones (RFC 9420 §13.5):
/// that no type appears twice (§13.4), nor one emls sets itself,
/// `ratchet_tree` or `external_pub`, and that none is of a type known not
/// to belong in a GroupInfo (§17.3). A type of unknown placement, a
/// GREASE one among them, passes.
///
/// # Errors
///
/// Returns [`Check::DuplicateExtension`] or [`Check::ExtensionPlacement`].
pub(crate) fn check_added_group_info_extensions(
    registry: &Registry,
    extensions: &crate::messages::Extensions,
) -> Result<()> {
    if extensions.has_duplicates()
        || extensions
            .types()
            .any(|t| t == ExtensionType::RATCHET_TREE || t == ExtensionType::EXTERNAL_PUB)
    {
        return Err(Check::DuplicateExtension.into());
    }
    let misplaced = extensions.types().any(|t| {
        registry
            .extension_messages(t)
            .is_some_and(|m| !m.contains(crate::messages::ExtensionMessages::GROUP_INFO))
    });
    if misplaced {
        return Err(Check::ExtensionPlacement.into());
    }
    Ok(())
}

/// Checks that `sender` may send `proposal` (§12.1.8): members anything
/// but ExternalInit; external senders Add, Remove, PSK, ReInit and
/// GroupContextExtensions; new members only Add; add-on types as their
/// handler declares.
pub(crate) fn check_proposal_sender(
    env: &Env<'_>,
    sender: Sender,
    proposal: &Proposal,
    wire_format: crate::messages::WireFormat,
) -> Result<()> {
    if wire_format != crate::messages::WireFormat::PUBLIC_MESSAGE
        && let Proposal::Other { proposal_type, .. } = proposal
        && env
            .registry
            .proposal_handler(*proposal_type)
            .is_some_and(|h| h.public_message_only())
    {
        return Err(Check::ProposalWireFormat.into());
    }
    let ok = match (sender, proposal) {
        (Sender::Member(_), Proposal::ExternalInit(_)) => false,
        (Sender::Member(_), _) => true,
        (Sender::External(_), Proposal::Other { proposal_type, .. }) => env
            .registry
            .proposal_handler(*proposal_type)
            .is_some_and(|h| h.external_sender_allowed()),
        (Sender::External(_), p) => matches!(
            p,
            Proposal::Add(_)
                | Proposal::Remove(_)
                | Proposal::Psk(_)
                | Proposal::ReInit(_)
                | Proposal::GroupContextExtensions(_)
        ),
        (Sender::NewMemberProposal, Proposal::Add(_)) => true,
        _ => false,
    };
    if ok {
        Ok(())
    } else {
        Err(Check::ProposalSender.into())
    }
}

/// Checks a proposal this client is about to send, framed on its own or
/// committed by value, for what RFC 9420 forbids a sender to put in it:
///
/// - §13.5: "GREASE values MUST NOT be sent in the following fields ...
///   Proposal.proposal_type ... GroupContextExtensions.extensions", and
///   "MUST only appear in the fields listed", so not inside the
///   extensions' bodies either ([`crate::grease::in_context_extensions`]);
/// - §13.4: "Any field containing a list of extensions MUST NOT have more
///   than one extension of any given type".
///
/// The rules receivers apply too, such as §7.3's lifetime check of an
/// Add's KeyPackage, are the engine's, which every caller also runs.
///
/// # Errors
///
/// Returns [`Check::GreaseValue`] or [`Check::DuplicateExtension`].
pub(crate) fn check_sent_proposal(env: &Env<'_>, proposal: &Proposal) -> Result<()> {
    match proposal {
        Proposal::Other { proposal_type, .. } if crate::grease::is_grease(proposal_type.0) => {
            Err(Check::GreaseValue.into())
        }
        Proposal::GroupContextExtensions(extensions) => {
            if extensions.has_duplicates() {
                return Err(Check::DuplicateExtension.into());
            }
            if crate::grease::in_context_extensions(extensions, env.registry) {
                return Err(Check::GreaseValue.into());
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Checks that `state`'s policy lets a proposal from `sender` with
/// `reference` into the epoch's cache: a new member's own Add only if the
/// policy accepts them, and nothing new once the cache is full. A proposal
/// already cached passes, so a duplicate delivery stays harmless.
///
/// # Errors
///
/// Returns [`Check::NewMemberProposalRefused`] or
/// [`Check::ProposalCacheFull`].
pub(crate) fn admit_proposal(
    state: &GroupState,
    sender: Sender,
    reference: &ProposalRef,
) -> Result<()> {
    let policy = state.policy();
    if sender == Sender::NewMemberProposal && !policy.new_member_proposals {
        return Err(Check::NewMemberProposalRefused.into());
    }
    if state.proposals.contains_key(reference) {
        return Ok(());
    }
    check_cache_room(state)
}

/// Checks that the epoch's proposal cache has room for one more, under
/// [`Policy::max_cached_proposals`](crate::state::Policy::max_cached_proposals).
/// A member's own proposals count as received ones do: one it cached past
/// the cap, its peers would refuse, and its next commit would name a
/// proposal nobody else has.
///
/// # Errors
///
/// Returns [`Check::ProposalCacheFull`] if the cache is full.
pub(crate) fn check_cache_room(state: &GroupState) -> Result<()> {
    if state.proposals.len()
        >= usize::try_from(state.policy().max_cached_proposals).unwrap_or(usize::MAX)
    {
        return Err(Check::ProposalCacheFull.into());
    }
    Ok(())
}

/// Computes the PSK secret for `ids` (§8.4), finding resumption PSKs in
/// `state`'s retained epochs first and then in `store`.
pub(crate) fn psk_secret(
    ops: &dyn SuiteOps,
    ids: &[PreSharedKeyId],
    store: &dyn PskStore,
    state: Option<&GroupState>,
) -> Result<Secret> {
    let values = ids
        .iter()
        .map(|id| {
            psk_value(id, store, state)
                .map(|v| (id.clone(), v))
                .ok_or(Check::PskUnknown)
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(schedule::psk_secret(ops, &values)?)
}

/// Returns the value of the PSK `id` names, from `store` or, for a
/// resumption PSK of `state`'s group, from the epochs `state` keeps;
/// `None` if neither holds it.
pub(crate) fn psk_value<'a>(
    id: &PreSharedKeyId,
    store: &'a dyn PskStore,
    state: Option<&'a GroupState>,
) -> Option<&'a [u8]> {
    match &id.psk {
        Psk::External { psk_id } => store.external(psk_id),
        Psk::Application {
            component_id,
            psk_id,
        } => store.application(*component_id, psk_id),
        Psk::Resumption {
            psk_group_id,
            psk_epoch,
            ..
        } => state
            .filter(|s| s.context().group_id == *psk_group_id)
            .and_then(|s| s.epochs.get(psk_epoch))
            .map(|e| e.keys.resumption_psk.as_bytes())
            .or_else(|| store.resumption(psk_group_id, *psk_epoch)),
    }
}

/// Checks that content a frame handler unprotected carries the handler's
/// wire format, the group's ID and its current epoch.
///
/// # Errors
///
/// Returns [`Check::FrameMismatch`] otherwise.
pub(crate) fn check_framed(
    content: &crate::protect::AuthenticatedContent,
    wire_format: crate::messages::WireFormat,
    context: &crate::messages::GroupContext,
) -> Result<()> {
    if content.wire_format != wire_format
        || content.content.group_id != context.group_id
        || content.content.epoch != context.epoch
    {
        return Err(Check::FrameMismatch.into());
    }
    Ok(())
}
