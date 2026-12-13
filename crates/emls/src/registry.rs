//! The registry of behaviour for type codes beyond RFC 9420's own.
//!
//! RFC 9420 encodes proposals, credentials and the body of an `MLSMessage`
//! with no length prefix, so a value of a type the core does not define can
//! only be parsed by a handler that knows its structure. Add-on crates
//! register those handlers here, and decoders find the registry through the
//! codec's decode context (see [`Registry::decode`]).
//!
//! A proposal type can also have a [`ProposalHandler`], which lets
//! proposals of that type take part in commits: the engine asks it whether
//! the type needs a path, has it validate each proposal, and has it apply
//! each one after the built-in steps of RFC 9420 §12.3.
//!
//! A wire format can have a [`FrameHandler`], which protects and
//! unprotects content framed in it, so members can send and receive it and
//! hubs can read it. Everything else about the content (signature,
//! proposal and commit processing, transcript hashes) stays with the core.
//!
//! The application can set a [`CommitPolicy`], which may refuse a
//! proposal or a commit after seeing who sent what, but never changes one;
//! [`CommitPolicies`] makes several into one.

use crate::vec_map::VecMap;
use alloc::sync::Arc;
use alloc::vec::Vec;
use emls_codec::{Decode, DecodeError, Reader};

pub use crate::engine::{CommittedProposal, Committer};
use crate::{
    env::Timestamp,
    error::{Check, Result},
    messages::{
        Bytes, CipherSuite, Credential, CredentialType, ExtensionMessages, ExtensionType,
        Extensions, FramedContent, FramedContentAuthData, GroupContext, LeafNode, Proposal,
        ProposalType, Sender, WireFormat,
    },
    padding::Padding,
    protect::AuthenticatedContent,
    secret_tree::{RatchetConfig, SecretTree, SecretTreeUpdate},
    tree::PublicTree,
};
use emls_crypto::{RandomSource, SuiteOps};

/// Committing behaviour for an add-on proposal type (RFC 9420 §13.2).
///
/// The registry holds handlers as `Arc`s, so it stays cheap to clone,
/// frees them when dropped, and can be built per tenant or per
/// configuration.
pub trait ProposalHandler: core::fmt::Debug + Send + Sync {
    /// Whether a commit containing the proposal must carry an UpdatePath.
    /// The default is `true`, the safe choice for proposals that change
    /// membership or group parameters.
    fn requires_path(&self) -> bool {
        true
    }

    /// Whether a sender outside the group may send the proposal.
    fn external_sender_allowed(&self) -> bool {
        false
    }

    /// Whether an external commit may carry the proposal. RFC 9420
    /// §12.2 admits only ExternalInit, Remove and PreSharedKey, so the
    /// default is `false`; an extension's specification may widen it.
    fn external_commit_allowed(&self) -> bool {
        false
    }

    /// Whether the proposal removes its sender, as a Remove of the
    /// sender's leaf would (SelfRemove, draft-ietf-mls-extensions §6.3).
    /// The core then removes the sender's leaf with the commit's Removes,
    /// before any Add, holds it to §12.2's rules for removals (the
    /// committer cannot be removed, nor a leaf changed twice), and reports
    /// it among the removed leaves. Only a member can send one.
    fn removes_sender(&self) -> bool {
        false
    }

    /// Whether a commit may carry the proposal only by reference. If the
    /// proposal is also [allowed in external
    /// commits](Self::external_commit_allowed), an external commit may name
    /// it by reference, the one exception to §12.4.3.2's rule that
    /// external commits carry proposals by value.
    fn by_reference_only(&self) -> bool {
        false
    }

    /// Whether the proposal must be sent as a PublicMessage, so that
    /// parties outside the group (external joiners, a delivery service)
    /// can read it.
    fn public_message_only(&self) -> bool {
        false
    }

    /// Where proposals of this type come among a commit's add-on types:
    /// the core applies add-on types in increasing order of this value,
    /// types of equal value in the order each first appears in the
    /// commit, after every proposal RFC 9420 defines. The default, 128,
    /// leaves room on both sides for a specification that orders its
    /// types, as draft-ietf-mls-extensions §4.7 has AppDataUpdate
    /// processed after any AppEphemeral.
    fn processing_order(&self) -> u8 {
        128
    }

    /// Checks a proposal against the group as it was before the commit.
    /// The core also calls it, against the group as it is, when a member or
    /// hub frames the proposal or receives it, so that a proposal no
    /// commit could carry is refused at once; a rule that depends on the
    /// commit's other proposals belongs in [`Self::apply_all`].
    ///
    /// # Errors
    ///
    /// Returns an error, typically a [`crate::Check::AddOnRule`], to
    /// reject the proposal or the commit.
    fn validate(
        &self,
        sender: Sender,
        body: &[u8],
        context: &GroupContext,
        tree: &PublicTree,
    ) -> Result<()>;

    /// Applies a proposal to the staged tree and group context extensions,
    /// after every built-in proposal of the commit has been applied.
    ///
    /// # Errors
    ///
    /// Returns an error to reject the commit.
    fn apply(
        &self,
        sender: Sender,
        body: &[u8],
        tree: &mut PublicTree,
        extensions: &mut Extensions,
    ) -> Result<()>;

    /// Validates and applies every proposal of this type in a commit, in
    /// list order, given as `(sender, body)` pairs, for types whose rules
    /// concern the list as a whole. `context` and `old` are the group
    /// before the commit; `tree` and `extensions` are staged, with every
    /// built-in proposal and every earlier add-on type already applied.
    ///
    /// The default validates and applies each proposal in turn.
    ///
    /// # Errors
    ///
    /// Returns an error to reject the commit.
    fn apply_all(
        &self,
        proposals: &[(Sender, &[u8])],
        context: &GroupContext,
        old: &PublicTree,
        tree: &mut PublicTree,
        extensions: &mut Extensions,
    ) -> Result<()> {
        for (sender, body) in proposals {
            self.validate(*sender, body, context, old)?;
            self.apply(*sender, body, tree, extensions)?;
        }
        Ok(())
    }
}

/// Validation for an add-on extension type (RFC 9420 §13.3): rules about
/// leaves and group contexts that the extension's specification adds.
///
/// Every registered handler runs on every check, whether or not the
/// extension is present, so a handler can require things of groups that
/// lack it. The defaults accept everything.
pub trait ExtensionHandler: core::fmt::Debug + Send + Sync {
    /// Where an extension of the handler's type may appear: its
    /// specification's "Message(s)" entry in the IANA "MLS Extension
    /// Types" registry (RFC 9420 §17.3). The core then refuses the type
    /// where it does not belong, as it does RFC 9420's own types; it
    /// checks group contexts. The default, `None`, leaves placement
    /// unchecked. Ignored for a handler registered for a credential type.
    fn messages(&self) -> Option<ExtensionMessages> {
        None
    }

    /// Checks a leaf wherever RFC 9420 §7.3 validates one: in a KeyPackage,
    /// a ratchet tree, a proposal or an UpdatePath. `check` says why the
    /// leaf is checked ([`LeafCheck::origin`]), at what time
    /// ([`LeafCheck::now`], the caller's [`Env::now`](crate::Env::now)),
    /// and against which group context extensions.
    ///
    /// A member checks its own new leaves with the same `check` its
    /// receivers will use, so that it does not send what they refuse.
    ///
    /// # Errors
    ///
    /// Returns the reason the leaf is invalid.
    fn validate_leaf(
        &self,
        leaf: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), crate::error::Refusal> {
        let _ = (leaf, check);
        Ok(())
    }

    /// Checks a group's context extensions together with its tree: when
    /// the group is created, joined or observed, and for the epoch a
    /// commit would produce.
    ///
    /// # Errors
    ///
    /// Returns an error, typically a [`crate::Check::AddOnRule`], if the
    /// group is invalid.
    fn validate_group(&self, extensions: &Extensions, tree: &PublicTree) -> Result<()> {
        let _ = (extensions, tree);
        Ok(())
    }

    /// Checks the change a GroupContextExtensions proposal makes, from
    /// `old` to `new`.
    ///
    /// # Errors
    ///
    /// Returns an error, typically a [`crate::Check::AddOnRule`], to
    /// reject the commit.
    fn validate_change(&self, old: &Extensions, new: &Extensions) -> Result<()> {
        let _ = (old, new);
        Ok(())
    }

    /// Checks an epoch as a whole, once it is settled: the group's first
    /// epoch when it is created, the epoch a joiner or observer enters,
    /// and the epoch a commit produces, after all of its proposals and its
    /// UpdatePath. Unlike [`validate_group`](Self::validate_group), it
    /// runs once per commit, on the final tree, and sees the previous
    /// epoch's extensions, for rules about how a group may change.
    ///
    /// # Errors
    ///
    /// Returns an error, typically a [`crate::Check::AddOnRule`], if the
    /// epoch is invalid.
    fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> Result<()> {
        let _ = epoch;
        Ok(())
    }

    /// Checks that `new` may replace the member's leaf `old`, through an
    /// Update proposal, a commit's UpdatePath, or an external commit
    /// that removes `old` (a resync, §12.4.3.2): RFC 9420 §5.3.1 has the
    /// application check that the new credential's identifiers are a
    /// valid successor to the old one's. Members, hubs and joiners run it
    /// on every replacement they commit or accept, after both leaves are
    /// otherwise valid. The default accepts any replacement; the
    /// registry's own identity rule (see [`Registry::new`]) still runs
    /// after the handlers.
    ///
    /// `check` is that of `new`'s own [`validate_leaf`](Self::validate_leaf):
    /// [`LeafOrigin::Update`], [`LeafOrigin::Commit`] or
    /// [`LeafOrigin::ExternalCommit`], with the time and the extensions
    /// `new` is checked against.
    ///
    /// # Errors
    ///
    /// Returns the reason `new` is not a valid successor, which refuses
    /// the proposal or commit.
    fn validate_successor(
        &self,
        old: &LeafNode,
        new: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> core::result::Result<(), crate::error::Refusal> {
        let _ = (old, new, check);
        Ok(())
    }

    /// Whether the handler vouches for `new` replacing the member's leaf
    /// `old` when their credentials are of different types. A registry
    /// with its default identity rule (see [`Registry::new`]) refuses
    /// such a replacement with [`crate::Check::IdentityChanged`] unless
    /// some registered handler returns `true` here; every handler's
    /// [`validate_successor`](Self::validate_successor) still runs. A
    /// handler that returns `true` takes on the check that `new` names
    /// the same member as `old`. The default vouches for nothing.
    fn accepts_credential_type_change(&self, old: &LeafNode, new: &LeafNode) -> bool {
        let _ = (old, new);
        false
    }

    /// Checks a message's `authenticated_data` in a group whose context
    /// has `extensions`, the context of the epoch the message is framed
    /// in. Members run it on every message they frame or accept, and hubs
    /// on every message they accept, after its signature verifies and
    /// before anything of it is kept. The default accepts any data.
    ///
    /// # Errors
    ///
    /// Returns the reason the data is invalid, which refuses the message.
    fn validate_authenticated_data(
        &self,
        extensions: &Extensions,
        authenticated_data: &[u8],
    ) -> core::result::Result<(), crate::error::Refusal> {
        let _ = (extensions, authenticated_data);
        Ok(())
    }
}

/// Why the core checks a leaf: what brings it into a group, or what it
/// is checked for outside one. Given to
/// [`ExtensionHandler::validate_leaf`] and
/// [`ExtensionHandler::validate_successor`] in [`LeafCheck::origin`], so a
/// handler can apply different rules to different leaves: for example,
/// require a certificate to be valid now for a member being added, but
/// accept, in a tree a client joins, the leaf of a member whose
/// certificate has expired since it was added.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LeafOrigin {
    /// A KeyPackage checked on its own, outside any group: when it is
    /// created, and by
    /// [`validate_key_package`](crate::key_package::validate_key_package).
    KeyPackage,
    /// The KeyPackage of an Add proposal, when the proposal is framed or
    /// received, and when a commit applies it.
    Add,
    /// The new leaf of an Update proposal, when the proposal is framed or
    /// received, and when a commit applies it.
    Update,
    /// The committer's new leaf, in the UpdatePath of a member's commit.
    Commit,
    /// The joiner's leaf, in the UpdatePath of an external commit.
    ExternalCommit,
    /// A leaf of a ratchet tree taken as it is: by a client joining by
    /// Welcome or by external commit, and by a hub observing a group.
    /// These leaves entered the group earlier, under the checks of their
    /// own origin, possibly long before.
    Tree,
    /// The creator's leaf in a group it creates.
    NewGroup,
    /// Not a leaf: a credential in the group's `external_senders`
    /// extension as it is introduced, by the creator of a group or by a
    /// commit that adds or changes the extension (RFC 9420 §5.3.1 has the
    /// AS validate one "when an external_senders extension is added to the
    /// group" or "updated"). The core does not check these credentials; a
    /// credential handler that does, from
    /// [`ExtensionHandler::validate_epoch`], gives its own checks this
    /// origin, or [`Self::ReceivedExternalSender`] for an epoch
    /// [`EpochSource::Received`].
    ExternalSender,
    /// Not a leaf: a credential in the `external_senders` extension of a
    /// group whose state is received as it is, by a client joining it or a
    /// hub observing it ([`EpochSource::Received`]). Like the leaves of a
    /// [`Self::Tree`], the credential was introduced earlier, possibly
    /// long before.
    ReceivedExternalSender,
}

/// What a leaf is checked for, given to
/// [`ExtensionHandler::validate_leaf`] and
/// [`ExtensionHandler::validate_successor`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeafCheck<'a> {
    /// Why the leaf is checked.
    pub origin: LeafOrigin,
    /// The time of the operation that checks it: the caller's
    /// [`Env::now`](crate::Env::now), in seconds since the Unix epoch. The
    /// core reads no clock, so a handler that checks validity periods,
    /// such as a certificate's, checks them against this.
    ///
    /// Members that check one leaf at different times may reach different
    /// verdicts, and a commit that some members refuse forks the group. A
    /// handler should refuse on time only what every member will refuse,
    /// such as a certificate that expired well before the commit.
    pub now: Timestamp,
    /// The group context extensions the leaf must honour, when the check
    /// has them: for a leaf a commit adds or changes, those of the epoch
    /// it produces. `None` for a KeyPackage checked outside any group, and
    /// for a proposal received on its own, which is checked again with
    /// the extensions when a commit applies it.
    pub extensions: Option<&'a Extensions>,
}

/// An epoch for [`ExtensionHandler::validate_epoch`]. Only the core
/// makes one, so fields can be added without breaking handlers; a
/// handler's tests reach `validate_epoch` by driving a group (creating
/// it, committing, joining) with the handler registered.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct EpochCheck<'a> {
    /// The group's cipher suite operations, from the caller's
    /// [`Env::crypto`](crate::Env::crypto), for a check that verifies a
    /// signature or hashes what it is shown, so that the application
    /// need not give its policies and handlers a provider of their own.
    pub ops: &'a dyn SuiteOps,
    /// The group's cipher suite.
    pub cipher_suite: CipherSuite,
    /// Where the epoch comes from: the group's creation, a group state
    /// received as it is, or a commit.
    pub source: EpochSource<'a>,
    /// The epoch's group context extensions.
    pub extensions: &'a Extensions,
    /// The epoch's ratchet tree.
    pub tree: &'a PublicTree,
    /// The time of the operation that checks the epoch: the caller's
    /// [`Env::now`](crate::Env::now), in seconds since the Unix epoch, as
    /// in [`LeafCheck::now`], whose caution about members checking at
    /// different times applies here too.
    pub now: Timestamp,
}

impl<'a> EpochCheck<'a> {
    /// Returns the entries of the epoch's `external_senders` extension
    /// that a credential handler checks: every entry, except, in an epoch a
    /// commit produces, one the previous epoch's list already had, octet
    /// for octet. That entry was checked when it was introduced, and
    /// checking it again would let one sender whose certificate has since
    /// expired block every change to the list. Check each with
    /// [`Self::external_sender_check`].
    ///
    /// # Errors
    ///
    /// Returns the decoding error if either epoch's extension is
    /// malformed (see [`external_senders`]).
    pub fn external_senders_to_check(
        &self,
    ) -> core::result::Result<Vec<RawExternalSender<'a>>, DecodeError> {
        let mut kept = match &self.source {
            EpochSource::Commit(commit) => external_senders(&commit.context.extensions)?,
            _ => Vec::new(),
        };
        // Sorted for a binary search: a linear one per entry would be
        // quadratic in a list the committer sizes.
        kept.sort_unstable_by_key(|e| e.entry);
        let mut senders = external_senders(self.extensions)?;
        senders.retain(|e| kept.binary_search_by_key(&e.entry, |k| k.entry).is_err());
        Ok(senders)
    }

    /// Returns the [`LeafCheck`] for a credential in the epoch's
    /// `external_senders`: [`LeafOrigin::ReceivedExternalSender`] in an
    /// epoch [`EpochSource::Received`], else
    /// [`LeafOrigin::ExternalSender`], at the epoch's time and with its
    /// extensions.
    #[must_use]
    pub fn external_sender_check(&self) -> LeafCheck<'a> {
        LeafCheck {
            origin: match self.source {
                EpochSource::Received => LeafOrigin::ReceivedExternalSender,
                EpochSource::Created | EpochSource::Commit(_) => LeafOrigin::ExternalSender,
            },
            now: self.now,
            extensions: Some(self.extensions),
        }
    }
}

/// An entry of an `external_senders` extension, as [`external_senders`]
/// walks it, without decoding its credential.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RawExternalSender<'a> {
    /// The sender's signature public key.
    pub signature_key: &'a [u8],
    /// The credential's type.
    pub credential_type: CredentialType,
    /// The credential's encoding, its type then its body, for
    /// [`Credential::decode`] where the type's parser is at hand.
    pub credential: &'a [u8],
    /// The contents of the credential's body, the one vector after its
    /// type.
    pub body: &'a [u8],
    /// The whole entry's encoding, to tell entries apart.
    entry: &'a [u8],
}

/// Walks the `external_senders` extension of `extensions`, if it has one,
/// into its entries, without decoding their credentials: decoding one of
/// an add-on's type needs the registry, which a handler does not see. Each
/// credential's body after its type is taken to be one vector, as every
/// type RFC 9420 and the drafts define is.
///
/// # Errors
///
/// Returns the decoding error if the extension is not one vector of such
/// entries.
pub fn external_senders(
    extensions: &Extensions,
) -> core::result::Result<Vec<RawExternalSender<'_>>, DecodeError> {
    let Some(data) = extensions.get(ExtensionType::EXTERNAL_SENDERS) else {
        return Ok(Vec::new());
    };
    let mut outer = Reader::new(data);
    let mut list = outer.vector()?;
    outer.finish()?;
    let mut senders = Vec::new();
    while !list.is_empty() {
        let entry = list.rest();
        let signature_key = list.opaque()?;
        let credential = list.rest();
        let credential_type = CredentialType::decode(&mut list)?;
        let body = list.opaque()?;
        let used = |start: &'_ [u8]| start.len() - list.remaining();
        senders.push(RawExternalSender {
            signature_key,
            credential_type,
            credential: &credential[..used(credential)],
            body,
            entry: &entry[..used(entry)],
        });
    }
    Ok(senders)
}

/// Where an [`EpochCheck`]'s epoch comes from.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum EpochSource<'a> {
    /// The group is being created. Its creator introduces every extension
    /// it has.
    Created,
    /// The group's state is received as it is, in a Welcome or a
    /// GroupInfo: by a client joining (by Welcome, or the epoch an
    /// external commit joins from) or by a hub observing the group. That
    /// state was checked when it was made, possibly long before, so a
    /// handler checking validity periods may judge it as it judges
    /// [`LeafOrigin::Tree`] leaves.
    Received,
    /// A commit produces the epoch, as the [`CommitPolicy`] saw it: the
    /// previous epoch's context (whose extensions the epoch's replace) and
    /// tree, the committer, and every proposal applied with its sender.
    /// With it, a handler can check in one place that a change to group
    /// state was made by someone the previous state allowed to make it,
    /// and that the new state is valid: for example, that a commit adding
    /// a member and granting it a role was made by a member whose old role
    /// let it.
    Commit(CommitCheck<'a>),
}

/// The application's rules about who may change the group, beyond RFC 9420
/// and the registered handlers: for example, that only certain members may
/// remove others, or that only the delivery service may add. Set it with
/// [`Registry::set_commit_policy`].
///
/// A policy can only refuse. It sees a proposal or a commit's whole
/// proposal list with each proposal's sender and the committer, and
/// returns a reason to refuse it, which the core reports as
/// [`Check::CommitPolicy`]; the group is then unchanged. It cannot filter
/// or reorder proposals: if it could, whether members agree on an epoch
/// would depend on every member running the same application code, and a
/// difference would fork the group silently. The core calls the policy
/// after its own checks pass, so it sees only proposals and commits that
/// are otherwise valid.
///
/// Members and hubs call it:
///
/// - [`check_proposal`](Self::check_proposal), when a member frames a
///   proposal with [`Group::frame_proposal`](crate::group::Group::frame_proposal)
///   or an Update with [`Group::frame_update`](crate::group::Group::frame_update),
///   when a hub frames one with
///   [`HubGroup::frame_proposal`](crate::hub::HubGroup::frame_proposal),
///   when either receives one, and when an external joiner checks a
///   proposal it is to include by reference;
/// - [`check_commit`](Self::check_commit), when a member makes a commit
///   with [`Group::commit`](crate::group::Group::commit) or joins by
///   external commit, and when a member or hub receives a commit. A member
///   making a commit leaves out cached proposals only when they make the
///   list invalid by RFC 9420's rules, never because the policy refuses
///   them: a refusal fails the whole commit, and the member chooses other
///   proposals ([`CommitOptions::include_cached`](crate::group::CommitOptions::include_cached)).
///
/// The policy is this member's or hub's own rule. Members whose policies
/// differ, or members of other implementations, may accept a commit this
/// member refuses; this member then stays in the epoch before it and can
/// no longer follow the group. That is intended: a member that will not
/// accept a change stops rather than accepting it. Applications that want
/// the group to keep agreeing give every member the same policy, and give
/// it rules that depend only on what it is passed.
///
/// The registry holds the policy as an `Arc`, as it holds handlers.
/// The defaults accept everything.
pub trait CommitPolicy: core::fmt::Debug + Send + Sync {
    /// Checks one proposal and its sender, against the group as it is.
    ///
    /// # Errors
    ///
    /// Returns the reason to refuse the proposal.
    fn check_proposal(
        &self,
        proposal: &ProposalCheck<'_>,
    ) -> core::result::Result<(), crate::error::Refusal> {
        let _ = proposal;
        Ok(())
    }

    /// Checks a commit: its committer and every proposal it applies, with
    /// each proposal's sender, against the group before the commit.
    ///
    /// # Errors
    ///
    /// Returns the reason to refuse the commit.
    fn check_commit(
        &self,
        commit: &CommitCheck<'_>,
    ) -> core::result::Result<(), crate::error::Refusal> {
        let _ = commit;
        Ok(())
    }
}

/// Several [`CommitPolicy`]s as one, for a registry, which holds one: a
/// proposal or commit is accepted only if every policy accepts it, and
/// the first policy in the list that refuses it gives the reason. The
/// policies are asked in order and the rest are not asked once one
/// refuses. An empty list accepts everything.
///
/// ```
/// use std::sync::Arc;
/// use emls::registry::{CommitPolicies, CommitPolicy, Registry};
///
/// #[derive(Debug)]
/// struct Governance;
/// impl CommitPolicy for Governance {}
///
/// #[derive(Debug)]
/// struct RoomPolicy;
/// impl CommitPolicy for RoomPolicy {}
///
/// let mut registry = Registry::new();
/// registry.set_commit_policy(Arc::new(CommitPolicies(vec![
///     Arc::new(Governance),
///     Arc::new(RoomPolicy),
/// ])));
/// ```
#[derive(Debug, Clone)]
pub struct CommitPolicies(pub Vec<Arc<dyn CommitPolicy>>);

impl CommitPolicy for CommitPolicies {
    /// Checks the proposal with each policy in turn.
    ///
    /// # Errors
    ///
    /// Returns the reason of the first policy that refuses the proposal.
    fn check_proposal(
        &self,
        proposal: &ProposalCheck<'_>,
    ) -> core::result::Result<(), crate::error::Refusal> {
        self.0.iter().try_for_each(|p| p.check_proposal(proposal))
    }

    /// Checks the commit with each policy in turn.
    ///
    /// # Errors
    ///
    /// Returns the reason of the first policy that refuses the commit.
    fn check_commit(
        &self,
        commit: &CommitCheck<'_>,
    ) -> core::result::Result<(), crate::error::Refusal> {
        self.0.iter().try_for_each(|p| p.check_commit(commit))
    }
}

/// A proposal for [`CommitPolicy::check_proposal`]. Only the core
/// makes one, so fields can be added without breaking policies.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct ProposalCheck<'a> {
    /// The group's cipher suite operations, from the caller's
    /// [`Env::crypto`](crate::Env::crypto), for a check that verifies a
    /// signature or hashes what it is shown, so that the application
    /// need not give its policies and handlers a provider of their own.
    pub ops: &'a dyn SuiteOps,
    /// The group context of the epoch the proposal is for.
    pub context: &'a GroupContext,
    /// That epoch's ratchet tree, from which a member sender's leaf and
    /// credential can be read.
    pub tree: &'a PublicTree,
    /// The proposal's sender.
    pub sender: Sender,
    /// The proposal.
    pub proposal: &'a Proposal,
}

/// A commit for [`CommitPolicy::check_commit`]. Only the core
/// makes one, so fields can be added without breaking policies.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct CommitCheck<'a> {
    /// The group's cipher suite operations, from the caller's
    /// [`Env::crypto`](crate::Env::crypto), for a check that verifies a
    /// signature or hashes what it is shown, so that the application
    /// need not give its policies and handlers a provider of their own.
    pub ops: &'a dyn SuiteOps,
    /// The group context of the epoch the commit ends.
    pub context: &'a GroupContext,
    /// That epoch's ratchet tree. A member committer's leaf is in it; an
    /// external committer's is not.
    pub tree: &'a PublicTree,
    /// Who commits: a member at its leaf, or a new member joining by
    /// external commit.
    pub committer: Committer,
    /// Every proposal the commit applies, in its order, with its sender:
    /// the committer for those carried by value, the original sender for
    /// those named by reference.
    pub proposals: &'a [CommittedProposal],
    /// The commit message's `authenticated_data`.
    pub authenticated_data: &'a [u8],
}

// `SuiteOps` is not `Debug`; the checks show its cipher suite instead.

impl core::fmt::Debug for EpochCheck<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EpochCheck")
            .field("ops", &self.ops.cipher_suite())
            .field("cipher_suite", &self.cipher_suite)
            .field("source", &self.source)
            .field("extensions", &self.extensions)
            .field("tree", &self.tree)
            .field("now", &self.now)
            .finish()
    }
}

impl core::fmt::Debug for ProposalCheck<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ProposalCheck")
            .field("ops", &self.ops.cipher_suite())
            .field("context", &self.context)
            .field("tree", &self.tree)
            .field("sender", &self.sender)
            .field("proposal", &self.proposal)
            .finish()
    }
}

impl core::fmt::Debug for CommitCheck<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommitCheck")
            .field("ops", &self.ops.cipher_suite())
            .field("context", &self.context)
            .field("tree", &self.tree)
            .field("committer", &self.committer)
            .field("proposals", &self.proposals)
            .field("authenticated_data", &self.authenticated_data)
            .finish()
    }
}

/// A member's view of the current epoch, for a [`FrameHandler`]: what it
/// needs to protect or unprotect content as a PrivateMessage does.
#[derive(Debug, Clone, Copy)]
pub struct MemberFrameKeys<'a> {
    /// The epoch's group context.
    pub context: &'a GroupContext,
    /// The epoch's secret tree. A handler that uses it returns the update
    /// to apply rather than changing it.
    pub secret_tree: &'a SecretTree,
    /// The epoch's `sender_data_secret`.
    pub sender_data_secret: &'a [u8],
    /// The group's ratchet tolerances, for deriving decryption keys.
    pub ratchet: RatchetConfig,
}

/// Protection for an add-on wire format (RFC 9420 §6, §13.1).
///
/// The core frames and signs the content, then hands it here to protect;
/// on receipt, it hands the encoded body here and then checks the
/// signature and processes the content as it does for the built-in wire
/// formats. The [`AuthenticatedContent`] a handler returns must carry the
/// handler's wire format, the group's ID and the current epoch; the core
/// refuses anything else.
///
/// A handler that keys messages from the secret tree protects a commit with
/// the sender's next [`Handshake`](crate::secret_tree::RatchetKind::Handshake) key, as a
/// PrivateMessage does, and fails with
/// [`GenerationConsumed`](crate::secret_tree::SecretTreeError::GenerationConsumed),
/// or [`GenerationTooOld`](crate::secret_tree::SecretTreeError::GenerationTooOld)
/// once it is below the out-of-order tolerance, for a used key: a member that
/// staged a commit keeps only that key, restores it when such an error
/// comes back, and reads the echo of its commit through the handler again.
///
/// The registry holds handlers as `Arc`s, so it stays cheap to clone,
/// frees them when dropped, and can be built per tenant or per
/// configuration.
pub trait FrameHandler: core::fmt::Debug + Send + Sync {
    /// Protects `content`, signed and authenticated by `auth`, as a member
    /// sending in the current epoch. Returns the encoded body that follows
    /// the wire format in an `MLSMessage`, and the secret-tree update to
    /// apply once the message is sent (empty if the tree is unused).
    /// `padding` is the sender's choice of zero padding, which a handler
    /// that pads applies to the length of what it encrypts, as
    /// [`PrivateMessageContent::encode_padded`](crate::messages::PrivateMessageContent::encode_padded)
    /// does.
    ///
    /// # Errors
    ///
    /// Returns an error if the content cannot be sent in this wire format,
    /// the group's configuration does not allow it, a key is unavailable,
    /// or `rng` fails.
    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors protect_private's inputs"
    )]
    fn protect(
        &self,
        ops: &dyn SuiteOps,
        keys: &MemberFrameKeys<'_>,
        content: &FramedContent,
        auth: &FramedContentAuthData,
        padding: Padding,
        registry: &Registry,
        rng: &mut dyn RandomSource,
    ) -> Result<(Bytes, SecretTreeUpdate)>;

    /// Unprotects `body` as a member, returning the content and the
    /// secret-tree update to apply if the message is accepted.
    ///
    /// # Errors
    ///
    /// Returns an error if `body` is malformed, is not for this epoch, or
    /// does not decrypt.
    fn unprotect(
        &self,
        ops: &dyn SuiteOps,
        keys: &MemberFrameKeys<'_>,
        body: &[u8],
        registry: &Registry,
    ) -> Result<(AuthenticatedContent, SecretTreeUpdate)>;

    /// Unprotects `body` as a hub holding `receiver_key`, key material
    /// whose meaning the wire format defines. The default reads nothing:
    /// a wire format hidden from hubs needs no override.
    ///
    /// # Errors
    ///
    /// Returns an error if the hub cannot read `body` with `receiver_key`,
    /// or if `body` is malformed or not for this epoch.
    fn unprotect_external(
        &self,
        ops: &dyn SuiteOps,
        context: &GroupContext,
        body: &[u8],
        receiver_key: &[u8],
        registry: &Registry,
    ) -> Result<AuthenticatedContent> {
        let _ = (ops, context, body, receiver_key, registry);
        Err(crate::error::Check::UnsupportedWireFormat.into())
    }
}

/// Consumes one encoded body from the reader, leaving the reader just past
/// it. The caller captures the consumed bytes.
pub type BodyParser = fn(&mut Reader<'_>) -> Result<(), DecodeError>;

/// Handlers for type codes that RFC 9420 does not define, and the rule
/// for how a member's identity may change. Its [`Default`] is
/// [`Registry::new`].
#[derive(Debug, Default, Clone)]
pub struct Registry {
    /// Body parsers for proposal types.
    proposals: VecMap<ProposalType, BodyParser>,
    /// Body parsers for credential types.
    credentials: VecMap<CredentialType, BodyParser>,
    /// Body parsers for wire formats.
    wire_formats: VecMap<WireFormat, BodyParser>,
    /// Committing behaviour for proposal types.
    proposal_handlers: VecMap<ProposalType, Arc<dyn ProposalHandler>>,
    /// Protection for wire formats.
    frame_handlers: VecMap<WireFormat, Arc<dyn FrameHandler>>,
    /// Validation for extension types.
    extension_handlers: VecMap<ExtensionType, Arc<dyn ExtensionHandler>>,
    /// Validation for credential types.
    credential_handlers: VecMap<CredentialType, Arc<dyn ExtensionHandler>>,
    /// Whether [`Registry::validate_successor`] skips the default
    /// identity rule; set by [`Registry::allow_identity_changes`]. Its
    /// default, `false`, keeps the rule.
    identity_changes_allowed: bool,
    /// The application's rules about proposals and commits, if set by
    /// [`Registry::set_commit_policy`].
    commit_policy: Option<Arc<dyn CommitPolicy>>,
}

impl Registry {
    /// Returns a registry with no add-on handlers: RFC 9420 only. Being
    /// `const`, it can initialize a `static`.
    ///
    /// The registry holds a member to its identity: wherever a leaf
    /// replaces a member's leaf (an Update, a commit's own UpdatePath
    /// leaf, or an external commit that resyncs, removing the leaf),
    /// [`validate_successor`](Self::validate_successor) refuses a basic
    /// credential whose identity differs from the old one's, a credential
    /// of another type unless a registered handler
    /// [vouches for it](ExtensionHandler::accepts_credential_type_change),
    /// and, for any other type (X.509 among them), a credential that
    /// differs from the old one unless a
    /// [credential handler](Self::register_credential_handler) is
    /// registered for the type, whose checks then judge it.
    /// RFC 9420 §5.3.1 leaves this rule to the application; without it,
    /// any member could rename itself, and anyone with a GroupInfo and a
    /// credential the group accepts could evict any member by resync.
    /// Credentials of the same type other than basic are left to their
    /// handlers. [`allow_identity_changes`](Self::allow_identity_changes)
    /// lifts the rule.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            proposals: VecMap::new(),
            credentials: VecMap::new(),
            wire_formats: VecMap::new(),
            proposal_handlers: VecMap::new(),
            frame_handlers: VecMap::new(),
            extension_handlers: VecMap::new(),
            credential_handlers: VecMap::new(),
            identity_changes_allowed: false,
            commit_policy: None,
        }
    }

    /// Sets the application's [`CommitPolicy`], replacing any earlier one.
    /// A registry has none until this is called.
    pub fn set_commit_policy(&mut self, policy: Arc<dyn CommitPolicy>) {
        self.commit_policy = Some(policy);
    }

    /// Returns the application's [`CommitPolicy`], if one is set.
    #[must_use]
    pub fn commit_policy(&self) -> Option<&dyn CommitPolicy> {
        self.commit_policy.as_deref()
    }

    /// Checks a proposal with the [`CommitPolicy`], if one is set.
    ///
    /// # Errors
    ///
    /// Returns [`Check::CommitPolicy`] with the policy's reason if it
    /// refuses the proposal.
    pub(crate) fn check_proposal_policy(&self, proposal: &ProposalCheck<'_>) -> Result<()> {
        match &self.commit_policy {
            Some(policy) => policy
                .check_proposal(proposal)
                .map_err(|reason| Check::CommitPolicy(reason).into()),
            None => Ok(()),
        }
    }

    /// Checks a commit with the [`CommitPolicy`], if one is set.
    ///
    /// # Errors
    ///
    /// Returns [`Check::CommitPolicy`] with the policy's reason if it
    /// refuses the commit.
    pub(crate) fn check_commit_policy(&self, commit: &CommitCheck<'_>) -> Result<()> {
        match &self.commit_policy {
            Some(policy) => policy
                .check_commit(commit)
                .map_err(|reason| Check::CommitPolicy(reason).into()),
            None => Ok(()),
        }
    }

    /// Lifts the identity rule of [`Registry::new`], for applications
    /// that let members rename themselves or change credential type:
    /// [`validate_successor`](Self::validate_successor) then runs only
    /// the registered handlers' rules, and RFC 9420 itself accepts any
    /// credential as a successor.
    ///
    /// This is dangerous without a handler that judges successors
    /// instead: any member can then take another identity by Update or
    /// commit, and anyone who holds the group's GroupInfo and a
    /// credential the group accepts can evict any member by an external
    /// commit that resyncs as that member (§12.4.3.2), whatever identity
    /// the joiner's credential names.
    pub fn allow_identity_changes(&mut self) {
        self.identity_changes_allowed = true;
    }

    /// Registers the body parser for a proposal type, replacing any earlier
    /// one.
    pub fn register_proposal(&mut self, ty: ProposalType, parser: BodyParser) {
        self.proposals.insert(ty, parser);
    }

    /// Registers the committing behaviour for a proposal type, replacing
    /// any earlier one. Proposals of a type with no handler are rejected
    /// when committed.
    pub fn register_proposal_handler(
        &mut self,
        ty: ProposalType,
        handler: Arc<dyn ProposalHandler>,
    ) {
        self.proposal_handlers.insert(ty, handler);
    }

    /// Returns the committing behaviour for a proposal type, if registered.
    #[must_use]
    pub fn proposal_handler(&self, ty: ProposalType) -> Option<&dyn ProposalHandler> {
        self.proposal_handlers.get(&ty).map(|h| &**h)
    }

    /// Registers the body parser for a credential type, replacing any
    /// earlier one.
    pub fn register_credential(&mut self, ty: CredentialType, parser: BodyParser) {
        self.credentials.insert(ty, parser);
    }

    /// Registers the body parser for a wire format, replacing any earlier
    /// one.
    pub fn register_wire_format(&mut self, ty: WireFormat, parser: BodyParser) {
        self.wire_formats.insert(ty, parser);
    }

    /// Registers the protection for a wire format, replacing any earlier
    /// one. A wire format also needs a body parser, registered with
    /// [`Registry::register_wire_format`], for its messages to decode.
    pub fn register_frame_handler(&mut self, ty: WireFormat, handler: Arc<dyn FrameHandler>) {
        self.frame_handlers.insert(ty, handler);
    }

    /// Returns the protection for a wire format, if registered.
    #[must_use]
    pub fn frame_handler(&self, ty: WireFormat) -> Option<&dyn FrameHandler> {
        self.frame_handlers.get(&ty).map(|h| &**h)
    }

    /// Registers the validation for an extension type, replacing any
    /// earlier one.
    pub fn register_extension_handler(
        &mut self,
        ty: ExtensionType,
        handler: Arc<dyn ExtensionHandler>,
    ) {
        self.extension_handlers.insert(ty, handler);
    }

    /// Registers the rules of a credential type, replacing any earlier
    /// handler for it: an [`ExtensionHandler`] that runs on every check
    /// alongside the extension handlers, so a credential type can judge
    /// leaves, groups and epochs as an extension does.
    pub fn register_credential_handler(
        &mut self,
        ty: CredentialType,
        handler: Arc<dyn ExtensionHandler>,
    ) {
        self.credential_handlers.insert(ty, handler);
    }

    /// Returns every registered rule handler: the extension handlers in
    /// extension type order, then the credential handlers in credential
    /// type order.
    pub fn extension_handlers(&self) -> impl Iterator<Item = &dyn ExtensionHandler> + '_ {
        self.extension_handlers
            .values()
            .chain(self.credential_handlers.values())
            .map(|h| &**h)
    }

    /// Returns the [`ExtensionHandler`] registered for extension type
    /// `ty`, if any: the extension types this registry knows beyond
    /// RFC 9420's own.
    #[must_use]
    pub fn extension_handler(&self, ty: ExtensionType) -> Option<&dyn ExtensionHandler> {
        self.extension_handlers.get(&ty).map(|h| &**h)
    }

    /// Returns where an extension of type `ty` may appear: RFC 9420's
    /// registry entry for the types it defines, and otherwise what the
    /// type's registered [`ExtensionHandler`] declares. `None` means the
    /// placement is unknown, and so not checked: unknown extensions are
    /// governed by capabilities alone (§13).
    #[must_use]
    pub fn extension_messages(&self, ty: ExtensionType) -> Option<ExtensionMessages> {
        ty.rfc9420_messages()
            .or_else(|| self.extension_handler(ty).and_then(|h| h.messages()))
    }

    /// Checks that a group context carries no extension whose type is
    /// known not to belong in one (RFC 9420 §17.3): `application_id`,
    /// `ratchet_tree`, `external_pub`, or an add-on type whose handler
    /// does not list group contexts.
    ///
    /// # Errors
    ///
    /// Returns [`Check::ExtensionPlacement`] for the first such extension.
    pub fn check_group_context_extensions(&self, extensions: &Extensions) -> Result<()> {
        let misplaced = extensions.types().any(|ty| {
            self.extension_messages(ty)
                .is_some_and(|m| !m.contains(ExtensionMessages::GROUP_CONTEXT))
        });
        if misplaced {
            return Err(Check::ExtensionPlacement.into());
        }
        Ok(())
    }

    /// Checks a group's context extensions and tree with every registered
    /// [`ExtensionHandler`].
    ///
    /// # Errors
    ///
    /// Returns the first handler's error.
    pub fn validate_group(&self, extensions: &Extensions, tree: &PublicTree) -> Result<()> {
        self.extension_handlers()
            .try_for_each(|h| h.validate_group(extensions, tree))
    }

    /// Checks a settled epoch with every registered [`ExtensionHandler`].
    ///
    /// # Errors
    ///
    /// Returns the first handler's error.
    pub fn validate_epoch(&self, epoch: &EpochCheck<'_>) -> Result<()> {
        self.extension_handlers()
            .try_for_each(|h| h.validate_epoch(epoch))
    }

    /// Checks with every registered [`ExtensionHandler`], then with the
    /// identity rule of [`Registry::new`] unless
    /// [lifted](Self::allow_identity_changes), that `new` may replace the
    /// member's leaf `old`. `check` is passed to the handlers' successor
    /// checks.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Check::AddOnRule`] with the first handler's
    /// reason, or [`Check::IdentityChanged`] if `new` has a basic
    /// credential whose identity differs from `old`'s, a credential of
    /// another type that no handler vouches for, or a different
    /// credential of a non-basic type with no credential handler.
    pub fn validate_successor(
        &self,
        old: &LeafNode,
        new: &LeafNode,
        check: &LeafCheck<'_>,
    ) -> Result<()> {
        self.extension_handlers()
            .try_for_each(|h| h.validate_successor(old, new, check))
            .map_err(Check::AddOnRule)?;
        if self.identity_changes_allowed {
            return Ok(());
        }
        let same_identity = match (&old.credential, &new.credential) {
            (Credential::Basic { identity: was }, Credential::Basic { identity: is }) => was == is,
            (was, is) if was.credential_type() != is.credential_type() => self
                .extension_handlers()
                .any(|h| h.accepts_credential_type_change(old, new)),
            // A credential type's identity is its handler's to judge; with
            // none, nothing checks the new credential, so only the same
            // credential may succeed the old one.
            (was, is) => {
                was == is
                    || self
                        .credential_handlers
                        .contains_key(&was.credential_type())
            }
        };
        if same_identity {
            Ok(())
        } else {
            Err(Check::IdentityChanged.into())
        }
    }

    /// Checks a message's `authenticated_data` with every registered
    /// [`ExtensionHandler`], in a group whose context has `extensions`.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Check::AddOnRule`] with the first handler's
    /// reason.
    pub fn validate_authenticated_data(
        &self,
        extensions: &Extensions,
        authenticated_data: &[u8],
    ) -> Result<()> {
        self.extension_handlers()
            .try_for_each(|h| h.validate_authenticated_data(extensions, authenticated_data))
            .map_err(|reason| crate::Check::AddOnRule(reason).into())
    }

    /// Returns the body parser for a proposal type, if registered.
    #[must_use]
    pub fn proposal_parser(&self, ty: ProposalType) -> Option<BodyParser> {
        self.proposals.get(&ty).copied()
    }

    /// Returns the body parser for a credential type, if registered.
    #[must_use]
    pub fn credential_parser(&self, ty: CredentialType) -> Option<BodyParser> {
        self.credentials.get(&ty).copied()
    }

    /// Returns the body parser for a wire format, if registered.
    #[must_use]
    pub fn wire_format_parser(&self, ty: WireFormat) -> Option<BodyParser> {
        self.wire_formats.get(&ty).copied()
    }

    /// Decodes a value that must fill `bytes`, with this registry available
    /// to decoders of add-on types.
    ///
    /// # Errors
    ///
    /// Returns a [`DecodeError`] if `bytes` is malformed, has bytes left
    /// over, or uses a type code with no registered handler.
    pub fn decode<T: Decode>(&self, bytes: &[u8]) -> Result<T, DecodeError> {
        emls_codec::decode_exact_with(bytes, self)
    }
}

/// Parses an add-on body with the parser `lookup` finds in the reader's
/// registry, returning the bytes it consumed.
pub(crate) fn parse_body(
    r: &mut Reader<'_>,
    what: &'static str,
    code: u16,
    lookup: impl FnOnce(&Registry) -> Option<BodyParser>,
) -> Result<alloc::vec::Vec<u8>, DecodeError> {
    let unsupported = r.error(emls_codec::DecodeErrorKind::Unsupported { what, code });
    let parser = r
        .context::<Registry>()
        .and_then(lookup)
        .ok_or(unsupported)?;
    let start = r.rest();
    parser(r)?;
    Ok(start[..start.len() - r.remaining()].to_vec())
}
