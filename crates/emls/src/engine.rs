//! The proposal and commit engine shared by the member and hub roles
//! (RFC 9420 §12.1–§12.4).
//!
//! Everything here is pure: it reads a [`GroupState`] and returns new
//! values. [`apply_proposals`] validates a commit's proposal list and
//! applies it to a copy of the tree and group context extensions;
//! [`process_commit_public`] carries a commit through everything that
//! needs no private keys, so a hub and a member share it. The member then
//! decrypts the path and runs the key schedule.

use crate::messages::ProposalRef;
use crate::registry::{CommitCheck, EpochCheck, ProposalCheck, ProposalHandler, Registry};
use crate::registry::{LeafCheck, LeafOrigin};
use crate::{
    env::Env,
    error::{Check, Result},
    grease::is_grease,
    key_package::{check_key_package, is_default_extension},
    messages::{
        Bytes, Capabilities, Commit, Content, ExtensionType, Extensions, ExternalSender,
        GroupContext, KeyPackage, LeafNode, LeafNodeSourceData, PreSharedKeyId, Proposal,
        ProposalOrRef, ProposalType, Psk, ReInit, RequiredCapabilities, ResumptionPskUsage, Sender,
        UpdatePath,
    },
    protect::{self, AuthenticatedContent},
    state::GroupState,
    tree::{
        LeafIndex, LeafPolicy, PublicTree, is_default_proposal, meets_required, verify_leaf_node,
    },
    treekem,
};
use alloc::{
    collections::{BTreeMap, BTreeSet},
    vec::Vec,
};
use emls_codec::Encode;
use emls_crypto::{SuiteOps, labeled};

/// The `RefHash` label of a proposal reference (§5.2).
pub const PROPOSAL_REF_LABEL: &[u8] = b"MLS 1.0 Proposal Reference";

/// Computes a proposal's reference from the authenticated content that
/// carried it (§5.2).
///
/// # Errors
///
/// Returns [`Error::Encode`](crate::Error::Encode) if the content is too large to encode.
pub fn proposal_ref(ops: &dyn SuiteOps, content: &AuthenticatedContent) -> Result<ProposalRef> {
    Ok(ProposalRef(labeled::ref_hash(
        ops,
        PROPOSAL_REF_LABEL,
        &content.to_bytes()?,
    )?))
}

/// Who is committing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Committer {
    /// A member, at its leaf.
    Member(LeafIndex),
    /// A new member joining by external commit (§12.4.3.2).
    External,
}

impl Committer {
    /// The sender of proposals the committer includes by value.
    const fn sender(self) -> Sender {
        match self {
            Self::Member(l) => Sender::Member(l),
            Self::External => Sender::NewMemberCommit,
        }
    }
}

/// A proposal a commit covers, with who sent it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedProposal {
    /// The proposal's sender: the committer for proposals by value.
    pub sender: Sender,
    /// The proposal.
    pub proposal: Proposal,
    /// The proposal's `ProposalRef` (RFC 9420 §5.2), when the commit
    /// included it by reference; `None` for a proposal by value, which
    /// has none. A [`CommitPolicy`](crate::registry::CommitPolicy) can
    /// match it against a reference that another proposal or the
    /// application data names.
    pub reference: Option<ProposalRef>,
}

/// Resolves a commit's proposals: those by value come from the committer,
/// those by reference from the state's proposal cache.
///
/// # Errors
///
/// Returns [`Check::ProposalByValue`] for a proposal by value whose type
/// a commit may carry only by reference, [`Check::ExternalCommitProposals`]
/// for a reference in an external commit (§12.4.3.2: a joiner cannot judge
/// proposals sent within the group) unless the proposal's handler admits
/// it there, [`Check::UnknownProposal`] for a reference not in the
/// cache, and [`Check::DuplicateProposalRef`] for a reference listed
/// twice, before cloning it again: each reference names one proposal, and
/// a long list of one large cached proposal would otherwise cost the
/// receiver its size for every 34 bytes of commit.
pub fn resolve_proposals(
    registry: &Registry,
    state: &GroupState,
    commit: &Commit,
    committer: Committer,
) -> Result<Vec<CommittedProposal>> {
    let mut seen = BTreeSet::new();
    commit
        .proposals
        .iter()
        .map(|p| match p {
            ProposalOrRef::Proposal(proposal) => {
                check_by_value(registry, proposal)?;
                Ok(CommittedProposal {
                    sender: committer.sender(),
                    proposal: proposal.clone(),
                    reference: None,
                })
            }
            ProposalOrRef::Reference(r) => {
                let cached = state.proposals.get(r).ok_or(Check::UnknownProposal)?;
                if !seen.insert(r) {
                    return Err(Check::DuplicateProposalRef.into());
                }
                if committer == Committer::External
                    && !external_reference_allowed(registry, &cached.proposal)
                {
                    return Err(Check::ExternalCommitProposals.into());
                }
                Ok(CommittedProposal {
                    sender: cached.sender,
                    proposal: cached.proposal.clone(),
                    reference: Some(r.clone()),
                })
            }
        })
        .collect()
}

/// Returns the handler of an add-on proposal, or `None` for a built-in
/// proposal or a type with no handler.
fn add_on_handler<'r>(
    registry: &'r Registry,
    proposal: &Proposal,
) -> Option<&'r dyn ProposalHandler> {
    match proposal {
        Proposal::Other { proposal_type, .. } => registry.proposal_handler(*proposal_type),
        _ => None,
    }
}

/// Refuses a proposal carried by value whose type a commit may carry only
/// by reference.
///
/// # Errors
///
/// Returns [`Check::ProposalByValue`] for such a proposal.
pub(crate) fn check_by_value(registry: &Registry, proposal: &Proposal) -> Result<()> {
    if add_on_handler(registry, proposal).is_some_and(|h| h.by_reference_only()) {
        return Err(Check::ProposalByValue.into());
    }
    Ok(())
}

/// Whether an external commit may name `proposal` by reference: only an
/// add-on proposal allowed in external commits and only by reference.
pub(crate) fn external_reference_allowed(registry: &Registry, proposal: &Proposal) -> bool {
    add_on_handler(registry, proposal)
        .is_some_and(|h| h.external_commit_allowed() && h.by_reference_only())
}

/// Whether `proposal` is an add-on proposal that [removes its
/// sender](ProposalHandler::removes_sender).
pub(crate) fn removes_sender(registry: &Registry, proposal: &Proposal) -> bool {
    add_on_handler(registry, proposal).is_some_and(|h| h.removes_sender())
}

/// Returns the leaf a proposal from `sender` removes: a Remove's leaf, or
/// the sender's leaf for an add-on proposal that [removes its
/// sender](crate::registry::ProposalHandler::removes_sender).
///
/// # Errors
///
/// Returns [`Check::ProposalSender`] for a sender-removing proposal not
/// sent by a member.
pub(crate) fn removed_leaf(
    registry: &Registry,
    sender: Sender,
    proposal: &Proposal,
) -> Result<Option<LeafIndex>> {
    match proposal {
        Proposal::Remove(at) => Ok(Some(*at)),
        _ if removes_sender(registry, proposal) => match sender {
            Sender::Member(at) => Ok(Some(at)),
            _ => Err(Check::ProposalSender.into()),
        },
        _ => Ok(None),
    }
}

/// Checks a proposal from `sender` on its own, as the member or hub that
/// frames it or receives it can, before any commit covers it (RFC 9420
/// §12.1). These are the rules [`apply_proposals`] applies to each
/// proposal of a commit, except those that depend on the rest of the
/// commit's list, which wait for the commit:
///
/// - the group's `required_capabilities` and the extensions an add-on
///   [`ExtensionHandler`](crate::registry::ExtensionHandler) checks a
///   leaf against, which a GroupContextExtensions proposal in the same
///   commit replaces before the other proposals are checked (§12.3);
/// - an Add of a client already in the group, allowed with a Remove of
///   that client (§12.2); and the uniqueness of keys and the support of
///   credential types and proposal types across the tree the commit
///   leaves, which depend on who joins and who leaves (§12.2, §7.3);
/// - the support of the extensions of a GroupContextExtensions proposal by
///   every member, judged on the members the commit leaves (§12.1.7).
///
/// An add-on proposal is also checked by its handler's
/// [`validate`](ProposalHandler::validate), against the group as it is.
/// An Add is refused while the group is at its
/// [`Policy::max_members`](crate::state::Policy::max_members) cap; a
/// Remove in the same commit could make room, but a proposal cannot count
/// on one, so a cap is filled again by a commit carrying both.
///
/// # Errors
///
/// Returns the [`Check`] or [`Error::Tree`](crate::Error::Tree) naming the
/// rule the proposal breaks: for example [`Check::KeyPackageSignature`]
/// for an Add of a forged KeyPackage, [`Check::RemoveBlank`] for a Remove
/// of a blank leaf, [`Check::MemberCap`] for an Add to a full group, and
/// [`TreeError::LeafSignature`](crate::tree::TreeError::LeafSignature)
/// for an Update leaf with a bad signature; an add-on handler's error; or
/// [`Check::CommitPolicy`] if the application's policy refuses it.
pub(crate) fn check_proposal(
    env: &Env<'_>,
    state: &GroupState,
    sender: Sender,
    proposal: &Proposal,
) -> Result<()> {
    let context = state.context();
    let ops = env.suite(context.cipher_suite)?;
    let policy = LeafPolicy::new(
        &context.group_id,
        context.cipher_suite,
        env.registry,
        None,
        LeafCheck {
            origin: LeafOrigin::Add,
            now: env.now,
            extensions: None,
        },
        Some(&state.policy()),
    );
    check_individual(ops, env.registry, state, &policy, sender, proposal)?;
    if matches!(proposal, Proposal::Add(_)) {
        state
            .policy()
            .check_members(|| state.tree().leaves().count() + 1)?;
    }
    if let (Some(handler), Proposal::Other { body, .. }) =
        (add_on_handler(env.registry, proposal), proposal)
    {
        handler.validate(sender, body, context, state.tree())?;
    }
    env.registry.check_proposal_policy(&ProposalCheck {
        ops,
        context,
        tree: state.tree(),
        sender,
        proposal,
    })
}

/// Checks a commit's resolved proposal list `list` from `committer`,
/// which carries `authenticated_data`, with the application's
/// [`CommitPolicy`](crate::registry::CommitPolicy), against the group
/// before the commit. Call it once, on the list the commit carries, after
/// [`apply_proposals`] accepts it.
///
/// # Errors
///
/// Returns [`Check::CommitPolicy`] if the policy refuses the commit.
pub(crate) fn check_commit_policy(
    env: &Env<'_>,
    state: &GroupState,
    list: &[CommittedProposal],
    committer: Committer,
    authenticated_data: &[u8],
) -> Result<()> {
    env.registry.check_commit_policy(&CommitCheck {
        ops: env.suite(state.context().cipher_suite)?,
        context: state.context(),
        tree: state.tree(),
        committer,
        proposals: list,
        authenticated_data,
    })
}

/// Checks the rules of RFC 9420 §12.1 for one built-in proposal from
/// `sender`, with its leaves checked against `policy`: an Add's
/// KeyPackage as `policy` says, so its origin is [`LeafOrigin::Add`], and
/// an Update's leaf as [`LeafOrigin::Update`]. A GroupContextExtensions
/// proposal is checked against the group's current extensions.
///
/// # Errors
///
/// Returns the [`Check`] naming the first violated rule, or an
/// [`Error::Tree`](crate::Error::Tree) for an invalid leaf.
fn check_individual(
    ops: &dyn SuiteOps,
    registry: &Registry,
    state: &GroupState,
    policy: &LeafPolicy<'_>,
    sender: Sender,
    proposal: &Proposal,
) -> Result<()> {
    let context = state.context();
    match proposal {
        Proposal::Add(kp) => {
            if kp.version != context.version || kp.cipher_suite != context.cipher_suite {
                return Err(Check::KeyPackageSuite.into());
            }
            check_key_package(ops, kp, policy)?;
        }
        Proposal::Update(leaf) => {
            let Sender::Member(at) = sender else {
                return Err(Check::ProposalSender.into());
            };
            let current = state.tree().leaf(at).ok_or(Check::SenderLeaf)?;
            if !matches!(leaf.source, LeafNodeSourceData::Update) {
                return Err(Check::LeafSource.into());
            }
            if leaf.encryption_key == current.encryption_key {
                return Err(Check::UpdateKeyUnchanged.into());
            }
            let policy = policy.for_origin(LeafOrigin::Update);
            verify_leaf_node(ops, &policy, at, leaf)?;
            registry.validate_successor(current, leaf, &policy.check)?;
        }
        Proposal::Psk(id) => check_psk(ops, id, context.epoch)?,
        Proposal::ReInit(r) => {
            if r.version < context.version {
                return Err(Check::ReInitVersion.into());
            }
            // The successor's context must have exactly these extensions,
            // so ones no group context may have would end the group with
            // no successor possible (§11.2, §13.4).
            if r.extensions.has_duplicates() {
                return Err(Check::DuplicateExtension.into());
            }
            registry.check_group_context_extensions(&r.extensions)?;
        }
        Proposal::GroupContextExtensions(e) => {
            check_context_change(registry, &context.extensions, e)?;
        }
        Proposal::Remove(_) | Proposal::ExternalInit(_) | Proposal::Other { .. } => {}
    }
    if let Some(at) = removed_leaf(registry, sender, proposal)?
        && state.tree().leaf(at).is_none()
    {
        return Err(Check::RemoveBlank.into());
    }
    Ok(())
}

/// Checks a GroupContextExtensions proposal's `new` extensions on their
/// own and as a change from `current` (§12.1.7, §13.4, §17.3): no type
/// twice, none that does not belong in a group context, and every add-on
/// handler's rules for the change.
///
/// # Errors
///
/// Returns [`Check::DuplicateExtension`],
/// [`Check::ExtensionPlacement`], or an add-on handler's error.
fn check_context_change(registry: &Registry, current: &Extensions, new: &Extensions) -> Result<()> {
    if new.has_duplicates() {
        return Err(Check::DuplicateExtension.into());
    }
    registry.check_group_context_extensions(new)?;
    for handler in registry.extension_handlers() {
        handler.validate_change(current, new)?;
    }
    Ok(())
}

/// Checks the path leaf of an external commit that removes the leaf at
/// `removed` in `old`, the tree before the commit: the joiner is
/// resynchronizing, so its new leaf must meet the criteria of an Update
/// for the removed leaf (§12.4.3.2, §12.1.2). The caller verifies `leaf`
/// itself (§7.3), with `check`, which the successor check passes on.
///
/// Without this check and the registry's identity rule, anyone holding a
/// GroupInfo and a credential the group accepts could evict any member
/// while joining.
///
/// # Errors
///
/// Returns [`Check::RemoveBlank`] if the removed leaf is blank,
/// [`Check::UpdateKeyUnchanged`] if `leaf` keeps its encryption key, and
/// the error of [`Registry::validate_successor`] if `leaf` is not the
/// removed leaf's successor: by default, if it names another member.
pub(crate) fn check_resync_leaf(
    registry: &Registry,
    old: &PublicTree,
    removed: LeafIndex,
    leaf: &LeafNode,
    check: &LeafCheck<'_>,
) -> Result<()> {
    let removed = old.leaf(removed).ok_or(Check::RemoveBlank)?;
    if removed.encryption_key == leaf.encryption_key {
        return Err(Check::UpdateKeyUnchanged.into());
    }
    registry.validate_successor(removed, leaf, check)
}

impl AppliedProposals {
    /// Returns the provisional group context of the epoch these
    /// proposals, applied to the epoch of `context`, start: the next
    /// epoch, with the proposals' extensions. The tree hash and the
    /// transcript hash are still `context`'s, for the caller to set.
    ///
    /// # Errors
    ///
    /// Returns [`Check::LastEpoch`] if `context`'s epoch is the largest.
    pub(crate) fn next_context(&self, context: &GroupContext) -> Result<GroupContext> {
        Ok(GroupContext {
            epoch: context.epoch.checked_add(1).ok_or(Check::LastEpoch)?,
            extensions: self.extensions.clone(),
            ..context.clone()
        })
    }
}

/// The result of applying a proposal list (§12.3).
#[derive(Debug, Clone)]
pub struct AppliedProposals {
    /// The tree with the proposals applied.
    pub tree: PublicTree,
    /// The group context extensions after the proposals.
    pub extensions: Extensions,
    /// New members, at their leaves, in list order.
    pub added: Vec<(LeafIndex, KeyPackage)>,
    /// Leaves removed.
    pub removed: Vec<LeafIndex>,
    /// PSKs to inject, in list order.
    pub psks: Vec<PreSharedKeyId>,
    /// The `kem_output` of an ExternalInit proposal.
    pub external_init: Option<Bytes>,
    /// The parameters of a ReInit proposal.
    pub reinit: Option<ReInit>,
    /// Whether the commit must carry an UpdatePath (§12.4).
    pub path_required: bool,
}

/// Returns the group's `required_capabilities`, if it has one.
fn required_capabilities(extensions: &Extensions) -> Result<Option<RequiredCapabilities>> {
    Ok(extensions.decode_ext(ExtensionType::REQUIRED_CAPABILITIES)?)
}

/// Validates a commit's proposal list against RFC 9420 §12.1 and §12.2 and
/// applies it in the order of §12.3 to a copy of the state's tree and
/// extensions. The members it leaves, with an external committer's new
/// leaf, must be within the group's
/// [`Policy::max_members`](crate::state::Policy::max_members).
///
/// # Errors
///
/// Returns [`Check::MemberCap`] if the list leaves too many members, the
/// [`Check`] naming the first violated rule, an
/// [`Error::Tree`](crate::Error::Tree) for an invalid leaf or resulting tree, or an add-on
/// handler's error.
pub fn apply_proposals(
    env: &Env<'_>,
    state: &GroupState,
    list: &[CommittedProposal],
    committer: Committer,
) -> Result<AppliedProposals> {
    apply_proposals_checked(env, state, list, committer, None)
}

/// The leaf policy proposals are checked under in a group whose list
/// leaves it with `extensions`, which require `required`.
fn proposal_policy<'a>(
    env: &'a Env<'_>,
    state: &'a GroupState,
    extensions: &'a Extensions,
    required: Option<&'a RequiredCapabilities>,
) -> LeafPolicy<'a> {
    let context = state.context();
    LeafPolicy::new(
        &context.group_id,
        context.cipher_suite,
        env.registry,
        required,
        LeafCheck {
            origin: LeafOrigin::Add,
            now: env.now,
            extensions: Some(extensions),
        },
        Some(&state.policy()),
    )
}

/// Checks `proposal` from `sender` on its own, as [`apply_proposals`]
/// checks each proposal of a list that leaves the group's extensions as
/// `extensions`: what does not depend on the rest of the list.
///
/// # Errors
///
/// Returns the first failed check.
pub(crate) fn check_individually(
    env: &Env<'_>,
    state: &GroupState,
    extensions: &Extensions,
    sender: Sender,
    proposal: &Proposal,
) -> Result<()> {
    let ops = env.suite(state.context().cipher_suite)?;
    let required = required_capabilities(extensions)?;
    let policy = proposal_policy(env, state, extensions, required.as_ref());
    check_individual(ops, env.registry, state, &policy, sender, proposal)
}

/// [`apply_proposals`], skipping the checks of each proposal on its own
/// when the list leaves the group's extensions as `checked`, under which
/// the caller has already run [`check_individually`] on every proposal of
/// the list but its GroupContextExtensions. A committer trying many lists
/// drawn from one set of proposals checks each proposal once.
///
/// # Errors
///
/// Returns the errors of [`apply_proposals`].
pub(crate) fn apply_proposals_checked(
    env: &Env<'_>,
    state: &GroupState,
    list: &[CommittedProposal],
    committer: Committer,
    checked: Option<&Extensions>,
) -> Result<AppliedProposals> {
    let context = state.context();
    let ops = env.suite(context.cipher_suite)?;
    check_list_rules(env.registry, state, list, committer)?;

    // §12.3 step 1: the new extensions govern the rest of the list.
    let mut extensions = context.extensions.clone();
    for p in list {
        if let Proposal::GroupContextExtensions(e) = &p.proposal {
            check_context_change(env.registry, &context.extensions, e)?;
            extensions = e.clone();
        }
    }
    let required = required_capabilities(&extensions)?;
    if checked != Some(&extensions) {
        let policy = proposal_policy(env, state, &extensions, required.as_ref());
        for p in list {
            if !matches!(p.proposal, Proposal::GroupContextExtensions(_)) {
                check_individual(ops, env.registry, state, &policy, p.sender, &p.proposal)?;
            }
        }
    }

    let old = state.tree();
    let mut tree = old.clone();
    let mut removed = Vec::new();
    for p in list {
        if let (Proposal::Update(leaf), Sender::Member(at)) = (&p.proposal, p.sender) {
            tree.update_leaf(at, (**leaf).clone())?;
        }
    }
    for p in list {
        if let Some(at) = removed_leaf(env.registry, p.sender, &p.proposal)? {
            removed.push(at);
        }
    }
    for at in &removed {
        tree.remove_leaf(*at)?;
    }

    let mut added = Vec::new();
    let mut psks = Vec::new();
    let mut external_init = None;
    let mut reinit = None;
    let mut path_required = list.is_empty() || committer == Committer::External;
    for p in list {
        match &p.proposal {
            Proposal::Add(kp) => {
                let at = tree.add_leaf(kp.leaf_node.clone())?;
                added.push((at, (**kp).clone()));
            }
            Proposal::Psk(id) => psks.push(id.clone()),
            Proposal::ExternalInit(kem_output) => external_init = Some(kem_output.clone()),
            Proposal::ReInit(r) => reinit = Some(r.clone()),
            Proposal::Update(_) | Proposal::Remove(_) | Proposal::GroupContextExtensions(_) => {
                path_required = true;
            }
            Proposal::Other { .. } => {}
        }
    }

    // Add-on proposals: validated against the group before the commit and
    // applied after the built-in steps, a type at a time by the handlers'
    // processing order, types of equal order in the order each first
    // appears, each type's proposals in list order.
    let leaving: BTreeSet<LeafIndex> = removed.iter().copied().collect();
    let mut by_type: Vec<(ProposalType, Vec<AddOnProposal<'_>>)> = Vec::new();
    // Each type's place in `by_type`, so a long list of add-on proposals
    // costs a lookup each, and the members' capabilities, which depend
    // only on the type, are scanned once per type.
    let mut index: BTreeMap<ProposalType, usize> = BTreeMap::new();
    for p in list {
        if let Proposal::Other {
            proposal_type,
            body,
        } = &p.proposal
        {
            let at = match index.get(proposal_type) {
                Some(&at) => at,
                None => {
                    if !is_default_proposal(*proposal_type)
                        && old
                            .leaves()
                            .filter(|(i, _)| !leaving.contains(i))
                            .any(|(_, l)| !l.capabilities.proposals.contains(proposal_type))
                    {
                        return Err(Check::UnsupportedProposal.into());
                    }
                    by_type.push((*proposal_type, Vec::new()));
                    index.insert(*proposal_type, by_type.len() - 1);
                    by_type.len() - 1
                }
            };
            by_type[at].1.push((p.sender, body.as_slice()));
        }
    }
    by_type.sort_by_key(|(t, _)| {
        env.registry
            .proposal_handler(*t)
            .map_or(u8::MAX, |h| h.processing_order())
    });
    for (proposal_type, items) in &by_type {
        let handler = env
            .registry
            .proposal_handler(*proposal_type)
            .ok_or(Check::UnsupportedProposal)?;
        handler.apply_all(items, context, old, &mut tree, &mut extensions)?;
        path_required |= handler.requires_path();
    }

    // An external committer's leaf joins with the path, after the list.
    state
        .policy()
        .check_members(|| tree.leaves().count() + usize::from(committer == Committer::External))?;
    check_resulting_tree(&tree, &extensions, required.as_ref())?;
    env.registry.validate_group(&extensions, &tree)?;
    Ok(AppliedProposals {
        tree,
        extensions,
        added,
        removed,
        psks,
        external_init,
        reinit,
        path_required,
    })
}

/// Checks a PreSharedKey proposal (§12.1.4).
fn check_psk(ops: &dyn SuiteOps, id: &PreSharedKeyId, epoch: u64) -> Result<()> {
    // A reinit or branch PSK belongs only to the first commit of the group
    // it creates (§12.1.4): the commit out of epoch 0.
    if let Psk::Resumption { usage, .. } = id.psk
        && usage != ResumptionPskUsage::Application
        && epoch != 0
    {
        return Err(Check::PskUsage.into());
    }
    if id.psk_nonce.len() != ops.hash_len() {
        return Err(Check::PskNonce.into());
    }
    Ok(())
}

/// An add-on proposal's sender and encoded body, as handed to its
/// handler's [`apply_all`](crate::registry::ProposalHandler::apply_all).
type AddOnProposal<'a> = (Sender, &'a [u8]);

/// Checks the list-level rules of §12.2 that need no cryptography.
fn check_list_rules(
    registry: &Registry,
    state: &GroupState,
    list: &[CommittedProposal],
    committer: Committer,
) -> Result<()> {
    let count = |ty: ProposalType| {
        list.iter()
            .filter(|p| p.proposal.proposal_type() == ty)
            .count()
    };
    if committer == Committer::External {
        let only_allowed = list.iter().all(|p| match &p.proposal {
            Proposal::ExternalInit(_) | Proposal::Remove(_) | Proposal::Psk(_) => true,
            Proposal::Other { proposal_type, .. } => registry
                .proposal_handler(*proposal_type)
                .is_some_and(|h| h.external_commit_allowed()),
            _ => false,
        });
        if !only_allowed
            || count(ProposalType::EXTERNAL_INIT) != 1
            || count(ProposalType::REMOVE) > 1
        {
            return Err(Check::ExternalCommitProposals.into());
        }
    } else if count(ProposalType::EXTERNAL_INIT) > 0 {
        return Err(Check::ExternalInitInRegularCommit.into());
    }

    let mut touched = BTreeSet::new();
    let mut psk_ids = BTreeSet::new();
    let mut add_keys = BTreeSet::new();
    let mut removed = BTreeSet::new();
    // The signature keys of the members that stay, built on the first
    // Add, so a batch of Adds scans the tree once rather than per Add.
    let mut staying: Option<BTreeSet<&[u8]>> = None;
    for p in list {
        if let Some(at) = removed_leaf(registry, p.sender, &p.proposal)? {
            if committer == Committer::Member(at) {
                return Err(Check::CommitterRemoved.into());
            }
            if !touched.insert(at) {
                return Err(Check::DuplicateLeafChange.into());
            }
            removed.insert(at);
        }
    }
    for p in list {
        match &p.proposal {
            Proposal::Update(_) => {
                let Sender::Member(at) = p.sender else {
                    return Err(Check::ProposalSender.into());
                };
                if committer == Committer::Member(at) {
                    return Err(Check::CommitterUpdate.into());
                }
                if !touched.insert(at) {
                    return Err(Check::DuplicateLeafChange.into());
                }
            }
            Proposal::Add(kp) => {
                let key = &kp.leaf_node.signature_key;
                if !add_keys.insert(key.clone()) {
                    return Err(Check::DuplicateAdd.into());
                }
                let staying = staying.get_or_insert_with(|| {
                    state
                        .tree()
                        .leaves()
                        .filter(|(i, _)| !removed.contains(i))
                        .map(|(_, l)| l.signature_key.as_slice())
                        .collect()
                });
                if staying.contains(key.as_slice()) {
                    return Err(Check::AddExistingMember.into());
                }
            }
            Proposal::Psk(id) if !psk_ids.insert(id) => {
                return Err(Check::DuplicatePsk.into());
            }
            _ => {}
        }
    }
    if count(ProposalType::GROUP_CONTEXT_EXTENSIONS) > 1 {
        return Err(Check::MultipleGroupContextExtensions.into());
    }
    if count(ProposalType::REINIT) > 0 && list.len() > 1 {
        return Err(Check::ReInitNotAlone.into());
    }
    let linking = list
        .iter()
        .filter(|p| {
            matches!(
                &p.proposal,
                Proposal::Psk(PreSharedKeyId {
                    psk: Psk::Resumption { usage, .. },
                    ..
                }) if *usage != ResumptionPskUsage::Application
            )
        })
        .count();
    // A reinit or branch PSK belongs only in the first commit of the new
    // group, made by a member of the old one, whose Welcome each joiner
    // checks against the old group (§11.2, §11.3, §12.4.3.1). An external
    // commit into epoch 0 sends no Welcome, so nobody would check the
    // link: it is one of the "other contexts" those PSKs "MUST NOT be
    // used in".
    if linking > 1 || (linking > 0 && committer == Committer::External) {
        return Err(Check::PskUsage.into());
    }
    Ok(())
}

/// Checks the tree a commit produces (§12.2, last rule): unique keys,
/// every leaf supporting every credential type in use and the group's
/// required capabilities and context extensions. Leaves were validated
/// individually when they entered the tree, so no signature is checked
/// again here.
fn check_resulting_tree(
    tree: &PublicTree,
    extensions: &Extensions,
    required: Option<&RequiredCapabilities>,
) -> Result<()> {
    tree.verify_unique_keys()?;
    let mut in_use: Vec<_> = tree
        .leaves()
        .map(|(_, l)| l.credential.credential_type())
        .collect();
    in_use.sort_unstable();
    in_use.dedup();
    for (i, leaf) in tree.leaves() {
        let caps = &leaf.capabilities;
        if !in_use.iter().all(|t| caps.credentials.contains(t)) {
            return Err(crate::tree::TreeError::CredentialType(i).into());
        }
        if required.is_some_and(|r| !meets_required(leaf, r)) {
            return Err(crate::tree::TreeError::Capability(i).into());
        }
    }
    check_extensions_listed(tree, extensions)
}

/// Checks that every leaf of `tree` lists each group context extension in
/// `extensions` that is not one of RFC 9420's own. RFC 9420 §13.4: "an
/// extension in use by the group MUST be supported by all members of the
/// group", and a leaf's capabilities are how a member says what it
/// supports.
///
/// # Errors
///
/// Returns [`Check::ExtensionNotSupported`] if a leaf does not list one.
pub(crate) fn check_extensions_listed(tree: &PublicTree, extensions: &Extensions) -> Result<()> {
    for (_, leaf) in tree.leaves() {
        if !crate::tree::all_listed(
            extensions.types().filter(|t| !is_default_extension(*t)),
            &leaf.capabilities.extensions,
        ) {
            return Err(Check::ExtensionNotSupported.into());
        }
    }
    Ok(())
}

/// Checks that this client supports every group context extension in
/// `extensions`, judging by `capabilities`, its own leaf's: RFC 9420's
/// own types, and the types it lists that are not GREASE values.
///
/// A client's leaf may list GREASE values it does not support, which a
/// receiver must ignore; but RFC 9420 §13.5: "When comparing lists of
/// capabilities to identify mutually supported capabilities, clients MUST
/// represent their own capabilities with a list containing only the
/// capabilities actually supported, without any GREASE values." So a
/// client never counts a GREASE type in its own capabilities as support.
///
/// # Errors
///
/// Returns [`Check::ExtensionNotSupported`] for the first extension the
/// client does not support.
pub(crate) fn check_own_support(
    capabilities: &Capabilities,
    extensions: &Extensions,
) -> Result<()> {
    if extensions.types().any(|t| {
        !is_default_extension(t) && (is_grease(t.0) || !capabilities.extensions.contains(&t))
    }) {
        return Err(Check::ExtensionNotSupported.into());
    }
    Ok(())
}

/// A commit carried through every step that needs no private key.
#[derive(Debug, Clone)]
pub struct PublicCommit {
    /// The committer's leaf in the new tree.
    pub committer: LeafIndex,
    /// Whether the committer joined by this commit (§12.4.3.2).
    pub external: bool,
    /// The proposals the commit applies, in its order, with their
    /// senders.
    pub proposals: Vec<CommittedProposal>,
    /// The applied proposals. `applied.tree` is the tree the path was
    /// merged into: the proposals' tree, plus an external committer's new
    /// leaf. Path secrets are decrypted against it.
    pub applied: AppliedProposals,
    /// The tree after the commit, path included.
    pub tree: PublicTree,
    /// The encoded provisional group context, which encrypts the path.
    pub provisional_context: Bytes,
    /// The new epoch's group context.
    pub context: GroupContext,
    /// The new epoch's interim transcript hash.
    pub interim_transcript_hash: Bytes,
}

/// Validates and applies a commit whose signature has been verified,
/// stopping short of the key schedule (§12.4.2). `content` must carry a
/// Commit and a confirmation tag; checking the tag needs the new epoch's
/// keys and is left to the member.
///
/// # Errors
///
/// Returns the [`Check`] naming the first violated rule, the errors of
/// [`apply_proposals`], or [`Check::CommitPolicy`] if the application's
/// policy refuses the commit.
pub fn process_commit_public(
    env: &Env<'_>,
    state: &GroupState,
    content: &AuthenticatedContent,
) -> Result<PublicCommit> {
    let context = state.context();
    let ops = env.suite(context.cipher_suite)?;
    let Content::Commit(commit) = &content.content.content else {
        return Err(Check::ContentType.into());
    };
    let confirmation_tag = content
        .auth
        .confirmation_tag
        .as_ref()
        .ok_or(Check::ConfirmationTag)?;
    let committer = match content.content.sender {
        Sender::Member(l) if state.tree().leaf(l).is_some() => Committer::Member(l),
        Sender::NewMemberCommit => Committer::External,
        _ => return Err(Check::SenderLeaf.into()),
    };
    let list = resolve_proposals(env.registry, state, commit, committer)?;
    let mut applied = apply_proposals(env, state, &list, committer)?;
    check_commit_policy(
        env,
        state,
        &list,
        committer,
        &content.content.authenticated_data,
    )?;
    if applied.path_required && commit.path.is_none() {
        return Err(Check::PathRequired.into());
    }

    let mut extensions_context = applied.next_context(context)?;
    // Two trees: `applied.tree`, the one the path is merged into, and the
    // result. A path-less commit's result is a copy.
    let (committer_leaf, mut tree) = match (&commit.path, committer) {
        (None, Committer::Member(l)) => (l, applied.tree.clone()),
        (None, Committer::External) => return Err(Check::PathRequired.into()),
        (Some(path), _) => {
            let at = match committer {
                Committer::Member(l) => {
                    check_path_keys(ops, &applied.tree, Some(l), path)?;
                    l
                }
                Committer::External => {
                    check_path_keys(ops, &applied.tree, None, path)?;
                    applied.tree.add_leaf(path.leaf_node.clone())?
                }
            };
            let required = required_capabilities(&applied.extensions)?;
            let policy = LeafPolicy::new(
                &context.group_id,
                context.cipher_suite,
                env.registry,
                required.as_ref(),
                LeafCheck {
                    origin: match committer {
                        Committer::Member(_) => LeafOrigin::Commit,
                        Committer::External => LeafOrigin::ExternalCommit,
                    },
                    now: env.now,
                    extensions: Some(&applied.extensions),
                },
                None,
            );
            verify_leaf_node(ops, &policy, at, &path.leaf_node)?;
            match committer {
                Committer::Member(l) => {
                    let old = applied.tree.leaf(l).ok_or(Check::SenderLeaf)?;
                    env.registry
                        .validate_successor(old, &path.leaf_node, &policy.check)?;
                }
                Committer::External => {
                    // An external commit's only Remove is by value
                    // (§12.4.3.2); a leaf removed by an add-on proposal
                    // by reference is its sender's, not the joiner's.
                    for p in &list {
                        if let Proposal::Remove(at) = p.proposal {
                            check_resync_leaf(
                                env.registry,
                                state.tree(),
                                at,
                                &path.leaf_node,
                                &policy.check,
                            )?;
                        }
                    }
                }
            }
            let added: Vec<LeafIndex> = applied.added.iter().map(|(l, _)| *l).collect();
            let merged = treekem::merge_update_path(ops, &applied.tree, at, path, &added)?;
            check_merged_tree(env.registry, &merged, &applied.extensions)?;
            (at, merged)
        }
    };

    env.registry.validate_epoch(&EpochCheck {
        ops,
        now: env.now,
        cipher_suite: context.cipher_suite,
        previous: Some(&context.extensions),
        extensions: &applied.extensions,
        tree: &tree,
        commit: Some(CommitCheck {
            ops,
            context: state.context(),
            tree: state.tree(),
            committer,
            proposals: &list,
            authenticated_data: &content.content.authenticated_data,
        }),
    })?;
    extensions_context.tree_hash = tree.cache_tree_hash(ops)?;
    let provisional_context = extensions_context.to_bytes()?;
    let confirmed =
        protect::confirmed_transcript_hash(ops, &state.core.interim_transcript_hash, content)?;
    let interim = protect::interim_transcript_hash(ops, &confirmed, confirmation_tag)?;
    let mut new_context = extensions_context;
    new_context.confirmed_transcript_hash = confirmed;
    Ok(PublicCommit {
        committer: committer_leaf,
        external: committer == Committer::External,
        proposals: list,
        applied,
        tree,
        provisional_context,
        context: new_context,
        interim_transcript_hash: interim,
    })
}

/// Checks the keys of `path`, from `member`'s leaf or, for `None`, an
/// external joiner, against `tree`, the tree with the commit's proposals
/// applied: a member's new leaf key differs from its old one (§12.4.2),
/// and no key of the path is in the tree. Run by receivers and by the
/// committer on the path it built, so that it never sends a commit every
/// receiver refuses.
///
/// # Errors
///
/// Returns [`Check::SenderLeaf`] if `member`'s leaf is blank,
/// [`Check::UpdateKeyUnchanged`] if its key is unchanged,
/// [`Check::PathKeyReused`] if a key of the path is in `tree`, and
/// [`Check::UnusableKey`] if a parent key of the path cannot be
/// encrypted to (the leaf's is checked with the leaf).
pub(crate) fn check_path_keys(
    ops: &dyn SuiteOps,
    tree: &PublicTree,
    member: Option<LeafIndex>,
    path: &UpdatePath,
) -> Result<()> {
    for node in &path.nodes {
        ops.kem_check_public_key(&node.encryption_key)
            .map_err(|_| crate::Error::Check(Check::UnusableKey))?;
    }
    if let Some(l) = member {
        let current = tree.leaf(l).ok_or(Check::SenderLeaf)?;
        if current.encryption_key == path.leaf_node.encryption_key {
            return Err(Check::UpdateKeyUnchanged.into());
        }
    }
    check_path_keys_fresh(tree, path)
}

/// Checks `merged`, the tree with a commit's UpdatePath merged, as every
/// receiver does: [`check_resulting_tree`] with the new epoch's
/// `extensions`, and the add-ons' group rules. Run by receivers and by
/// the committer on the tree it built.
///
/// # Errors
///
/// Returns the errors of [`check_resulting_tree`] and of
/// [`Registry::validate_group`].
pub(crate) fn check_merged_tree(
    registry: &Registry,
    merged: &PublicTree,
    extensions: &Extensions,
) -> Result<()> {
    let required = required_capabilities(extensions)?;
    check_resulting_tree(merged, extensions, required.as_ref())?;
    registry.validate_group(extensions, merged)
}

/// Checks that no public key in `path` is in `tree`, the tree with the
/// commit's proposals applied (§12.4.2: "none of the public keys in the
/// UpdatePath appear in any node of the new ratchet tree"): the leaf's key
/// as well as the parents'. A key of a node the merge replaces would not
/// show in the merged tree, so the tree before the path is checked.
///
/// # Errors
///
/// Returns [`Check::PathKeyReused`] if one is.
fn check_path_keys_fresh(tree: &PublicTree, path: &UpdatePath) -> Result<()> {
    let existing: BTreeSet<&[u8]> = tree
        .leaves()
        .map(|(_, l)| l.encryption_key.as_slice())
        .chain(tree.parents().map(|(_, p)| p.encryption_key.as_slice()))
        .collect();
    if path
        .nodes
        .iter()
        .map(|n| &n.encryption_key)
        .chain(core::iter::once(&path.leaf_node.encryption_key))
        .any(|k| existing.contains(k.as_slice()))
    {
        return Err(Check::PathKeyReused.into());
    }
    Ok(())
}

/// Returns the signature key that must have signed `content` (§6.1): the
/// sender's leaf key, a listed external sender's key, or the new member's
/// own key from its commit path or Add. `registry` decodes external
/// senders' credentials of add-on types.
///
/// # Errors
///
/// Returns [`Check::SenderLeaf`] for an unknown sender,
/// [`Check::ProposalSender`] or [`Check::PathRequired`] for content a new
/// member cannot send, and [`Error::Decode`](crate::Error::Decode) for a malformed
/// `external_senders` extension.
pub fn sender_signature_key(
    registry: &Registry,
    state: &GroupState,
    content: &AuthenticatedContent,
) -> Result<Bytes> {
    match content.content.sender {
        Sender::Member(l) => Ok(state
            .tree()
            .leaf(l)
            .ok_or(Check::SenderLeaf)?
            .signature_key
            .clone()),
        Sender::External(i) => {
            let senders: Vec<ExternalSender> = state
                .context()
                .extensions
                .decode_ext_with(ExtensionType::EXTERNAL_SENDERS, registry)?
                .ok_or(Check::SenderLeaf)?;
            Ok(senders
                .get(i as usize)
                .ok_or(Check::SenderLeaf)?
                .signature_key
                .clone())
        }
        Sender::NewMemberCommit => match &content.content.content {
            Content::Commit(c) => Ok(c
                .path
                .as_ref()
                .ok_or(Check::PathRequired)?
                .leaf_node
                .signature_key
                .clone()),
            _ => Err(Check::ProposalSender.into()),
        },
        Sender::NewMemberProposal => match &content.content.content {
            Content::Proposal(Proposal::Add(kp)) => Ok(kp.leaf_node.signature_key.clone()),
            _ => Err(Check::ProposalSender.into()),
        },
    }
}

#[cfg(test)]
mod tests;
