//! The hub role: a server that follows a group without any of its keys
//! (design §6).
//!
//! A [`HubGroup`] validates PublicMessage handshakes with the same engine a
//! member uses, tracks the tree, context and cached proposals, keeps the
//! latest GroupInfo, and can send proposals as one of the group's external
//! senders. Validation takes `&self` and returns a [`Staged`] verdict, so a
//! caller can validate many messages concurrently and apply only those it
//! accepts; nothing is written for a rejected message. Everything the hub
//! needs, policy included, is in its persisted parts.
//!
//! A hub cannot check membership tags or confirmation tags, which need the
//! epoch's secrets; it checks signatures and every rule of RFC 9420 §12.
//! PrivateMessages are opaque to it: it can only check their group and
//! epoch, and a group whose commits are private cannot be followed.
//!
//! What that leaves a delivery service to handle (RFC 9750 §5.3):
//!
//! - A PrivateMessage commit is [`Verdict::Opaque`]: the hub does not
//!   move to the next epoch, so it refuses every later PublicMessage as
//!   from a future epoch. A group a hub follows sends its commits as
//!   PublicMessages.
//! - A PrivateMessage proposal is not cached, so a PublicMessage commit
//!   naming it is refused as naming an unknown proposal. Members send
//!   proposals as PublicMessages too.
//! - An unchecked confirmation tag lets a commit that is valid in every
//!   other respect but carries a wrong tag through: members refuse it and
//!   the hub moves to an epoch they never reach, so the group is stuck
//!   until a member commits again from the epoch they hold, which the hub
//!   refuses as from a past epoch. A delivery service that sees members
//!   refuse a commit the hub accepted rebuilds the hub from a member's
//!   GroupInfo.

use crate::messages::ProposalRef;
use crate::vec_map::VecMap;
use crate::{
    engine,
    env::Env,
    error::{Check, Result},
    group::{check_proposal_sender, external::observe},
    messages::{
        Bytes, Content, FramedContent, FramedContentAuthData, GroupInfo, MlsMessage,
        MlsMessageBody, Proposal, ProtocolVersion, RatchetTree, Sender, WireFormat,
    },
    protect::{self, AuthenticatedContent},
    registry::Registry,
    state::{
        self, CachedProposal, Changes, Core, Delta, GroupState, PartKey, Policy, Transaction,
        VerifyingKeys,
    },
    step::{self, SignRequest},
    tree::LeafIndex,
    welcome,
};
use alloc::{boxed::Box, vec::Vec};

/// A group as a hub follows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubGroup {
    /// The keyless state.
    state: GroupState,
}

/// What a validated message is.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verdict {
    /// A valid proposal, to be cached under its reference.
    #[non_exhaustive]
    Proposal {
        /// Its reference.
        reference: ProposalRef,
        /// Its sender.
        sender: Sender,
    },
    /// A valid commit starting a new epoch.
    #[non_exhaustive]
    Commit {
        /// The new epoch.
        epoch: u64,
        /// The committer's leaf in the new epoch, which signs its
        /// GroupInfo.
        committer: LeafIndex,
        /// Whether the commit was an external commit, the committer
        /// joining by it.
        external: bool,
        /// The commit message's authenticated data.
        authenticated_data: Bytes,
        /// Members added, at their leaves.
        added: Vec<LeafIndex>,
        /// Leaves removed.
        removed: Vec<LeafIndex>,
        /// Every proposal the commit applies, in its order, with its
        /// sender, as
        /// [`Received::Commit::proposals`](crate::group::Received::Commit::proposals)
        /// reports them.
        proposals: Vec<engine::CommittedProposal>,
    },
    /// A PrivateMessage for the current epoch, whose content the hub
    /// cannot see.
    Opaque {
        /// The content type it declares.
        content_type: crate::messages::ContentType,
    },
}

/// A validated message and the state it leads to, for
/// [`HubGroup::apply`].
#[derive(Debug, Clone)]
pub struct Staged {
    /// The verdict.
    pub verdict: Verdict,
    /// The group the message was validated in.
    group_id: Bytes,
    /// The epoch the message was validated in.
    base_epoch: u64,
    /// What applying the message changes.
    effect: Effect,
}

/// What applying a validated message changes.
#[derive(Debug, Clone)]
enum Effect {
    /// Nothing: the message is opaque to the hub.
    None,
    /// A proposal joins the cache. Proposals validated in the same epoch
    /// are independent, so any number of them can be applied in any order.
    Cache(ProposalRef, CachedProposal),
    /// A commit replaces the state with the next epoch's.
    Replace(Box<GroupState>),
}

/// Checks `gi`, given with a commit, as the GroupInfo of the epoch the
/// commit starts: the epoch's group context, confirmation tag and tree,
/// signed by the committer, with its extensions well formed.
///
/// # Errors
///
/// Returns [`Check::GroupInfoMismatch`] if `gi` is for another epoch,
/// another committer or carries another tree, [`Check::SenderLeaf`] if its
/// signer is not a member, and the errors of the extension and signature
/// checks.
fn check_commit_group_info(
    env: &Env<'_>,
    ops: &dyn emls_crypto::SuiteOps,
    gi: &GroupInfo,
    (context, tag, tree): (
        &crate::messages::GroupContext,
        &[u8],
        &crate::tree::PublicTree,
    ),
    committer: LeafIndex,
) -> Result<()> {
    crate::group::check_group_info_extensions(gi)?;
    if gi.group_context != *context || gi.confirmation_tag != tag || gi.signer != committer {
        return Err(Check::GroupInfoMismatch.into());
    }
    let signer = tree.leaf(gi.signer).ok_or(Check::SenderLeaf)?;
    welcome::verify_group_info_signature(ops, gi, &signer.signature_key)?;
    // The hub keeps this GroupInfo for external joiners, who prefer its
    // tree to any other: one that is not the commit's would fail every
    // external join until the next commit (§12.4.3.3).
    let embedded: Option<RatchetTree> = gi
        .extensions
        .decode_ext_with(crate::messages::ExtensionType::RATCHET_TREE, env.registry)?;
    if embedded.is_some_and(|t| t.0 != tree.message_nodes()) {
        return Err(Check::GroupInfoMismatch.into());
    }
    Ok(())
}

impl Staged {
    /// Returns the state of the epoch a validated commit starts, before
    /// it is applied, or `None` for any other message. A delivery service
    /// that receives the commit's GroupInfo in a compressed form, such as
    /// `emls-ratchet-tree-options`' `PartialGroupInfo`, rebuilds it
    /// against this state and gives it to [`Self::set_group_info`].
    #[must_use]
    pub fn state(&self) -> Option<&GroupState> {
        match &self.effect {
            Effect::Replace(next) => Some(next),
            Effect::None | Effect::Cache(..) => None,
        }
    }

    /// Sets the GroupInfo the hub keeps for the epoch a validated commit
    /// starts, after the checks [`HubGroup::validate`] makes of one given
    /// with the commit.
    ///
    /// # Errors
    ///
    /// Returns [`Check::GroupInfoMismatch`] if the staged message is not a
    /// commit, or if `group_info` is not the new epoch's or carries
    /// another tree, and the errors of its extension and signature checks.
    /// The staged commit is then unchanged.
    pub fn set_group_info(&mut self, env: &Env<'_>, group_info: GroupInfo) -> Result<()> {
        let (Effect::Replace(next), Verdict::Commit { committer, .. }) =
            (&mut self.effect, &self.verdict)
        else {
            return Err(Check::GroupInfoMismatch.into());
        };
        let ops = env.suite(next.context().cipher_suite)?;
        check_commit_group_info(
            env,
            ops,
            &group_info,
            (next.context(), next.confirmation_tag(), next.tree()),
            *committer,
        )?;
        next.group_info = Some(Box::new(group_info));
        Ok(())
    }
}

impl HubGroup {
    /// Starts following a group from a signed GroupInfo and its tree,
    /// which must be in the GroupInfo or given. Returns the group and
    /// every part to write.
    ///
    /// # Errors
    ///
    /// Returns the error of the first failed check of the GroupInfo
    /// signature, the tree or its hash, [`Check::DuplicateExtension`] if
    /// the GroupInfo or its group context lists an extension type twice,
    /// [`Check::ExtensionNotSupported`] if a leaf does not list a group
    /// context extension (§13.4), and [`Check::MemberCap`] if the group
    /// has more members than `policy` allows.
    pub fn from_group_info(
        env: &Env<'_>,
        group_info: &GroupInfo,
        ratchet_tree: Option<&RatchetTree>,
        policy: Policy,
    ) -> Result<(Self, Changes)> {
        let mut state = observe(env, group_info, ratchet_tree, policy)?;
        state.group_info = Some(Box::new(group_info.clone()));
        let changes = state.to_parts()?;
        Ok((Self { state }, changes))
    }

    /// Rebuilds a hub group from stored parts.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`GroupState::from_parts`], and
    /// [`crate::Error::CorruptState`] if the parts hold a member's keys.
    pub fn from_parts<'a>(
        parts: impl IntoIterator<Item = (&'a PartKey, &'a [u8])>,
        registry: &Registry,
    ) -> Result<Self> {
        let state = GroupState::from_parts(parts, registry)?;
        if state.private.is_some() || state.own_leaf().is_some() {
            return Err(crate::Error::CorruptState("a hub holds no member keys"));
        }
        Ok(Self { state })
    }

    /// Returns the state.
    #[must_use]
    pub const fn state(&self) -> &GroupState {
        &self.state
    }

    /// Validates a message against the current state without changing
    /// it. A commit may come with the GroupInfo its committer made for the
    /// new epoch, which is checked against the commit and kept.
    ///
    /// # Errors
    ///
    /// Returns the error of the first failed check; the message must then
    /// be rejected. A proposal is checked, as a member receiving it checks
    /// it, against the rules RFC 9420 §12.1 sets for it on its own: see
    /// [`Group::prepare_process`](crate::group::Group::prepare_process).
    /// The application's [`CommitPolicy`](crate::registry::CommitPolicy)
    /// sees proposals and commits as a member's does, and its refusal is
    /// [`Check::CommitPolicy`].
    pub fn validate(
        &self,
        env: &Env<'_>,
        message: &MlsMessage,
        group_info: Option<&GroupInfo>,
    ) -> Result<Staged> {
        self.validate_as(env, message, group_info, None)
    }

    /// Validates a message as [`HubGroup::validate`] does, also reading a
    /// message in an add-on wire format with `receiver_key`, the hub's key
    /// material for that wire format (for SemiPrivateMessage, its external
    /// receiver private key). Its registered
    /// [`FrameHandler`](crate::registry::FrameHandler) decides what the
    /// key means.
    ///
    /// # Errors
    ///
    /// Returns [`Check::UnsupportedWireFormat`] for an add-on wire format
    /// with no handler, or when no key is given, and otherwise the error of
    /// the first failed check.
    pub fn validate_as(
        &self,
        env: &Env<'_>,
        message: &MlsMessage,
        group_info: Option<&GroupInfo>,
        receiver_key: Option<&[u8]>,
    ) -> Result<Staged> {
        let state = &self.state;
        let context = state.context();
        let ops = env.suite(context.cipher_suite)?;
        if message.version != context.version {
            return Err(Check::Version.into());
        }
        let staged = |verdict, effect| Staged {
            verdict,
            group_id: context.group_id.clone(),
            base_epoch: state.epoch(),
            effect,
        };
        let content = match &message.body {
            MlsMessageBody::PublicMessage(pm) => {
                if pm.content.epoch < context.epoch
                    && pm.content.group_id == context.group_id
                    && matches!(pm.content.content, Content::Commit(_))
                    && pm.auth.confirmation_tag.as_deref() == Some(state.confirmation_tag())
                {
                    return Err(Check::DuplicateCommit.into());
                }
                protect::unprotect_public(ops, pm, context, None)?
            }
            MlsMessageBody::PrivateMessage(pm) => {
                if pm.group_id != context.group_id {
                    return Err(Check::GroupId.into());
                }
                protect::same_epoch(pm.epoch, context.epoch)?;
                return Ok(staged(
                    Verdict::Opaque {
                        content_type: pm.content_type,
                    },
                    Effect::None,
                ));
            }
            MlsMessageBody::Other { wire_format, body } => {
                let handler = env
                    .registry
                    .frame_handler(*wire_format)
                    .ok_or(Check::UnsupportedWireFormat)?;
                let key = receiver_key.ok_or(Check::UnsupportedWireFormat)?;
                let content = handler.unprotect_external(ops, context, body, key, env.registry)?;
                crate::group::check_framed(&content, *wire_format, context)?;
                content
            }
            _ => return Err(Check::WrongMessageType.into()),
        };
        let key = engine::sender_signature_key(env.registry, state, &content)?;
        protect::verify_signature(ops, &content, context, &key)?;
        env.registry.validate_authenticated_data(
            &context.extensions,
            &content.content.authenticated_data,
        )?;
        match &content.content.content {
            // RFC 9420 §11.2: after a ReInit is committed, the group takes
            // no further handshakes, and members refuse them too.
            Content::Proposal(_) | Content::Commit(_) if state.core.reinit.is_some() => {
                Err(Check::Reinitialized.into())
            }
            Content::Proposal(p) => {
                check_proposal_sender(env, content.content.sender, p, content.wire_format)?;
                engine::check_proposal(env, state, content.content.sender, p)?;
                let reference = engine::proposal_ref(ops, &content)?;
                crate::group::admit_proposal(state, content.content.sender, &reference)?;
                let cached = CachedProposal {
                    sender: content.content.sender,
                    proposal: p.clone(),
                    arrival: state.next_arrival(),
                };
                Ok(staged(
                    Verdict::Proposal {
                        reference: reference.clone(),
                        sender: content.content.sender,
                    },
                    Effect::Cache(reference, cached),
                ))
            }
            Content::Commit(_) => {
                let pc = engine::process_commit_public(env, state, &content)?;
                let tag = content
                    .auth
                    .confirmation_tag
                    .clone()
                    .ok_or(Check::ConfirmationTag)?;
                if let Some(gi) = group_info {
                    check_commit_group_info(
                        env,
                        ops,
                        gi,
                        (&pc.context, &tag, &pc.tree),
                        pc.committer,
                    )?;
                }
                let epoch = pc.context.epoch;
                let added = pc.applied.added.iter().map(|(l, _)| *l).collect();
                let next = GroupState {
                    core: Core {
                        context: pc.context,
                        tree_size: pc.tree.size(),
                        own_leaf: None,
                        interim_transcript_hash: pc.interim_transcript_hash,
                        confirmation_tag: tag,
                        policy: state.policy(),
                        reinit: pc.applied.reinit,
                        forgotten: false,
                    },
                    tree: pc.tree,
                    private: None,
                    epochs: VecMap::new(),
                    proposals: VecMap::new(),
                    group_info: group_info.cloned().map(Box::new),
                    unmerged: Vec::new(),
                    pending_updates: Vec::new(),
                    verifying_keys: VerifyingKeys::default(),
                    version: 0,
                };
                Ok(staged(
                    Verdict::Commit {
                        epoch,
                        committer: pc.committer,
                        external: pc.external,
                        authenticated_data: content.content.authenticated_data.clone(),
                        added,
                        removed: pc.applied.removed,
                        proposals: pc.proposals,
                    },
                    Effect::Replace(Box::new(next)),
                ))
            }
            Content::Application(_) => Err(Check::ApplicationInPublic.into()),
        }
    }

    /// Applies a message validated by [`Self::validate`] and returns the
    /// changes to persist.
    ///
    /// This is [`Self::prepare_apply`] with the transaction applied at
    /// once.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::prepare_apply`]; the group is then
    /// unchanged.
    pub fn apply(&mut self, staged: Staged) -> Result<Changes> {
        Ok(self.prepare_apply(staged)?.apply_with_changes().1)
    }

    /// Returns the transaction that applies a message validated by
    /// [`Self::validate`]; the group changes only when the transaction is
    /// applied. See [`Transaction`]. A proposal is cached without copying
    /// the group; a commit's transaction holds the next epoch's state.
    ///
    /// # Errors
    ///
    /// Returns [`Check::GroupId`] if the message was validated by another
    /// group's hub, and [`Check::Epoch`] if the group has moved to another
    /// epoch since the message was validated; the message is then stale.
    /// Returns [`Check::ProposalCacheFull`] if proposals applied since the
    /// validation filled the epoch's cache.
    pub fn prepare_apply(&mut self, staged: Staged) -> Result<Transaction<'_, ()>> {
        if staged.group_id != self.state.context().group_id {
            return Err(Check::GroupId.into());
        }
        if staged.base_epoch != self.state.epoch() {
            return Err(Check::Epoch.into());
        }
        let effect = match staged.effect {
            Effect::None => state::Effect::Delta(Delta::default()),
            Effect::Cache(reference, _) if self.state.proposals.contains_key(&reference) => {
                state::Effect::Delta(Delta::default())
            }
            Effect::Cache(reference, cached) => {
                crate::group::admit_proposal(&self.state, cached.sender, &reference)?;
                state::Effect::Delta(Delta {
                    proposal: Some((reference, cached)),
                    ..Delta::default()
                })
            }
            Effect::Replace(next) => state::Effect::Replace(next),
        };
        Transaction::new(&mut self.state, effect, ())
    }

    /// Frames a proposal from the hub as external sender `index` of the
    /// group's `external_senders` extension, with `authenticated_data`,
    /// for the caller to sign with that sender's key. The proposal is
    /// checked as members will check it on receipt, against the rules RFC
    /// 9420 §12.1 sets for it on its own: see
    /// [`Group::frame_proposal`](crate::group::Group::frame_proposal).
    ///
    /// # Errors
    ///
    /// Returns the [`Check`] or [`crate::Error::Tree`] naming the rule of
    /// §12.1 that the proposal breaks, such as [`Check::RemoveBlank`] for a
    /// Remove of a blank leaf; [`Check::ProposalSender`] for a proposal
    /// external senders may not send, [`Check::GreaseValue`] for a GREASE value in a
    /// GroupContextExtensions proposal, [`Check::DuplicateExtension`] for
    /// an extension type it lists twice, [`crate::Error::Tree`] for an
    /// Add whose KeyPackage is outside its lifetime unless the policy is
    /// [`LifetimePolicy::Skip`](crate::key_package::LifetimePolicy::Skip)
    /// (§7.3), [`Check::AddOnRule`] if an add-on refuses the
    /// `authenticated_data` in this group, [`Check::CommitPolicy`] if the
    /// application's [`CommitPolicy`](crate::registry::CommitPolicy)
    /// refuses the proposal, [`Check::SenderLeaf`] if `index` is not
    /// listed, and [`Check::Reinitialized`] once a ReInit is committed.
    pub fn frame_proposal(
        &self,
        env: &Env<'_>,
        index: u32,
        proposal: Proposal,
        authenticated_data: Bytes,
    ) -> Result<(FramedContent, SignRequest)> {
        if self.state.core.reinit.is_some() {
            return Err(Check::Reinitialized.into());
        }
        let sender = Sender::External(index);
        check_proposal_sender(env, sender, &proposal, WireFormat::PUBLIC_MESSAGE)?;
        engine::check_proposal(env, &self.state, sender, &proposal)?;
        crate::group::check_sent_proposal(env, &proposal)?;
        env.registry
            .validate_authenticated_data(&self.state.context().extensions, &authenticated_data)?;
        let framed = FramedContent {
            group_id: self.state.context().group_id.clone(),
            epoch: self.state.epoch(),
            sender,
            authenticated_data,
            content: Content::Proposal(proposal),
        };
        let probe = AuthenticatedContent {
            wire_format: WireFormat::PUBLIC_MESSAGE,
            content: framed.clone(),
            auth: FramedContentAuthData {
                signature: Vec::new(),
                confirmation_tag: None,
            },
        };
        let public_key = engine::sender_signature_key(env.registry, &self.state, &probe)?;
        let request = SignRequest {
            content: protect::signature_content(
                WireFormat::PUBLIC_MESSAGE,
                &framed,
                self.state.context(),
            )?,
            public_key,
        };
        Ok((framed, request))
    }

    /// Wraps a signed external proposal as a PublicMessage. Validate and
    /// apply it like any other message to cache it.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::UnsupportedCipherSuite`],
    /// [`Check::SenderLeaf`] if the sender is no longer listed, and
    /// [`crate::Error::Signer`] if `signature` does not verify with the
    /// signature key the group's `external_senders` extension lists for
    /// the sender.
    pub fn finish_proposal(
        &self,
        env: &Env<'_>,
        framed: FramedContent,
        signature: Bytes,
    ) -> Result<MlsMessage> {
        let ops = env.suite(self.state.context().cipher_suite)?;
        let content = AuthenticatedContent {
            wire_format: WireFormat::PUBLIC_MESSAGE,
            content: framed,
            auth: FramedContentAuthData {
                signature,
                confirmation_tag: None,
            },
        };
        let key = engine::sender_signature_key(env.registry, &self.state, &content)?;
        step::verify_own(protect::verify_signature(
            ops,
            &content,
            self.state.context(),
            &key,
        ))?;
        let pm = protect::protect_public(
            ops,
            content.content,
            content.auth,
            self.state.context(),
            &[],
        )?;
        Ok(MlsMessage {
            version: ProtocolVersion::MLS10,
            body: MlsMessageBody::PublicMessage(pm),
        })
    }
}
