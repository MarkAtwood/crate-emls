//! Joining by external commit (RFC 9420 §12.4.3.2), and publishing the
//! GroupInfo that enables it.

use super::{Group, NextEpoch, PskStore, advance, check_proposal_sender, psk_secret};
use crate::messages::ProposalRef;
use crate::registry::{EpochSource, LeafCheck, LeafOrigin};
use crate::vec_map::VecMap;
use crate::{
    engine::{self, AppliedProposals, CommittedProposal, Committer},
    env::Env,
    error::{Check, Error, KeyMaterialError, Result},
    key_package::add_missing,
    messages::{
        Bytes, Capabilities, Commit, Content, Credential, Extension, ExtensionType, Extensions,
        ExternalPub, FramedContent, FramedContentAuthData, GroupInfo, LeafNode, LeafNodeSourceData,
        MlsMessage, MlsMessageBody, PreSharedKeyId, Proposal, ProposalOrRef, ProtocolVersion,
        RatchetTree, Sender, WireFormat,
    },
    protect::{self, AuthenticatedContent},
    schedule,
    seed::{FirstPathSecret, KeySeed, PathSeeds},
    state::{CachedProposal, Changes, Core, GroupState, Policy, VerifyingKeys},
    step::{self, Resume, SignRequest, Step},
    tree::{LeafIndex, LeafPolicy, PublicTree, verify_leaf_node},
    treekem::{PendingPath, PrivateTree, new_path_from, path_from_seed},
    welcome,
};
use alloc::{boxed::Box, vec::Vec};
use emls_codec::Encode;
use emls_crypto::{RandomSource, Secret, SuiteOps};

/// The HPKE exporter label of the external init secret (§8.3).
const EXTERNAL_INIT_LABEL: &[u8] = b"MLS 1.0 external init secret";

/// Derives the receiving side of an external init secret from the
/// epoch's external secret and the joiner's `kem_output` (§8.3).
pub(crate) fn external_init_secret(
    ops: &dyn SuiteOps,
    external_secret: &[u8],
    kem_output: &[u8],
) -> Result<Secret> {
    let (private, _) = schedule::external_key_pair(ops, external_secret)?;
    Ok(ops.hpke_export_receive(
        &private,
        kem_output,
        &[],
        EXTERNAL_INIT_LABEL,
        ops.hash_len(),
    )?)
}

/// Checks the ratchet tree a joiner or a hub received with `group_info`
/// (§12.4.3.1): its hash against the group context's, the GroupInfo's
/// signature by the leaf it names, the tree itself (§7.9, §7.3), and the
/// group context extensions against the tree and the registry. The
/// cheap checks that bind the tree to the GroupInfo come first, so a
/// tree that is not the group's, which may come from the delivery
/// service rather than the GroupInfo, is refused before every leaf's
/// signature is verified. Fills the tree's hash cache.
///
/// # Errors
///
/// Returns the failed check's error.
pub(crate) fn check_received_tree(
    env: &Env<'_>,
    ops: &dyn SuiteOps,
    group_info: &GroupInfo,
    tree: &mut PublicTree,
) -> Result<()> {
    let context = &group_info.group_context;
    if tree.cache_tree_hash(ops)? != context.tree_hash {
        return Err(Check::TreeHash.into());
    }
    let signer = tree.leaf(group_info.signer).ok_or(Check::SenderLeaf)?;
    welcome::verify_group_info_signature(ops, group_info, &signer.signature_key)?;
    let required = context
        .extensions
        .decode_ext(ExtensionType::REQUIRED_CAPABILITIES)?;
    tree.validate(
        ops,
        &LeafPolicy::new(
            &context.group_id,
            context.cipher_suite,
            env.registry,
            required.as_ref(),
            LeafCheck {
                origin: LeafOrigin::Tree,
                now: env.now,
                extensions: Some(&context.extensions),
            },
            None,
        ),
    )?;
    env.registry
        .check_group_context_extensions(&context.extensions)?;
    engine::check_extensions_listed(tree, &context.extensions)?;
    env.registry.validate_group(&context.extensions, tree)?;
    env.registry.validate_epoch(&crate::registry::EpochCheck {
        ops,
        now: env.now,
        cipher_suite: context.cipher_suite,
        source: EpochSource::Received,
        extensions: &context.extensions,
        tree,
    })?;
    Ok(())
}

/// Builds the public view of a group from a signed GroupInfo and its
/// ratchet tree, checking the tree, its hash and the GroupInfo signature,
/// that no extension list holds a type twice, and that every leaf lists
/// every group context extension (§13.4), and that the group is within
/// `policy`'s member cap. The result holds no keys; it is what an
/// external joiner and a hub see.
pub(crate) fn observe(
    env: &Env<'_>,
    group_info: &GroupInfo,
    ratchet_tree: Option<&RatchetTree>,
    policy: Policy,
) -> Result<GroupState> {
    let context = &group_info.group_context;
    if context.version != crate::messages::ProtocolVersion::MLS10 {
        return Err(Check::Version.into());
    }
    super::check_group_info_extensions(group_info)?;
    let ops = env.suite(context.cipher_suite)?;
    let from_info: Option<RatchetTree> = group_info
        .extensions
        .decode_ext_with(ExtensionType::RATCHET_TREE, env.registry)?;
    let mut tree = match from_info {
        Some(t) => PublicTree::from_message_owned(t)?,
        None => PublicTree::from_message(ratchet_tree.ok_or(Check::NoRatchetTree)?)?,
    };
    policy.check_members(|| tree.leaves().count())?;
    check_received_tree(env, ops, group_info, &mut tree)?;
    let interim = protect::interim_transcript_hash(
        ops,
        &context.confirmed_transcript_hash,
        &group_info.confirmation_tag,
    )?;
    Ok(GroupState {
        core: Core {
            context: context.clone(),
            tree_size: tree.size(),
            own_leaf: None,
            interim_transcript_hash: interim,
            confirmation_tag: group_info.confirmation_tag.clone(),
            policy,
            reinit: None,
            forgotten: false,
        },
        tree,
        private: None,
        epochs: VecMap::new(),
        proposals: VecMap::new(),
        group_info: None,
        unmerged: Vec::new(),
        pending_updates: Vec::new(),
        verifying_keys: VerifyingKeys::default(),
        version: 0,
    }
    .with_initial_version())
}

/// The external init of an external commit made ahead of the commit
/// (RFC 9420 §8.3): the `kem_output` its ExternalInit proposal carries and
/// the init secret the joiner derives with it.
///
/// [`Group::join_external`] makes one itself unless
/// [`ExternalJoinParams::external_init`] gives it. A caller makes it first
/// when it needs the init secret before the commit exists: the emulators
/// of a virtual client carry it, encrypted, in the new leaf's
/// `DerivationInfo` extension (draft-ietf-mls-virtual-clients §5.5.2), so
/// that one that is not yet a member can follow the commit
/// ([`Group::follow_external_commit`]). Not `Clone`: a retried external
/// commit needs a fresh one, since the draft derives the key that
/// encrypts the init secret from material that changes per operation.
#[derive(Debug)]
pub struct ExternalInit {
    /// The `external_pub` it was made for, from the GroupInfo.
    external_pub: Bytes,
    /// The HPKE encapsulation, for the ExternalInit proposal.
    kem_output: Bytes,
    /// The init secret.
    init_secret: Secret,
}

impl ExternalInit {
    /// Encapsulates to the `external_pub` of `group_info` and exports the
    /// init secret (§8.3), with fresh randomness from `rng`.
    ///
    /// # Errors
    ///
    /// Returns [`Check::NoExternalPub`] if the GroupInfo has no
    /// `external_pub` extension, [`Error::Decode`] if it is malformed,
    /// [`Error::UnsupportedCipherSuite`], and [`Error::Crypto`] if the key
    /// is malformed or `rng` fails.
    pub fn new(env: &Env<'_>, rng: &mut dyn RandomSource, group_info: &GroupInfo) -> Result<Self> {
        let ops = env.suite(group_info.group_context.cipher_suite)?;
        let external_pub = external_pub(group_info)?;
        let (kem_output, init_secret) =
            ops.hpke_export_send(&external_pub, &[], EXTERNAL_INIT_LABEL, ops.hash_len(), rng)?;
        Ok(Self {
            external_pub,
            kem_output,
            init_secret,
        })
    }

    /// Returns the init secret, for the caller to give the clients that
    /// will follow the commit as its committer. It is the secret every
    /// later epoch of the group derives from, until the next commit: keep
    /// it as secret as the group's epoch secrets.
    #[must_use]
    pub const fn init_secret(&self) -> &Secret {
        &self.init_secret
    }

    /// Returns the `kem_output` the commit's ExternalInit proposal
    /// carries.
    #[must_use]
    pub fn kem_output(&self) -> &[u8] {
        &self.kem_output
    }
}

/// Returns the `external_pub` of a GroupInfo.
///
/// # Errors
///
/// Returns [`Check::NoExternalPub`] if it has none and [`Error::Decode`]
/// if it is malformed.
fn external_pub(group_info: &GroupInfo) -> Result<Bytes> {
    let external: ExternalPub = group_info
        .extensions
        .decode_ext(ExtensionType::EXTERNAL_PUB)?
        .ok_or(Check::NoExternalPub)?;
    Ok(external.external_pub)
}

/// Who is joining by external commit.
///
/// Not `Clone`: it may carry key material for one commit only.
#[derive(Debug)]
#[non_exhaustive]
pub struct ExternalJoinParams {
    /// The joiner's credential.
    pub credential: Credential,
    /// The joiner's signature public key.
    pub signature_key: Vec<u8>,
    /// The joiner's capabilities; the suite, version and credential type
    /// are added if missing.
    pub capabilities: Capabilities,
    /// The joiner's leaf extensions.
    pub leaf_extensions: Extensions,
    /// The joiner's old leaf, to remove when resynchronizing. The new
    /// leaf must be a valid successor of it, as an Update of it would be
    /// (§12.4.3.2): its credential acceptable to
    /// [`Registry::validate_successor`](crate::registry::Registry::validate_successor)
    /// for the removed member, which by default means the same identity.
    pub resync: Option<LeafIndex>,
    /// Authenticated data for the commit.
    pub authenticated_data: Vec<u8>,
    /// The caller's persisted choices for the group.
    pub policy: Policy,
    /// Proposals of the group's current epoch to include by reference, as
    /// PublicMessages: those whose handlers admit them in external commits
    /// by reference, such as the SelfRemoves a delivery service attaches
    /// to the GroupInfo (draft-ietf-mls-extensions §6.3). Each is checked
    /// as a member would check it, except for its membership tag, which a
    /// joiner cannot verify.
    pub pending: Vec<MlsMessage>,
    /// Proposals to include by value, in this order, after the
    /// ExternalInit, the resynchronizing Remove and the PSKs, and before
    /// the proposals named by reference. Each must be one an external
    /// commit may carry by value (§12.4.3.2): a Remove or PreSharedKey, or
    /// an add-on proposal whose handler allows it in external commits and
    /// does not require a reference, such as an AppDataUpdate
    /// (draft-ietf-mls-extensions §4.7). The new member is their sender.
    /// Each is checked as a proposal this client sends, and the whole
    /// list as a receiving member checks an external commit.
    pub proposals: Vec<Proposal>,
    /// PSKs to inject into the new epoch, as PreSharedKey proposals by
    /// value (§12.4.3.2 lets an external commit carry them), each looked
    /// up in the `psks` store passed to
    /// [`Group::join_external`]. Members that process the commit must
    /// hold every one of them, or they cannot follow it.
    pub psks: Vec<PreSharedKeyId>,
    /// The seed of the new leaf's encryption key, in place of one drawn
    /// from the RNG. With [`Self::first_path_secret`] and
    /// [`Self::external_init`] it lets another client that holds the same
    /// three follow the commit as its committer
    /// ([`Group::follow_external_commit`]), as the emulators of a virtual
    /// client do (draft-ietf-mls-virtual-clients §5.3); see
    /// [`crate::seed`] for the hazard of using a seed twice.
    pub encryption_key_seed: Option<KeySeed>,
    /// The first path secret of the commit's UpdatePath, in place of one
    /// drawn from the RNG.
    pub first_path_secret: Option<FirstPathSecret>,
    /// The external init, made beforehand with [`ExternalInit::new`] for
    /// the same GroupInfo, in place of one made here.
    pub external_init: Option<ExternalInit>,
}

impl ExternalJoinParams {
    /// A join with the joiner's credential and signature key, and the
    /// defaults for the rest: no capabilities beyond those the suite,
    /// version and credential type add, no leaf extensions, a fresh
    /// join rather than a resynchronization, no authenticated data,
    /// [`Policy::default`], no proposals by reference or by value, no
    /// PSKs, and every secret drawn from the RNG.
    ///
    /// Set the rest with the `with_` methods, which leaves this call to
    /// supply every field a later version adds:
    ///
    /// ```
    /// # use emls::group::ExternalJoinParams;
    /// # use emls::messages::{Credential, PreSharedKeyId};
    /// # fn f(credential: Credential, signature_key: Vec<u8>, psk: PreSharedKeyId) {
    /// let params = ExternalJoinParams::new(credential, signature_key)
    ///     .with_psks(vec![psk]);
    /// # let _ = params;
    /// # }
    /// ```
    ///
    /// Every field this leaves at its default is one an external join
    /// does not need: the two arguments are what no default can supply.
    #[must_use]
    pub fn new(credential: Credential, signature_key: Vec<u8>) -> Self {
        Self {
            credential,
            signature_key,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None,
            authenticated_data: Vec::new(),
            policy: Policy::default(),
            pending: Vec::new(),
            proposals: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
        }
    }

    /// Sets [`Self::capabilities`], the joiner's capabilities; the suite,
    /// version and credential type are added if missing.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Capabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Sets [`Self::leaf_extensions`], the joiner's leaf extensions.
    #[must_use]
    pub fn with_leaf_extensions(mut self, leaf_extensions: Extensions) -> Self {
        self.leaf_extensions = leaf_extensions;
        self
    }

    /// Sets [`Self::resync`], the joiner's old leaf, to remove when
    /// resynchronizing.
    #[must_use]
    pub fn with_resync(mut self, resync: Option<LeafIndex>) -> Self {
        self.resync = resync;
        self
    }

    /// Sets [`Self::authenticated_data`], authenticated data for the
    /// commit.
    #[must_use]
    pub fn with_authenticated_data(mut self, authenticated_data: Vec<u8>) -> Self {
        self.authenticated_data = authenticated_data;
        self
    }

    /// Sets [`Self::policy`], the caller's persisted choices for the group.
    #[must_use]
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets [`Self::pending`], proposals of the group's current epoch to
    /// include by reference, as PublicMessages: those whose handlers admit
    /// them in external commits by reference, such as the SelfRemoves a
    /// delivery service attaches to the GroupInfo (draft-ietf-mls-
    /// extensions §6.3).
    #[must_use]
    pub fn with_pending(mut self, pending: Vec<MlsMessage>) -> Self {
        self.pending = pending;
        self
    }

    /// Sets [`Self::proposals`], proposals to include by value, in this
    /// order, after the ExternalInit, the resynchronizing Remove and the
    /// PSKs, and before the proposals named by reference.
    #[must_use]
    pub fn with_proposals(mut self, proposals: Vec<Proposal>) -> Self {
        self.proposals = proposals;
        self
    }

    /// Sets [`Self::psks`], PSKs to inject into the new epoch, as
    /// PreSharedKey proposals by value (§12.4.3.2 lets an external commit
    /// carry them), each looked up in the `psks` store passed to
    /// [`Group::join_external`].
    #[must_use]
    pub fn with_psks(mut self, psks: Vec<PreSharedKeyId>) -> Self {
        self.psks = psks;
        self
    }

    /// Sets [`Self::encryption_key_seed`], the seed of the new leaf's
    /// encryption key, in place of one drawn from the RNG.
    #[must_use]
    pub fn with_encryption_key_seed(mut self, encryption_key_seed: Option<KeySeed>) -> Self {
        self.encryption_key_seed = encryption_key_seed;
        self
    }

    /// Sets [`Self::first_path_secret`], the first path secret of the
    /// commit's UpdatePath, in place of one drawn from the RNG.
    #[must_use]
    pub fn with_first_path_secret(mut self, first_path_secret: Option<FirstPathSecret>) -> Self {
        self.first_path_secret = first_path_secret;
        self
    }

    /// Sets [`Self::external_init`], the external init, made beforehand
    /// with [`ExternalInit::new`] for the same GroupInfo, in place of one
    /// made here.
    #[must_use]
    pub fn with_external_init(mut self, external_init: Option<ExternalInit>) -> Self {
        self.external_init = external_init;
        self
    }

    /// Sets [`Self::credential`], the joiner's credential.
    #[must_use]
    pub fn with_credential(mut self, credential: Credential) -> Self {
        self.credential = credential;
        self
    }

    /// Sets [`Self::signature_key`], the joiner's signature public key.
    #[must_use]
    pub fn with_signature_key(mut self, signature_key: Vec<u8>) -> Self {
        self.signature_key = signature_key;
        self
    }
}

/// Checks a pending proposal an external joiner is to include by
/// reference, as a member receiving it would, except for the membership
/// tag, and returns its reference and the entry to cache.
///
/// # Errors
///
/// Returns [`Check::WrongMessageType`] for anything but a proposal in a
/// PublicMessage, [`Check::ExternalCommitProposals`] for a proposal an
/// external commit may not name by reference, the checks of the
/// message's framing, sender and signature, and those of the proposal
/// itself, the application's policy among them.
fn check_pending(
    env: &Env<'_>,
    ops: &dyn emls_crypto::SuiteOps,
    base: &GroupState,
    message: &MlsMessage,
) -> Result<(ProposalRef, CachedProposal)> {
    if message.version != base.context().version {
        return Err(Check::Version.into());
    }
    let MlsMessageBody::PublicMessage(pm) = &message.body else {
        return Err(Check::WrongMessageType.into());
    };
    let content = protect::unprotect_public(ops, pm, base.context(), None)?;
    let Content::Proposal(proposal) = &content.content.content else {
        return Err(Check::WrongMessageType.into());
    };
    if !engine::external_reference_allowed(env.registry, proposal) {
        return Err(Check::ExternalCommitProposals.into());
    }
    check_proposal_sender(env, content.content.sender, proposal, content.wire_format)?;
    let key = engine::sender_signature_key(env.registry, base, &content)?;
    protect::verify_signature(ops, &content, base.context(), &key)?;
    env.registry.validate_authenticated_data(
        &base.context().extensions,
        &content.content.authenticated_data,
    )?;
    engine::check_proposal(env, base, content.content.sender, proposal)?;
    Ok((
        engine::proposal_ref(ops, &content)?,
        CachedProposal {
            sender: content.content.sender,
            proposal: proposal.clone(),
            arrival: base.next_arrival(),
        },
    ))
}

/// The joiner's new group and the external commit to send.
#[derive(Debug)]
#[non_exhaustive]
pub struct ExternalJoined {
    /// The commit, to send as a PublicMessage. The group is valid only
    /// once the commit has been accepted.
    pub message: MlsMessage,
    /// The joined group.
    pub group: Group,
    /// Every part of its state, to write once the commit is accepted.
    pub changes: Changes,
}

/// What following an external commit as its committer needs besides the
/// GroupInfo and the commit: see [`Group::follow_external_commit`].
#[derive(Debug)]
pub struct ExternalFollow {
    /// The init secret the committer used: [`ExternalInit::init_secret`]
    /// of the [`ExternalInit`] it committed with.
    pub init_secret: Secret,
    /// The committer's new leaf key seed and first path secret, as it
    /// gave them in [`ExternalJoinParams::encryption_key_seed`] and
    /// [`ExternalJoinParams::first_path_secret`].
    pub seeds: PathSeeds,
    /// The proposals the commit includes by reference, as the committer
    /// gave them in [`ExternalJoinParams::pending`].
    pub pending: Vec<MlsMessage>,
    /// The caller's persisted choices for the group.
    pub policy: Policy,
}

/// An external commit waiting for a signature.
#[derive(Debug)]
pub struct PendingExternalJoin {
    /// The group as observed from the GroupInfo.
    base: GroupState,
    /// The commit's proposals: by value, then the pending proposals by
    /// reference.
    proposals: Vec<ProposalOrRef>,
    /// The same list resolved, each proposal with its sender, for
    /// [`EpochCheck::commit`](crate::registry::EpochCheck::commit).
    list: Vec<CommittedProposal>,
    /// The applied proposals.
    applied: AppliedProposals,
    /// The joiner's leaf.
    leaf: LeafIndex,
    /// The joiner's old leaf, which the commit removes, if resyncing.
    resync: Option<LeafIndex>,
    /// The init secret from the external init.
    init_secret: Secret,
    /// The PSK secret.
    psk_secret: Secret,
    /// Authenticated data for the commit.
    authenticated_data: Vec<u8>,
    /// What the join is waiting for.
    stage: Option<ExternalStage>,
}

/// A GroupInfo framed by [`Group::frame_group_info`] and waiting for its
/// signature.
#[derive(Debug, Clone)]
pub struct PendingGroupInfo {
    /// The GroupInfo, unsigned.
    group_info: GroupInfo,
    /// The signature key receivers check the signature with: the
    /// signer's leaf's, in the epoch the GroupInfo is for.
    signature_key: Bytes,
}

impl Resume for PendingGroupInfo {
    type Output = GroupInfo;

    fn resume(
        mut self,
        env: &Env<'_>,
        _rng: &mut dyn RandomSource,
        signature: Vec<u8>,
    ) -> Result<Step<Self, GroupInfo>> {
        let ops = env.suite(self.group_info.group_context.cipher_suite)?;
        self.group_info.signature = signature;
        step::verify_own(welcome::verify_group_info_signature(
            ops,
            &self.group_info,
            &self.signature_key,
        ))?;
        Ok(Step::Done(self.group_info))
    }
}

/// The stages of an external join.
#[derive(Debug)]
enum ExternalStage {
    /// Waiting for the new leaf's signature.
    Leaf(Box<PendingPath>),
    /// Waiting for the commit's signature.
    Content(Box<ExternalContent>),
}

/// An external commit framed and waiting for its signature.
#[derive(Debug)]
struct ExternalContent {
    /// The tree after the commit.
    tree: PublicTree,
    /// The joiner's private keys.
    private: PrivateTree,
    /// The commit secret.
    commit_secret: Secret,
    /// The provisional group context.
    provisional: crate::messages::GroupContext,
    /// The framed commit.
    framed: FramedContent,
}

/// Whether a GroupInfo carries the `ratchet_tree` extension (RFC 9420
/// §12.4.3.3), so a joiner need not get the tree another way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RatchetTreeExtension {
    /// The GroupInfo carries the ratchet tree.
    Included,
    /// It does not; joiners get the tree out of band.
    Omitted,
}

impl Group {
    /// Frames a GroupInfo for the current epoch with the `external_pub`
    /// extension, and the ratchet tree if `tree` says so, and asks for its
    /// signature by the member's leaf key. Resuming the step yields the
    /// signed GroupInfo, to publish for external joiners and hubs.
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Encode`] if the tree is too large to encode
    /// and [`crate::Error::Crypto`] if key derivation fails. Resuming
    /// returns [`crate::Error::Signer`] if the signature does not verify
    /// with the member's leaf's signature key.
    pub fn frame_group_info(
        &self,
        env: &Env<'_>,
        tree: RatchetTreeExtension,
    ) -> Result<Step<PendingGroupInfo, GroupInfo>> {
        self.frame_group_info_with(env, tree, Extensions::default())
    }

    /// [`Self::frame_group_info`] with `extensions` added after the ones
    /// emls sets, such as [GREASE](crate::grease::extension) ones (RFC
    /// 9420 §12.4.3: a GroupInfo's creator "SHOULD include some random
    /// GREASE extensions").
    ///
    /// # Errors
    ///
    /// Returns [`Check::DuplicateExtension`] if `extensions` names a type
    /// twice, or `external_pub` or `ratchet_tree`, which emls sets,
    /// [`Check::ExtensionPlacement`] for a type known not to belong in a
    /// GroupInfo, and the errors of [`Self::frame_group_info`].
    pub fn frame_group_info_with(
        &self,
        env: &Env<'_>,
        tree: RatchetTreeExtension,
        added: Extensions,
    ) -> Result<Step<PendingGroupInfo, GroupInfo>> {
        super::check_added_group_info_extensions(env.registry, &added)?;
        let ops = env.suite(self.state.context().cipher_suite)?;
        let external_secret = self
            .keys()
            .external_secret
            .as_ref()
            .ok_or(Error::CorruptState(
                "no external secret for the current epoch",
            ))?;
        let (_, external_pub) = schedule::external_key_pair(ops, external_secret.as_bytes())?;
        let mut extensions = Extensions(alloc::vec![Extension {
            extension_type: ExtensionType::EXTERNAL_PUB,
            extension_data: ExternalPub { external_pub }.to_bytes()?,
        }]);
        if tree == RatchetTreeExtension::Included {
            extensions.0.push(Extension {
                extension_type: ExtensionType::RATCHET_TREE,
                extension_data: self.state.tree().message_bytes()?,
            });
        }
        extensions.0.extend(added.0);
        let signer = self.own_leaf();
        let group_info = GroupInfo {
            group_context: self.state.context().clone(),
            extensions,
            confirmation_tag: self.state.core.confirmation_tag.clone(),
            signer,
            signature: Vec::new(),
        };
        // A joiner checks the signature with the signer's leaf in the
        // GroupInfo's tree, which is this epoch's (§12.4.3.1).
        let signature_key = self
            .state
            .tree()
            .leaf(signer)
            .ok_or(Check::SenderLeaf)?
            .signature_key
            .clone();
        let request = SignRequest {
            content: welcome::group_info_signature_content(&group_info)?,
            public_key: signature_key.clone(),
        };
        Ok(Step::NeedSignature(
            request,
            PendingGroupInfo {
                group_info,
                signature_key,
            },
        ))
    }

    /// Starts joining a group by external commit from its signed
    /// GroupInfo (§12.4.3.2): checks the GroupInfo and tree, derives the
    /// external init secret and the joiner's path, and asks for the new
    /// leaf's signature.
    ///
    /// # Errors
    ///
    /// Returns [`Check::NoExternalPub`] if the GroupInfo lacks
    /// `external_pub`, the checks of the GroupInfo and tree, the engine's
    /// errors for the proposal list (among them a PSK's checks, such as
    /// [`Check::PskNonce`] or [`Check::DuplicatePsk`]),
    /// [`Check::PskUnknown`] for a PSK `psks` does not hold, and
    /// [`Check::ExtensionNotSupported`] if a group context extension is not
    /// listed by every leaf, or not supported by the joiner, judging by
    /// `params.capabilities` without GREASE values (§13.4, §13.5), and
    /// [`Check::DefaultCapability`] or [`Check::GreaseValue`] if the new
    /// leaf would list a default type or carry a GREASE credential type,
    /// [`Check::MemberCap`] if the group, with the joiner, would have
    /// more members than `params.policy` allows, and
    /// [`Check::CommitPolicy`] if the application's
    /// [`CommitPolicy`](crate::registry::CommitPolicy) refuses the commit.
    /// Resuming
    /// returns [`Error::Signer`] if a signature (the new leaf's or the
    /// commit's) does not verify with `params.signature_key`, the new
    /// leaf's other check errors, and, with `params.resync`, the errors
    /// of the check every receiver makes that the new leaf succeeds the
    /// leaf removed: [`Check::UpdateKeyUnchanged`] and the error of
    /// [`Registry::validate_successor`](crate::registry::Registry::validate_successor),
    /// such as [`Check::IdentityChanged`].
    pub fn join_external(
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        group_info: &GroupInfo,
        ratchet_tree: Option<&RatchetTree>,
        params: ExternalJoinParams,
        psks: &dyn PskStore,
    ) -> Result<Step<PendingExternalJoin, ExternalJoined>> {
        let mut base = observe(env, group_info, ratchet_tree, params.policy)?;
        let context = base.context().clone();
        let ops = env.suite(context.cipher_suite)?;
        env.registry
            .validate_authenticated_data(&context.extensions, &params.authenticated_data)?;
        for proposal in &params.proposals {
            engine::check_by_value(env.registry, proposal)?;
            super::check_sent_proposal(env, proposal)?;
        }
        let mut references = Vec::new();
        let mut pending = Vec::new();
        for message in &params.pending {
            let (reference, cached) = check_pending(env, ops, &base, message)?;
            base.proposals.insert(reference.clone(), cached.clone());
            pending.push(CommittedProposal {
                sender: cached.sender,
                proposal: cached.proposal,
                reference: Some(reference.clone()),
            });
            references.push(reference);
        }
        let external_init = match params.external_init {
            Some(given) => {
                if given.external_pub != external_pub(group_info)? {
                    return Err(Error::KeyMaterial(KeyMaterialError::ExternalInitGroup));
                }
                given
            }
            None => ExternalInit::new(env, rng, group_info)?,
        };
        let leaf_secret = params
            .encryption_key_seed
            .map(|s| s.into_secret_for(ops))
            .transpose()?;
        let first = params
            .first_path_secret
            .map(|s| s.into_secret_for(ops))
            .transpose()?;
        let ExternalInit {
            kem_output,
            init_secret,
            ..
        } = external_init;
        let mut proposals = alloc::vec![Proposal::ExternalInit(kem_output)];
        let resync = params.resync;
        if let Some(old) = resync {
            proposals.push(Proposal::Remove(old));
        }
        proposals.extend(params.psks.into_iter().map(Proposal::Psk));
        proposals.extend(params.proposals);
        let list: Vec<CommittedProposal> = proposals
            .iter()
            .map(|p| CommittedProposal {
                sender: Sender::NewMemberCommit,
                proposal: p.clone(),
                reference: None,
            })
            .chain(pending)
            .collect();
        let proposals: Vec<ProposalOrRef> = proposals
            .into_iter()
            .map(ProposalOrRef::Proposal)
            .chain(references.into_iter().map(ProposalOrRef::Reference))
            .collect();
        let applied = engine::apply_proposals(env, &base, &list, Committer::External)?;
        engine::check_commit_policy(
            env,
            &base,
            &list,
            Committer::External,
            &params.authenticated_data,
        )?;
        let psk = psk_secret(ops, &applied.psks, psks, None)?;

        let mut capabilities = params.capabilities;
        add_missing(&mut capabilities.versions, ProtocolVersion::MLS10);
        add_missing(&mut capabilities.cipher_suites, context.cipher_suite);
        add_missing(
            &mut capabilities.credentials,
            params.credential.credential_type(),
        );
        // RFC 9420 §13.4: "A client joining a group MUST verify that it
        // supports every extension in the GroupContext for the group."
        engine::check_own_support(&capabilities, &applied.extensions)?;
        let template = LeafNode {
            encryption_key: Vec::new(),
            signature_key: params.signature_key,
            credential: params.credential,
            capabilities,
            source: LeafNodeSourceData::Update,
            extensions: params.leaf_extensions,
            signature: Vec::new(),
        };
        crate::key_package::check_own_leaf(&template)?;
        let mut tree = applied.tree.clone();
        let leaf = tree.add_leaf(template.clone())?;
        let path = new_path_from(ops, &tree, leaf, template, leaf_secret, first, rng)?;
        let request = SignRequest {
            content: path.leaf_signature_content(&context.group_id)?,
            public_key: path.leaf().signature_key.clone(),
        };
        Ok(Step::NeedSignature(
            request,
            PendingExternalJoin {
                base,
                proposals,
                list,
                applied,
                leaf,
                resync,
                init_secret,
                psk_secret: psk,
                authenticated_data: params.authenticated_data,
                stage: Some(ExternalStage::Leaf(Box::new(path))),
            },
        ))
    }
}

impl Group {
    /// Follows an external commit as its committer, without having made
    /// it: a client that holds the committer's external init secret and
    /// path material builds the group the committer joined, at the
    /// committer's new leaf and with its private keys.
    ///
    /// Clients that act in groups as one, such as the emulators of a
    /// virtual client (draft-ietf-mls-virtual-clients §5.5.2), need this
    /// when one of them joins a group by external commit: the others must
    /// end up in the same state. Members of the group could derive the
    /// init secret from the commit's `kem_output`, but one that is not a
    /// member cannot, which is why the committer passes it on. Both kinds
    /// use this: it starts from `group_info` and `ratchet_tree`, the ones
    /// the committer joined from, not from any group the caller holds,
    /// whose past epochs it may then take over with
    /// [`Group::adopt_past_epochs`].
    ///
    /// `message` is checked as a member checks an external commit, and
    /// the path's public keys must be those `follow.seeds` derives. A
    /// wrong `follow.init_secret` shows as a confirmation tag that does
    /// not verify.
    ///
    /// # Errors
    ///
    /// Returns [`Check::WrongMessageType`] for anything but an external
    /// commit as a PublicMessage, [`Error::KeyMaterial`] for an init
    /// secret or path material whose length the suite cannot use,
    /// [`Check::PathKeyMismatch`] if `follow.seeds` does not derive the
    /// commit's path, [`Check::ConfirmationTag`] if the init secret is not
    /// the committer's, [`Check::PskUnknown`] for a PSK `psks` does not
    /// hold, the checks of the GroupInfo and tree that
    /// [`Group::join_external`] makes, and those a member makes of an
    /// external commit.
    pub fn follow_external_commit(
        env: &Env<'_>,
        group_info: &GroupInfo,
        ratchet_tree: Option<&RatchetTree>,
        message: &MlsMessage,
        follow: ExternalFollow,
        psks: &dyn PskStore,
    ) -> Result<super::Joined> {
        let mut base = observe(env, group_info, ratchet_tree, follow.policy)?;
        let ops = env.suite(base.context().cipher_suite)?;
        if follow.init_secret.len() != ops.hash_len() {
            return Err(Error::KeyMaterial(KeyMaterialError::SecretLength));
        }
        let seed = follow.seeds.into_path_seed(ops)?;
        if message.version != base.context().version {
            return Err(Check::Version.into());
        }
        let MlsMessageBody::PublicMessage(pm) = &message.body else {
            return Err(Check::WrongMessageType.into());
        };
        if pm.content.sender != Sender::NewMemberCommit
            || !matches!(pm.content.content, Content::Commit(_))
        {
            return Err(Check::WrongMessageType.into());
        }
        for pending in &follow.pending {
            let (reference, cached) = check_pending(env, ops, &base, pending)?;
            base.proposals.insert(reference, cached);
        }
        let content = protect::unprotect_public(ops, pm, base.context(), None)?;
        let key = engine::sender_signature_key(env.registry, &base, &content)?;
        protect::verify_signature(ops, &content, base.context(), &key)?;
        env.registry.validate_authenticated_data(
            &base.context().extensions,
            &content.content.authenticated_data,
        )?;
        let pc = engine::process_commit_public(env, &base, &content)?;
        let Content::Commit(commit) = &content.content.content else {
            return Err(Check::WrongMessageType.into());
        };
        let path = commit.path.as_ref().ok_or(Check::PathRequired)?;
        let psk = psk_secret(ops, &pc.applied.psks, psks, None)?;
        let derived = path_from_seed(
            ops,
            &pc.applied.tree,
            pc.committer,
            path.leaf_node.clone(),
            seed,
        )?;
        if !derived.matches(&pc.tree) {
            return Err(Check::PathKeyMismatch.into());
        }
        let (keys, commit_secret) = derived.into_keys();
        let leaf_key = keys
            .leaf_key
            .clone()
            .expect("a derived path carries the sender's leaf key");
        let mut private = PrivateTree::new(pc.committer, leaf_key);
        private.apply(&pc.tree, pc.committer, keys);
        let (secrets, confirmation_tag) = protect::open_commit(
            ops,
            &content,
            &pc.context,
            follow.init_secret.as_bytes(),
            commit_secret.as_bytes(),
            psk.as_bytes(),
        )?;
        base.core.own_leaf = Some(pc.committer);
        let mut state = base;
        advance(
            &state,
            NextEpoch {
                context: pc.context,
                tree: pc.tree,
                private,
                secrets,
                interim_transcript_hash: pc.interim_transcript_hash,
                confirmation_tag,
                reinit: None,
            },
            None,
            env.now,
        )
        .apply(&mut state);
        let changes = state.to_parts()?;
        Ok(super::Joined {
            group: Group { state },
            changes,
            consumed: None,
        })
    }
}

impl PendingExternalJoin {
    /// Continues the join once the joiner's new leaf is signed: checks
    /// the leaf and the epoch it makes, encrypts the path, and asks for
    /// the commit's signature. `old` is the group's current context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Signer`] if the leaf's signature does not verify,
    /// the receivers' and add-ons' refusals of the leaf, a resync's
    /// successor or the epoch, and the errors of encrypting the path.
    fn sign_leaf(
        mut self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        rng: &mut dyn RandomSource,
        old: &crate::messages::GroupContext,
        mut path: PendingPath,
        signature: Vec<u8>,
    ) -> Result<Step<Self, ExternalJoined>> {
        path.sign(signature);
        // Receivers check the joiner's new leaf as they check any
        // UpdatePath leaf (§7.3), signed by its own signature key.
        let required = self
            .applied
            .extensions
            .decode_ext(ExtensionType::REQUIRED_CAPABILITIES)?;
        let policy = LeafPolicy::new(
            &old.group_id,
            old.cipher_suite,
            env.registry,
            required.as_ref(),
            LeafCheck {
                origin: LeafOrigin::ExternalCommit,
                now: env.now,
                extensions: Some(&self.applied.extensions),
            },
            None,
        );
        let leaf = path.tree().leaf(self.leaf).ok_or(Check::SenderLeaf)?;
        step::verify_own(verify_leaf_node(ops, &policy, self.leaf, leaf).map_err(Error::from))?;
        // Receivers check a resyncing joiner's leaf as a successor
        // of the leaf it removes (§12.4.3.2).
        if let Some(old) = self.resync {
            engine::check_resync_leaf(env.registry, self.base.tree(), old, leaf, &policy.check)?;
        }
        env.registry.validate_epoch(&crate::registry::EpochCheck {
            ops,
            now: env.now,
            cipher_suite: old.cipher_suite,
            extensions: &self.applied.extensions,
            tree: path.tree(),
            source: EpochSource::Commit(crate::registry::CommitCheck {
                ops,
                context: self.base.context(),
                tree: self.base.tree(),
                committer: Committer::External,
                proposals: &self.list,
                authenticated_data: &self.authenticated_data,
            }),
        })?;
        let mut provisional = self.applied.next_context(old)?;
        provisional.tree_hash = path.tree_hash(ops)?;
        let created = path.encrypt(ops, &provisional.to_bytes()?, &[], rng)?;
        // Every member checks the path's keys and the tree it
        // makes (§12.4.2), as for any commit; the joiner would
        // otherwise hold a group no member shares.
        engine::check_path_keys(ops, &self.applied.tree, None, &created.update_path)?;
        engine::check_merged_tree(env.registry, &created.tree, &self.applied.extensions)?;
        let leaf_key = created
            .keys
            .leaf_key
            .clone()
            .expect("a created path carries the sender's leaf key");
        let mut private = PrivateTree::new(self.leaf, leaf_key);
        private.apply(&created.tree, self.leaf, created.keys.clone());
        let framed = FramedContent {
            group_id: old.group_id.clone(),
            epoch: old.epoch,
            sender: Sender::NewMemberCommit,
            authenticated_data: core::mem::take(&mut self.authenticated_data),
            content: Content::Commit(Commit {
                proposals: self.proposals.clone(),
                path: Some(created.update_path.clone()),
            }),
        };
        // An external commit is signed by the joiner's new leaf
        // (§6.1).
        let request = SignRequest {
            content: protect::signature_content(WireFormat::PUBLIC_MESSAGE, &framed, old)?,
            public_key: created.update_path.leaf_node.signature_key.clone(),
        };
        self.stage = Some(ExternalStage::Content(Box::new(ExternalContent {
            tree: created.tree,
            private,
            commit_secret: created.commit_secret,
            provisional,
            framed,
        })));
        Ok(Step::NeedSignature(request, self))
    }

    /// Finishes the join once the commit is signed: verifies the
    /// signature, runs the key schedule and returns the commit with the
    /// group it makes. `old` is the group's current context.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Signer`] if the signature does not verify, and
    /// the errors of sealing and protecting the commit.
    fn sign_content(
        self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        old: &crate::messages::GroupContext,
        stage: ExternalContent,
        signature: Vec<u8>,
    ) -> Result<Step<Self, ExternalJoined>> {
        let mut authenticated = AuthenticatedContent {
            wire_format: WireFormat::PUBLIC_MESSAGE,
            content: stage.framed,
            auth: FramedContentAuthData {
                signature,
                confirmation_tag: None,
            },
        };
        // Receivers check an external commit with the signature key
        // of the joiner's new leaf (§6.1).
        let key = engine::sender_signature_key(env.registry, &self.base, &authenticated)?;
        step::verify_own(protect::verify_signature(ops, &authenticated, old, &key))?;
        let protect::SealedCommit {
            context,
            secrets,
            tag,
            interim,
        } = protect::seal_commit(
            ops,
            &self.base.core.interim_transcript_hash,
            &mut authenticated,
            stage.provisional,
            self.init_secret.as_bytes(),
            stage.commit_secret.as_bytes(),
            self.psk_secret.as_bytes(),
        )?;
        let pm = protect::protect_public(ops, authenticated.content, authenticated.auth, old, &[])?;
        let mut base = self.base;
        base.core.own_leaf = Some(self.leaf);
        let mut state = base;
        advance(
            &state,
            NextEpoch {
                context,
                tree: stage.tree,
                private: stage.private,
                secrets,
                interim_transcript_hash: interim,
                confirmation_tag: tag,
                reinit: None,
            },
            None,
            env.now,
        )
        .apply(&mut state);
        let changes = state.to_parts()?;
        Ok(Step::Done(ExternalJoined {
            message: MlsMessage {
                version: ProtocolVersion::MLS10,
                body: MlsMessageBody::PublicMessage(pm),
            },
            group: Group { state },
            changes,
        }))
    }
}

impl Resume for PendingExternalJoin {
    type Output = ExternalJoined;

    fn resume(
        mut self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        signature: Vec<u8>,
    ) -> Result<Step<Self, ExternalJoined>> {
        let old = self.base.context().clone();
        let ops = env.suite(old.cipher_suite)?;
        match self
            .stage
            .take()
            .expect("a pending external join always waits on a stage")
        {
            ExternalStage::Leaf(path) => self.sign_leaf(env, ops, rng, &old, *path, signature),
            ExternalStage::Content(stage) => self.sign_content(env, ops, &old, *stage, signature),
        }
    }
}
