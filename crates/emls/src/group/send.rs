//! The sending half of the member role: creating a group, sending
//! application data and proposals, and committing.
//!
//! Signing stays with the caller. A single message is framed into an
//! [`Unsigned`] whose request the caller signs before [`Group::send`]. A
//! commit, which may need up to three signatures, is a [`Step`] machine;
//! it ends in a [`StagedCommit`] the caller records with [`Group::stage`]
//! before sending it, and passes to [`Group::merge`] once it has been
//! accepted.

use super::{
    Group, NextEpoch, PskStore, Received, advance, check_proposal_sender, check_resumption,
    check_sent_proposal, psk_secret, uncommitted_proposals,
};
use crate::messages::{KeyPackageRef, ProposalRef};
use crate::registry::{CommitCheck, EpochCheck, EpochSource};
use crate::registry::{LeafCheck, LeafOrigin};
use crate::vec_map::VecMap;
use crate::{
    engine::{self, AppliedProposals, CommittedProposal, Committer},
    env::Env,
    error::{Check, Error, Result},
    grease::in_context_extensions,
    key_package::{LEAF_NODE_LABEL, add_missing, check_own_leaf, key_package_ref},
    messages::{
        Bytes, Capabilities, CipherSuite, Commit, Content, Credential, Extension, ExtensionType,
        Extensions, FramedContent, FramedContentAuthData, GroupContext, GroupInfo, GroupSecrets,
        LeafNode, LeafNodeSourceData, Lifetime, MlsMessage, MlsMessageBody, PathSecret, Proposal,
        ProposalOrRef, ProtocolVersion, Sender, UpdatePath, WireFormat,
    },
    padding::Padding,
    protect::{self, AuthenticatedContent, ReuseGuard},
    schedule,
    secret_tree::{KeyNonce, RatchetKind, SecretTree, SecretTreeUpdate},
    seed::{FirstPathSecret, KeySeed},
    state::{
        CachedProposal, Changes, Core, Delta, Echo, Effect, EpochKeys, EpochState, GroupState,
        PastCredentials, PastSignatureKeys, PendingUpdate, Policy, Transaction, UnmergedCommit,
        VerifyingKeys,
    },
    step::{self, Resume, SignRequest, SignResponse, Step},
    tree::{LeafIndex, LeafPolicy, PublicTree, verify_leaf_node},
    treekem::{CreatedPath, PathSeed, PendingPath, PrivateTree, new_path_from},
    welcome::{self, Recipient},
};
use alloc::{boxed::Box, vec::Vec};
use emls_codec::Encode;
use emls_crypto::{CryptoError, RandomSource, Secret, SuiteOps, labeled};

/// Wraps a message body in an `MLSMessage`.
const fn mls_message(body: MlsMessageBody) -> MlsMessage {
    MlsMessage {
        version: ProtocolVersion::MLS10,
        body,
    }
}

/// What a new group starts with.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CreateParams {
    /// The group ID; RFC 9420 §11 recommends a random value of `Nh` bytes.
    pub group_id: Bytes,
    /// The cipher suite.
    pub cipher_suite: CipherSuite,
    /// The creator's credential.
    pub credential: Credential,
    /// The creator's signature public key.
    pub signature_key: Bytes,
    /// The creator's capabilities; the suite, version and credential type
    /// are added if missing.
    pub capabilities: Capabilities,
    /// The creator's leaf lifetime.
    pub lifetime: Lifetime,
    /// The creator's leaf extensions.
    pub leaf_extensions: Extensions,
    /// The group context extensions.
    pub extensions: Extensions,
    /// The caller's persisted choices.
    pub policy: Policy,
}

impl CreateParams {
    /// A group with the fields that have no sensible default, and the
    /// defaults for the rest: no capabilities beyond those the suite,
    /// version and credential type add, no leaf or group context
    /// extensions, and [`Policy::default`].
    ///
    /// Set the rest with the `with_` methods, which leaves this call to
    /// supply every field a later version adds:
    ///
    /// ```
    /// # use emls::{group::CreateParams, messages::{CipherSuite, Credential, Extensions, Lifetime}};
    /// # fn f(credential: Credential, signature_key: Vec<u8>) {
    /// let params = CreateParams::new(
    ///     b"group".to_vec(),
    ///     CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
    ///     credential,
    ///     signature_key,
    ///     Lifetime { not_before: 0, not_after: u64::MAX },
    /// )
    /// .with_extensions(Extensions::default());
    /// # let _ = params;
    /// # }
    /// ```
    ///
    /// `lifetime` is an argument rather than a defaulted field: it is
    /// absolute seconds since the Unix epoch, so no default can be
    /// right without the caller's clock, and a leaf that outlives its
    /// keys is the failure RFC 9420 §7.2's bound exists to prevent.
    #[must_use]
    pub fn new(
        group_id: Bytes,
        cipher_suite: CipherSuite,
        credential: Credential,
        signature_key: Bytes,
        lifetime: Lifetime,
    ) -> Self {
        Self {
            group_id,
            cipher_suite,
            credential,
            signature_key,
            lifetime,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        }
    }

    /// Sets [`Self::capabilities`], the creator's capabilities; the suite,
    /// version and credential type are added if missing.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Capabilities) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Sets [`Self::leaf_extensions`], the creator's leaf extensions.
    #[must_use]
    pub fn with_leaf_extensions(mut self, leaf_extensions: Extensions) -> Self {
        self.leaf_extensions = leaf_extensions;
        self
    }

    /// Sets [`Self::extensions`], the group context extensions.
    #[must_use]
    pub fn with_extensions(mut self, extensions: Extensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Sets [`Self::policy`], the caller's persisted choices.
    #[must_use]
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Sets [`Self::group_id`], the group ID; RFC 9420 §11 recommends a
    /// random value of `Nh` bytes.
    #[must_use]
    pub fn with_group_id(mut self, group_id: Bytes) -> Self {
        self.group_id = group_id;
        self
    }

    /// Sets [`Self::cipher_suite`], the cipher suite.
    #[must_use]
    pub fn with_cipher_suite(mut self, cipher_suite: CipherSuite) -> Self {
        self.cipher_suite = cipher_suite;
        self
    }

    /// Sets [`Self::credential`], the creator's credential.
    #[must_use]
    pub fn with_credential(mut self, credential: Credential) -> Self {
        self.credential = credential;
        self
    }

    /// Sets [`Self::signature_key`], the creator's signature public key.
    #[must_use]
    pub fn with_signature_key(mut self, signature_key: Bytes) -> Self {
        self.signature_key = signature_key;
        self
    }

    /// Sets [`Self::lifetime`], the creator's leaf lifetime.
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Lifetime) -> Self {
        self.lifetime = lifetime;
        self
    }
}

/// A new group waiting for the creator's leaf signature.
#[derive(Debug)]
pub struct PendingCreate {
    /// The creator's leaf, unsigned.
    leaf: LeafNode,
    /// The leaf's private key.
    encryption_key: emls_crypto::HpkePrivateKey,
    /// The group ID.
    group_id: Bytes,
    /// The group context extensions.
    extensions: Extensions,
    /// The caller's persisted choices.
    policy: Policy,
    /// The suite.
    cipher_suite: CipherSuite,
}

/// A new one-member group.
#[derive(Debug)]
#[non_exhaustive]
pub struct Created {
    /// The group.
    pub group: Group,
    /// Every part of its state, to write.
    pub changes: Changes,
}

/// Framed content waiting for the member's signature.
#[derive(Debug, Clone)]
pub struct Unsigned {
    /// How the message will be sent.
    wire_format: WireFormat,
    /// The content.
    content: FramedContent,
    /// The epoch it was framed in.
    epoch: u64,
    /// What to sign: [`protect::signature_content`] of the content in the
    /// group's context when framed, the bytes [`Group::prepare_send`]
    /// checks the signature over.
    request: SignRequest,
    /// For an Update proposal, the new leaf's key, kept once it is sent.
    leaf_key: Option<PendingUpdate>,
    /// The caller's reuse guard for a PrivateMessage, if it chose one.
    reuse_guard: Option<ReuseGuard>,
}

impl Unsigned {
    /// Returns what to sign.
    #[must_use]
    pub const fn request(&self) -> &SignRequest {
        &self.request
    }

    /// Has the message, if sent as a PrivateMessage, carry the reuse guard
    /// `guard` computes from its key-schedule nonce instead of a random
    /// one; see [`ReuseGuard`]. The signature does not cover the guard, so
    /// it may be set before or after signing. A PublicMessage has no reuse
    /// guard and ignores it.
    ///
    /// # Errors
    ///
    /// Returns [`Check::UnsupportedWireFormat`] for an add-on wire format,
    /// whose handler protects the message its own way.
    pub fn with_reuse_guard(mut self, guard: ReuseGuard) -> Result<Self> {
        if !matches!(
            self.wire_format,
            WireFormat::PRIVATE_MESSAGE | WireFormat::PUBLIC_MESSAGE
        ) {
            return Err(Check::UnsupportedWireFormat.into());
        }
        self.reuse_guard = Some(guard);
        Ok(self)
    }
}

/// A message ready to send once the changes of the [`Transaction`] that
/// returned it are persisted; see [`Group::prepare_send`].
#[derive(Debug, Clone)]
pub struct Outgoing {
    /// The message.
    pub message: MlsMessage,
    /// For a proposal, its reference, under which it is cached.
    pub proposal_ref: Option<ProposalRef>,
    /// The generation of the key that protected the message in the
    /// member's ratchet for its content type: the application ratchet for
    /// application data, the handshake ratchet for a proposal (RFC 9420
    /// §9.1). Generations count up from 0 in each epoch, so with the
    /// epoch and the member's leaf this identifies the message, as the
    /// receiver's [`Received::Application::generation`] reports it.
    /// `None` for a PublicMessage, which uses no ratchet key, and for an
    /// add-on wire format that does not key messages from the secret
    /// tree. A delivery service that fans a message out to every member
    /// sends the sender its own copy too; processing that copy reports
    /// [`Received::OwnMessage`](crate::group::Received::OwnMessage) with
    /// this generation.
    pub generation: Option<u32>,
}

/// A message ready to send, with what to persist.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Sent {
    /// The message.
    pub message: MlsMessage,
    /// The changes to persist before sending, so a key is never reused.
    pub changes: Changes,
    /// For a proposal, its reference, under which it is now cached.
    pub proposal_ref: Option<ProposalRef>,
    /// The generation of the key that protected the message in the
    /// member's ratchet for its content type: the application ratchet for
    /// application data, the handshake ratchet for a proposal (RFC 9420
    /// §9.1). Generations count up from 0 in each epoch, so with the
    /// epoch and the member's leaf this identifies the message, as the
    /// receiver's [`Received::Application::generation`] reports it.
    /// `None` for a PublicMessage, which uses no ratchet key, and for an
    /// add-on wire format that does not key messages from the secret
    /// tree. A delivery service that fans a message out to every member
    /// sends the sender its own copy too; processing that copy reports
    /// [`Received::OwnMessage`](crate::group::Received::OwnMessage) with
    /// this generation.
    pub generation: Option<u32>,
}

/// How a commit selects cached proposals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CachedProposalMode {
    /// Includes cached proposals in reference order, omits the ones the
    /// committer must not or cannot commit, and, if the list is invalid,
    /// falls back to the largest valid subset, reported in
    /// [`CommitOutput::skipped`] (RFC 9420 §12.4). This is the default.
    #[default]
    BestEffort,
    /// Includes every cached proposal, in arrival order, and validates
    /// the whole list: any invalid proposal fails the commit, with
    /// nothing left out. This matches MIMID's contract (decision
    /// mimid-1wgh.4.65), at the cost that one bad or conflicting cached
    /// proposal stops every commit in the epoch. The caller's own
    /// proposals still follow the cached ones.
    AllOrError,
}

/// How to commit.
///
/// Not `Clone`: it may carry key material for one commit only
/// ([`Self::first_path_secret`], [`LeafChange::encryption_key_seed`]).
#[derive(Debug)]
#[non_exhaustive]
pub struct CommitOptions {
    /// Proposals to include by value.
    pub proposals: Vec<Proposal>,
    /// Whether to include cached proposals by reference.
    pub include_cached: bool,
    /// How to select cached proposals when [`Self::include_cached`] is
    /// set.
    pub cached_proposal_mode: CachedProposalMode,
    /// Whether to include a path even when no proposal requires one. A
    /// path gives post-compromise security for the committer.
    pub force_path: bool,
    /// [`WireFormat::PUBLIC_MESSAGE`] lets a hub validate the commit;
    /// [`WireFormat::PRIVATE_MESSAGE`] hides it.
    pub wire_format: WireFormat,
    /// Whether the Welcome's GroupInfo carries the ratchet tree.
    pub ratchet_tree_in_welcome: bool,
    /// Whether to make one Welcome per added member, in
    /// [`CommitOutput::joiner_welcomes`], rather than one for all of them
    /// in [`CommitOutput::welcome`]. A single Welcome names every
    /// joiner's KeyPackage and carries every joiner's encrypted secrets,
    /// so each joiner learns who else is being added; one each tells a
    /// joiner only of itself. The Welcomes share one encryption of the
    /// GroupInfo (RFC 9420 §12.4.3.1 leaves the choice to the committer).
    pub welcome_per_joiner: bool,
    /// Authenticated data for the commit message.
    pub authenticated_data: Bytes,
    /// The zero padding of a commit sent as a PrivateMessage, or through
    /// an add-on wire format that pads. A byte count converts to it.
    pub padding: Padding,
    /// Changes to the committer's own leaf, carried by the commit's
    /// UpdatePath; setting it sends a path. Its
    /// [`encryption_key_seed`](LeafChange::encryption_key_seed) chooses the
    /// new leaf's key.
    pub leaf: Option<LeafChange>,
    /// The first path secret of the commit's UpdatePath, in place of one
    /// drawn from the RNG; setting it sends a path. With
    /// [`LeafChange::encryption_key_seed`] it fixes every secret of the
    /// path, so a client holding the same two values derives the same
    /// keys and follows the commit as the committer
    /// ([`Group::follow_own_commit`]): the emulators of a
    /// virtual client do so (draft-ietf-mls-virtual-clients §5.3). The
    /// path's ciphertexts and the commit's other randomness still come
    /// from the RNG. A secret used for two commits gives both the same
    /// path keys; see [`crate::seed`].
    pub first_path_secret: Option<FirstPathSecret>,
    /// Computes the reuse guard of the commit when it is sent as a
    /// PrivateMessage, in place of a random one; see [`ReuseGuard`]. Only
    /// for [`WireFormat::PRIVATE_MESSAGE`]: an add-on wire format with it
    /// is refused, and a PublicMessage has no reuse guard.
    pub reuse_guard: Option<ReuseGuard>,
    /// Extensions to add to the Welcome's GroupInfo after the ratchet
    /// tree, such as [GREASE](crate::grease::extension) ones (RFC 9420
    /// §12.4.3: its creator "SHOULD include some random GREASE
    /// extensions"). Unused when the commit adds no one.
    pub group_info_extensions: Extensions,
}

impl CommitOptions {
    /// Sets [`Self::proposals`], proposals to include by value.
    #[must_use]
    pub fn with_proposals(mut self, proposals: Vec<Proposal>) -> Self {
        self.proposals = proposals;
        self
    }

    /// Sets [`Self::include_cached`], whether to include cached proposals
    /// by reference.
    #[must_use]
    pub fn with_include_cached(mut self, include_cached: bool) -> Self {
        self.include_cached = include_cached;
        self
    }

    /// Sets [`Self::cached_proposal_mode`], how to select cached proposals
    /// when [`Self::include_cached`] is set.
    #[must_use]
    pub fn with_cached_proposal_mode(mut self, cached_proposal_mode: CachedProposalMode) -> Self {
        self.cached_proposal_mode = cached_proposal_mode;
        self
    }

    /// Sets [`Self::force_path`], whether to include a path even when no
    /// proposal requires one.
    #[must_use]
    pub fn with_force_path(mut self, force_path: bool) -> Self {
        self.force_path = force_path;
        self
    }

    /// Sets [`Self::wire_format`], [`WireFormat::PUBLIC_MESSAGE`] lets a
    /// hub validate the commit; [`WireFormat::PRIVATE_MESSAGE`] hides it.
    #[must_use]
    pub fn with_wire_format(mut self, wire_format: WireFormat) -> Self {
        self.wire_format = wire_format;
        self
    }

    /// Sets [`Self::ratchet_tree_in_welcome`], whether the Welcome's
    /// GroupInfo carries the ratchet tree.
    #[must_use]
    pub fn with_ratchet_tree_in_welcome(mut self, ratchet_tree_in_welcome: bool) -> Self {
        self.ratchet_tree_in_welcome = ratchet_tree_in_welcome;
        self
    }

    /// Sets [`Self::welcome_per_joiner`], whether to make one Welcome per
    /// added member, in [`CommitOutput::joiner_welcomes`], rather than one
    /// for all of them in [`CommitOutput::welcome`].
    #[must_use]
    pub fn with_welcome_per_joiner(mut self, welcome_per_joiner: bool) -> Self {
        self.welcome_per_joiner = welcome_per_joiner;
        self
    }

    /// Sets [`Self::authenticated_data`], authenticated data for the commit
    /// message.
    #[must_use]
    pub fn with_authenticated_data(mut self, authenticated_data: Bytes) -> Self {
        self.authenticated_data = authenticated_data;
        self
    }

    /// Sets [`Self::padding`], the zero padding of a commit sent as a
    /// PrivateMessage, or through an add-on wire format that pads.
    #[must_use]
    pub fn with_padding(mut self, padding: Padding) -> Self {
        self.padding = padding;
        self
    }

    /// Sets [`Self::leaf`], changes to the committer's own leaf, carried by
    /// the commit's UpdatePath; setting it sends a path.
    #[must_use]
    pub fn with_leaf(mut self, leaf: Option<LeafChange>) -> Self {
        self.leaf = leaf;
        self
    }

    /// Sets [`Self::first_path_secret`], the first path secret of the
    /// commit's UpdatePath, in place of one drawn from the RNG; setting it
    /// sends a path.
    #[must_use]
    pub fn with_first_path_secret(mut self, first_path_secret: Option<FirstPathSecret>) -> Self {
        self.first_path_secret = first_path_secret;
        self
    }

    /// Sets [`Self::reuse_guard`], computes the reuse guard of the commit
    /// when it is sent as a PrivateMessage, in place of a random one; see
    /// [`ReuseGuard`].
    #[must_use]
    pub fn with_reuse_guard(mut self, reuse_guard: Option<ReuseGuard>) -> Self {
        self.reuse_guard = reuse_guard;
        self
    }

    /// Sets [`Self::group_info_extensions`], extensions to add to the
    /// Welcome's GroupInfo after the ratchet tree, such as
    /// [GREASE](crate::grease::extension) ones (RFC 9420 §12.4.3: its
    /// creator "SHOULD include some random GREASE extensions").
    #[must_use]
    pub fn with_group_info_extensions(mut self, group_info_extensions: Extensions) -> Self {
        self.group_info_extensions = group_info_extensions;
        self
    }
}

/// Changes a member makes to its own leaf, in its commit's UpdatePath
/// (RFC 9420 §12.4) or an Update proposal (§12.1.2): each field set
/// replaces the leaf's. Receivers check the new leaf as they check any
/// (§7.3), and the new credential as a successor of the old one
/// (§5.3.1).
///
/// Not `Clone`: it may carry a key seed for one leaf only.
#[derive(Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct LeafChange {
    /// A new signature public key, rotating the member's key.
    ///
    /// The new leaf is signed by the new key, since receivers verify a
    /// leaf with the key it carries (§7.3). The message that carries the
    /// leaf, the Update proposal or the commit, is still signed by the
    /// current key, which the sender's leaf holds in the epoch the
    /// message is framed in (§6.1); so are the member's other messages of
    /// that epoch. The new key signs from the epoch in which the leaf
    /// takes effect, which for a commit includes its Welcome's GroupInfo
    /// (§12.4.3.1). Each [`SignRequest`] names its key in
    /// [`SignRequest::public_key`]; a [`Keyring`](crate::step::Keyring)
    /// holding both signers answers each with the right one.
    ///
    /// The key must not be another member's (§7.3), and the credential
    /// must be valid for it: under the default identity rule a `basic`
    /// credential keeps its identity, and a certificate-based one is
    /// checked by its handler.
    pub signature_key: Option<Bytes>,
    /// A new credential.
    pub credential: Option<Credential>,
    /// New capabilities.
    pub capabilities: Option<Capabilities>,
    /// New leaf extensions.
    pub extensions: Option<Extensions>,
    /// The seed of the new leaf's encryption key, in place of one drawn
    /// from the RNG: the private key is `DeriveKeyPair(seed)`. A client
    /// that holds the same seed holds the leaf's key, as the emulators of
    /// a virtual client must (draft-ietf-mls-virtual-clients §5.3); a test
    /// gets the same key each run. A seed used for two leaves gives both
    /// the same key, which RFC 9420 forbids (§7.3, §12.1.2); see
    /// [`crate::seed`].
    pub encryption_key_seed: Option<KeySeed>,
}

impl LeafChange {
    /// Sets [`Self::signature_key`], A new signature public key, rotating
    /// the member's key.
    #[must_use]
    pub fn with_signature_key(mut self, signature_key: Option<Bytes>) -> Self {
        self.signature_key = signature_key;
        self
    }

    /// Sets [`Self::credential`], a new credential.
    #[must_use]
    pub fn with_credential(mut self, credential: Option<Credential>) -> Self {
        self.credential = credential;
        self
    }

    /// Sets [`Self::capabilities`], new capabilities.
    #[must_use]
    pub fn with_capabilities(mut self, capabilities: Option<Capabilities>) -> Self {
        self.capabilities = capabilities;
        self
    }

    /// Sets [`Self::extensions`], new leaf extensions.
    #[must_use]
    pub fn with_extensions(mut self, extensions: Option<Extensions>) -> Self {
        self.extensions = extensions;
        self
    }

    /// Sets [`Self::encryption_key_seed`], the seed of the new leaf's
    /// encryption key, in place of one drawn from the RNG: the private key
    /// is `DeriveKeyPair(seed)`.
    #[must_use]
    pub fn with_encryption_key_seed(mut self, encryption_key_seed: Option<KeySeed>) -> Self {
        self.encryption_key_seed = encryption_key_seed;
        self
    }
}

impl LeafChange {
    /// Replaces each field of `leaf` that the change sets; the key seed
    /// is the caller's to take first.
    fn apply_to(self, leaf: &mut LeafNode) {
        if let Some(signature_key) = self.signature_key {
            leaf.signature_key = signature_key;
        }
        if let Some(credential) = self.credential {
            leaf.credential = credential;
        }
        if let Some(capabilities) = self.capabilities {
            leaf.capabilities = capabilities;
        }
        if let Some(extensions) = self.extensions {
            leaf.extensions = extensions;
        }
    }
}

/// Checks that `key`, the signature key of the member's new leaf at `own`,
/// is no other leaf's in `tree`, the tree the leaf goes into: RFC 9420
/// §7.3 has receivers refuse a tree in which two leaves share one, so a
/// rotation to another member's key would make the member's Update or
/// commit invalid for everyone.
///
/// # Errors
///
/// Returns [`TreeError::DuplicateSignatureKey`](crate::tree::TreeError::DuplicateSignatureKey)
/// naming the leaf that holds `key`.
fn check_new_signature_key(tree: &PublicTree, own: LeafIndex, key: &[u8]) -> Result<()> {
    match tree
        .leaves()
        .find(|(l, leaf)| *l != own && leaf.signature_key == key)
    {
        Some((l, _)) => Err(crate::tree::TreeError::DuplicateSignatureKey(l).into()),
        None => Ok(()),
    }
}

impl Default for CommitOptions {
    /// Includes cached proposals, always sends a path, as a PublicMessage,
    /// with the tree in one Welcome for all joiners.
    fn default() -> Self {
        Self {
            proposals: Vec::new(),
            include_cached: true,
            cached_proposal_mode: CachedProposalMode::BestEffort,
            force_path: true,
            wire_format: WireFormat::PUBLIC_MESSAGE,
            ratchet_tree_in_welcome: true,
            welcome_per_joiner: false,
            authenticated_data: Vec::new(),
            padding: Padding::NONE,
            leaf: None,
            first_path_secret: None,
            reuse_guard: None,
            group_info_extensions: Extensions::default(),
        }
    }
}

/// A commit the caller holds until it is accepted, then passes to
/// [`Group::merge`].
///
/// Pass it to [`Group::stage`] and persist the result before sending it.
/// Staging consumes the handshake key of a commit sent as a
/// PrivateMessage, so that the next handshake message or a retried commit
/// does not encrypt under the same key and nonce (RFC 9420 §9.1), and
/// lets the group follow the commit when it is echoed back, even after a
/// restart and without the `StagedCommit`. The group records the staged
/// commit, so merging it later does not consume the key again.
#[derive(Debug, Clone)]
pub struct StagedCommit {
    /// The epoch the commit was made in.
    base_epoch: u64,
    /// The randomness of the commit's path, if it has one.
    seed: Option<PathSeed>,
    /// The new epoch.
    next: NextEpoch,
    /// The handshake key the commit consumed, for a PrivateMessage, until
    /// staging applies it.
    own_update: Option<SecretTreeUpdate>,
    /// For a commit protected with a key from the secret tree, as a
    /// PrivateMessage is: that handshake key and nonce, to decrypt its echo
    /// once staging has consumed them.
    echo_key: Option<KeyNonce>,
    /// Members added.
    added: Vec<LeafIndex>,
    /// Leaves removed.
    removed: Vec<LeafIndex>,
    /// The references of the cached proposals the commit covers, to tell
    /// at the merge which cached proposals it left out.
    covered: Vec<ProposalRef>,
    /// The proposals the commit applies, with their senders.
    proposals: Vec<CommittedProposal>,
    /// The commit message's authenticated data.
    authenticated_data: Bytes,
    /// When the commit was made, by the caller's clock: the end of the
    /// epoch it ends, once merged.
    made_at: u64,
}

impl StagedCommit {
    /// Returns the group context of the epoch the commit makes.
    #[must_use]
    pub const fn context(&self) -> &GroupContext {
        &self.next.context
    }

    /// Returns the ratchet tree of the epoch the commit makes. The commit
    /// is made without changing the group (RFC 9420 §14), so a committer
    /// can check the epoch it would produce against rules of its own,
    /// such as the extensions draft's advice not to add members lacking
    /// the group's media types (§6.2.3), and drop the commit by not
    /// staging it.
    #[must_use]
    pub const fn tree(&self) -> &PublicTree {
        &self.next.tree
    }
}

/// What a finished commit produced.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct CommitOutput {
    /// The commit message, for the group.
    pub message: MlsMessage,
    /// The Welcome for added members, if any. Send it only once the
    /// delivery service has accepted the commit: if another commit for
    /// the same epoch wins, the new members would join an epoch nobody
    /// else reaches (§14; RFC 9750 §5.2.3). Store it, in the same
    /// transaction as [`Group::stage`]'s changes or at least before the
    /// commit is sent: after a crash the commit's echo still moves the
    /// member into the new epoch, where the added members are in the
    /// tree, but nothing can make their Welcome again. `None` with
    /// [`CommitOptions::welcome_per_joiner`].
    pub welcome: Option<MlsMessage>,
    /// With [`CommitOptions::welcome_per_joiner`], one Welcome for each
    /// added member, in the order of the leaves they join at; send each
    /// to its joiner as [`Self::welcome`] would be sent, and store them as
    /// it is stored. Empty otherwise.
    pub joiner_welcomes: Vec<JoinerWelcome>,
    /// The new epoch, to merge once the commit is accepted.
    pub staged: StagedCommit,
    /// References of cached proposals left out because, with the rest of
    /// the list, they made it invalid (RFC 9420 §12.2): a Remove and an
    /// Update of one leaf, two Removes of one leaf, an Add of a member, an
    /// expired or unsupported KeyPackage; and PreSharedKey proposals
    /// naming a PSK the committer does not hold. Their senders may send
    /// them again in the next epoch (§12.4). Empty in
    /// [`CachedProposalMode::AllOrError`], which fails instead.
    pub skipped: Vec<ProposalRef>,
    /// Whether any member but the committer will process the commit:
    /// `false` when the committer was the group's only member, as in a
    /// new group's first commit. Such a commit need not be sent (OpenMLS
    /// #1897); new members join from the Welcome alone. A delivery
    /// service that orders epochs may still want it. Every commit emls
    /// makes changes the group (RFC 9420 §12.4: one without proposals
    /// carries a path), so this is the only kind it flags.
    pub has_receivers: bool,
}

/// A Welcome for one added member, made with
/// [`CommitOptions::welcome_per_joiner`].
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct JoinerWelcome {
    /// The leaf the member joins at.
    pub leaf: LeafIndex,
    /// The reference of the KeyPackage that added it, by which the
    /// delivery service or the joiner finds the Welcome (§12.4.3.1).
    pub key_package_ref: KeyPackageRef,
    /// The Welcome, holding only this member's group secrets.
    pub welcome: MlsMessage,
}

/// A commit in progress, waiting for a signature.
#[derive(Debug)]
pub struct PendingCommit {
    /// The group as it was when the commit started.
    base: GroupState,
    /// Choices that shape the messages.
    options: CommitOptions,
    /// The proposal list as sent.
    proposals: Vec<ProposalOrRef>,
    /// The same list resolved, each proposal with its sender, for the
    /// merge to report.
    list: Vec<CommittedProposal>,
    /// Cached proposals left out of the list.
    skipped: Vec<ProposalRef>,
    /// The applied proposals.
    applied: AppliedProposals,
    /// The PSK secret.
    psk_secret: Secret,
    /// The new epoch's joiner secret, once the key schedule has run.
    joiner_secret: Option<Secret>,
    /// The randomness of the commit's path, once drawn.
    seed: Option<PathSeed>,
    /// What the commit is waiting for; taken while a stage is resumed.
    stage: Option<Stage>,
}

/// An Update proposal waiting for its new LeafNode's signature; see
/// [`Group::frame_update`].
#[derive(Debug)]
pub struct PendingUpdateProposal {
    /// The group context of the epoch the proposal is framed in.
    context: GroupContext,
    /// The member's leaf.
    own: LeafIndex,
    /// The leaf the Update replaces.
    old: LeafNode,
    /// The new leaf, unsigned.
    leaf: LeafNode,
    /// The new leaf's key pair.
    key: PendingUpdate,
    /// How the proposal will be sent.
    wire_format: WireFormat,
    /// The proposal's authenticated data.
    authenticated_data: Bytes,
}

impl Resume for PendingUpdateProposal {
    type Output = Unsigned;

    fn resume(
        mut self,
        env: &Env<'_>,
        _rng: &mut dyn RandomSource,
        signature: Vec<u8>,
    ) -> Result<Step<Self, Unsigned>> {
        let ops = env.suite(self.context.cipher_suite)?;
        self.leaf.signature = signature;
        let required = self
            .context
            .extensions
            .decode_ext(ExtensionType::REQUIRED_CAPABILITIES)?;
        let policy = LeafPolicy::new(
            &self.context.group_id,
            self.context.cipher_suite,
            env.registry,
            required.as_ref(),
            LeafCheck {
                origin: LeafOrigin::Update,
                now: env.now,
                extensions: Some(&self.context.extensions),
            },
            None,
        );
        step::verify_own(
            verify_leaf_node(ops, &policy, self.own, &self.leaf).map_err(Error::from),
        )?;
        env.registry
            .validate_successor(&self.old, &self.leaf, &policy.check)?;
        let framed = FramedContent {
            group_id: self.context.group_id.clone(),
            epoch: self.context.epoch,
            sender: Sender::Member(self.own),
            authenticated_data: self.authenticated_data,
            content: Content::Proposal(Proposal::Update(Box::new(self.leaf))),
        };
        // The proposal is framed by the member's current leaf, whose key
        // receivers check it with (§6.1); the new leaf's key signed only
        // the new leaf.
        let request = SignRequest {
            content: protect::signature_content(self.wire_format, &framed, &self.context)?,
            public_key: self.old.signature_key.clone(),
        };
        Ok(Step::Done(Unsigned {
            wire_format: self.wire_format,
            content: framed,
            epoch: self.context.epoch,
            request,
            leaf_key: Some(self.key),
            reuse_guard: None,
        }))
    }
}

/// Each new member's leaf and the path secret it is sent, if the commit
/// has a path.
type JoinerPathSecrets = Vec<(LeafIndex, Option<Bytes>)>;

/// The stages of a commit.
#[derive(Debug)]
enum Stage {
    /// Waiting for the new leaf's signature.
    Leaf(Box<PendingPath>),
    /// Waiting for the commit's signature.
    Content(Box<ContentStage>),
    /// Waiting for the GroupInfo's signature.
    GroupInfo(Box<GroupInfoStage>),
}

/// The path outcome and framed commit of a commit awaiting its signature.
#[derive(Debug)]
struct ContentStage {
    /// Each new member's path secret, if the commit has a path.
    path_secrets: Option<JoinerPathSecrets>,
    /// The tree after the commit.
    tree: PublicTree,
    /// The private keys after the commit.
    private: PrivateTree,
    /// The commit secret.
    commit_secret: Secret,
    /// The provisional group context.
    provisional: GroupContext,
    /// The framed commit.
    framed: FramedContent,
}

/// A commit awaiting its GroupInfo signature for the Welcome.
#[derive(Debug)]
struct GroupInfoStage {
    /// The commit message.
    message: MlsMessage,
    /// The staged new epoch.
    staged: StagedCommit,
    /// The GroupInfo, unsigned.
    group_info: GroupInfo,
    /// Each new member's path secret.
    path_secrets: JoinerPathSecrets,
}

/// The add-ons' judgement of the epoch `list` makes, as `applied`, in a
/// commit from `committer` with `authenticated_data`, checked with the
/// committer's leaf as it is: a cached proposal one refuses would
/// otherwise fail the commit, and every one after it in the epoch, when
/// it is checked last.
///
/// # Errors
///
/// Returns the add-ons' refusal.
fn epoch_check(
    env: &Env<'_>,
    ops: &dyn SuiteOps,
    state: &GroupState,
    committer: Committer,
    authenticated_data: &[u8],
    list: &[CommittedProposal],
    applied: &AppliedProposals,
) -> Result<()> {
    env.registry.validate_epoch(&EpochCheck {
        ops,
        now: env.now,
        cipher_suite: state.context().cipher_suite,
        extensions: &applied.extensions,
        tree: &applied.tree,
        source: EpochSource::Commit(CommitCheck {
            ops,
            context: state.context(),
            tree: state.tree(),
            committer,
            proposals: list,
            authenticated_data,
        }),
    })
}

/// Returns the sort key of a cached proposal, which arrived
/// [`arrival`](crate::state::CachedProposal::arrival)-th, in the order a
/// committer tries conflicting proposals in, lower first:
///
/// 1. a proposal that removes its sender, such as SelfRemove: "If there
///    is a pending SelfRemove proposal for a specific leaf node and a
///    pending Remove proposal for the same leaf node, the Remove proposal
///    is invalid" (draft-ietf-mls-extensions-11 §6.3.1);
/// 2. a Remove: the committer "SHOULD prefer any Remove received" over an
///    Update of the same leaf (RFC 9420 §12.2);
/// 3. an Update, the most recent first: "or the most recent Update if
///    there are no Removes" (§12.2);
/// 4. any other proposal, in arrival order;
/// 5. a ReInit, which may not be committed with any other proposal: "If
///    the committer has received other proposals during the epoch, they
///    SHOULD prefer them over the ReInit proposal" (§12.2).
///
/// Proposals of equal key keep their order, which is their references'.
fn fallback_rank(
    registry: &crate::registry::Registry,
    p: &CommittedProposal,
    arrival: u32,
) -> (u8, u32) {
    match &p.proposal {
        _ if engine::removes_sender(registry, &p.proposal) => (0, arrival),
        Proposal::Remove(_) => (1, arrival),
        Proposal::Update(_) => (2, u32::MAX - arrival),
        Proposal::ReInit(_) => (4, arrival),
        _ => (3, arrival),
    }
}

impl Group {
    /// Starts a new one-member group (§11): generates the creator's leaf
    /// key and asks for the leaf signature.
    ///
    /// # Errors
    ///
    /// Returns [`Check::DuplicateExtension`] if `params.extensions` holds a
    /// type twice, [`Check::GreaseValue`] if it holds a GREASE value or the
    /// credential's type is one (§13.5), [`Check::DefaultCapability`] if
    /// `params.capabilities` lists one of RFC 9420's default types (§7.2),
    /// [`Check::ExtensionPlacement`] for an extension that does not belong
    /// in a group context, [`Check::ExtensionNotSupported`] for one
    /// `params.capabilities` does not list (GREASE values do not count,
    /// §13.5), [`TreeError::LifetimeTooLong`](crate::tree::TreeError::LifetimeTooLong)
    /// if `params.lifetime` is longer than `params.policy` allows (§7.2),
    /// [`Error::UnsupportedCipherSuite`], or [`Error::Crypto`] if
    /// key generation or `rng` fails. Resuming returns [`Error::Signer`] if
    /// the leaf signature does not verify with `params.signature_key`.
    pub fn create(
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        params: CreateParams,
    ) -> Result<Step<PendingCreate, Created>> {
        let ops = env.suite(params.cipher_suite)?;
        // RFC 9420 §13.4: "Any field containing a list of extensions MUST
        // NOT have more than one extension of any given type."
        if params.extensions.has_duplicates() {
            return Err(Check::DuplicateExtension.into());
        }
        // RFC 9420 §13.5: "GREASE values MUST NOT be sent in the following
        // fields ... GroupContext.extensions", and they "MUST only appear in
        // the fields listed", so not inside an extension's body either.
        if in_context_extensions(&params.extensions, env.registry) {
            return Err(Check::GreaseValue.into());
        }
        env.registry
            .check_group_context_extensions(&params.extensions)?;
        // RFC 9420 §7.2: "reject any LeafNode where the total lifetime is
        // longer than this duration", the creator's own included.
        if params.policy.lifetime_bound().is_some_and(|max| {
            params
                .lifetime
                .not_after
                .saturating_sub(params.lifetime.not_before)
                > max
        }) {
            return Err(crate::tree::TreeError::LifetimeTooLong(crate::tree::LeafIndex(0)).into());
        }
        let mut capabilities = params.capabilities;
        add_missing(&mut capabilities.versions, ProtocolVersion::MLS10);
        add_missing(&mut capabilities.cipher_suites, params.cipher_suite);
        add_missing(
            &mut capabilities.credentials,
            params.credential.credential_type(),
        );
        // The creator is the group's first member, so its leaf lists every
        // group context extension, as every member's must (§13.4).
        engine::check_own_support(&capabilities, &params.extensions)?;
        let (encryption_key, encryption_pub) = crate::key_package::generate_hpke_key(ops, rng)?;
        let leaf = LeafNode {
            encryption_key: encryption_pub,
            signature_key: params.signature_key,
            credential: params.credential,
            capabilities,
            source: LeafNodeSourceData::KeyPackage(params.lifetime),
            extensions: params.leaf_extensions,
            signature: Vec::new(),
        };
        check_own_leaf(&leaf)?;
        let request = SignRequest {
            content: labeled::sign_content(LEAF_NODE_LABEL, &leaf.tbs(&[], LeafIndex(0))?)?,
            public_key: leaf.signature_key.clone(),
        };
        Ok(Step::NeedSignature(
            request,
            PendingCreate {
                leaf,
                encryption_key,
                group_id: params.group_id,
                extensions: params.extensions,
                policy: params.policy,
                cipher_suite: params.cipher_suite,
            },
        ))
    }

    /// Frames application data for sending as a PrivateMessage.
    ///
    /// A member holding proposals of the current epoch that no commit has
    /// covered, received or its own, must commit them first (§12.4).
    ///
    /// # Errors
    ///
    /// Returns [`Check::CommitRequired`] while
    /// [`GroupState::proposals`](crate::state::GroupState::proposals) is
    /// not empty, [`Check::AddOnRule`] if an add-on refuses the
    /// `authenticated_data` in this group, and [`Error::Encode`] if the
    /// content is too large.
    pub fn frame_application(
        &self,
        env: &Env<'_>,
        data: Bytes,
        authenticated_data: Bytes,
    ) -> Result<Unsigned> {
        self.check_no_pending_proposals()?;
        env.registry
            .validate_authenticated_data(&self.state.context().extensions, &authenticated_data)?;
        self.frame(
            WireFormat::PRIVATE_MESSAGE,
            Content::Application(data),
            authenticated_data,
        )
    }

    /// Frames a proposal for sending in `wire_format`.
    ///
    /// The proposal is checked as members and hubs receiving it will check
    /// it before caching it (RFC 9420 §12.1): an Add's KeyPackage, the leaf
    /// a Remove names, an Update's leaf as a successor of the member's own,
    /// a PSK's nonce and usage, a ReInit's version, the extensions of a
    /// GroupContextExtensions proposal, and an add-on proposal by its
    /// handler. Rules that depend on the rest of a commit's list, such as
    /// the group's required capabilities, which a GroupContextExtensions
    /// proposal in the same commit may change, are left to the commit.
    ///
    /// # Errors
    ///
    /// Returns the [`Check`] or [`Error::Tree`] naming the rule of §12.1
    /// that the proposal breaks, for example [`Check::KeyPackageSignature`]
    /// for an Add of a forged KeyPackage or [`Check::RemoveBlank`] for a
    /// Remove of a blank leaf; [`Check::ProposalSender`] for a proposal a
    /// member may not send, [`Check::GreaseValue`] for a GREASE proposal type or a GREASE
    /// value in a GroupContextExtensions proposal,
    /// [`Check::DuplicateExtension`] for an extension type it lists twice,
    /// [`Error::Tree`] for an Add whose KeyPackage is outside its lifetime
    /// unless the policy is
    /// [`LifetimePolicy::Skip`](crate::key_package::LifetimePolicy::Skip)
    /// (§7.3), [`Check::DuplicateSelfRemove`] for a second proposal in the
    /// epoch that removes the member, [`Check::ProposalCacheFull`] if the
    /// epoch's cache already holds
    /// [`Policy::max_cached_proposals`](crate::state::Policy::max_cached_proposals),
    /// [`Check::AddOnRule`] if an add-on
    /// refuses the `authenticated_data` in this group,
    /// [`Check::CommitPolicy`] if the application's
    /// [`CommitPolicy`](crate::registry::CommitPolicy) refuses the
    /// proposal, and [`Error::Encode`] if the content is too large.
    pub fn frame_proposal(
        &self,
        env: &Env<'_>,
        proposal: Proposal,
        wire_format: WireFormat,
        authenticated_data: Bytes,
    ) -> Result<Unsigned> {
        let sender = Sender::Member(self.own_leaf());
        super::check_cache_room(&self.state)?;
        check_proposal_sender(env, sender, &proposal, wire_format)?;
        engine::check_proposal(env, &self.state, sender, &proposal)?;
        check_sent_proposal(env, &proposal)?;
        self.check_one_self_removal(env, &proposal, None)?;
        env.registry
            .validate_authenticated_data(&self.state.context().extensions, &authenticated_data)?;
        self.frame(wire_format, Content::Proposal(proposal), authenticated_data)
    }

    /// Starts an Update proposal (RFC 9420 §12.1.2): the member's leaf with
    /// a fresh encryption key and the changes in `change`. The first
    /// signature requested is the new LeafNode's; the operation then
    /// returns the framed proposal, to sign and pass to [`Self::send`]
    /// like any other. Sending it keeps the new leaf's private key until a
    /// commit by another member includes the Update, which gives the
    /// member that leaf, or the epoch ends without it. The member cannot
    /// commit its own Update (§12.2): it uses [`CommitOptions::leaf`]
    /// instead.
    ///
    /// The new leaf is checked as receivers will check it (§7.3), and a
    /// new credential as a successor of the old one (§5.3.1), when the
    /// signature arrives. The application's
    /// [`CommitPolicy`](crate::registry::CommitPolicy) judges the Update
    /// before it is signed, as receivers will.
    ///
    /// The step asks for the new leaf's signature by the leaf's key: the
    /// new key if `change` rotates it ([`LeafChange::signature_key`]).
    /// The [`Unsigned`] proposal it yields asks for the current key, as
    /// every message of the epoch does.
    ///
    /// # Errors
    ///
    /// Returns [`Check::Reinitialized`] once the group is reinitialized,
    /// [`Check::ProposalCacheFull`] if the epoch's proposal cache is full,
    /// [`Check::AddOnRule`] if an add-on refuses the `authenticated_data`
    /// in this group, [`Check::ExtensionNotSupported`] if the new leaf
    /// would not list a group context extension,
    /// [`Check::DefaultCapability`] or [`Check::GreaseValue`] if it would
    /// list a default type or carry a GREASE credential type,
    /// [`Error::Tree`] with
    /// [`TreeError::DuplicateSignatureKey`](crate::tree::TreeError::DuplicateSignatureKey)
    /// if a new signature key is another member's,
    /// [`Check::CommitPolicy`] if the application's policy refuses the
    /// Update, and [`Error::Crypto`] if `rng` fails. Resuming
    /// returns [`Error::Signer`] if the leaf signature does not verify with
    /// the new leaf's signature key, and the leaf checks' other errors.
    pub fn frame_update(
        &self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        change: LeafChange,
        wire_format: WireFormat,
        authenticated_data: Bytes,
    ) -> Result<Step<PendingUpdateProposal, Unsigned>> {
        if self.state.core.reinit.is_some() {
            return Err(Check::Reinitialized.into());
        }
        // An Update's new leaf key is private key material the member
        // would have to keep, which is what forgetting gave up.
        if self.state.forgotten() {
            return Err(Error::Forgotten);
        }
        super::check_cache_room(&self.state)?;
        let context = self.state.context();
        env.registry
            .validate_authenticated_data(&context.extensions, &authenticated_data)?;
        let ops = env.suite(context.cipher_suite)?;
        let own = self.own_leaf();
        let old = self
            .state
            .tree()
            .leaf(own)
            .ok_or(Check::SenderLeaf)?
            .clone();
        let mut change = change;
        let (private, public) = match change.encryption_key_seed.take() {
            Some(seed) => ops.kem_derive_key_pair(seed.bytes_for(ops)?)?,
            None => {
                let mut ikm = alloc::vec![0u8; ops.kem_secret_len()];
                rng.fill(&mut ikm).map_err(CryptoError::from)?;
                ops.kem_derive_key_pair(&ikm)?
            }
        };
        let mut leaf = old.clone();
        leaf.encryption_key = public.clone();
        leaf.source = LeafNodeSourceData::Update;
        leaf.signature = Vec::new();
        change.apply_to(&mut leaf);
        check_own_leaf(&leaf)?;
        check_new_signature_key(self.state.tree(), own, &leaf.signature_key)?;
        // Every member's leaf lists every group context extension (§13.4);
        // a commit of an Update that drops one would be refused.
        engine::check_own_support(&leaf.capabilities, &context.extensions)?;
        // Every receiver runs the application's policy on the Update, as
        // frame_proposal does on any other proposal; one it refuses would
        // stay cached here alone and block application data.
        env.registry
            .check_proposal_policy(&crate::registry::ProposalCheck {
                ops,
                context,
                tree: self.state.tree(),
                sender: Sender::Member(own),
                proposal: &Proposal::Update(alloc::boxed::Box::new(leaf.clone())),
            })?;
        let request = SignRequest {
            content: labeled::sign_content(LEAF_NODE_LABEL, &leaf.tbs(&context.group_id, own)?)?,
            public_key: leaf.signature_key.clone(),
        };
        Ok(Step::NeedSignature(
            request,
            PendingUpdateProposal {
                context: context.clone(),
                own,
                old,
                leaf,
                key: PendingUpdate {
                    encryption_key: public,
                    private,
                },
                wire_format,
                authenticated_data,
            },
        ))
    }

    /// Checks that the member holds no proposal that a commit has yet to
    /// cover, as it must before sending application data. RFC 9420 §12.4:
    /// "A group member that has observed one or more valid proposals
    /// within an epoch MUST send a Commit message before sending
    /// application data." The cache holds exactly the valid proposals of
    /// the epoch: those received, which passed the receive checks, and
    /// those the member sent itself. A commit ends the epoch and empties
    /// it.
    ///
    /// # Errors
    ///
    /// Returns [`Check::CommitRequired`] if the cache is not empty.
    fn check_no_pending_proposals(&self) -> Result<()> {
        if self.state.proposals.is_empty() {
            Ok(())
        } else {
            Err(Check::CommitRequired.into())
        }
    }

    /// Checks that `proposal`, if it removes its sender, is the member's
    /// first such proposal of the epoch. draft-ietf-mls-extensions-11
    /// §6.3: "A client MUST NOT issue more than one SelfRemove proposal
    /// per epoch." The core knows SelfRemove only through its handler's
    /// [`removes_sender`](crate::registry::ProposalHandler::removes_sender),
    /// so the rule holds for every such type; two of them from one sender
    /// could never be committed together anyway (§12.2). The member's
    /// sent proposals are cached until the epoch ends, which is the
    /// record. `sending` is the reference of the proposal being sent, which
    /// may already be cached if it is sent again.
    ///
    /// # Errors
    ///
    /// Returns [`Check::DuplicateSelfRemove`] if another is cached.
    fn check_one_self_removal(
        &self,
        env: &Env<'_>,
        proposal: &Proposal,
        sending: Option<&[u8]>,
    ) -> Result<()> {
        if !engine::removes_sender(env.registry, proposal) {
            return Ok(());
        }
        let own = Sender::Member(self.own_leaf());
        let earlier = self.state.proposals.iter().any(|(r, c)| {
            c.sender == own
                && Some(&r[..]) != sending
                && engine::removes_sender(env.registry, &c.proposal)
        });
        if earlier {
            return Err(Check::DuplicateSelfRemove.into());
        }
        Ok(())
    }

    /// Frames `content` from this member in the current epoch.
    fn frame(
        &self,
        wire_format: WireFormat,
        content: Content,
        authenticated_data: Bytes,
    ) -> Result<Unsigned> {
        if self.state.core.reinit.is_some() {
            return Err(Check::Reinitialized.into());
        }
        let own = self.own_leaf();
        let public_key = self
            .state
            .tree()
            .leaf(own)
            .ok_or(Check::SenderLeaf)?
            .signature_key
            .clone();
        let framed = FramedContent {
            group_id: self.state.context().group_id.clone(),
            epoch: self.state.epoch(),
            sender: Sender::Member(own),
            authenticated_data,
            content,
        };
        let request = SignRequest {
            content: protect::signature_content(wire_format, &framed, self.state.context())?,
            public_key,
        };
        Ok(Unsigned {
            wire_format,
            content: framed,
            epoch: self.state.epoch(),
            request,
            leaf_key: None,
            reuse_guard: None,
        })
    }

    /// Protects signed content for sending and returns the message with
    /// the changes to persist before sending it. For a PrivateMessage this
    /// advances the sender's ratchet; a sent proposal is cached.
    ///
    /// This is [`Self::prepare_send`] with the transaction applied at once.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::prepare_send`]; the group is then
    /// unchanged.
    pub fn send<'k>(
        &mut self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        unsigned: Unsigned,
        signature: impl Into<SignResponse<'k>>,
        padding: impl Into<Padding>,
    ) -> Result<Sent> {
        let (outgoing, changes) = self
            .prepare_send(env, rng, unsigned, signature, padding)?
            .apply_with_changes();
        Ok(Sent {
            message: outgoing.message,
            changes,
            proposal_ref: outgoing.proposal_ref,
            generation: outgoing.generation,
        })
    }

    /// Protects signed content for sending and returns the transaction
    /// that records it; the group changes only when the transaction is
    /// applied. See [`Transaction`]. Persist its changes, and apply it,
    /// before sending the message, so that no key is used twice.
    ///
    /// For a PrivateMessage the transaction advances the sender's ratchet,
    /// for a proposal it caches the proposal, and for an Update proposal
    /// it keeps the new leaf's key; the group is not copied. Dropping the
    /// transaction discards the message, which must then not be sent: its
    /// key is used again for the next message.
    ///
    /// `signature` is the signer's answer to `unsigned`'s
    /// [request](Unsigned::request): a [`SignResponse`], or the signature
    /// alone. The signature is verified with the member's leaf key before
    /// anything is sent, with one exception. For application data whose
    /// response reports the signer's public key, the reported key is
    /// compared with the member's leaf key instead, and the signature is
    /// not verified. That comparison catches a signer holding another
    /// key, as after a key rotation the group has not seen, at the cost of
    /// a comparison rather than a verification. It does not catch a
    /// signer that reports the right key and returns a signature that
    /// does not verify: such a message is sent, and every receiver refuses
    /// it, which loses that message but changes no one's group state.
    /// Proposals, whose effects reach the group through commits, are
    /// always verified in full.
    ///
    /// `padding` chooses the zero padding of a PrivateMessage, or of an
    /// add-on wire format that pads: a byte count, or a scheme that hides
    /// the content's exact length (see [`Padding`]). A PublicMessage has
    /// no padding, and ignores it.
    ///
    /// # Errors
    ///
    /// Returns [`Check::Epoch`] if the group has moved to another epoch
    /// since framing, [`Check::GroupId`] if `unsigned` was framed by
    /// another group, [`Check::CommitRequired`] for application data while
    /// proposals are cached (see [`Self::frame_application`]),
    /// [`Check::DuplicateSelfRemove`] for a second proposal of the epoch
    /// that removes the member (see [`Self::frame_proposal`]),
    /// [`Check::ProposalCacheFull`] for a proposal when the epoch's cache
    /// has filled since framing, [`Error::Signer`] if `signature` does not verify with
    /// the member's leaf's signature key or, for application data, the
    /// reported key is another, [`Check::ApplicationInPublic`] for
    /// application data framed as a PublicMessage, and
    /// [`Error::SecretTree`] or [`Error::Crypto`] if no key is available or
    /// `rng` fails.
    pub fn prepare_send<'k>(
        &mut self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        unsigned: Unsigned,
        signature: impl Into<SignResponse<'k>>,
        padding: impl Into<Padding>,
    ) -> Result<Transaction<'_, Outgoing>> {
        let SignResponse {
            signature,
            public_key: reported,
        } = signature.into();
        if unsigned.epoch != self.state.epoch() {
            return Err(Check::Epoch.into());
        }
        let context = self.state.context();
        // With the group and epoch it was framed in, the request holds the
        // bytes receivers will check the signature over.
        if unsigned.content.group_id != context.group_id {
            return Err(Check::GroupId.into());
        }
        if matches!(unsigned.content.content, Content::Application(_)) {
            // Proposals may have arrived since the data was framed.
            self.check_no_pending_proposals()?;
        }
        let ops = env.suite(context.cipher_suite)?;
        let own = self.own_leaf();
        let prepared = match (&unsigned.content.content, reported) {
            (Content::Application(_), Some(reported)) => {
                let key = &self
                    .state
                    .tree()
                    .leaf(own)
                    .ok_or(Check::SenderLeaf)?
                    .signature_key;
                if reported != key.as_slice() {
                    return Err(Error::Signer);
                }
                None
            }
            _ => {
                let key = step::verify_own(self.state.member_key(ops, own))?;
                step::verify_own(protect::verify_signature_over(
                    ops,
                    &unsigned.request.content,
                    key.key(),
                    &signature,
                ))?;
                key.into_new()
            }
        };
        let auth = FramedContentAuthData {
            signature,
            confirmation_tag: None,
        };
        let authenticated = AuthenticatedContent {
            wire_format: unsigned.wire_format,
            content: unsigned.content,
            auth,
        };
        // A proposal is cached as it is sent, so it takes a place in the
        // cache as a received one would; others may have filled it since
        // it was framed.
        let own_ref = match &authenticated.content.content {
            Content::Proposal(p) => {
                let r = engine::proposal_ref(ops, &authenticated)?;
                super::admit_proposal(&self.state, authenticated.content.sender, &r)?;
                if engine::removes_sender(env.registry, p) {
                    // Another may have been sent since this one was framed.
                    self.check_one_self_removal(env, p, Some(&r))?;
                }
                Some(r)
            }
            _ => None,
        };
        let epoch = self.state.epoch();
        let (body, update) = protect_content(
            env,
            ops,
            &authenticated,
            padding.into(),
            context,
            self.current(),
            self.state.policy().ratchet,
            unsigned.reuse_guard.as_ref(),
            rng,
        )?;
        let generation = update.as_ref().and_then(SecretTreeUpdate::generation);
        let mut delta = Delta {
            secret_tree: update.map(|u| (epoch, u)),
            verifying_key: prepared,
            ..Delta::default()
        };
        if let Some(key) = unsigned.leaf_key {
            let mut pending = self.state.pending_updates.clone();
            pending.push(key);
            delta.pending_updates = Some(pending);
        }
        let mut proposal_ref = None;
        if let (Content::Proposal(p), Some(r)) = (&authenticated.content.content, own_ref) {
            let cached = CachedProposal {
                sender: authenticated.content.sender,
                proposal: p.clone(),
                arrival: self.state.next_arrival(),
            };
            delta.proposal = Some((r.clone(), cached));
            proposal_ref = Some(r);
        }
        Transaction::new(
            &mut self.state,
            Effect::Delta(delta),
            Outgoing {
                message: mls_message(body),
                proposal_ref,
                generation,
            },
        )
    }

    /// Returns a resumption PSK ID for the current epoch with `usage` and a
    /// fresh nonce, to put in a PreSharedKey proposal: `Application` in
    /// this group, or `Reinit` or `Branch` in the first commit of a group
    /// created from it (§11.2, §11.3). The nonce has the hash length of
    /// the group the PSK goes into (§8.4): for `Reinit` after a ReInit
    /// commit, that of the ReInit's suite.
    ///
    /// # Errors
    ///
    /// Returns [`Error::UnsupportedCipherSuite`], or [`Error::Crypto`] if
    /// `rng` fails.
    pub fn resumption_psk_id(
        &self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        usage: crate::messages::ResumptionPskUsage,
    ) -> Result<crate::messages::PreSharedKeyId> {
        let suite = match (usage, &self.state.core.reinit) {
            (crate::messages::ResumptionPskUsage::Reinit, Some(reinit)) => reinit.cipher_suite,
            _ => self.state.context().cipher_suite,
        };
        crate::messages::PreSharedKeyId::with_fresh_nonce(
            env,
            rng,
            suite,
            crate::messages::Psk::Resumption {
                usage,
                psk_group_id: self.state.context().group_id.clone(),
                psk_epoch: self.state.epoch(),
            },
        )
    }

    /// Starts a commit (§12.4.1). PSKs the proposals name are looked up in
    /// `psks` now. The group is unchanged (§14); pass the result's
    /// [`StagedCommit`] to [`Group::stage`] before sending the commit.
    ///
    /// Cached proposals are selected by
    /// [`CommitOptions::cached_proposal_mode`]. The default,
    /// [`CachedProposalMode::BestEffort`], may leave invalid ones out and
    /// report them in [`CommitOutput::skipped`];
    /// [`CachedProposalMode::AllOrError`] fails the commit instead.
    ///
    /// # Errors
    ///
    /// Returns the engine's error for an invalid proposal list,
    /// [`Check::CommitPolicy`] if the application's
    /// [`CommitPolicy`](crate::registry::CommitPolicy) refuses the commit,
    /// the errors of [`Self::frame_proposal`]'s checks of what a proposal may
    /// carry for one given by value, [`Check::PskUnknown`] for an unknown
    /// PSK in a proposal given by value or, in all-or-error mode, in a
    /// cached one (a cached one is otherwise left out and reported in
    /// [`CommitOutput::skipped`]), [`Check::ExtensionNotSupported`] if the committer's new leaf
    /// would not list a group context extension of the new epoch,
    /// [`Check::DefaultCapability`] or [`Check::GreaseValue`] if it would
    /// list a default type or carry a GREASE credential type,
    /// [`Error::Tree`] with
    /// [`TreeError::DuplicateSignatureKey`](crate::tree::TreeError::DuplicateSignatureKey)
    /// if a new signature key ([`LeafChange::signature_key`]) is another
    /// member's, [`Error::Forgotten`] if the member has forgotten its
    /// later-epoch keys, and [`Error::Crypto`] if `rng` fails. Resuming returns
    /// [`Error::Signer`] if a signature does not verify with the key its
    /// request names: the new leaf's and the Welcome's GroupInfo's with
    /// the member's key in the new epoch, the commit's with its key in the
    /// current one (§6.1, §7.3, §12.4.3.1).
    pub fn commit(
        &self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        options: CommitOptions,
        psks: &dyn PskStore,
    ) -> Result<Step<PendingCommit, CommitOutput>> {
        let state = &self.state;
        if state.core.reinit.is_some() {
            return Err(Check::Reinitialized.into());
        }
        // A commit reaches the next epoch, which is what forgetting
        // gave up; refuse here rather than deep in building the path.
        if state.forgotten() {
            return Err(Error::Forgotten);
        }
        let ops = env.suite(state.context().cipher_suite)?;
        env.registry.validate_authenticated_data(
            &state.context().extensions,
            &options.authenticated_data,
        )?;
        super::check_added_group_info_extensions(env.registry, &options.group_info_extensions)?;
        let own = self.own_leaf();
        let committer = Committer::Member(own);
        let (list, skipped, applied) = self.select_proposals(env, ops, psks, &options)?;
        let proposals = list
            .iter()
            .map(|p| match &p.reference {
                Some(r) => ProposalOrRef::Reference(r.clone()),
                None => ProposalOrRef::Proposal(p.proposal.clone()),
            })
            .collect();
        engine::check_commit_policy(env, state, &list, committer, &options.authenticated_data)?;
        let psk = psk_secret(ops, &applied.psks, psks, Some(state))?;
        let next_context = applied.next_context(state.context())?;
        check_resumption(&next_context, &applied.tree, &applied.psks, psks)?;
        let mut pending = PendingCommit {
            base: state.clone(),
            options,
            proposals,
            list,
            skipped,
            applied,
            psk_secret: psk,
            joiner_secret: None,
            seed: None,
            stage: None,
        };
        if pending.options.reuse_guard.is_some()
            && !matches!(
                pending.options.wire_format,
                WireFormat::PRIVATE_MESSAGE | WireFormat::PUBLIC_MESSAGE
            )
        {
            return Err(Check::UnsupportedWireFormat.into());
        }
        if pending.applied.path_required
            || pending.options.force_path
            || pending.options.leaf.is_some()
            || pending.options.first_path_secret.is_some()
        {
            let mut leaf = pending
                .applied
                .tree
                .leaf(own)
                .ok_or(Check::SenderLeaf)?
                .clone();
            let first = pending
                .options
                .first_path_secret
                .take()
                .map(|s| s.into_secret_for(ops))
                .transpose()?;
            let mut leaf_secret = None;
            if let Some(mut change) = pending.options.leaf.take() {
                leaf_secret = change
                    .encryption_key_seed
                    .take()
                    .map(|s| s.into_secret_for(ops))
                    .transpose()?;
                change.apply_to(&mut leaf);
            }
            check_own_leaf(&leaf)?;
            check_new_signature_key(&pending.applied.tree, own, &leaf.signature_key)?;
            // Every member's leaf lists every group context extension
            // (§13.4), the new epoch's included; receivers would refuse a
            // path leaf that does not.
            engine::check_own_support(&leaf.capabilities, &pending.applied.extensions)?;
            let path = new_path_from(
                ops,
                &pending.applied.tree,
                own,
                leaf,
                leaf_secret,
                first,
                rng,
            )?;
            // The new leaf is verified with the key it carries (§7.3).
            let request = SignRequest {
                content: path.leaf_signature_content(&state.context().group_id)?,
                public_key: path.leaf().signature_key.clone(),
            };
            pending.stage = Some(Stage::Leaf(Box::new(path)));
            return Ok(Step::NeedSignature(request, pending));
        }
        env.registry.validate_epoch(&EpochCheck {
            ops,
            now: env.now,
            cipher_suite: state.context().cipher_suite,
            extensions: &pending.applied.extensions,
            tree: &pending.applied.tree,
            source: EpochSource::Commit(pending.commit_check(ops)),
        })?;
        let mut private = self.private()?.clone();
        private.prune(&pending.applied.tree);
        let tree = pending.applied.tree.clone();
        pending.frame_commit(
            ops,
            None,
            tree,
            private,
            Secret::new(schedule::zero_secret(ops)),
        )
    }

    /// Starts a commit with [`CachedProposalMode::AllOrError`], including
    /// every cached proposal in arrival order even if `options`
    /// [`include_cached`](CommitOptions::include_cached) is false.
    ///
    /// This is the all-or-fail counterpart of [`Self::commit`], for
    /// callers such as MIMID that must not silently drop a proposal.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::commit`], including the first error
    /// of any cached proposal.
    pub fn commit_all_cached(
        &self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        mut options: CommitOptions,
        psks: &dyn PskStore,
    ) -> Result<Step<PendingCommit, CommitOutput>> {
        options.include_cached = true;
        options.cached_proposal_mode = CachedProposalMode::AllOrError;
        self.commit(env, rng, options, psks)
    }

    /// Returns the proposals a commit starts from: with `include_cached`
    /// the cached ones (by reference), in `mode`'s order and with its
    /// omissions, then `by_value`, checked as sent proposals; with how
    /// many are cached and the references of those left out for a PSK.
    ///
    /// # Errors
    ///
    /// Returns the errors of the checks of a proposal given by value.
    fn gather_proposals(
        &self,
        env: &Env<'_>,
        psks: &dyn PskStore,
        by_value: &[Proposal],
        include_cached: bool,
        mode: CachedProposalMode,
    ) -> Result<(Vec<CommittedProposal>, usize, Vec<ProposalRef>)> {
        let state = &self.state;
        let own = self.own_leaf();
        // The list to commit: cached proposals (by reference) first, then
        // the caller's (by value). Each entry's ProposalOrRef follows from
        // its `reference`, so only the committed form is kept.
        let mut list = Vec::new();
        let mut skipped = Vec::new();
        if include_cached {
            let mut add = |r: &ProposalRef, c: &CachedProposal| {
                list.push(CommittedProposal {
                    sender: c.sender,
                    proposal: c.proposal.clone(),
                    reference: Some(r.clone()),
                });
            };
            match mode {
                CachedProposalMode::BestEffort => {
                    for (r, c) in state.proposals.iter() {
                        // The committer's own Updates and self-removals
                        // cannot be committed by it (§12.2); they lapse
                        // with the epoch.
                        if c.sender == Sender::Member(own)
                            && (matches!(c.proposal, Proposal::Update(_))
                                || engine::removes_sender(env.registry, &c.proposal))
                        {
                            continue;
                        }
                        // A PSK the committer does not hold cannot go
                        // into its key schedule, and every receiver
                        // refuses a commit whose PSKs it lacks (§12.4.2),
                        // so the proposal is left out; any member, or an
                        // external sender, could otherwise block every
                        // commit in the epoch with one.
                        if let Proposal::Psk(id) = &c.proposal
                            && super::psk_value(id, psks, Some(state)).is_none()
                        {
                            skipped.push(r.clone());
                            continue;
                        }
                        add(r, c);
                    }
                }
                CachedProposalMode::AllOrError => {
                    for (r, c) in state.proposals_in_arrival_order() {
                        add(r, c);
                    }
                }
            }
        }
        let cached_len = list.len();
        for p in by_value {
            engine::check_by_value(env.registry, p)?;
            check_sent_proposal(env, p)?;
            list.push(CommittedProposal {
                sender: Sender::Member(own),
                proposal: p.clone(),
                reference: None,
            });
        }
        Ok((list, cached_len, skipped))
    }

    /// Returns the proposals to commit, the references of the cached ones
    /// left out, and what the proposals apply to. In
    /// [`CachedProposalMode::BestEffort`] this is the list
    /// [`gather_proposals`](Self::gather_proposals) finds, if valid
    /// together, and otherwise the caller's with the largest valid list
    /// of the cached ones before them. In
    /// [`CachedProposalMode::AllOrError`] it is the whole gathered list,
    /// or the commit fails.
    ///
    /// # Errors
    ///
    /// Returns the error of the caller's proposals when they are invalid
    /// alone or with the kept cached ones, and in all-or-error mode the
    /// first error of any cached proposal.
    fn select_proposals(
        &self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        psks: &dyn PskStore,
        options: &CommitOptions,
    ) -> Result<(Vec<CommittedProposal>, Vec<ProposalRef>, AppliedProposals)> {
        let state = &self.state;
        let committer = Committer::Member(self.own_leaf());
        let mode = options.cached_proposal_mode;
        let (mut list, cached_len, mut skipped) =
            self.gather_proposals(env, psks, &options.proposals, options.include_cached, mode)?;
        let epoch_check = |list: &[CommittedProposal], applied: &AppliedProposals| {
            epoch_check(
                env,
                ops,
                state,
                committer,
                &options.authenticated_data,
                list,
                applied,
            )
        };
        if mode == CachedProposalMode::AllOrError {
            // No largest-valid-subset fallback: one invalid cached
            // proposal fails the whole Commit (MIMID's contract).
            let applied = engine::apply_proposals(env, state, &list, committer)?;
            if cached_len > 0 {
                epoch_check(&list, &applied)?;
            }
            return Ok((list, skipped, applied));
        }
        match engine::apply_proposals(env, state, &list, committer) {
            Ok(applied) if cached_len == 0 || epoch_check(&list, &applied).is_ok() => {
                return Ok((list, skipped, applied));
            }
            Err(e) if cached_len == 0 => return Err(e),
            _ => {}
        }
        // Concurrent proposals can conflict (two Removes of one
        // leaf, a Remove and an Update of it) or have gone stale.
        // §12.4 has the committer include the valid ones as long as
        // the list stays valid: keep each cached proposal, in the
        // order of `fallback_rank`, that leaves the cached list
        // valid. One that conflicts only with the caller's own
        // proposals is the caller's to resolve, so that is refused.
        // Valid includes the add-ons' epoch check when the
        // caller's proposals pass it on their own: when they do
        // not, before the path leaf, it cannot tell which
        // candidate is at fault, and is left to the end.
        let mut candidates = list;
        let by_value = candidates.split_off(cached_len);
        let alone = engine::apply_proposals(env, state, &by_value, committer)?;
        let judge_epoch = epoch_check(&by_value, &alone).is_ok();
        candidates.sort_by_key(|p| {
            let arrival = p
                .reference
                .as_ref()
                .and_then(|r| state.proposals.get(r))
                .map_or(0, |c| c.arrival);
            fallback_rank(env.registry, p, arrival)
        });
        // Without a GroupContextExtensions every trial list keeps the
        // group's extensions, so each proposal is checked on its own
        // once here and the trials check only how they combine;
        // checking every candidate again in every trial would cost
        // a quadratic number of signature verifications.
        let base = &state.context().extensions;
        let unchanged = candidates
            .iter()
            .chain(&by_value)
            .all(|p| !matches!(p.proposal, Proposal::GroupContextExtensions(_)));
        let checked = unchanged.then_some(base);
        let try_list = |list: &[CommittedProposal]| {
            let applied = engine::apply_proposals_checked(env, state, list, committer, checked)?;
            if judge_epoch {
                epoch_check(list, &applied)?;
            }
            Ok::<_, crate::Error>(applied)
        };
        // The kept candidates, then the caller's proposals: a trial
        // is a prefix of it, or the whole, with no copies.
        // ponytail: each trial still applies its list to a copy of
        // the tree, two per candidate; applying the kept prefix
        // once and each candidate onto it would take an
        // incremental apply_proposals.
        list = by_value;
        let mut kept = 0;
        for candidate in candidates {
            let valid = !unchanged
                || engine::check_individually(
                    env,
                    state,
                    base,
                    candidate.sender,
                    &candidate.proposal,
                )
                .is_ok();
            list.insert(kept, candidate);
            if !valid || try_list(&list[..=kept]).is_err() {
                if let Some(r) = list.remove(kept).reference {
                    skipped.push(r);
                }
                continue;
            }
            try_list(&list)?;
            kept += 1;
        }
        let applied = engine::apply_proposals(env, state, &list, committer)?;
        Ok((list, skipped, applied))
    }

    /// Records a commit about to be sent, and returns the changes to
    /// persist before sending it.
    ///
    /// This is [`Self::prepare_stage`] with the transaction applied at
    /// once.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::prepare_stage`]; the group is then
    /// unchanged.
    pub fn stage(&mut self, staged: &StagedCommit) -> Result<Changes> {
        Ok(self.prepare_stage(staged)?.apply_with_changes().1)
    }

    /// Refuses a staged commit that was not made in this group's current
    /// epoch: [`Check::GroupId`] if it belongs to another group, which may
    /// be at the same epoch number, and [`Check::Epoch`] if the group has
    /// left the commit's epoch. Refuses one of a member that has
    /// forgotten with [`Error::Forgotten`]: a staged commit carries the
    /// next epoch whole, so merging it would reach the epoch the member
    /// gave up the keys for.
    fn check_staged_base(&self, staged: &StagedCommit) -> Result<()> {
        if staged.next.context.group_id != self.state.context().group_id {
            return Err(Check::GroupId.into());
        }
        if staged.base_epoch != self.state.epoch() {
            return Err(Check::Epoch.into());
        }
        if self.state.forgotten() {
            return Err(Error::Forgotten);
        }
        Ok(())
    }

    /// Returns the commit's handshake key update if it is still to be
    /// applied: `None` once the commit is staged, whose key staging
    /// consumed.
    ///
    /// # Errors
    ///
    /// Returns [`Check::KeysUsed`] if the group consumed a key the update
    /// consumes since the commit was made, by sending or receiving a
    /// message between [`Self::commit`] and staging.
    fn unstaged_update(&self, staged: &StagedCommit) -> Result<Option<SecretTreeUpdate>> {
        let recorded = self
            .state
            .unmerged
            .iter()
            .any(|u| u.confirmation_tag == staged.next.confirmation_tag);
        let Some(update) = staged.own_update.as_ref().filter(|_| !recorded) else {
            return Ok(None);
        };
        let current = self
            .state
            .epochs
            .get(&self.state.epoch())
            .expect("a member keeps the current epoch");
        if !current.secret_tree.admits(update) {
            return Err(Check::KeysUsed.into());
        }
        Ok(Some(update.clone()))
    }

    /// Returns the transaction that records a commit about to be sent; the
    /// group changes only when the transaction is applied. See
    /// [`Transaction`]. Persist its changes, and apply it, before sending
    /// the commit.
    ///
    /// For a PrivateMessage, staging consumes the commit's handshake key:
    /// the next handshake message, or another commit of the epoch, uses the
    /// next one (RFC 9420 §9.1). The group also keeps the commit's secrets,
    /// so it follows the commit when the delivery service echoes it, even
    /// after a restart. Every commit staged in an epoch is kept, so that a
    /// retried commit does not strand the member when the delivery service
    /// accepted the first; the records are erased when the group leaves
    /// the epoch. Staging a commit again changes nothing.
    ///
    /// # Errors
    ///
    /// Returns [`Check::GroupId`] if the commit was made in another
    /// group, and [`Check::Epoch`] if the group has left the commit's epoch.
    /// Returns [`Check::KeysUsed`] if, since the commit was made, the
    /// group sent or received a message that consumed a key the commit
    /// used; make the commit again.
    // The persisted record keeps the commit's path seed and echo key, and
    // both are load-bearing: do not drop them to save a few bytes. A
    // Commit's UpdatePath is encrypted to the other members and never to
    // the committer, so a committer can apply its own Commit only from
    // secrets it kept, never by decrypting the echo. Replacing them loses
    // the epoch. `tests/restart.rs::staged_commit_survives_restart` is the
    // evidence, with three members and both wire formats; MIMID's backend
    // depends on this to follow its own commits after a reload, so a change
    // here breaks a downstream consumer and not only a test.
    pub fn prepare_stage(&mut self, staged: &StagedCommit) -> Result<Transaction<'_, ()>> {
        self.check_staged_base(staged)?;
        let record = UnmergedCommit {
            confirmation_tag: staged.next.confirmation_tag.clone(),
            seed: staged.seed.clone(),
            echo: staged.echo_key.clone().map(Echo::Key),
        };
        let mut delta = Delta::default();
        if !self.state.unmerged.contains(&record) {
            delta.secret_tree = self
                .unstaged_update(staged)?
                .map(|u| (staged.base_epoch, u));
            let mut unmerged = self.state.unmerged.clone();
            unmerged.push(record);
            delta.unmerged = Some(unmerged);
        }
        Transaction::new(&mut self.state, Effect::Delta(delta), ())
    }

    /// Moves the group into the epoch of a commit it made, once the
    /// commit has been accepted, and returns the changes to persist.
    ///
    /// This is [`Self::prepare_merge`] with the transaction applied at
    /// once.
    ///
    /// # Errors
    ///
    /// Returns the errors of [`Self::prepare_merge`]; the group is then
    /// unchanged.
    pub fn merge(&mut self, staged: StagedCommit) -> Result<(Received, Changes)> {
        Ok(self.prepare_merge(staged)?.apply_with_changes())
    }

    /// Returns the transaction that moves the group into the epoch of a
    /// commit it made, once the commit has been accepted; the group changes
    /// only when the transaction is applied. See [`Transaction`]. The
    /// transaction holds the new epoch's tree and secrets; the past epochs
    /// the group keeps move into the new state on apply.
    ///
    /// # Errors
    ///
    /// Returns [`Check::GroupId`] if the commit was made in another
    /// group, and [`Check::Epoch`] if the group has left the epoch the commit
    /// was made in.
    /// Returns [`Check::KeysUsed`] if, since the commit was made, the
    /// group sent or received a message that consumed a key the commit
    /// used; make the commit again.
    pub fn prepare_merge(&mut self, staged: StagedCommit) -> Result<Transaction<'_, Received>> {
        self.check_staged_base(&staged)?;
        // A staged commit's handshake key was consumed when it was staged.
        let own_update = self.unstaged_update(&staged)?;
        let epoch = staged.next.context.epoch;
        let committer = self.own_leaf();
        let reinit = staged.next.reinit.clone();
        let uncommitted = uncommitted_proposals(&self.state.proposals, staged.covered.iter());
        let next = advance(&self.state, staged.next, own_update, staged.made_at);
        Transaction::new(
            &mut self.state,
            Effect::Advance(Box::new(next)),
            Received::Commit {
                epoch,
                committer,
                external: false,
                authenticated_data: staged.authenticated_data,
                proposals: staged.proposals,
                added: staged.added,
                removed: staged.removed,
                reinit,
                uncommitted,
            },
        )
    }
}

impl Resume for PendingCreate {
    type Output = Created;

    fn resume(
        mut self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        signature: Vec<u8>,
    ) -> Result<Step<Self, Created>> {
        let ops = env.suite(self.cipher_suite)?;
        self.leaf.signature = signature;
        let required = self
            .extensions
            .decode_ext(ExtensionType::REQUIRED_CAPABILITIES)?;
        let policy = LeafPolicy::new(
            &self.group_id,
            self.cipher_suite,
            env.registry,
            required.as_ref(),
            LeafCheck {
                origin: LeafOrigin::NewGroup,
                now: env.now,
                extensions: Some(&self.extensions),
            },
            None,
        );
        step::verify_own(
            verify_leaf_node(ops, &policy, LeafIndex(0), &self.leaf).map_err(Error::from),
        )?;
        let tree = PublicTree::with_first_leaf(self.leaf);
        env.registry.validate_group(&self.extensions, &tree)?;
        env.registry.validate_epoch(&EpochCheck {
            ops,
            now: env.now,
            cipher_suite: self.cipher_suite,
            source: EpochSource::Created,
            extensions: &self.extensions,
            tree: &tree,
        })?;
        let context = GroupContext {
            version: ProtocolVersion::MLS10,
            cipher_suite: self.cipher_suite,
            group_id: self.group_id,
            epoch: 0,
            tree_hash: tree.tree_hash(ops)?,
            confirmed_transcript_hash: Vec::new(),
            extensions: self.extensions,
        };
        let mut epoch_secret = alloc::vec![0u8; ops.hash_len()];
        rng.fill(&mut epoch_secret).map_err(CryptoError::from)?;
        let zero = || Secret::new(schedule::zero_secret(ops));
        let secrets = schedule::from_epoch_secret(ops, zero(), zero(), &Secret::new(epoch_secret))?;
        let confirmation_tag =
            protect::confirmation_tag(ops, secrets.confirmation_key.as_bytes(), &[]);
        let interim = protect::interim_transcript_hash(ops, &[], &confirmation_tag)?;
        let (keys, encryption_secret, export_tree) = EpochKeys::retain(secrets);
        let mut epochs = VecMap::new();
        epochs.insert(
            0,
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
                context,
                tree_size: tree.size(),
                own_leaf: Some(LeafIndex(0)),
                interim_transcript_hash: interim,
                confirmation_tag,
                policy: self.policy,
                reinit: None,
                forgotten: false,
            },
            tree,
            private: Some(PrivateTree::new(LeafIndex(0), self.encryption_key)),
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
        Ok(Step::Done(Created {
            group: Group { state },
            changes,
        }))
    }
}

impl PendingCommit {
    /// Frames the commit once its path (if any) is settled and asks for
    /// the commit signature. `path` is the commit's UpdatePath and each new
    /// member's path secret.
    fn frame_commit(
        mut self,
        ops: &dyn emls_crypto::SuiteOps,
        path: Option<(UpdatePath, JoinerPathSecrets)>,
        mut tree: PublicTree,
        private: PrivateTree,
        commit_secret: Secret,
    ) -> Result<Step<Self, CommitOutput>> {
        let old = self.base.context();
        let mut provisional = self.applied.next_context(old)?;
        provisional.tree_hash = tree.cache_tree_hash(ops)?;
        let own = self
            .base
            .own_leaf()
            .expect("a member's state has an own leaf");
        let (update_path, path_secrets) = path.unzip();
        let framed = FramedContent {
            group_id: old.group_id.clone(),
            epoch: old.epoch,
            sender: Sender::Member(own),
            authenticated_data: self.options.authenticated_data.clone(),
            content: Content::Commit(Commit {
                proposals: core::mem::take(&mut self.proposals),
                path: update_path,
            }),
        };
        // Receivers check the commit with the committer's leaf before the
        // commit (§6.1), so a commit that rotates the key is still signed
        // by the old one.
        let public_key = self
            .base
            .tree()
            .leaf(own)
            .ok_or(Check::SenderLeaf)?
            .signature_key
            .clone();
        let request = SignRequest {
            content: protect::signature_content(self.options.wire_format, &framed, old)?,
            public_key,
        };
        self.stage = Some(Stage::Content(Box::new(ContentStage {
            path_secrets,
            tree,
            private,
            commit_secret,
            provisional,
            framed,
        })));
        Ok(Step::NeedSignature(request, self))
    }

    /// Finishes the commit after its signature: key schedule, confirmation
    /// tag and protection; asks for the GroupInfo signature if there are
    /// new members.
    fn sign_content(
        mut self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        stage: ContentStage,
        signature: Bytes,
    ) -> Result<Step<Self, CommitOutput>> {
        let base = &self.base;
        let ops = env.suite(base.context().cipher_suite)?;
        let mut authenticated = AuthenticatedContent {
            wire_format: self.options.wire_format,
            content: stage.framed,
            auth: FramedContentAuthData {
                signature,
                confirmation_tag: None,
            },
        };
        // Receivers check the commit with the committer's leaf as it was
        // before the commit (§6.1).
        let key = engine::sender_signature_key(env.registry, base, &authenticated)?;
        step::verify_own(protect::verify_signature(
            ops,
            &authenticated,
            base.context(),
            &key,
        ))?;
        let current = base
            .epochs
            .get(&base.epoch())
            .expect("a member keeps the current epoch");
        let init = current
            .keys
            .init_secret
            .as_ref()
            .ok_or(Error::CorruptState("no init secret for the current epoch"))?;
        let protect::SealedCommit {
            context,
            secrets,
            tag,
            interim,
        } = protect::seal_commit(
            ops,
            &base.core.interim_transcript_hash,
            &mut authenticated,
            stage.provisional,
            init.as_bytes(),
            stage.commit_secret.as_bytes(),
            self.psk_secret.as_bytes(),
        )?;

        let (body, own_update) = protect_content(
            env,
            ops,
            &authenticated,
            self.options.padding,
            base.context(),
            current,
            base.policy().ratchet,
            self.options.reuse_guard.as_ref(),
            rng,
        )?;
        // The key that protected the commit, derived again from the same
        // tree: a wire format that keys messages from the secret tree
        // protects a commit with the sender's next handshake key.
        let echo_key = match &own_update {
            Some(update) if *update != SecretTreeUpdate::default() => {
                let own = base.own_leaf().expect("a member's state has an own leaf");
                let (key, _) =
                    current
                        .secret_tree
                        .encryption_key(ops, own, RatchetKind::Handshake)?;
                Some(key)
            }
            _ => None,
        };
        let Content::Commit(commit) = &authenticated.content.content else {
            return Err(Check::ContentType.into());
        };
        let covered = commit
            .proposals
            .iter()
            .filter_map(|p| match p {
                ProposalOrRef::Reference(r) => Some(r.clone()),
                ProposalOrRef::Proposal(_) => None,
            })
            .collect();
        let message = mls_message(body);
        let staged = StagedCommit {
            base_epoch: base.epoch(),
            seed: self.seed.clone(),
            next: NextEpoch {
                context,
                tree: stage.tree,
                private: stage.private,
                secrets,
                interim_transcript_hash: interim,
                confirmation_tag: tag,
                reinit: self.applied.reinit.clone(),
            },
            own_update,
            echo_key,
            added: self.applied.added.iter().map(|(l, _)| *l).collect(),
            removed: self.applied.removed.clone(),
            covered,
            proposals: core::mem::take(&mut self.list),
            authenticated_data: self.options.authenticated_data.clone(),
            made_at: env.now,
        };
        if self.applied.added.is_empty() {
            return Ok(Step::Done(CommitOutput {
                message,
                welcome: None,
                joiner_welcomes: Vec::new(),
                staged,
                has_receivers: self.has_receivers(),
                skipped: self.skipped,
            }));
        }
        self.request_group_info(message, staged, stage.path_secrets)
    }

    /// Asks for the signature of the GroupInfo that the Welcome of the
    /// commit `message`, staged as `staged`, carries to its new members,
    /// whose path secrets are `path_secrets` (`None` without a path).
    ///
    /// # Errors
    ///
    /// Returns [`Check::SenderLeaf`] if the committer has no leaf in the
    /// new epoch, and an encode error.
    fn request_group_info(
        mut self,
        message: MlsMessage,
        staged: StagedCommit,
        path_secrets: Option<JoinerPathSecrets>,
    ) -> Result<Step<Self, CommitOutput>> {
        let base = &self.base;
        let next = &staged.next;
        let ratchet_tree = if self.options.ratchet_tree_in_welcome {
            Some(next.tree.message_bytes()?)
        } else {
            None
        };
        let mut extensions = Extensions::default();
        if let Some(extension_data) = ratchet_tree {
            extensions.0.push(Extension {
                extension_type: ExtensionType::RATCHET_TREE,
                extension_data,
            });
        }
        extensions
            .0
            .extend(self.options.group_info_extensions.0.iter().cloned());
        let signer = base.own_leaf().expect("a member's state has an own leaf");
        // A joiner checks the GroupInfo with the signer's leaf in the new
        // epoch's tree (§12.4.3.1): the new key, if the commit rotated it.
        let public_key = next
            .tree
            .leaf(signer)
            .ok_or(Check::SenderLeaf)?
            .signature_key
            .clone();
        let group_info = GroupInfo {
            group_context: next.context.clone(),
            extensions,
            confirmation_tag: next.confirmation_tag.clone(),
            signer,
            signature: Vec::new(),
        };
        let request = SignRequest {
            content: welcome::group_info_signature_content(&group_info)?,
            public_key,
        };
        let path_secrets = path_secrets
            .unwrap_or_else(|| self.applied.added.iter().map(|(l, _)| (*l, None)).collect());
        self.joiner_secret = Some(next.secrets.joiner_secret.clone());
        self.stage = Some(Stage::GroupInfo(Box::new(GroupInfoStage {
            message,
            staged,
            group_info,
            path_secrets,
        })));
        Ok(Step::NeedSignature(request, self))
    }
}

impl PendingCommit {
    /// Returns the commit as [`CommitCheck`] describes it, for
    /// [`EpochCheck::commit`]: the base group, this member as committer,
    /// the resolved proposal list and the authenticated data.
    fn commit_check<'a>(&'a self, ops: &'a dyn emls_crypto::SuiteOps) -> CommitCheck<'a> {
        CommitCheck {
            ops,
            context: self.base.context(),
            tree: self.base.tree(),
            committer: Committer::Member(
                self.base
                    .own_leaf()
                    .expect("a member's commit starts from a group it has a leaf in"),
            ),
            proposals: &self.list,
            authenticated_data: &self.options.authenticated_data,
        }
    }

    /// Returns whether the group the commit was made in has a member
    /// other than the committer, who will process the commit; a member
    /// the commit removes does too, to learn of its removal.
    fn has_receivers(&self) -> bool {
        let own = self.base.own_leaf();
        self.base.tree().leaves().any(|(i, _)| Some(i) != own)
    }
}

impl PendingCommit {
    /// Continues the commit once its new leaf is signed: checks the leaf
    /// and the epoch it makes, encrypts the path, and frames the commit.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Signer`] if the leaf's signature does not verify,
    /// the add-ons' refusal of the leaf or the epoch, and the errors of
    /// encrypting the path and of the receivers' checks of it.
    fn sign_leaf(
        mut self,
        env: &Env<'_>,
        ops: &dyn SuiteOps,
        rng: &mut dyn RandomSource,
        mut path: PendingPath,
        signature: Vec<u8>,
    ) -> Result<Step<Self, CommitOutput>> {
        path.sign(signature);
        let own = self
            .base
            .own_leaf()
            .expect("a member's state has an own leaf");
        if let (Some(old), Some(new)) = (self.applied.tree.leaf(own), path.tree().leaf(own)) {
            let required = self
                .applied
                .extensions
                .decode_ext(ExtensionType::REQUIRED_CAPABILITIES)?;
            let policy = LeafPolicy::new(
                &self.base.context().group_id,
                self.base.context().cipher_suite,
                env.registry,
                required.as_ref(),
                LeafCheck {
                    origin: LeafOrigin::Commit,
                    now: env.now,
                    extensions: Some(&self.applied.extensions),
                },
                None,
            );
            step::verify_own(verify_leaf_node(ops, &policy, own, new).map_err(Error::from))?;
            env.registry.validate_successor(old, new, &policy.check)?;
        }
        env.registry.validate_epoch(&EpochCheck {
            ops,
            now: env.now,
            cipher_suite: self.base.context().cipher_suite,
            extensions: &self.applied.extensions,
            tree: path.tree(),
            source: EpochSource::Commit(self.commit_check(ops)),
        })?;
        let mut provisional = self.applied.next_context(self.base.context())?;
        provisional.tree_hash = path.tree_hash(ops)?;
        let joiners: JoinerPathSecrets = self
            .applied
            .added
            .iter()
            .map(|(l, _)| {
                (
                    *l,
                    path.path_secret_for(*l).map(|(_, s)| s.as_bytes().to_vec()),
                )
            })
            .collect();
        let exclude: Vec<LeafIndex> = joiners.iter().map(|(l, _)| *l).collect();
        self.seed = Some(path.seed().clone());
        let CreatedPath {
            update_path,
            tree,
            keys,
            commit_secret,
        } = path.encrypt(ops, &provisional.to_bytes()?, &exclude, rng)?;
        // Every receiver checks the path's keys and the tree it
        // makes (§12.4.2); a commit that fails them would fork a
        // committer that merged it.
        engine::check_path_keys(ops, &self.applied.tree, Some(own), &update_path)?;
        engine::check_merged_tree(env.registry, &tree, &self.applied.extensions)?;
        let mut private = self.base.private.clone().ok_or(Error::Forgotten)?;
        private.prune(&self.applied.tree);
        private.apply(&tree, own, keys);
        self.frame_commit(
            ops,
            Some((update_path, joiners)),
            tree,
            private,
            commit_secret,
        )
    }

    /// Finishes the commit once its GroupInfo is signed: verifies the
    /// signature and builds the Welcome, or one per joiner.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Signer`] if the signature does not verify,
    /// [`Check::SenderLeaf`] if the signer has no leaf in the new epoch,
    /// and the errors of building the Welcome.
    fn sign_group_info(
        self,
        ops: &dyn SuiteOps,
        rng: &mut dyn RandomSource,
        mut stage: GroupInfoStage,
        signature: Vec<u8>,
    ) -> Result<Step<Self, CommitOutput>> {
        stage.group_info.signature = signature;
        // A joiner checks the GroupInfo with the signer's leaf in
        // the new epoch's tree (§12.4.3.1).
        let signer = stage
            .staged
            .next
            .tree
            .leaf(stage.group_info.signer)
            .ok_or(Check::SenderLeaf)?;
        step::verify_own(welcome::verify_group_info_signature(
            ops,
            &stage.group_info,
            &signer.signature_key,
        ))?;
        let joiner_secret = self
            .joiner_secret
            .as_ref()
            .expect("the key schedule runs before the GroupInfo stage")
            .as_bytes()
            .to_vec();
        let welcome_secret =
            schedule::welcome_secret(ops, &joiner_secret, self.psk_secret.as_bytes())?;
        let secrets: Vec<(LeafIndex, KeyPackageRef, Bytes, GroupSecrets)> = self
            .applied
            .added
            .iter()
            .map(|(leaf, kp)| {
                let path_secret = stage
                    .path_secrets
                    .iter()
                    .find(|(l, _)| l == leaf)
                    .and_then(|(_, s)| s.clone())
                    .map(|path_secret| PathSecret { path_secret });
                Ok((
                    *leaf,
                    key_package_ref(ops, kp)?,
                    kp.init_key.clone(),
                    GroupSecrets {
                        joiner_secret: joiner_secret.clone(),
                        path_secret,
                        psks: self.applied.psks.clone(),
                    },
                ))
            })
            .collect::<Result<_>>()?;
        let recipients: Vec<Recipient<'_>> = secrets
            .iter()
            .map(|(_, r, k, s)| Recipient {
                key_package_ref: r,
                init_key: k,
                secrets: s,
            })
            .collect();
        let (welcome, joiner_welcomes) = if self.options.welcome_per_joiner {
            let welcomes = welcome::build_welcomes(
                ops,
                welcome_secret.as_bytes(),
                &stage.group_info,
                &recipients,
                rng,
            )?;
            let joiner_welcomes = secrets
                .into_iter()
                .zip(welcomes)
                .map(|((leaf, key_package_ref, _, _), welcome)| JoinerWelcome {
                    leaf,
                    key_package_ref,
                    welcome: mls_message(MlsMessageBody::Welcome(welcome)),
                })
                .collect();
            (None, joiner_welcomes)
        } else {
            let welcome = welcome::build_welcome(
                ops,
                welcome_secret.as_bytes(),
                &stage.group_info,
                &recipients,
                rng,
            )?;
            (
                Some(mls_message(MlsMessageBody::Welcome(welcome))),
                Vec::new(),
            )
        };
        Ok(Step::Done(CommitOutput {
            message: stage.message,
            welcome,
            joiner_welcomes,
            staged: stage.staged,
            has_receivers: self.has_receivers(),
            skipped: self.skipped,
        }))
    }
}

impl Resume for PendingCommit {
    type Output = CommitOutput;

    fn resume(
        mut self,
        env: &Env<'_>,
        rng: &mut dyn RandomSource,
        signature: Vec<u8>,
    ) -> Result<Step<Self, CommitOutput>> {
        let ops = env.suite(self.base.context().cipher_suite)?;
        let stage = self
            .stage
            .take()
            .expect("a pending commit always waits on a stage");
        match stage {
            Stage::Leaf(path) => self.sign_leaf(env, ops, rng, *path, signature),
            Stage::Content(stage) => self.sign_content(env, rng, *stage, signature),
            Stage::GroupInfo(stage) => self.sign_group_info(ops, rng, *stage, signature),
        }
    }
}

/// Protects signed `content` in its wire format for sending in the epoch
/// `epoch`, whose context is `context`: as a PublicMessage, a
/// PrivateMessage, or through the wire format's registered
/// [`FrameHandler`](crate::registry::FrameHandler). Returns the message
/// body and, unless it is public, the secret-tree update to apply once
/// sent.
///
/// # Errors
///
/// Returns [`Check::UnsupportedWireFormat`] for a wire format that cannot
/// carry framed content, and otherwise the protection's error.
#[allow(clippy::too_many_arguments, reason = "the inputs of every protection")]
fn protect_content(
    env: &Env<'_>,
    ops: &dyn emls_crypto::SuiteOps,
    content: &AuthenticatedContent,
    padding: Padding,
    context: &GroupContext,
    epoch: &EpochState,
    ratchet: crate::secret_tree::RatchetConfig,
    reuse_guard: Option<&ReuseGuard>,
    rng: &mut dyn RandomSource,
) -> Result<(MlsMessageBody, Option<SecretTreeUpdate>)> {
    match content.wire_format {
        WireFormat::PUBLIC_MESSAGE => {
            let pm = protect::protect_public(
                ops,
                content.content.clone(),
                content.auth.clone(),
                context,
                epoch.keys.membership_key.as_bytes(),
            )?;
            Ok((MlsMessageBody::PublicMessage(pm), None))
        }
        WireFormat::PRIVATE_MESSAGE => {
            let (pm, update) = protect::protect_private(
                ops,
                &content.content,
                &content.auth,
                padding,
                &epoch.secret_tree,
                epoch.keys.sender_data_secret.as_bytes(),
                reuse_guard,
                rng,
            )?;
            Ok((MlsMessageBody::PrivateMessage(pm), Some(update)))
        }
        wire_format => {
            let handler = env
                .registry
                .frame_handler(wire_format)
                .ok_or(Check::UnsupportedWireFormat)?;
            let keys = crate::registry::MemberFrameKeys {
                context,
                secret_tree: &epoch.secret_tree,
                sender_data_secret: epoch.keys.sender_data_secret.as_bytes(),
                ratchet,
            };
            let (body, update) = handler.protect(
                ops,
                &keys,
                &content.content,
                &content.auth,
                padding,
                env.registry,
                rng,
            )?;
            Ok((MlsMessageBody::Other { wire_format, body }, Some(update)))
        }
    }
}
