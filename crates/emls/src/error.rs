//! The crate's error type.

use crate::{secret_tree::SecretTreeError, tree::TreeError};
use alloc::string::ToString;
use alloc::sync::Arc;
use emls_codec::{DecodeError, EncodeError};
use emls_crypto::CipherSuite;
use emls_crypto::CryptoError;

/// A protocol rule a message or state failed (RFC 9420), named so callers
/// and tests can tell which check rejected the input. Its message names
/// the rule in words, with the RFC section where there is one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Check {
    /// The message's group ID is not this group's (§6), or a group given
    /// to an operation is another group: another ID or cipher suite.
    #[error(
        "the message's group ID is not this group's (§6), or a group given to an operation is another group: another ID or cipher suite"
    )]
    GroupId,
    /// The group has left the epoch a local operation was prepared in (a
    /// framed message, a commit, a validated message); prepare it again.
    #[error(
        "the group has left the epoch a local operation was prepared in (a framed message, a commit, a validated message); prepare it again"
    )]
    Epoch,
    /// Since a commit was made, the group consumed a key the commit used:
    /// it sent or received a message in between, so staging or merging
    /// the commit would roll its ratchets back. Make the commit again.
    #[error(
        "since a commit was made, the group consumed a key the commit used: it sent or received a message in between, so staging or merging the commit would roll its ratchets back"
    )]
    KeysUsed,
    /// A commit this member made is staged and not merged, and the
    /// operation would leave it unfollowable:
    /// [`Group::forget_later_epochs`](crate::group::Group::forget_later_epochs)
    /// erases the init secret that merging it needs. Merge the commit or
    /// let the epoch end first.
    #[error(
        "a commit this member made is staged and not merged, and the operation would leave it unfollowable"
    )]
    UnmergedCommit,
    /// The message is for an epoch the group has not reached yet. A
    /// message can overtake the commit that starts its epoch; hold it
    /// until that commit is processed (§6).
    #[error("the message is for an epoch the group has not reached yet")]
    FutureEpoch,
    /// The message is for an epoch the group has left and cannot be
    /// processed: a handshake message, or application data from an epoch
    /// no longer kept (§15.2). Drop it.
    #[error(
        "the message is for an epoch the group has left and cannot be processed: a handshake message, or application data from an epoch no longer kept (§15.2)"
    )]
    PastEpoch,
    /// The group is at the largest epoch, 2^64 - 1, so no commit can start
    /// the next one. A group's creator chooses the epoch it starts at.
    #[error("the group is at the largest epoch, so no commit can start the next one")]
    LastEpoch,
    /// The commit that started the current epoch, received again. Ignore
    /// it.
    #[error("the commit that started the current epoch, received again")]
    DuplicateCommit,
    /// A different commit for the epoch the group just left, authenticated
    /// with that epoch's keys: some members may have followed it instead
    /// of the commit this member did, so the group may have forked.
    #[error(
        "a different commit for the epoch the group just left, authenticated with that epoch's keys: some members may have followed it instead of the commit this member did, so the group may have forked"
    )]
    ConflictingCommit,
    /// The sender is not a member, or its leaf is blank (§6).
    #[error("the sender is not a member, or its leaf is blank (§6)")]
    SenderLeaf,
    /// The signature over `FramedContentTBS` does not verify (§6.1).
    #[error("the signature over FramedContentTBS does not verify (§6.1)")]
    Signature,
    /// The membership tag does not verify (§6.2).
    #[error("the membership tag does not verify (§6.2)")]
    MembershipTag,
    /// A member-sent PublicMessage lacks a membership tag, or another
    /// sender's carries one (§6.2).
    #[error(
        "a member-sent PublicMessage lacks a membership tag, or another sender's carries one (§6.2)"
    )]
    MembershipTagPresence,
    /// An application message was sent as a PublicMessage (§6.2).
    #[error("an application message was sent as a PublicMessage (§6.2)")]
    ApplicationInPublic,
    /// The content type of a PrivateMessage does not match its plaintext
    /// (§6.3).
    #[error("the content type of a PrivateMessage does not match its plaintext (§6.3)")]
    ContentType,
    /// The confirmation tag does not verify (§6.1, §8.2).
    #[error("the confirmation tag does not verify (§6.1, §8.2)")]
    ConfirmationTag,
    /// The sender of a PrivateMessage is not a member sender (§6.3).
    #[error("the sender of a PrivateMessage is not a member sender (§6.3)")]
    PrivateSender,
    /// A KeyPackage's signature does not verify (§10.1).
    #[error("a KeyPackage's signature does not verify (§10.1)")]
    KeyPackageSignature,
    /// A KeyPackage's version or cipher suite is not the group's (§10.1).
    #[error("a KeyPackage's version or cipher suite is not the group's (§10.1)")]
    KeyPackageSuite,
    /// A leaf node's source is wrong for where it appears (§7.3).
    #[error("a leaf node's source is wrong for where it appears (§7.3)")]
    LeafSource,
    /// An extension list contains a type twice (§13.4): a KeyPackage's, a
    /// GroupInfo's, a group context's, or a GroupContextExtensions
    /// proposal's.
    #[error(
        "an extension list contains a type twice (§13.4): a KeyPackage's, a GroupInfo's, a group context's, or a GroupContextExtensions proposal's"
    )]
    DuplicateExtension,
    /// A KeyPackage's init key equals its leaf's encryption key (§10.1).
    #[error("a KeyPackage's init key equals its leaf's encryption key (§10.1)")]
    InitKeyReused,
    /// Capabilities of a leaf this client was to sign list a proposal or
    /// extension type RFC 9420 makes default, which "MUST NOT be listed"
    /// (§7.2): proposal types 1 to 7, extension types 1 to 5.
    #[error(
        "capabilities of a leaf this client was to sign list a proposal or extension type RFC 9420 makes default, which 'MUST NOT be listed' (§7.2): proposal types 1 to 7, extension types 1 to 5"
    )]
    DefaultCapability,
    /// A value reserved for GREASE (§13.5) where this client was to send
    /// it in a field GREASE must not appear in, because receivers refuse
    /// an unknown value there: a credential type, a proposal type, or the
    /// extensions of a group context or a GroupContextExtensions proposal.
    #[error(
        "a value reserved for GREASE (§13.5) where this client was to send it in a field GREASE must not appear in, because receivers refuse an unknown value there: a credential type, a proposal type, or the extensions of a group context or a GroupContextExtensions proposal"
    )]
    GreaseValue,
    /// A KeyPackage extension's type is missing from its leaf's
    /// capabilities (§10). A creator must list every type that is not one
    /// of RFC 9420's own; a receiver ignores unknown types, so it refuses
    /// only types it has an
    /// [`ExtensionHandler`](crate::registry::ExtensionHandler) for.
    #[error("a KeyPackage extension's type is missing from its leaf's capabilities (§10)")]
    UnlistedKeyPackageExtension,
    /// A GroupInfo's signature does not verify (§12.4.3).
    #[error("a GroupInfo's signature does not verify (§12.4.3)")]
    GroupInfoSignature,
    /// A Welcome's cipher suite is not the KeyPackage's (§12.4.3.1).
    #[error("a Welcome's cipher suite is not the KeyPackage's (§12.4.3.1)")]
    WelcomeSuite,
    /// A Welcome has no entry for the KeyPackage (§12.4.3.1).
    #[error("a Welcome has no entry for the KeyPackage (§12.4.3.1)")]
    WelcomeNotForUs,
    /// A commit names a proposal reference not in the cache (§12.4).
    /// [`Group::missing_proposals`](crate::group::Group::missing_proposals)
    /// names the missing references, for a caller whose delivery service
    /// can supply them (RFC 9750 §5.2.2).
    #[error("a commit names a proposal reference not in the cache (§12.4)")]
    UnknownProposal,
    /// A proposal came from a sender not allowed to send it (§12.1).
    #[error("a proposal came from a sender not allowed to send it (§12.1)")]
    ProposalSender,
    /// A new member's own Add proposal arrived where the group's
    /// [`Policy`](crate::state::Policy) does not accept them: such a
    /// proposal is signed by the key in its KeyPackage, so anyone who
    /// knows the group ID and epoch can send one (§12.1.8).
    #[error(
        "a new member's own Add proposal arrived where the group's Policy does not accept them: such a proposal is signed by the key in its KeyPackage, so anyone who knows the group ID and epoch can send one (§12.1.8)"
    )]
    NewMemberProposalRefused,
    /// The epoch's proposal cache already holds the
    /// [`Policy`](crate::state::Policy)'s maximum.
    #[error("the epoch's proposal cache already holds the Policy's maximum")]
    ProposalCacheFull,
    /// A change would leave the group with more members than its
    /// [`Policy::max_members`](crate::state::Policy::max_members).
    #[error("a change would leave the group with more members than its Policy::max_members")]
    MemberCap,
    /// An Update leaf, a commit's path leaf, or the path leaf of an
    /// external commit that removes a leaf has the same encryption key as
    /// the leaf it replaces (§7.3, §12.4.3.2).
    #[error(
        "an Update leaf, a commit's path leaf, or the path leaf of an external commit that removes a leaf has the same encryption key as the leaf it replaces (§7.3, §12.4.3.2)"
    )]
    UpdateKeyUnchanged,
    /// A Remove names a blank leaf (§12.1.3).
    #[error("a Remove names a blank leaf (§12.1.3)")]
    RemoveBlank,
    /// A resumption PSK has a usage its context does not allow: reinit or
    /// branch outside a new group's first commit or in an external commit,
    /// more than one such PSK,
    /// or a Welcome using one for an epoch other than 1 (§11.2, §11.3,
    /// §12.1.4, §12.4.3.1).
    #[error(
        "a resumption PSK has a usage its context does not allow: reinit or branch outside a new group's first commit or in an external commit, more than one such PSK, or a Welcome using one for an epoch other than 1 (§11.2, §11.3, §12.1.4, §12.4.3.1)"
    )]
    PskUsage,
    /// A group reinitialized or branched from another does not match it:
    /// the ReInit's parameters, or the old group's version and cipher suite
    /// (§11.2, §11.3, §12.4.3.1).
    #[error(
        "a group reinitialized or branched from another does not match it: the ReInit's parameters, or the old group's version and cipher suite (§11.2, §11.3, §12.4.3.1)"
    )]
    ResumptionMismatch,
    /// The members of a reinitialized group do not include every member of
    /// the old group, or a branched group has members the old group lacked
    /// at the PSK's epoch (§11.3, §12.4.3.1). Members are matched by
    /// identical credentials.
    #[error(
        "the members of a reinitialized group do not include every member of the old group, or a branched group has members the old group lacked at the PSK's epoch (§11.3, §12.4.3.1)"
    )]
    ResumptionMembers,
    /// The group was reinitialized by a ReInit commit and accepts no
    /// further handshakes or application data from this member (§11.2).
    /// [`GroupState::reinit`](crate::state::GroupState::reinit) gives the
    /// successor group's parameters.
    #[error(
        "the group was reinitialized by a ReInit commit and accepts no further handshakes or application data from this member (§11.2)"
    )]
    Reinitialized,
    /// A PSK nonce is not `Nh` bytes long (§12.1.4).
    #[error("a PSK nonce is not Nh bytes long (§12.1.4)")]
    PskNonce,
    /// A ReInit lowers the protocol version (§12.1.5).
    #[error("a ReInit lowers the protocol version (§12.1.5)")]
    ReInitVersion,
    /// A proposal type has no handler or is not supported by every member
    /// that stays in the group (§12.2).
    #[error(
        "a proposal type has no handler or is not supported by every member that stays in the group (§12.2)"
    )]
    UnsupportedProposal,
    /// An external commit carries proposals other than one ExternalInit,
    /// at most one Remove, and PSKs (§12.2), or names a proposal by
    /// reference (§12.4.3.2).
    #[error(
        "an external commit carries proposals other than one ExternalInit, at most one Remove, and PSKs (§12.2), or names a proposal by reference (§12.4.3.2)"
    )]
    ExternalCommitProposals,
    /// A regular commit carries an ExternalInit (§12.2).
    #[error("a regular commit carries an ExternalInit (§12.2)")]
    ExternalInitInRegularCommit,
    /// A commit covers an Update from the committer (§12.2).
    #[error("a commit covers an Update from the committer (§12.2)")]
    CommitterUpdate,
    /// A commit carries by value a proposal whose type a commit may carry
    /// only by reference.
    #[error("a commit carries by value a proposal whose type a commit may carry only by reference")]
    ProposalByValue,
    /// A proposal whose type must be sent as a PublicMessage came in
    /// another wire format, or a member tried to send one so.
    #[error(
        "a proposal whose type must be sent as a PublicMessage came in another wire format, or a member tried to send one so"
    )]
    ProposalWireFormat,
    /// A component's secret was already exported from the epoch's
    /// exporter tree (draft-ietf-mls-extensions §4.4).
    #[error(
        "a component's secret was already exported from the epoch's exporter tree (draft-ietf-mls-extensions §4.4)"
    )]
    SafeExportConsumed,
    /// The member holds proposals of the current epoch, received or its
    /// own, that no commit has covered, so it may not send application
    /// data (§12.4). Commit them first: [`Group::commit`] includes the
    /// cached proposals, which
    /// [`GroupState::proposals`](crate::state::GroupState::proposals)
    /// lists, by default.
    ///
    /// [`Group::commit`]: crate::group::Group::commit
    #[error(
        "the member holds proposals of the current epoch, received or its own, that no commit has covered, so it may not send application data (§12.4)"
    )]
    CommitRequired,
    /// The member already sent, in this epoch, a proposal that removes
    /// itself, such as a SelfRemove, and a client sends at most one per
    /// epoch (draft-ietf-mls-extensions §6.3).
    #[error(
        "the member already sent, in this epoch, a proposal that removes itself, such as a SelfRemove, and a client sends at most one per epoch (draft-ietf-mls-extensions §6.3)"
    )]
    DuplicateSelfRemove,
    /// A commit removes the committer (§12.2).
    #[error("a commit removes the committer (§12.2)")]
    CommitterRemoved,
    /// A commit has several Updates or Removes for one leaf (§12.2).
    #[error("a commit has several Updates or Removes for one leaf (§12.2)")]
    DuplicateLeafChange,
    /// A commit adds the same client twice (§12.2).
    #[error("a commit adds the same client twice (§12.2)")]
    DuplicateAdd,
    /// A commit adds a client already in the group and not removed by the
    /// same commit (§12.2).
    #[error(
        "a commit adds a client already in the group and not removed by the same commit (§12.2)"
    )]
    AddExistingMember,
    /// A commit lists the same proposal reference twice; a reference names
    /// one proposal, so the proposal would be applied twice (§12.4).
    #[error("a commit lists the same proposal reference twice (§12.4)")]
    DuplicateProposalRef,
    /// A commit has two PSK proposals with the same ID (§12.2).
    #[error("a commit has two PSK proposals with the same ID (§12.2)")]
    DuplicatePsk,
    /// A commit has more than one GroupContextExtensions proposal (§12.2).
    #[error("a commit has more than one GroupContextExtensions proposal (§12.2)")]
    MultipleGroupContextExtensions,
    /// A commit has a ReInit with other proposals (§12.2).
    #[error("a commit has a ReInit with other proposals (§12.2)")]
    ReInitNotAlone,
    /// A group context extension is not supported by every member
    /// (§12.1.7, §13.4): some leaf does not list it, or this client does
    /// not support it, judging by its own capabilities without their
    /// GREASE values (§13.5).
    #[error(
        "a group context extension is not supported by every member (§12.1.7, §13.4): some leaf does not list it, or this client does not support it, judging by its own capabilities without their GREASE values (§13.5)"
    )]
    ExtensionNotSupported,
    /// A group context carries an extension of a type known not to belong
    /// in one (§17.3): `application_id`, `ratchet_tree`, `external_pub`,
    /// or an add-on type whose
    /// [`ExtensionHandler`](crate::registry::ExtensionHandler) does not
    /// list group contexts.
    #[error(
        "a group context carries an extension of a type known not to belong in one (§17.3): application_id, ratchet_tree, external_pub, or an add-on type whose ExtensionHandler does not list group contexts"
    )]
    ExtensionPlacement,
    /// A commit lacks the UpdatePath its proposals require (§12.4).
    #[error("a commit lacks the UpdatePath its proposals require (§12.4)")]
    PathRequired,
    /// An UpdatePath reuses a public key already in the tree (§12.4.2).
    #[error("an UpdatePath reuses a public key already in the tree (§12.4.2)")]
    PathKeyReused,
    /// A KeyPackage's init key or an UpdatePath's parent key is not a
    /// public key of the suite that can be encrypted to (RFC 9180 §7.1.4),
    /// as the backend's [`SuiteOps::kem_check_public_key`] judges it.
    ///
    /// [`SuiteOps::kem_check_public_key`]: emls_crypto::SuiteOps::kem_check_public_key
    #[error("a public key that cannot be encrypted to")]
    UnusableKey,
    /// A PSK named by a proposal or Welcome is not known (§8.4), or, for
    /// a reinit or branch PSK, the old group's state or its members at the
    /// PSK's epoch are not (§11.2, §11.3).
    #[error(
        "a PSK named by a proposal or Welcome is not known (§8.4), or, for a reinit or branch PSK, the old group's state or its members at the PSK's epoch are not (§11.2, §11.3)"
    )]
    PskUnknown,
    /// A Welcome's GroupInfo has no ratchet tree and none was supplied
    /// (§12.4.3.1).
    #[error("a Welcome's GroupInfo has no ratchet tree and none was supplied (§12.4.3.1)")]
    NoRatchetTree,
    /// A ratchet tree's hash differs from the group context's (§12.4.3.1).
    #[error("a ratchet tree's hash differs from the group context's (§12.4.3.1)")]
    TreeHash,
    /// A GroupInfo lacks the `external_pub` extension an external commit
    /// needs (§12.4.3.2).
    #[error("a GroupInfo lacks the external_pub extension an external commit needs (§12.4.3.2)")]
    NoExternalPub,
    /// A GroupInfo sent with a commit does not describe the epoch the
    /// commit starts, or is not signed by the commit's committer.
    #[error(
        "a GroupInfo sent with a commit does not describe the epoch the commit starts, or is not signed by the commit's committer"
    )]
    GroupInfoMismatch,
    /// A message's protocol version is not the group's, or a group's is not
    /// one emls implements (only MLS 1.0).
    #[error(
        "a message's protocol version is not the group's, or a group's is not one emls implements (only MLS 1.0)"
    )]
    Version,
    /// A wire format the core does not define and no registered
    /// [`FrameHandler`](crate::registry::FrameHandler) protects, or one
    /// the operation cannot use.
    #[error(
        "a wire format the core does not define and no registered FrameHandler protects, or one the operation cannot use"
    )]
    UnsupportedWireFormat,
    /// A frame handler returned content that does not match its message:
    /// another wire format, group or epoch; or application evidence is
    /// for another group or epoch than the context it is checked with.
    #[error(
        "a frame handler returned content that does not match its message: another wire format, group or epoch; or application evidence is for another group or epoch than the context it is checked with"
    )]
    FrameMismatch,
    /// The message is not of a type the operation accepts.
    #[error("the message is not of a type the operation accepts")]
    WrongMessageType,
    /// A member received its own commit, which it applies from its pending
    /// commit instead.
    #[error("a member received its own commit, which it applies from its pending commit instead")]
    OwnCommit,
    /// A rule an add-on registered in the
    /// [`Registry`](crate::registry::Registry) refused the input, for the
    /// reason given: a proposal, a GroupInfo, the authenticated data, the
    /// framing of application data, or a message's wire format.
    #[error("an add-on refused the input: {0}")]
    AddOnRule(Refusal),
    /// The application's
    /// [`CommitPolicy`](crate::registry::CommitPolicy) refused a proposal
    /// or a commit, for the reason given.
    #[error("the application's CommitPolicy refused a proposal or a commit: {0}")]
    CommitPolicy(Refusal),
    /// A leaf replacing a member's leaf (an Update, a commit's own
    /// UpdatePath leaf, or a resync's new leaf) names another member: a
    /// basic credential with a different identity, or a credential of
    /// another type that no registered handler vouches for (§5.3.1). See
    /// [`Registry::new`](crate::registry::Registry::new).
    #[error(
        "a leaf replacing a member's leaf (an Update, a commit's own UpdatePath leaf, or a resync's new leaf) names another member: a basic credential with a different identity, or a credential of another type that no registered handler vouches for (§5.3.1)"
    )]
    IdentityChanged,
    /// An UpdatePath has the wrong number of nodes or ciphertexts for the
    /// sender's filtered direct path (§7.6).
    #[error(
        "an UpdatePath has the wrong number of nodes or ciphertexts for the sender's filtered direct path (§7.6)"
    )]
    UpdatePathShape,
    /// The parent hash in an UpdatePath's leaf does not match the path
    /// (§7.9).
    #[error("the parent hash in an UpdatePath's leaf does not match the path (§7.9)")]
    ParentHash,
    /// A public key in an UpdatePath does not match the one derived from
    /// the decrypted path secret (§7.5).
    #[error(
        "a public key in an UpdatePath does not match the one derived from the decrypted path secret (§7.5)"
    )]
    PathKeyMismatch,
    /// The member holds no private key for any node an UpdatePath encrypts
    /// to it (§7.6).
    #[error("the member holds no private key for any node an UpdatePath encrypts to it (§7.6)")]
    NoPathKey,
    /// A group whose past epochs a rejoined member's group was to adopt
    /// holds an epoch at or after the oldest that group already keeps: it
    /// is not the group the member had before it rejoined. See
    /// [`Group::adopt_past_epochs`](crate::group::Group::adopt_past_epochs).
    #[error(
        "a group whose past epochs a rejoined member's group was to adopt holds an epoch at or after the oldest that group already keeps: it is not the group the member had before it rejoined"
    )]
    PreviousEpochs,
    /// A group whose past epochs a rejoined member's group was to adopt
    /// belongs to a member whose leaf is still in the group: the rejoin
    /// did not remove it, so it is not the member's own former group. See
    /// [`Group::adopt_past_epochs`](crate::group::Group::adopt_past_epochs).
    #[error(
        "a group whose past epochs a rejoined member's group was to adopt belongs to a member whose leaf is still in the group: the rejoin did not remove it, so it is not the member's own former group"
    )]
    PreviousLeafRemains,
}

/// An error from the protocol core.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Input could not be decoded.
    #[error("malformed input")]
    Decode(#[from] DecodeError),
    /// A value could not be encoded because a field is too long.
    #[error("value too large to encode")]
    Encode(#[from] EncodeError),
    /// A cryptographic operation failed.
    #[error("cryptographic operation failed")]
    Crypto(#[from] CryptoError),
    /// No key was available for a message.
    #[error("no key for the message")]
    SecretTree(#[from] SecretTreeError),
    /// A ratchet tree is malformed or an edit to it is impossible.
    #[error("invalid ratchet tree")]
    Tree(#[from] TreeError),
    /// Stored state parts are missing or inconsistent with each other.
    #[error("stored group state is corrupt: {0}")]
    CorruptState(&'static str),
    /// The caller's provider does not implement the cipher suite: the
    /// group's, or the one a peer's KeyPackage, GroupInfo or Welcome
    /// names.
    #[error("cipher suite {:#06x} not supported by the crypto provider", .0.0)]
    UnsupportedCipherSuite(CipherSuite),
    /// Input violated a protocol rule.
    #[error("protocol check failed: {0}")]
    Check(Check),
    /// The caller's signer returned a signature that does not verify with
    /// the key receivers will check it with: the member's leaf's signature
    /// key, or for a new leaf or KeyPackage the signature key it carries.
    /// The signer holds a different key from the one the group or the
    /// operation's parameters name, or it is faulty. Unlike a [`Check`]
    /// error, this is not about data from a peer. The operation took no
    /// effect; the group is unchanged.
    #[error("the signer's signature does not verify with the signature key receivers check")]
    Signer,
    /// Key material the caller supplied in place of randomness (see
    /// [`crate::seed`]) cannot be used, for the reason given. Like
    /// [`Error::Signer`], this is about the caller's input, not a peer's.
    /// The operation took no effect.
    #[error("caller-supplied key material refused: {0}")]
    KeyMaterial(KeyMaterialError),
    /// The operation needs what
    /// [`Group::forget_later_epochs`](crate::group::Group::forget_later_epochs)
    /// erased: the current epoch's init secret, or the member's private
    /// keys. A member that has forgotten can still read the epoch it is
    /// in and process the commit that removes it, but it cannot reach a
    /// later epoch, and nothing undoes that. The group is unchanged.
    #[error("the member has forgotten what it needs to follow the group further")]
    Forgotten,
}

/// Why key material the caller supplied was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum KeyMaterialError {
    /// A [`KeySeed`](crate::seed::KeySeed) is shorter than the cipher
    /// suite's KEM private-key length (`Nsk`), the least
    /// `DeriveKeyPair` takes (RFC 9180 §7.1.3).
    #[error("a key seed is shorter than the suite's KEM secret length")]
    KeySeedLength,
    /// A [`FirstPathSecret`](crate::seed::FirstPathSecret) or an external
    /// init secret is not the cipher suite's hash length (`Nh`), as RFC
    /// 9420 makes both (§7.4, §8.3).
    #[error("a path or init secret is not the suite's hash length")]
    SecretLength,
    /// An [`ExternalInit`](crate::group::ExternalInit) made for another
    /// GroupInfo's `external_pub` was given for an external commit; the
    /// group's members would derive another init secret from it.
    #[error("the external init was made for another group or epoch")]
    ExternalInitGroup,
    /// [`PathSeeds`](crate::seed::PathSeeds) were given to follow a commit
    /// that carries no path, so the material is not what the committer
    /// used.
    #[error("path seeds were given for a commit without a path")]
    UnusedPathSeeds,
}

/// Why an add-on handler or a [`CommitPolicy`](crate::registry::CommitPolicy)
/// refused a leaf, a proposal or a commit, as it reports it: a fixed
/// reason, or an error of its own type, which the application gets back
/// with [`Self::downcast_ref`] to act on (re-fetch a DID log, say, or ask
/// the user about an expired certificate) without reading the message.
///
/// [`Error::refusal`] finds the refusal behind an [`Error`]. A refusal is
/// itself an error, transparent over the one it carries: the same message
/// and the same source. The errors that hold one show its message in
/// theirs rather than as their source, as every [`Error`] shows what it
/// wraps, so a chain of sources does not print it twice.
///
/// Two refusals are equal if their messages are, whatever their types,
/// so that [`Error`] stays comparable.
#[derive(Clone)]
pub struct Refusal(Arc<dyn core::error::Error + Send + Sync>);

/// A [`Refusal`] for a fixed reason.
#[derive(Debug)]
struct Reason(&'static str);

impl core::fmt::Display for Reason {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.0)
    }
}

impl core::error::Error for Reason {}

impl Refusal {
    /// Returns a refusal carrying `error`, for the application to
    /// [downcast](Self::downcast_ref).
    pub fn new(error: impl core::error::Error + Send + Sync + 'static) -> Self {
        Self(Arc::new(error))
    }

    /// Returns the error the refusal carries, if it is a `T`.
    #[must_use]
    pub fn downcast_ref<T: core::error::Error + 'static>(&self) -> Option<&T> {
        self.0.downcast_ref()
    }
}

impl From<&'static str> for Refusal {
    fn from(reason: &'static str) -> Self {
        Self(Arc::new(Reason(reason)))
    }
}

impl core::fmt::Debug for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Debug::fmt(&*self.0, f)
    }
}

impl core::fmt::Display for Refusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        core::fmt::Display::fmt(&*self.0, f)
    }
}

impl core::error::Error for Refusal {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        self.0.source()
    }
}

impl Error {
    /// Returns the refusal of an add-on or of the application's commit
    /// policy that caused this error ([`Check::AddOnRule`],
    /// [`Check::CommitPolicy`] or [`TreeError::Rejected`]), for
    /// [`Refusal::downcast_ref`]; `None` for any other error.
    #[must_use]
    pub const fn refusal(&self) -> Option<&Refusal> {
        match self {
            Self::Check(Check::AddOnRule(r) | Check::CommitPolicy(r))
            | Self::Tree(TreeError::Rejected { reason: r, .. }) => Some(r),
            _ => None,
        }
    }
}

impl PartialEq for Refusal {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) || self.to_string() == other.to_string()
    }
}

impl Eq for Refusal {}

// ponytail: comparing renders the message into a String; refusals are
// compared in tests and diagnostics, not on a hot path. A streaming
// fmt::Write comparer would avoid the allocation if that changes.
#[allow(clippy::cmp_owned)]
impl PartialEq<&str> for Refusal {
    fn eq(&self, other: &&str) -> bool {
        self.to_string() == *other
    }
}

impl From<Check> for Error {
    fn from(c: Check) -> Self {
        Self::Check(c)
    }
}

/// The crate's result type.
pub type Result<T, E = Error> = core::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    /// A refusal for a fixed reason renders as that reason and carries no
    /// error to downcast; refusals are equal exactly when their messages
    /// are, whether made from a reason or from an error.
    #[test]
    fn refusals_compare_by_message() {
        #[derive(Debug)]
        struct Own;
        impl core::fmt::Display for Own {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("no")
            }
        }
        impl core::error::Error for Own {}

        let reason = Refusal::from("no");
        assert_eq!(reason.to_string(), "no");
        assert!(reason.downcast_ref::<Own>().is_none());
        let own = Refusal::new(Own);
        assert!(own.downcast_ref::<Own>().is_some());
        assert_eq!(reason, own);
        assert_ne!(reason, Refusal::from("yes"));
        assert_eq!(own, "no");
    }

    /// The refusal behind an add-on's check, a commit policy's or a
    /// handler's rejected leaf is reachable from the error in one call and
    /// downcasts to the add-on's own error, whose source it passes on; no
    /// other error has one.
    #[test]
    fn errors_lead_to_their_refusal() {
        #[derive(Debug)]
        struct Cause;
        impl core::fmt::Display for Cause {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("cause")
            }
        }
        impl core::error::Error for Cause {}
        #[derive(Debug)]
        struct Own(Cause);
        impl core::fmt::Display for Own {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str("no")
            }
        }
        impl core::error::Error for Own {
            fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let own = Refusal::new(Own(Cause));
        for e in [
            Error::Check(Check::AddOnRule(own.clone())),
            Error::Check(Check::CommitPolicy(own.clone())),
            Error::Tree(TreeError::Rejected {
                leaf: crate::tree::LeafIndex(1),
                reason: own.clone(),
            }),
        ] {
            let refusal = e.refusal().expect("the error carries a refusal");
            assert!(refusal.downcast_ref::<Own>().is_some(), "{e}");
            let source = core::error::Error::source(refusal).expect("Own has a source");
            assert!(source.downcast_ref::<Cause>().is_some());
        }
        assert_eq!(Error::Check(Check::DuplicateCommit).refusal(), None);
    }

    /// A failed check's message names the rule in words, with the reason an
    /// add-on gave, and with no Rust syntax; an unsupported suite's names
    /// the suite in hex.
    #[test]
    fn a_check_error_reads_as_words() {
        assert_eq!(
            Error::Check(Check::AddOnRule("an unknown component".into())).to_string(),
            "protocol check failed: an add-on refused the input: an unknown component"
        );
        assert_eq!(
            Error::UnsupportedCipherSuite(CipherSuite(0xfff0)).to_string(),
            "cipher suite 0xfff0 not supported by the crypto provider"
        );
        assert_eq!(
            Error::Check(Check::DuplicateCommit).to_string(),
            "protocol check failed: the commit that started the current epoch, received again"
        );
    }
}
