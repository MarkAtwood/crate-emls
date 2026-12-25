//! The public key run component (draft-atwood-mls-zero-trust-services-00,
//! "The Public Key Run Component"), component `0xF0B2`.
//!
//! A run carries rounds of signed contributions that every member checks.
//! What the rounds are, and how a member checks each contribution, is up
//! to the run's [`Profile`]: the component holds the round structure, the
//! signatures and the commitments of sealed rounds, which every profile
//! shares. Register the component with the profiles the application
//! uses: [`component`].
//!
//! The group state is a [`PkRunList`]. A participant sends its
//! contributions as [`PkUpdate`]s in AppDataUpdate proposals:
//! [`PkUpdate::proposal`] wraps one, and [`signed_content`] and
//! [`seal`] give what it signs and commits to. After processing a commit,
//! the application learns the rounds that closed and the runs that ended
//! from [`outcomes`].

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::sync::Arc;
use alloc::vec::Vec;
use emls::error::Refusal;
use emls::messages::{Bytes, Proposal, Sender};
use emls::registry::EpochCheck;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::{CryptoError, SuiteOps};
use emls_extensions::{
    APP_DATA_UPDATE, AppDataOperation, AppDataUpdate, Before, Component, ComponentId,
};

use crate::run::{Full, RunAbort, RunExtension, check_extensions};

/// The public key run component's ID: the draft's private-use value until
/// IANA assigns one.
pub const PUBLIC_KEY_RUN: ComponentId = ComponentId(0xF0B2);

/// The label of a participant's signature over its contribution.
const SIGNED_LABEL: &[u8] = b"pk signed";

/// The label a sender signs an open or an abort with, as in the
/// commit-reveal component.
const SENDER_LABEL: &[u8] = b"run sender";

/// Returns the public key run component with `profiles`, for
/// [`emls_extensions::register`]. A run of a profile not among them is
/// refused.
///
/// # Panics
///
/// Panics if two of `profiles` have the same number.
#[must_use]
pub fn component(
    profiles: impl IntoIterator<Item = Arc<dyn Profile>>,
) -> (ComponentId, Arc<dyn Component>) {
    (
        PUBLIC_KEY_RUN,
        Arc::new(PublicKeyRun(Profiles::new(profiles))),
    )
}

/// The kinds of round.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RoundKind {
    /// Every participant contributes one body, in any order.
    Open,
    /// Participants contribute one at a time, in the order of the
    /// participants vector; a body may depend on those before it.
    Turn,
    /// Every participant commits to its body, then once all have, each
    /// opens its commitment.
    Sealed,
}

/// How many of a round's participants must contribute to close it.
///
/// A quorum below every participant lets a run finish without one, which
/// every threshold construction needs. It also lets the delivery service
/// choose whose bodies count, by delaying the rest, so a profile may only
/// use one where every qualifying subset of bodies gives the same result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Quorum {
    /// Every participant must contribute.
    All,
    /// This many participants must contribute. Zero, or more than the
    /// run has participants, rejects the commit that would open the round.
    Of(u32),
}

impl Quorum {
    /// The number of bodies that closes a round of `participants`
    /// participants.
    fn count(self, participants: usize) -> Result<u32, Refusal> {
        let all = u32::try_from(participants)
            .map_err(|_| Refusal::from("a run with more than 2^32 participants"))?;
        match self {
            Self::All => Ok(all),
            Self::Of(0) => Err("a round with a quorum of zero".into()),
            Self::Of(q) if q > all => {
                Err("a round with a quorum above the participant count".into())
            }
            Self::Of(q) => Ok(q),
        }
    }
}

/// A round of a run: how its participants contribute, and how many of
/// them close it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Round {
    /// How the round's participants contribute.
    pub kind: RoundKind,
    /// How many of them close the round.
    pub quorum: Quorum,
}

impl Round {
    /// A round of `kind` that every participant must contribute to.
    #[must_use]
    pub const fn all(kind: RoundKind) -> Self {
        Self {
            kind,
            quorum: Quorum::All,
        }
    }

    /// A round of `kind` that `quorum` participants close.
    #[must_use]
    pub const fn of(kind: RoundKind, quorum: u32) -> Self {
        Self {
            kind,
            quorum: Quorum::Of(quorum),
        }
    }
}

/// What follows a round that closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Next {
    /// Another round.
    Round(Round),
    /// Nothing: the run is complete, and its result follows from its
    /// rounds.
    Done,
    /// The run fails, with no participant blamed.
    Failed,
}

/// What the profile's checks are given besides the run.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct Check<'a> {
    /// The group's suite operations.
    pub ops: &'a dyn SuiteOps,
    /// The group's ID.
    pub group_id: &'a [u8],
}

impl<'a> Check<'a> {
    /// Returns what a profile's checks are given in group `group_id` with
    /// suite operations `ops`: for unit tests of a [`Profile`] and for
    /// replays outside a group.
    #[must_use]
    pub const fn new(ops: &'a dyn SuiteOps, group_id: &'a [u8]) -> Self {
        Self { ops, group_id }
    }
}

impl core::fmt::Debug for Check<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Check")
            .field("cipher_suite", &self.ops.cipher_suite())
            .field("group_id", &self.group_id)
            .finish()
    }
}

/// A service built on the component: its rounds, the check of each
/// contribution, its complaints, and what follows each round.
///
/// A profile's methods see a run's state: every earlier round closed,
/// and the current round, the last, with the bodies stored so far.
pub trait Profile: core::fmt::Debug + Send + Sync {
    /// The profile's number, from the draft's table.
    fn number(&self) -> u16;

    /// Checks the parameters of a run opened with `participants`
    /// participants, and returns its first round.
    ///
    /// # Errors
    ///
    /// Returns the reason the parameters are invalid, which rejects the
    /// commit.
    fn open(&self, parameters: &[u8], participants: usize) -> Result<Round, Refusal>;

    /// Checks the body that the participant at position `slot` of the
    /// participants vector contributes to the current round of `run`.
    ///
    /// # Errors
    ///
    /// Returns the reason the body is invalid, which rejects the commit.
    fn check(
        &self,
        check: &Check<'_>,
        run: &PkRunState,
        slot: usize,
        body: &[u8],
    ) -> Result<(), Refusal>;

    /// Checks a complaint by the participant at position `complainer`
    /// against the one at `accused`, with `evidence`. The default allows
    /// no complaints.
    ///
    /// # Errors
    ///
    /// Returns the reason the complaint is invalid, which rejects the
    /// commit.
    fn complaint(
        &self,
        check: &Check<'_>,
        run: &PkRunState,
        complainer: usize,
        accused: usize,
        evidence: &[u8],
    ) -> Result<(), Refusal> {
        let _ = (check, run, complainer, accused, evidence);
        Err("a complaint in a profile that allows none".into())
    }

    /// Returns what follows the current round of `run`, which every
    /// participant has just closed. It runs before the commit's crypto is
    /// checked, so it must not rely on the bodies being valid, only refuse
    /// them.
    ///
    /// # Errors
    ///
    /// Returns the reason the closed round is invalid, which rejects the
    /// commit.
    fn close(&self, run: &PkRunState) -> Result<Next, Refusal>;
}

/// A participant in a run (`PkParticipant`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkParticipant {
    /// The participant's leaf.
    pub leaf_index: u32,
    /// The participant's leaf signature key when the run opened.
    pub signature_key: Bytes,
}

/// A participant's place in a round (`PkSlot`).
#[derive(Debug, Clone, Default, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkSlot {
    /// The participant's commitment to its body, in a sealed round.
    pub commitment: Bytes,
    /// The participant's body; empty until it contributes.
    pub body: Bytes,
}

/// A round (`PkRound`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkRound {
    /// The epoch of the commit that appended the round. For the first
    /// round this is the run's `opened`.
    pub opened: u64,
    /// How many slots with a body close the round, as the profile chose
    /// when the round was appended.
    pub quorum: u32,
    /// One slot per participant, in the participants' order.
    pub slots: Vec<PkSlot>,
}

impl PkRound {
    /// Whether the round's quorum of slots have a body.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.filled(|s| !s.body.is_empty()) >= self.quorum
    }

    /// Whether the round's quorum of slots have a commitment.
    fn is_committed(&self) -> bool {
        self.filled(|s| !s.commitment.is_empty()) >= self.quorum
    }

    /// How many slots satisfy `f`, saturating at [`u32::MAX`], which no
    /// run reaches: a round has one slot per participant.
    fn filled(&self, f: impl Fn(&PkSlot) -> bool) -> u32 {
        u32::try_from(self.slots.iter().filter(|s| f(s)).count()).unwrap_or(u32::MAX)
    }
}

/// A run in progress (`PkRunState`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkRunState {
    /// The run's profile.
    pub profile: u16,
    /// The run's ID, unique among the group's runs.
    pub run_id: Bytes,
    /// The epoch of the commit that opened the run. Every signature and
    /// commitment in the run binds it, so none carries over to a later
    /// run with the same ID.
    pub opened: u64,
    /// What the run decides, in the application's format.
    pub context: Bytes,
    /// The profile's parameters.
    pub parameters: Bytes,
    /// The deadline, in seconds since the Unix epoch.
    pub deadline: u64,
    /// The run's extensions, as the opener set them.
    pub extensions: Vec<RunExtension>,
    /// The participants, by increasing leaf index.
    pub participants: Vec<PkParticipant>,
    /// The rounds so far; the last is the current one.
    pub rounds: Vec<PkRound>,
}

impl PkRunState {
    /// The current round.
    ///
    /// # Panics
    ///
    /// Panics if `rounds` is empty, which no run in a group's state is.
    #[must_use]
    pub fn current(&self) -> &PkRound {
        self.rounds
            .last()
            .expect("a run in a group's state has a round")
    }

    /// The index of the current round.
    ///
    /// # Panics
    ///
    /// Panics if `rounds` is empty, which no run in a group's state is,
    /// or has more than 2^32 entries.
    #[must_use]
    pub fn round_index(&self) -> u32 {
        let current = self.rounds.len().checked_sub(1);
        u32::try_from(current.expect("a run in a group's state has a round"))
            .expect("a run in a group's state has fewer than 2^32 rounds")
    }

    /// The position of the participant at `leaf` in the participants
    /// vector.
    #[must_use]
    pub fn position(&self, leaf: u32) -> Option<usize> {
        self.participants.iter().position(|p| p.leaf_index == leaf)
    }

    /// The participants an abort now blames: those whose slot in the
    /// current round has no body, or in a sealed round still missing
    /// commitments, those with no commitment.
    #[must_use]
    pub fn blamed(&self, kind: RoundKind) -> Vec<u32> {
        let round = self.current();
        let committing = kind == RoundKind::Sealed && !round.is_committed();
        self.participants
            .iter()
            .zip(&round.slots)
            .filter(|(_, s)| {
                if committing {
                    s.commitment.is_empty()
                } else {
                    s.body.is_empty()
                }
            })
            .map(|(p, _)| p.leaf_index)
            .collect()
    }

    /// The current round's slot of the participant at position `slot`.
    fn slot(&mut self, slot: usize) -> &mut PkSlot {
        let round = self.rounds.last_mut().expect("a run has a round");
        &mut round.slots[slot]
    }

    /// Appends an empty round.
    /// Appends an empty round of `round`, opened in epoch `opened`.
    ///
    /// # Errors
    ///
    /// Returns the reason the profile's quorum is invalid for this run,
    /// which rejects the commit.
    fn push_round(&mut self, round: Round, opened: u64) -> Result<(), Refusal> {
        let quorum = round.quorum.count(self.participants.len())?;
        self.rounds.push(PkRound {
            opened,
            quorum,
            slots: alloc::vec![PkSlot::default(); self.participants.len()],
        });
        Ok(())
    }
}

/// The component's state in the group context: the runs in progress
/// (`PkRunList`).
#[derive(Debug, Clone, Default, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkRunList {
    /// The runs.
    pub runs: Vec<PkRunState>,
}

impl PkRunList {
    /// Returns the run list in the group context `extensions`; an empty
    /// one if the group has none.
    ///
    /// # Errors
    ///
    /// Returns a decode error if the dictionary or the run list is
    /// malformed.
    pub fn from_extensions(extensions: &emls::messages::Extensions) -> emls::Result<Self> {
        Ok(match crate::run::state(PUBLIC_KEY_RUN, extensions)? {
            Some(s) => emls_codec::decode_exact(&s)?,
            None => Self::default(),
        })
    }

    /// The run with ID `run_id`.
    #[must_use]
    pub fn run(&self, run_id: &[u8]) -> Option<&PkRunState> {
        self.runs.iter().find(|r| r.run_id == run_id)
    }

    /// The position of the run with ID `run_id`.
    fn position(&self, run_id: &[u8]) -> Result<usize, Refusal> {
        self.runs
            .iter()
            .position(|r| r.run_id == run_id)
            .ok_or_else(|| "a run that is not open".into())
    }
}

/// The parameters of a new run (`PkOpen`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkOpen {
    /// The leaf of the member opening the run, which signs it.
    pub sender: u32,
    /// The profile.
    pub profile: u16,
    /// What the run decides, in the application's format.
    pub context: Bytes,
    /// The participants' leaves; empty for every member.
    pub participants: Vec<u32>,
    /// The profile's parameters.
    pub parameters: Bytes,
    /// The deadline, in seconds since the Unix epoch.
    pub deadline: u64,
    /// The run's extensions. A member refuses an open that carries one,
    /// because no extension type is defined.
    pub extensions: Vec<RunExtension>,
    /// The sender's signature over [`open_content`].
    pub signature: Bytes,
}

/// A signed body or commitment (`PkSigned`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkSigned {
    /// The participant's leaf.
    pub leaf_index: u32,
    /// The body, or the commitment to it.
    pub data: Bytes,
    /// The participant's signature over [`signed_content`].
    pub signature: Bytes,
}

/// The opening of a commitment in a sealed round (`PkReveal`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkReveal {
    /// The participant's leaf.
    pub leaf_index: u32,
    /// The nonce it committed with.
    pub nonce: Bytes,
    /// The body.
    pub body: Bytes,
}

/// A complaint against a participant (`PkComplaint`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct PkComplaint {
    /// The complainer's leaf.
    pub leaf_index: u32,
    /// The accused's leaf.
    pub accused: u32,
    /// The evidence, in the profile's format.
    pub evidence: Bytes,
    /// The complainer's signature over [`signed_content`] with the
    /// [`complaint_data`].
    pub signature: Bytes,
}

/// The operations of a [`PkUpdate`] (`PkOperation`), which signatures
/// name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
#[non_exhaustive]
pub enum PkOperation {
    /// Opens a run.
    Open = 1,
    /// Contributes bodies.
    Contribute = 2,
    /// Commits to bodies in a sealed round.
    Commit = 3,
    /// Opens commitments.
    Reveal = 4,
    /// Complains against a participant.
    Complain = 5,
    /// Aborts a run after its deadline.
    Abort = 6,
}

/// One change to the run list, carried in an AppDataUpdate (`PkUpdate`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PkUpdate {
    /// Opens a run.
    Open {
        /// The new run's ID.
        run_id: Bytes,
        /// Its parameters.
        open: PkOpen,
    },
    /// Contributes bodies to the current round, which is not sealed.
    Contribute {
        /// The run.
        run_id: Bytes,
        /// The signed bodies.
        bodies: Vec<PkSigned>,
    },
    /// Commits to bodies in the current round, which is sealed.
    Commit {
        /// The run.
        run_id: Bytes,
        /// The signed commitments.
        commitments: Vec<PkSigned>,
    },
    /// Opens commitments in the current round, once every participant
    /// has committed.
    Reveal {
        /// The run.
        run_id: Bytes,
        /// The openings.
        reveals: Vec<PkReveal>,
    },
    /// Complains against a participant, which aborts the run if valid.
    Complain {
        /// The run.
        run_id: Bytes,
        /// The complaint.
        complaint: PkComplaint,
    },
    /// Aborts a run whose deadline has passed.
    Abort {
        /// The run.
        run_id: Bytes,
        /// The signed abort.
        abort: RunAbort,
    },
}

impl PkUpdate {
    /// The run the update is for.
    #[must_use]
    pub fn run_id(&self) -> &[u8] {
        match self {
            Self::Open { run_id, .. }
            | Self::Contribute { run_id, .. }
            | Self::Commit { run_id, .. }
            | Self::Reveal { run_id, .. }
            | Self::Complain { run_id, .. }
            | Self::Abort { run_id, .. } => run_id,
        }
    }

    /// The update's operation.
    #[must_use]
    pub const fn operation(&self) -> PkOperation {
        match self {
            Self::Open { .. } => PkOperation::Open,
            Self::Contribute { .. } => PkOperation::Contribute,
            Self::Commit { .. } => PkOperation::Commit,
            Self::Reveal { .. } => PkOperation::Reveal,
            Self::Complain { .. } => PkOperation::Complain,
            Self::Abort { .. } => PkOperation::Abort,
        }
    }

    /// Returns the AppDataUpdate proposal that carries the update.
    ///
    /// # Errors
    ///
    /// Returns an encode error if the update is too large to encode.
    pub fn proposal(&self) -> Result<Proposal, EncodeError> {
        Ok(Proposal::Other {
            proposal_type: APP_DATA_UPDATE,
            body: AppDataUpdate {
                component_id: PUBLIC_KEY_RUN,
                op: AppDataOperation::Update(self.to_bytes()?),
            }
            .to_bytes()?,
        })
    }
}

impl Encode for PkUpdate {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(self.operation() as u8);
        w.opaque(self.run_id())?;
        match self {
            Self::Open { open, .. } => open.encode(w),
            Self::Contribute { bodies: v, .. } | Self::Commit { commitments: v, .. } => v.encode(w),
            Self::Reveal { reveals, .. } => reveals.encode(w),
            Self::Complain { complaint, .. } => complaint.encode(w),
            Self::Abort { abort, .. } => abort.encode(w),
        }
    }
}

impl Decode for PkUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let operation = r.u8()?;
        let run_id = r.opaque()?.to_vec();
        Ok(match operation {
            1 => Self::Open {
                run_id,
                open: PkOpen::decode(r)?,
            },
            2 => Self::Contribute {
                run_id,
                bodies: Vec::decode(r)?,
            },
            3 => Self::Commit {
                run_id,
                commitments: Vec::decode(r)?,
            },
            4 => Self::Reveal {
                run_id,
                reveals: Vec::decode(r)?,
            },
            5 => Self::Complain {
                run_id,
                complaint: PkComplaint::decode(r)?,
            },
            6 => Self::Abort {
                run_id,
                abort: RunAbort::decode(r)?,
            },
            _ => return Err(r.invalid("PkOperation")),
        })
    }
}

/// `PkSignedTBS`: what a participant signs.
#[derive(emls_codec::Encode)]
struct PkSignedTbs<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The run's ID.
    run_id: &'a [u8],
    /// The epoch the run opened in.
    opened: u64,
    /// The round's index.
    round: u32,
    /// The participant's leaf.
    leaf_index: u32,
    /// The operation.
    operation: u8,
    /// The body, commitment or complaint data.
    data: &'a [u8],
}

/// `PkSealInput`: what a sealed round's commitment hashes.
#[derive(emls_codec::Encode)]
struct PkSealInput<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The run's ID.
    run_id: &'a [u8],
    /// The epoch the run opened in.
    opened: u64,
    /// The round's index.
    round: u32,
    /// The participant's leaf.
    leaf_index: u32,
    /// The nonce.
    nonce: &'a [u8],
    /// The body.
    body: &'a [u8],
}

/// The fields of a [`PkOpen`] that its signature covers: everything
/// between `sender` and `signature`.
#[derive(emls_codec::Encode)]
struct PkOpenData<'a> {
    /// The profile.
    profile: u16,
    /// What the run decides.
    context: &'a [u8],
    /// The participants' leaves, as the open listed them.
    participants: &'a Vec<u32>,
    /// The profile's parameters.
    parameters: &'a [u8],
    /// The deadline.
    deadline: u64,
    /// The run's extensions.
    extensions: &'a Vec<RunExtension>,
}

/// Returns the content the opener of `run_id` signs for `open`, in group
/// `group_id` and epoch `epoch`: the content of `SafeSignWithLabel` with
/// the label `"run sender"`, over `RunSenderTBS`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if an input is too long to
/// encode.
pub fn open_content(
    group_id: &[u8],
    run_id: &[u8],
    epoch: u64,
    open: &PkOpen,
) -> Result<Vec<u8>, CryptoError> {
    let data = PkOpenData {
        profile: open.profile,
        context: &open.context,
        participants: &open.participants,
        parameters: &open.parameters,
        deadline: open.deadline,
        extensions: &open.extensions,
    }
    .to_bytes()
    .map_err(|_| CryptoError::InvalidLength)?;
    sender_content(
        group_id,
        run_id,
        epoch,
        open.sender,
        PkOperation::Open as u8,
        &data,
    )
}

/// Returns the content the member aborting `run_id` signs for `abort`, in
/// group `group_id` and epoch `epoch`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if an input is too long to
/// encode.
pub fn abort_content(
    group_id: &[u8],
    run_id: &[u8],
    epoch: u64,
    abort: &RunAbort,
) -> Result<Vec<u8>, CryptoError> {
    sender_content(
        group_id,
        run_id,
        epoch,
        abort.sender,
        PkOperation::Abort as u8,
        &abort.time_proof,
    )
}

/// Returns the content the member at `sender` signs for an open or an
/// abort of `run_id`, under this component's ID.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if an input is too long to
/// encode.
fn sender_content(
    group_id: &[u8],
    run_id: &[u8],
    epoch: u64,
    sender: u32,
    operation: u8,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let tbs = crate::run::SenderTbs {
        group_id,
        run_id,
        epoch,
        sender,
        operation,
        data,
    }
    .to_bytes()
    .map_err(|_| CryptoError::InvalidLength)?;
    emls_extensions::safe::safe_sign_content(PUBLIC_KEY_RUN, SENDER_LABEL, &tbs)
}

/// Returns the content the participant at `leaf_index` signs, with its
/// leaf signature key, for `operation` with `data` in the current round
/// of `run` of group `group_id`: the content of `SafeSignWithLabel` with
/// the label `"pk signed"`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if an input is too long to
/// encode.
///
/// # Panics
///
/// Panics if `run` has no round, as [`PkRunState::round_index`] does.
pub fn signed_content(
    group_id: &[u8],
    run: &PkRunState,
    leaf_index: u32,
    operation: PkOperation,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let tbs = PkSignedTbs {
        group_id,
        run_id: &run.run_id,
        opened: run.opened,
        round: run.round_index(),
        leaf_index,
        operation: operation as u8,
        data,
    }
    .to_bytes()
    .map_err(|_| CryptoError::InvalidLength)?;
    emls_extensions::safe::safe_sign_content(PUBLIC_KEY_RUN, SIGNED_LABEL, &tbs)
}

/// Returns the data a complaint against `accused` with `evidence` signs:
/// the accused's leaf index followed by the evidence, as `PkComplaint`
/// encodes them.
///
/// # Errors
///
/// Returns an encode error if the evidence is too long to encode.
pub fn complaint_data(accused: u32, evidence: &[u8]) -> Result<Vec<u8>, EncodeError> {
    let mut w = Writer::new();
    w.u32(accused);
    w.opaque(evidence)?;
    Ok(w.into_bytes())
}

/// Returns the commitment of the participant at `leaf_index` to `body`
/// with `nonce` (of `Nh` bytes, fresh for each commitment) in the current
/// round of `run` of group `group_id`: `Hash(PkSealInput)`.
///
/// # Errors
///
/// Returns an encode error if an input is too long to encode.
///
/// # Panics
///
/// Panics if `run` has no round, as [`PkRunState::round_index`] does.
pub fn seal(
    ops: &dyn SuiteOps,
    group_id: &[u8],
    run: &PkRunState,
    leaf_index: u32,
    nonce: &[u8],
    body: &[u8],
) -> Result<Bytes, EncodeError> {
    let input = PkSealInput {
        group_id,
        run_id: &run.run_id,
        opened: run.opened,
        round: run.round_index(),
        leaf_index,
        nonce,
        body,
    };
    Ok(ops.hash(&input.to_bytes()?))
}

/// What became of a run in a commit. Each carries the run's state.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// The run's last round closed, and the run continues with another.
    RoundClosed(PkRunState),
    /// The run's last round closed, and the run is complete; its result
    /// follows from its rounds, by the profile's rules.
    Completed(PkRunState),
    /// The profile failed the run when a round closed, with no
    /// participant blamed.
    Failed(PkRunState),
    /// The run was aborted: after its deadline, or by a valid complaint,
    /// which blames only the accused.
    Aborted {
        /// The run, as it was.
        run: PkRunState,
        /// The participants blamed.
        blamed: Vec<u32>,
    },
}

/// The profiles a component knows, by number.
#[derive(Debug)]
struct Profiles(BTreeMap<u16, Arc<dyn Profile>>);

impl Profiles {
    /// Collects `profiles` by number.
    ///
    /// # Panics
    ///
    /// Panics if two of `profiles` have the same number: the group would
    /// check runs with a profile other than the one the application
    /// meant.
    fn new(profiles: impl IntoIterator<Item = Arc<dyn Profile>>) -> Self {
        let mut map = BTreeMap::new();
        for p in profiles {
            let number = p.number();
            assert!(
                map.insert(number, p).is_none(),
                "profile numbers should be unique, but {number} was given twice"
            );
        }
        Self(map)
    }

    /// The profile `number`.
    fn get(&self, number: u16) -> Result<&dyn Profile, Refusal> {
        self.0
            .get(&number)
            .map(|p| &**p)
            .ok_or_else(|| "a run of an unknown profile".into())
    }
}

/// Applies a commit's `updates` to `list` with `profiles`, given the group
/// `before` the commit, and returns what became of the runs. Without
/// `full`, it skips the signature, hash, length, clock and profile checks,
/// and its outcomes are not to be used.
fn apply(
    profiles: &Profiles,
    list: &mut PkRunList,
    updates: &[(Sender, &[u8])],
    before: &Before<'_>,
    full: Option<Full<'_>>,
) -> Result<Vec<Outcome>, Refusal> {
    let mut pass = Pass {
        profiles,
        full,
        epoch: before.context.epoch,
        // A reveal is valid only in a round every participant committed
        // to before the commit.
        committed: list
            .runs
            .iter()
            .filter(|r| r.current().is_committed())
            .map(|r| (r.run_id.clone(), r.round_index()))
            .collect(),
        closed: BTreeSet::new(),
        outcomes: Vec::new(),
    };
    for (sender, update) in updates {
        let update: PkUpdate =
            emls_codec::decode_exact(update).map_err(|_| "a malformed PkUpdate")?;
        match update {
            PkUpdate::Open { run_id, open } => pass.open(list, *sender, run_id, open, before)?,
            PkUpdate::Contribute { run_id, bodies } => pass.contribute(list, &run_id, bodies)?,
            PkUpdate::Commit {
                run_id,
                commitments,
            } => pass.commit(list, &run_id, commitments)?,
            PkUpdate::Reveal { run_id, reveals } => pass.reveal(list, &run_id, reveals)?,
            PkUpdate::Complain { run_id, complaint } => pass.complain(list, &run_id, &complaint)?,
            PkUpdate::Abort { run_id, abort } => {
                pass.abort(list, *sender, &run_id, &abort, before)?;
            }
        }
    }
    Ok(pass.outcomes)
}

/// One application of a commit's updates: the profiles, the checks, and
/// what the commit has done so far.
struct Pass<'p> {
    /// The profiles the component knows.
    profiles: &'p Profiles,
    /// The checks that need the suite and time, if they run.
    full: Option<Full<'p>>,
    /// The epoch the commit was sent in, which a round this commit
    /// appends records as its own.
    epoch: u64,
    /// The runs, with their round, whose round every participant
    /// committed to before the commit.
    committed: BTreeSet<(Bytes, u32)>,
    /// The runs a round of which this commit has closed: a commit that
    /// closes a round carries nothing more for the run.
    closed: BTreeSet<Bytes>,
    /// What became of the runs.
    outcomes: Vec<Outcome>,
}

impl Pass<'_> {
    /// Refuses a contribution to run `run_id` if this commit closed one of
    /// its rounds.
    fn not_closed(&self, run_id: &[u8]) -> Result<(), Refusal> {
        if self.closed.contains(run_id) {
            return Err("a contribution in the commit that closed the run's round".into());
        }
        Ok(())
    }

    /// Opens run `run_id` with `open`, sent by `sender`.
    fn open(
        &self,
        list: &mut PkRunList,
        sender: Sender,
        run_id: Bytes,
        open: PkOpen,
        before: &Before<'_>,
    ) -> Result<(), Refusal> {
        if list.run(&run_id).is_some() {
            return Err("a run ID already in use".into());
        }
        if list.runs.len() >= crate::run::DEFAULT_MAX_RUNS {
            return Err("more concurrent runs than the bound allows".into());
        }
        let profile = self.profiles.get(open.profile)?;
        check_extensions(&open.extensions)?;
        crate::run::check_sender(sender, open.sender)?;
        if let Some(f) = self.full {
            let content = open_content(f.group_id, &run_id, before.context.epoch, &open)
                .map_err(|_| "an open too long to sign")?;
            crate::run::verify_sender(f.ops, before, open.sender, &content, &open.signature)?;
        }
        let participants: Vec<PkParticipant> =
            crate::run::participants(sender, open.participants, before)?
                .into_iter()
                .map(|(leaf_index, signature_key)| PkParticipant {
                    leaf_index,
                    signature_key,
                })
                .collect();
        let first = profile.open(&open.parameters, participants.len())?;
        let opened = before.context.epoch;
        let mut run = PkRunState {
            profile: open.profile,
            run_id,
            opened,
            context: open.context,
            parameters: open.parameters,
            deadline: open.deadline,
            extensions: open.extensions,
            participants,
            rounds: Vec::new(),
        };
        run.push_round(first, opened)?;
        list.runs.push(run);
        Ok(())
    }

    /// Stores signed `bodies` in the current round of run `run_id`, which
    /// is not sealed, closing the round once every participant has one.
    fn contribute(
        &mut self,
        list: &mut PkRunList,
        run_id: &[u8],
        bodies: Vec<PkSigned>,
    ) -> Result<(), Refusal> {
        self.not_closed(run_id)?;
        let i = list.position(run_id)?;
        let profile = self.profiles.get(list.runs[i].profile)?;
        let kind = kind(profile, &list.runs[i])?;
        if kind == RoundKind::Sealed {
            return Err("a contribution to a sealed round".into());
        }
        for signed in bodies {
            self.not_closed(run_id)?;
            let run = &mut list.runs[i];
            let slot = signed_slot(run, &signed, PkOperation::Contribute, self.full)?;
            if !run.current().slots[slot].body.is_empty() {
                return Err("a participant that has already contributed".into());
            }
            if kind == RoundKind::Turn
                && run.current().slots[..slot]
                    .iter()
                    .any(|s| s.body.is_empty())
            {
                return Err("a contribution out of turn".into());
            }
            if let Some(f) = self.full {
                profile.check(&f.check(), run, slot, &signed.data)?;
            }
            run.slot(slot).body = signed.data;
            self.close_if_done(profile, list, i)?;
        }
        Ok(())
    }

    /// Stores signed `commitments` in the current round of run `run_id`,
    /// which is sealed.
    fn commit(
        &self,
        list: &mut PkRunList,
        run_id: &[u8],
        commitments: Vec<PkSigned>,
    ) -> Result<(), Refusal> {
        self.not_closed(run_id)?;
        let i = list.position(run_id)?;
        let profile = self.profiles.get(list.runs[i].profile)?;
        if kind(profile, &list.runs[i])? != RoundKind::Sealed {
            return Err("a commitment in a round that is not sealed".into());
        }
        for signed in commitments {
            let run = &mut list.runs[i];
            if run.current().is_committed() {
                // The round is sealed: the participants that open their
                // commitments are fixed, and one more could choose its
                // body after seeing how many had committed.
                return Err("a commitment to a round that is already sealed".into());
            }
            let slot = signed_slot(run, &signed, PkOperation::Commit, self.full)?;
            if !run.current().slots[slot].commitment.is_empty() {
                return Err("a participant that has already committed".into());
            }
            if self
                .full
                .is_some_and(|f| signed.data.len() != f.ops.hash_len())
            {
                return Err("a commitment that is not Nh bytes".into());
            }
            run.slot(slot).commitment = signed.data;
        }
        Ok(())
    }

    /// Opens commitments in the current round of run `run_id`, which
    /// reached its quorum of commitments before the commit, closing the
    /// round once its quorum of participants have revealed.
    fn reveal(
        &mut self,
        list: &mut PkRunList,
        run_id: &[u8],
        reveals: Vec<PkReveal>,
    ) -> Result<(), Refusal> {
        self.not_closed(run_id)?;
        let i = list.position(run_id)?;
        let profile = self.profiles.get(list.runs[i].profile)?;
        let round = list.runs[i].round_index();
        if kind(profile, &list.runs[i])? != RoundKind::Sealed
            || !self.committed.contains(&(run_id.to_vec(), round))
        {
            return Err("a reveal in a round not committed to before the commit".into());
        }
        for r in reveals {
            self.not_closed(run_id)?;
            let run = &mut list.runs[i];
            let slot = run
                .position(r.leaf_index)
                .ok_or("a leaf that is not a participant in the run")?;
            if !run.current().slots[slot].body.is_empty() {
                return Err("a participant that has already revealed".into());
            }
            if r.body.is_empty() {
                return Err("an empty body".into());
            }
            if let Some(f) = self.full {
                if r.nonce.len() != f.ops.hash_len() {
                    return Err("a nonce that is not Nh bytes".into());
                }
                let opened = seal(f.ops, f.group_id, run, r.leaf_index, &r.nonce, &r.body)
                    .map_err(|_| "a reveal too long to encode")?;
                if opened != run.current().slots[slot].commitment {
                    return Err("a reveal that does not match its commitment".into());
                }
                profile.check(&f.check(), run, slot, &r.body)?;
            }
            run.slot(slot).body = r.body;
            self.close_if_done(profile, list, i)?;
        }
        Ok(())
    }

    /// Closes the current round of run `i` if its quorum of participants
    /// have a body in it.
    fn close_if_done(
        &mut self,
        profile: &dyn Profile,
        list: &mut PkRunList,
        i: usize,
    ) -> Result<(), Refusal> {
        if list.runs[i].current().is_closed() {
            self.closed.insert(list.runs[i].run_id.clone());
            self.outcomes.push(close(profile, list, i, self.epoch)?);
        }
        Ok(())
    }

    /// Aborts run `run_id` on a valid `complaint`, blaming the accused.
    fn complain(
        &mut self,
        list: &mut PkRunList,
        run_id: &[u8],
        complaint: &PkComplaint,
    ) -> Result<(), Refusal> {
        let i = list.position(run_id)?;
        let run = &list.runs[i];
        let profile = self.profiles.get(run.profile)?;
        let complainer = run
            .position(complaint.leaf_index)
            .ok_or("a complaint by a non-participant")?;
        let accused = run
            .position(complaint.accused)
            .ok_or("a complaint against a non-participant")?;
        if let Some(f) = self.full {
            let data = complaint_data(complaint.accused, &complaint.evidence)
                .map_err(|_| "a complaint too long to encode")?;
            verify(
                f,
                run,
                complainer,
                PkOperation::Complain,
                &data,
                &complaint.signature,
            )?;
            profile.complaint(&f.check(), run, complainer, accused, &complaint.evidence)?;
        }
        let run = list.runs.remove(i);
        self.outcomes.push(Outcome::Aborted {
            run,
            blamed: alloc::vec![complaint.accused],
        });
        Ok(())
    }

    /// Aborts run `run_id` after its deadline.
    fn abort(
        &mut self,
        list: &mut PkRunList,
        sender: Sender,
        run_id: &[u8],
        abort: &RunAbort,
        before: &Before<'_>,
    ) -> Result<(), Refusal> {
        let i = list.position(run_id)?;
        crate::run::check_time_proof(&abort.time_proof)?;
        crate::run::check_sender(sender, abort.sender)?;
        if let Some(f) = self.full {
            let content = abort_content(f.group_id, run_id, before.context.epoch, abort)
                .map_err(|_| "an abort too long to sign")?;
            crate::run::verify_sender(f.ops, before, abort.sender, &content, &abort.signature)?;
            f.check_deadline(list.runs[i].deadline)?;
        }
        let kind = kind(self.profiles.get(list.runs[i].profile)?, &list.runs[i])?;
        let run = list.runs.remove(i);
        self.outcomes.push(Outcome::Aborted {
            blamed: run.blamed(kind),
            run,
        });
        Ok(())
    }
}

impl Full<'_> {
    /// What a profile's checks are given.
    const fn check(&self) -> Check<'_> {
        Check {
            ops: self.ops,
            group_id: self.group_id,
        }
    }
}

/// Returns the kind of `run`'s current round under `profile`: the first
/// round's kind from the parameters, a later one's from what the round
/// before it closed into.
fn kind(profile: &dyn Profile, run: &PkRunState) -> Result<RoundKind, Refusal> {
    if run.rounds.len() == 1 {
        return Ok(profile.open(&run.parameters, run.participants.len())?.kind);
    }
    let mut earlier = run.clone();
    earlier.rounds.pop();
    match profile.close(&earlier)? {
        Next::Round(round) => Ok(round.kind),
        Next::Done | Next::Failed => Err("a round after the run ended".into()),
    }
}

/// Runs the profile's step for the round of run `i` that just closed:
/// appends the next round, or removes the run, and returns the outcome.
fn close(
    profile: &dyn Profile,
    list: &mut PkRunList,
    i: usize,
    epoch: u64,
) -> Result<Outcome, Refusal> {
    Ok(match profile.close(&list.runs[i])? {
        Next::Round(round) => {
            let snapshot = list.runs[i].clone();
            list.runs[i].push_round(round, epoch)?;
            Outcome::RoundClosed(snapshot)
        }
        Next::Done => Outcome::Completed(list.runs.remove(i)),
        Next::Failed => Outcome::Failed(list.runs.remove(i)),
    })
}

/// Returns the position of the participant that signed `signed`, checking
/// its signature with `full`.
fn signed_slot(
    run: &PkRunState,
    signed: &PkSigned,
    operation: PkOperation,
    full: Option<Full<'_>>,
) -> Result<usize, Refusal> {
    let slot = run
        .position(signed.leaf_index)
        .ok_or("a leaf that is not a participant in the run")?;
    if signed.data.is_empty() {
        return Err("an empty body or commitment".into());
    }
    if let Some(f) = full {
        verify(f, run, slot, operation, &signed.data, &signed.signature)?;
    }
    Ok(slot)
}

/// Verifies the signature of the participant at position `slot` over
/// `data` for `operation` in the current round of `run`.
fn verify(
    f: Full<'_>,
    run: &PkRunState,
    slot: usize,
    operation: PkOperation,
    data: &[u8],
    signature: &[u8],
) -> Result<(), Refusal> {
    let p = &run.participants[slot];
    let content = signed_content(f.group_id, run, p.leaf_index, operation, data)
        .map_err(|_| "a contribution too long to sign")?;
    f.ops
        .verify(&p.signature_key, &content, signature)
        .map_err(|_| "a contribution whose signature does not verify".into())
}

/// Returns what became of the runs in a commit, for the application.
///
/// `before` is the group before the commit, `proposals` the commit's
/// proposals as [`Received::Commit`](emls::group::Received::Commit)
/// lists them, and `now` the time the commit was processed at.
/// `profiles` must be those the component was registered with: a run of
/// a profile missing from them is refused.
///
/// # Errors
///
/// Returns the reason the commit's updates are invalid, which a group
/// that accepted the commit has already found otherwise.
///
/// # Panics
///
/// Panics if two of `profiles` have the same number.
pub fn outcomes(
    profiles: impl IntoIterator<Item = Arc<dyn Profile>>,
    ops: &dyn SuiteOps,
    before: &Before<'_>,
    proposals: &[emls::registry::CommittedProposal],
    now: u64,
) -> Result<Vec<Outcome>, Refusal> {
    let profiles = Profiles::new(profiles);
    crate::run::replay(
        PUBLIC_KEY_RUN,
        ops,
        before,
        proposals,
        now,
        &|list, updates, before, full| apply(&profiles, list, updates, before, full),
    )
}

/// Checks a run list's shape, which a group being created, joined or
/// observed brings with it: known profiles, participants sorted, unique
/// and at least two, a slot per participant in each round, every round
/// but the last closed, and commitments `Nh` bytes.
fn check_shape(profiles: &Profiles, list: &PkRunList, ops: &dyn SuiteOps) -> Result<(), Refusal> {
    let nh = ops.hash_len();
    let mut ids = BTreeSet::new();
    for run in &list.runs {
        if !ids.insert(&run.run_id) {
            return Err("a run list with a run ID twice".into());
        }
        profiles.get(run.profile)?;
        if !crate::run::well_ordered(run.participants.iter().map(|p| p.leaf_index)) {
            return Err("a run whose participants are not sorted, unique and at least two".into());
        }
        let n = run.participants.len();
        let Some((current, earlier)) = run.rounds.split_last() else {
            return Err("a run with no round".into());
        };
        if run.rounds.iter().any(|r| r.slots.len() != n)
            || earlier.iter().any(|r| !r.is_closed())
            || current.is_closed()
            || run
                .rounds
                .iter()
                .flat_map(|r| &r.slots)
                .any(|s| ![0, nh].contains(&s.commitment.len()))
        {
            return Err("a run whose rounds do not fit its participants".into());
        }
    }
    Ok(())
}

/// The public key run component's logic.
#[derive(Debug)]
struct PublicKeyRun(Profiles);

impl Component for PublicKeyRun {
    fn update_in(
        &self,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
        before: &Before<'_>,
    ) -> Result<Bytes, Refusal> {
        crate::run::update_in(
            current,
            updates,
            before,
            &|list: &mut PkRunList, u, b, f| apply(&self.0, list, u, b, f),
        )
    }

    fn validate_epoch(&self, state: Option<&[u8]>, epoch: &EpochCheck<'_>) -> Result<(), Refusal> {
        crate::run::validate_epoch(
            PUBLIC_KEY_RUN,
            state,
            epoch,
            &|list: &PkRunList, ops| check_shape(&self.0, list, ops),
            &|list| !list.runs.is_empty(),
            &|list, u, b, f| apply(&self.0, list, u, b, f),
        )
    }
}
