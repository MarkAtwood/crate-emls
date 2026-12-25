//! The commit-reveal component (draft-atwood-mls-zero-trust-services-00,
//! "The Commit-Reveal Service"), component `0xF0B1`.
//!
//! In a run, each participant commits to a nonce and a value with a signed
//! hash; once every participant has committed, the run is sealed, and each
//! reveals. When every participant has revealed, every member gets the
//! values and the same random output, which no participant controls if
//! one is honest.
//!
//! The group state is a [`RunList`]. A participant sends its input as
//! [`RunUpdate`]s in AppDataUpdate proposals: [`RunUpdate::proposal`]
//! wraps one. The functions [`commitment`], [`commitment_content`] and
//! [`new_nonce`] make what a participant sends. After processing a commit,
//! the application learns the runs that completed or aborted from
//! [`outcomes`].

use alloc::collections::BTreeSet;
use alloc::sync::Arc;
use alloc::vec::Vec;
use emls::error::Refusal;
use emls::messages::{Bytes, Proposal, Sender};
use emls::registry::EpochCheck;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::{CryptoError, RandomSource, Secret, SuiteOps, labeled};
use emls_extensions::{
    APP_DATA_UPDATE, AppDataOperation, AppDataUpdate, Before, Component, ComponentId,
};

use crate::Error;
use crate::run::{Full, RunAbort, RunExtension, check_extensions};

/// The commit-reveal component's ID: the draft's private-use value until
/// IANA assigns one.
pub const COMMIT_REVEAL: ComponentId = ComponentId(0xF0B1);

/// The label of a participant's signature over its commitment.
const COMMITMENT_LABEL: &[u8] = b"run commitment";

/// The label a sender signs an open or an abort with.
const SENDER_LABEL: &[u8] = b"run sender";

/// Returns the commit-reveal component, for [`emls_extensions::register`].
#[must_use]
pub fn component() -> (ComponentId, Arc<dyn Component>) {
    (COMMIT_REVEAL, Arc::new(CommitReveal))
}

/// A participant in a run, as the group state holds it (`RunParticipant`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunParticipant {
    /// The participant's leaf.
    pub leaf_index: u32,
    /// The participant's leaf signature key when the run opened, which
    /// signs its commitment.
    pub signature_key: Bytes,
    /// The participant's commitment; empty until it commits.
    pub commitment: Bytes,
    /// The participant's nonce; empty until it reveals.
    pub nonce: Bytes,
    /// The participant's value; empty until it reveals.
    pub value: Bytes,
}

/// A run that is open or sealed (`RunState`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunState {
    /// The run's ID, unique among the group's runs.
    pub run_id: Bytes,
    /// The epoch of the commit that opened the run. Every commitment and
    /// signature in the run binds it, so none carries over to a later
    /// run with the same ID.
    pub opened: u64,
    /// What the run decides, in the application's format.
    pub context: Bytes,
    /// The longest value a participant may reveal.
    pub max_value_length: u32,
    /// The deadline, in seconds since the Unix epoch, after which the run
    /// may be aborted.
    pub deadline: u64,
    /// The run's extensions, as the opener set them.
    pub extensions: Vec<RunExtension>,
    /// The participants, by increasing leaf index.
    pub participants: Vec<RunParticipant>,
}

impl RunState {
    /// Whether every participant has committed.
    #[must_use]
    pub fn is_sealed(&self) -> bool {
        self.participants.iter().all(|p| !p.commitment.is_empty())
    }

    /// The participants an abort now blames: those with no commitment
    /// before the seal, and those that have not revealed after it.
    #[must_use]
    pub fn blamed(&self) -> Vec<u32> {
        let sealed = self.is_sealed();
        self.participants
            .iter()
            .filter(|p| {
                if sealed {
                    p.nonce.is_empty()
                } else {
                    p.commitment.is_empty()
                }
            })
            .map(|p| p.leaf_index)
            .collect()
    }

    /// The participant at `leaf`.
    fn participant(&mut self, leaf: u32) -> Result<&mut RunParticipant, Refusal> {
        self.participants
            .iter_mut()
            .find(|p| p.leaf_index == leaf)
            .ok_or_else(|| "a leaf that is not a participant in the run".into())
    }
}

/// The component's state in the group context: the runs that are open or
/// sealed (`RunList`).
#[derive(Debug, Clone, Default, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunList {
    /// The runs.
    pub runs: Vec<RunState>,
}

impl RunList {
    /// Returns the run list in the group context `extensions`; an empty
    /// one if the group has none.
    ///
    /// # Errors
    ///
    /// Returns a decode error if the dictionary or the run list is
    /// malformed.
    pub fn from_extensions(extensions: &emls::messages::Extensions) -> emls::Result<Self> {
        Ok(match crate::run::state(COMMIT_REVEAL, extensions)? {
            Some(s) => emls_codec::decode_exact(&s)?,
            None => Self::default(),
        })
    }

    /// The run with ID `run_id`.
    #[must_use]
    pub fn run(&self, run_id: &[u8]) -> Option<&RunState> {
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

/// The parameters of a new run (`RunOpen`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunOpen {
    /// The leaf of the member opening the run, which signs it.
    pub sender: u32,
    /// What the run decides, in the application's format. Each
    /// participant checks it before committing.
    pub context: Bytes,
    /// The participants' leaves; empty for every member.
    pub participants: Vec<u32>,
    /// The longest value a participant may reveal: 0 for a run that only
    /// produces random output.
    pub max_value_length: u32,
    /// The deadline, in seconds since the Unix epoch.
    pub deadline: u64,
    /// The run's extensions. A member refuses an open that carries one,
    /// because no extension type is defined.
    pub extensions: Vec<RunExtension>,
    /// The sender's signature over [`open_content`].
    pub signature: Bytes,
}

/// A participant's signed commitment (`RunCommitment`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunCommitment {
    /// The participant's leaf.
    pub leaf_index: u32,
    /// The [`commitment`].
    pub commitment: Bytes,
    /// The participant's signature over [`commitment_content`].
    pub signature: Bytes,
}

/// A participant's reveal (`RunReveal`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunReveal {
    /// The participant's leaf.
    pub leaf_index: u32,
    /// The nonce it committed to.
    pub nonce: Bytes,
    /// The value it committed to.
    pub value: Bytes,
}

/// One change to the run list, carried in an AppDataUpdate (`RunUpdate`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum RunUpdate {
    /// Opens a run.
    Open {
        /// The new run's ID; 16 random bytes are recommended.
        run_id: Bytes,
        /// Its parameters.
        open: RunOpen,
    },
    /// Adds commitments to a run.
    Commit {
        /// The run.
        run_id: Bytes,
        /// The commitments.
        commitments: Vec<RunCommitment>,
    },
    /// Adds reveals to a sealed run.
    Reveal {
        /// The run.
        run_id: Bytes,
        /// The reveals.
        reveals: Vec<RunReveal>,
    },
    /// Aborts a run whose deadline has passed.
    Abort {
        /// The run.
        run_id: Bytes,
        /// The signed abort.
        abort: RunAbort,
    },
}

impl RunUpdate {
    /// The run the update is for.
    #[must_use]
    pub fn run_id(&self) -> &[u8] {
        match self {
            Self::Open { run_id, .. }
            | Self::Commit { run_id, .. }
            | Self::Reveal { run_id, .. }
            | Self::Abort { run_id, .. } => run_id,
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
                component_id: COMMIT_REVEAL,
                op: AppDataOperation::Update(self.to_bytes()?),
            }
            .to_bytes()?,
        })
    }
}

impl Encode for RunUpdate {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        let operation = match self {
            Self::Open { .. } => 1,
            Self::Commit { .. } => 2,
            Self::Reveal { .. } => 3,
            Self::Abort { .. } => 4,
        };
        w.u8(operation);
        w.opaque(self.run_id())?;
        match self {
            Self::Open { open, .. } => open.encode(w),
            Self::Commit { commitments, .. } => commitments.encode(w),
            Self::Reveal { reveals, .. } => reveals.encode(w),
            Self::Abort { abort, .. } => abort.encode(w),
        }
    }
}

impl Decode for RunUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let operation = r.u8()?;
        let run_id = r.opaque()?.to_vec();
        Ok(match operation {
            1 => Self::Open {
                run_id,
                open: RunOpen::decode(r)?,
            },
            2 => Self::Commit {
                run_id,
                commitments: Vec::decode(r)?,
            },
            3 => Self::Reveal {
                run_id,
                reveals: Vec::decode(r)?,
            },
            4 => Self::Abort {
                run_id,
                abort: RunAbort::decode(r)?,
            },
            _ => return Err(r.invalid("RunOperation")),
        })
    }
}

/// `RunCommitmentInput`: what a commitment hashes.
#[derive(emls_codec::Encode)]
struct RunCommitmentInput<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The run's ID.
    run_id: &'a [u8],
    /// The epoch the run opened in.
    opened: u64,
    /// The participant's leaf.
    leaf_index: u32,
    /// The participant's nonce.
    nonce: &'a [u8],
    /// The participant's value.
    value: &'a [u8],
}

/// `RunCommitmentTBS`: what a participant signs.
#[derive(emls_codec::Encode)]
struct RunCommitmentTbs<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The run's ID.
    run_id: &'a [u8],
    /// The epoch the run opened in.
    opened: u64,
    /// The participant's leaf.
    leaf_index: u32,
    /// The commitment.
    commitment: &'a [u8],
}

/// The fields of a [`RunOpen`] that its signature covers: everything
/// between `sender` and `signature`.
#[derive(emls_codec::Encode)]
struct RunOpenData<'a> {
    /// What the run decides.
    context: &'a [u8],
    /// The participants' leaves, as the open listed them.
    participants: &'a Vec<u32>,
    /// The longest value a participant may reveal.
    max_value_length: u32,
    /// The deadline.
    deadline: u64,
    /// The run's extensions.
    extensions: &'a Vec<RunExtension>,
}

/// Returns the content the member at `sender` signs, with its leaf
/// signature key, for an open or an abort of `run_id` in group `group_id`
/// sent in `epoch`: the content of `SafeSignWithLabel` with the label
/// `"run sender"`.
///
/// `operation` is 1 for an open and 4 for an abort; `data` is the body
/// each covers. Prefer [`open_content`] and [`abort_content`], which
/// build both from the operation itself.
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
    emls_extensions::safe::safe_sign_content(COMMIT_REVEAL, SENDER_LABEL, &tbs)
}

/// Returns the content the opener of `run_id` signs for `open`, in group
/// `group_id` and epoch `epoch`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if an input is too long to
/// encode.
pub fn open_content(
    group_id: &[u8],
    run_id: &[u8],
    epoch: u64,
    open: &RunOpen,
) -> Result<Vec<u8>, CryptoError> {
    let data = RunOpenData {
        context: &open.context,
        participants: &open.participants,
        max_value_length: open.max_value_length,
        deadline: open.deadline,
        extensions: &open.extensions,
    }
    .to_bytes()
    .map_err(|_| CryptoError::InvalidLength)?;
    sender_content(group_id, run_id, epoch, open.sender, 1, &data)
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
    sender_content(group_id, run_id, epoch, abort.sender, 4, &abort.time_proof)
}

/// Returns a fresh nonce of `Nh` bytes for a run. Use a new one for every
/// run.
///
/// # Errors
///
/// Returns [`CryptoError::Randomness`] if `rng` fails.
pub fn new_nonce(ops: &dyn SuiteOps, rng: &mut dyn RandomSource) -> Result<Bytes, CryptoError> {
    let mut nonce = alloc::vec![0; ops.hash_len()];
    rng.fill(&mut nonce).map_err(|_| CryptoError::Randomness)?;
    Ok(nonce)
}

/// Returns the commitment of the participant at `leaf_index` in `run` of
/// group `group_id` to `nonce` and `value`: `Hash(RunCommitmentInput)`.
///
/// # Errors
///
/// Returns an encode error if an input is too long to encode.
pub fn commitment(
    ops: &dyn SuiteOps,
    group_id: &[u8],
    run: &RunState,
    leaf_index: u32,
    nonce: &[u8],
    value: &[u8],
) -> Result<Bytes, EncodeError> {
    let input = RunCommitmentInput {
        group_id,
        run_id: &run.run_id,
        opened: run.opened,
        leaf_index,
        nonce,
        value,
    };
    Ok(ops.hash(&input.to_bytes()?))
}

/// Returns the content the participant at `leaf_index` signs, with its
/// leaf signature key, for its `commitment` in `run` of group `group_id`:
/// the content of `SafeSignWithLabel` with the label `"run commitment"`.
///
/// # Errors
///
/// Returns [`CryptoError::InvalidLength`] if an input is too long to
/// encode.
pub fn commitment_content(
    group_id: &[u8],
    run: &RunState,
    leaf_index: u32,
    commitment: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let tbs = RunCommitmentTbs {
        group_id,
        run_id: &run.run_id,
        opened: run.opened,
        leaf_index,
        commitment,
    }
    .to_bytes()
    .map_err(|_| CryptoError::InvalidLength)?;
    emls_extensions::safe::safe_sign_content(COMMIT_REVEAL, COMMITMENT_LABEL, &tbs)
}

/// What became of a run in a commit.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Outcome {
    /// Every participant revealed.
    Completed(Completed),
    /// The run was aborted after its deadline.
    Aborted {
        /// The run.
        run_id: Bytes,
        /// What it was to decide.
        context: Bytes,
        /// Whether it was sealed. An abort before the seal cannot bias any
        /// result, since no value had been revealed.
        sealed: bool,
        /// The participants blamed: those with no commitment if the run
        /// was not sealed, those that had not revealed if it was.
        blamed: Vec<u32>,
    },
}

/// A completed run: the values and the shared random output. The epoch of
/// the commit that completed it is the epoch of the result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completed {
    /// The run.
    pub run_id: Bytes,
    /// What it decided.
    pub context: Bytes,
    /// Each participant's value, by increasing leaf index.
    pub values: Vec<(u32, Bytes)>,
    /// `run_seed`, from which [`output`](Self::output) derives values.
    seed: Secret,
}

impl Completed {
    /// Returns the outcome of `run`, of group `group_id`, once every
    /// participant has revealed: for an application that tracks runs
    /// itself, and for test vectors.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Run`] if a participant has not revealed or the run
    /// is too large to encode.
    pub fn from_run(ops: &dyn SuiteOps, group_id: &[u8], run: RunState) -> Result<Self, Error> {
        if run.participants.iter().any(|p| p.nonce.is_empty()) {
            return Err(Refusal::from("a run in which a participant has not revealed").into());
        }
        Ok(complete(ops, group_id, run)?)
    }

    /// `run_seed`, the secret every output is derived from.
    #[must_use]
    pub const fn seed(&self) -> &Secret {
        &self.seed
    }

    /// `RunOutput(Label, Context, Length)`: `length` bytes of the run's
    /// random output for the application's `label`, which it must use for
    /// one purpose only.
    ///
    /// # Errors
    ///
    /// Returns [`CryptoError::InvalidLength`] if `length` exceeds what the
    /// KDF can produce or does not fit in a `uint16`, or if `label` or
    /// `context` is too long.
    pub fn output(
        &self,
        ops: &dyn SuiteOps,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> Result<Secret, CryptoError> {
        labeled::expand_with_label(
            ops,
            self.seed.as_bytes(),
            &[b"run ", label].concat(),
            context,
            length,
        )
    }

    /// A uniform integer from 0 to `n - 1` for the application's `label`,
    /// as draft-atwood-mls-zt-randomness derives it: rejection sampling
    /// over `RunOutput("integer", opaque<V> label || uint32(counter), 8)`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] if `n` is not from 1 to 2^32 or
    /// `label` is too long.
    pub fn integer(&self, ops: &dyn SuiteOps, label: &[u8], n: u64) -> Result<u64, Error> {
        if !(1..=1 << 32).contains(&n) {
            return Err(Error::InvalidInput("a range not from 1 to 2^32"));
        }
        let mut context = label
            .to_bytes()
            .map_err(|_| Error::InvalidInput("a label too long to encode"))?;
        let prefix = context.len();
        let zone = u64::MAX - (u64::MAX % n + 1) % n;
        // Each draw is rejected with probability below 2^-32, so the
        // loop ends; a counter past uint32 is out of the draft's range.
        for counter in 0..=u32::MAX {
            context.truncate(prefix);
            context.extend_from_slice(&counter.to_be_bytes());
            let out = self.output(ops, b"integer", &context, 8)?;
            let bytes: [u8; 8] = out
                .as_bytes()
                .try_into()
                .map_err(|_| CryptoError::InvalidLength)?;
            let v = u64::from_be_bytes(bytes);
            if v <= zone {
                return Ok(v % n);
            }
        }
        Err(Error::Crypto(CryptoError::InvalidLength))
    }

    /// Shuffles `items` for the application's `label`, as
    /// draft-atwood-mls-zt-randomness derives it: Fisher-Yates, swapping
    /// item `i` with item [`integer`](Self::integer)`(label || uint32(i),
    /// i + 1)` for `i` from the last down to 1. The first `k` items are a
    /// public sortition of `k`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidInput`] if `items` has more than 2^32
    /// entries or `label` is too long.
    pub fn shuffle<T>(
        &self,
        ops: &dyn SuiteOps,
        label: &[u8],
        items: &mut [T],
    ) -> Result<(), Error> {
        for i in (1..items.len()).rev() {
            let index =
                u32::try_from(i).map_err(|_| Error::InvalidInput("more than 2^32 items"))?;
            let j = self.integer(ops, &[label, &index.to_be_bytes()].concat(), i as u64 + 1)?;
            items.swap(i, j as usize);
        }
        Ok(())
    }
}

/// `RunInput`, an entry of the transcript.
#[derive(emls_codec::Encode)]
struct RunInput<'a> {
    /// The participant's leaf.
    leaf_index: u32,
    /// Its nonce.
    nonce: &'a [u8],
    /// Its value.
    value: &'a [u8],
}

/// `RunTranscript`, from which the run's seed is extracted.
#[derive(emls_codec::Encode)]
struct RunTranscript<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The run's ID.
    run_id: &'a [u8],
    /// What it decided.
    context: &'a [u8],
    /// Every participant's input, by increasing leaf index.
    inputs: Vec<RunInput<'a>>,
}

/// Returns a completed run's outcome: its values and seed.
fn complete(ops: &dyn SuiteOps, group_id: &[u8], run: RunState) -> Result<Completed, Refusal> {
    let transcript = RunTranscript {
        group_id,
        run_id: &run.run_id,
        context: &run.context,
        inputs: run
            .participants
            .iter()
            .map(|p| RunInput {
                leaf_index: p.leaf_index,
                nonce: &p.nonce,
                value: &p.value,
            })
            .collect(),
    }
    .to_bytes()
    .map_err(|_| "a run too large to encode")?;
    let seed = ops.kdf_extract(&[], &transcript);
    Ok(Completed {
        values: run
            .participants
            .into_iter()
            .map(|p| (p.leaf_index, p.value))
            .collect(),
        run_id: run.run_id,
        context: run.context,
        seed,
    })
}

/// Applies a commit's `updates` to the run list `list`, given the group
/// `before` the commit, and returns the runs that completed or aborted.
/// Without `full`, it skips the signature, hash, length and clock checks
/// and reports no outcomes.
fn apply(
    list: &mut RunList,
    updates: &[(Sender, &[u8])],
    before: &Before<'_>,
    full: Option<Full<'_>>,
) -> Result<Vec<Outcome>, Refusal> {
    // A reveal is valid only for a run sealed before the commit.
    let sealed: BTreeSet<Bytes> = list
        .runs
        .iter()
        .filter(|r| r.is_sealed())
        .map(|r| r.run_id.clone())
        .collect();
    let mut outcomes = Vec::new();
    for (sender, update) in updates {
        let update: RunUpdate =
            emls_codec::decode_exact(update).map_err(|_| "a malformed RunUpdate")?;
        match update {
            RunUpdate::Open { run_id, open } => {
                let run = open_run(list, *sender, run_id, open, before, full)?;
                list.runs.push(run);
            }
            RunUpdate::Commit {
                run_id,
                commitments,
            } => {
                let i = list.position(&run_id)?;
                for c in commitments {
                    add_commitment(&mut list.runs[i], c, full)?;
                }
            }
            RunUpdate::Reveal { run_id, reveals } => {
                let i = list.position(&run_id)?;
                if !sealed.contains(&run_id) {
                    return Err("a reveal for a run not sealed before the commit".into());
                }
                for r in reveals {
                    add_reveal(&mut list.runs[i], r, full)?;
                }
                if list.runs[i]
                    .participants
                    .iter()
                    .all(|p| !p.nonce.is_empty())
                {
                    let run = list.runs.remove(i);
                    if let Some(f) = full {
                        outcomes.push(Outcome::Completed(complete(f.ops, f.group_id, run)?));
                    }
                }
            }
            RunUpdate::Abort { run_id, abort } => {
                let i = list.position(&run_id)?;
                crate::run::check_time_proof(&abort.time_proof)?;
                crate::run::check_sender(*sender, abort.sender)?;
                if let Some(f) = full {
                    let content = abort_content(f.group_id, &run_id, before.context.epoch, &abort)
                        .map_err(|_| "an abort too long to sign")?;
                    crate::run::verify_sender(
                        f.ops,
                        before,
                        abort.sender,
                        &content,
                        &abort.signature,
                    )?;
                    f.check_deadline(list.runs[i].deadline)?;
                }
                let run = list.runs.remove(i);
                outcomes.push(Outcome::Aborted {
                    sealed: run.is_sealed(),
                    blamed: run.blamed(),
                    run_id: run.run_id,
                    context: run.context,
                });
            }
        }
    }
    if full.is_none() {
        outcomes.clear();
    }
    Ok(outcomes)
}

/// Returns the run an open update from `sender` makes, with each
/// participant's leaf signature key from the tree before the commit.
fn open_run(
    list: &RunList,
    sender: Sender,
    run_id: Bytes,
    open: RunOpen,
    before: &Before<'_>,
    full: Option<Full<'_>>,
) -> Result<RunState, Refusal> {
    if list.run(&run_id).is_some() {
        return Err("a run ID already in use".into());
    }
    if list.runs.len() >= crate::run::DEFAULT_MAX_RUNS {
        return Err("more concurrent runs than the bound allows".into());
    }
    check_extensions(&open.extensions)?;
    crate::run::check_sender(sender, open.sender)?;
    if let Some(f) = full {
        let content = open_content(f.group_id, &run_id, before.context.epoch, &open)
            .map_err(|_| "an open too long to sign")?;
        crate::run::verify_sender(f.ops, before, open.sender, &content, &open.signature)?;
    }
    let participants = crate::run::participants(sender, open.participants, before)?
        .into_iter()
        .map(|(leaf_index, signature_key)| RunParticipant {
            leaf_index,
            signature_key,
            commitment: Bytes::new(),
            nonce: Bytes::new(),
            value: Bytes::new(),
        })
        .collect();
    Ok(RunState {
        run_id,
        opened: before.context.epoch,
        context: open.context,
        max_value_length: open.max_value_length,
        deadline: open.deadline,
        extensions: open.extensions,
        participants,
    })
}

/// Stores a participant's commitment in `run`, checking its length and
/// signature with `full`.
fn add_commitment(
    run: &mut RunState,
    c: RunCommitment,
    full: Option<Full<'_>>,
) -> Result<(), Refusal> {
    if run.is_sealed() {
        return Err("a commitment to a sealed run".into());
    }
    let content = match full {
        Some(f) => Some(
            commitment_content(f.group_id, run, c.leaf_index, &c.commitment)
                .map_err(|_| "a commitment too long to sign")?,
        ),
        None => None,
    };
    let p = run.participant(c.leaf_index)?;
    if !p.commitment.is_empty() {
        return Err("a participant that has already committed".into());
    }
    if let (Some(f), Some(content)) = (full, content) {
        if c.commitment.len() != f.ops.hash_len() {
            return Err("a commitment that is not Nh bytes".into());
        }
        f.ops
            .verify(&p.signature_key, &content, &c.signature)
            .map_err(|_| "a commitment whose signature does not verify")?;
    }
    p.commitment = c.commitment;
    Ok(())
}

/// Stores a participant's reveal in `run`, checking its nonce and its
/// commitment with `full`.
fn add_reveal(run: &mut RunState, r: RunReveal, full: Option<Full<'_>>) -> Result<(), Refusal> {
    let opened = match full {
        Some(f) => {
            if r.nonce.len() != f.ops.hash_len() {
                return Err("a nonce that is not Nh bytes".into());
            }
            Some(
                commitment(f.ops, f.group_id, run, r.leaf_index, &r.nonce, &r.value)
                    .map_err(|_| "a reveal too long to encode")?,
            )
        }
        None => None,
    };
    let max = run.max_value_length;
    let p = run.participant(r.leaf_index)?;
    if !p.nonce.is_empty() {
        return Err("a participant that has already revealed".into());
    }
    if usize::try_from(max).is_ok_and(|max| r.value.len() > max) {
        return Err("a value longer than the run allows".into());
    }
    if opened.is_some_and(|o| o != p.commitment) {
        return Err("a reveal that does not match its commitment".into());
    }
    p.nonce = r.nonce;
    p.value = r.value;
    Ok(())
}

/// Returns the runs that a commit completed or aborted, for the
/// application, with each participant's values and the shared output.
///
/// `before` is the group before the commit, `proposals` the commit's
/// proposals as [`Received::Commit`](emls::group::Received::Commit)
/// lists them, and `now` the time the commit was processed at, as in its
/// [`Env::now`](emls::Env::now). Keep the group's state from before
/// processing the commit to call this.
///
/// # Errors
///
/// Returns the reason the commit's updates are invalid, which a group
/// that accepted the commit has already found otherwise.
pub fn outcomes(
    ops: &dyn SuiteOps,
    before: &Before<'_>,
    proposals: &[emls::registry::CommittedProposal],
    now: u64,
) -> Result<Vec<Outcome>, Refusal> {
    crate::run::replay(COMMIT_REVEAL, ops, before, proposals, now, &apply)
}

/// Checks a run list's shape, which a group being created, joined or
/// observed brings with it: every participant list sorted, without
/// duplicates and at least two long, every field the length its stage
/// allows, no reveal before the seal, and no completed run left in it.
fn check_shape(list: &RunList, ops: &dyn SuiteOps) -> Result<(), Refusal> {
    let nh = ops.hash_len();
    let mut ids = BTreeSet::new();
    for run in &list.runs {
        if !ids.insert(&run.run_id) {
            return Err("a run list with a run ID twice".into());
        }
        let ps = &run.participants;
        if !crate::run::well_ordered(ps.iter().map(|p| p.leaf_index)) {
            return Err("a run whose participants are not sorted, unique and at least two".into());
        }
        let sealed = run.is_sealed();
        let max = usize::try_from(run.max_value_length).unwrap_or(usize::MAX);
        for p in ps {
            let revealed = !p.nonce.is_empty();
            if ![0, nh].contains(&p.commitment.len())
                || ![0, nh].contains(&p.nonce.len())
                || p.value.len() > max
                || (revealed && !sealed)
                || (!revealed && !p.value.is_empty())
            {
                return Err("a run participant whose fields do not fit its stage".into());
            }
        }
        if ps.iter().all(|p| !p.nonce.is_empty()) {
            return Err("a completed run left in the run list".into());
        }
    }
    Ok(())
}

/// The commit-reveal component's logic.
#[derive(Debug)]
struct CommitReveal;

impl Component for CommitReveal {
    fn update_in(
        &self,
        current: Option<&[u8]>,
        updates: &[(Sender, &[u8])],
        before: &Before<'_>,
    ) -> Result<Bytes, Refusal> {
        crate::run::update_in(current, updates, before, &apply)
    }

    fn validate_epoch(&self, state: Option<&[u8]>, epoch: &EpochCheck<'_>) -> Result<(), Refusal> {
        crate::run::validate_epoch(
            COMMIT_REVEAL,
            state,
            epoch,
            &check_shape,
            &|list: &RunList| !list.runs.is_empty(),
            &apply,
        )
    }
}
