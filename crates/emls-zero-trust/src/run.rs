//! What the two components share: [`RunExtension`], the extensions a run
//! carries, [`RunAbort`], the abort of a run past its deadline, and,
//! inside the crate, the participants a run opens with, the clock check
//! of an abort, the content its sender signs, finding a component's
//! updates in a commit, and checking an epoch by applying its commit's
//! updates again.

use alloc::vec::Vec;
use emls::error::Refusal;
use emls::messages::{Bytes, Proposal, Sender};
use emls::registry::{CommittedProposal, EpochCheck, EpochSource};
use emls::tree::LeafIndex;
use emls_codec::{Decode, Encode};
use emls_crypto::SuiteOps;
use emls_extensions::{
    APP_DATA_UPDATE, AppDataDictionary, AppDataOperation, AppDataUpdate, Before, ComponentId,
};

/// The checks that need the group's suite and time, which only
/// `validate_epoch` and the application's own replay can run.
#[derive(Clone, Copy)]
pub(crate) struct Full<'a> {
    /// The group's suite operations.
    pub(crate) ops: &'a dyn SuiteOps,
    /// The group's ID.
    pub(crate) group_id: &'a [u8],
    /// The time, in seconds since the Unix epoch.
    pub(crate) now: u64,
}

impl Full<'_> {
    /// Checks that a clock abort of a run with `deadline` comes after it:
    /// a member rejects one unless its own clock is past the deadline.
    pub(crate) fn check_deadline(&self, deadline: u64) -> Result<(), Refusal> {
        if self.now <= deadline {
            return Err("an abort before the run's deadline".into());
        }
        Ok(())
    }
}

/// A value a later document defines, carried by a run (`RunExtension`).
///
/// The opener sets a run's extensions, and they do not change for the
/// life of the run. The draft defines no extension types, so a member
/// refuses an open that carries any extension; the field is here so that
/// a document which does define a type needs no new component.
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunExtension {
    /// What the extension is.
    pub extension_type: u16,
    /// The extension's contents, in the format its type defines.
    pub extension_data: Bytes,
}

/// Refuses the extensions of a run being opened, unless there are none.
///
/// A member refuses an extension type it does not support, rather than
/// ignoring it, so that a run with an extension only opens in a group
/// whose members all apply the same rules.
///
/// # Errors
///
/// Returns the reason the extensions are invalid, which rejects the
/// commit: a duplicate type, or a type this implementation does not
/// support, which is every type.
pub(crate) fn check_extensions(extensions: &[RunExtension]) -> Result<(), Refusal> {
    for (i, e) in extensions.iter().enumerate() {
        if extensions[..i]
            .iter()
            .any(|f| f.extension_type == e.extension_type)
        {
            return Err("a run with a duplicate extension type".into());
        }
    }
    if !extensions.is_empty() {
        return Err("a run with an extension type that is not supported".into());
    }
    Ok(())
}

/// Refuses an abort's time proof.
///
/// ponytail: the draft leaves the time proof format open (its open issue
/// 8), so only clock aborts are accepted; a group that agrees on a time
/// source needs a verifier here.
pub(crate) fn check_time_proof(time_proof: &[u8]) -> Result<(), Refusal> {
    if !time_proof.is_empty() {
        return Err("an abort with a time proof, which is not supported".into());
    }
    Ok(())
}

/// Returns the participants of a run opened by `sender` with the leaf
/// indices `listed` (empty for every member), by increasing leaf index,
/// with each one's leaf signature key in the tree before the commit.
/// An abort of a run whose deadline has passed (`RunAbort`).
///
/// Both components use it: an abort is the same act in each, and its
/// signature differs only in the ComponentID its label names.
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct RunAbort {
    /// The leaf of the member aborting the run, which signs it.
    pub sender: u32,
    /// Signed evidence that the deadline has passed; empty to rely on
    /// members' clocks.
    pub time_proof: Bytes,
    /// The sender's signature over the run component's abort content.
    pub signature: Bytes,
}

/// `RunSenderTBS`: what the sender of an open or an abort signs. Both
/// run components use it, each under its own component ID.
#[derive(emls_codec::Encode)]
pub(crate) struct SenderTbs<'a> {
    /// The group's ID.
    pub(crate) group_id: &'a [u8],
    /// The run's ID.
    pub(crate) run_id: &'a [u8],
    /// The epoch the proposal is sent in, not the run's `opened`.
    pub(crate) epoch: u64,
    /// The sender's leaf.
    pub(crate) sender: u32,
    /// The operation, as its component numbers it.
    pub(crate) operation: u8,
    /// The operation's body, without the signature.
    pub(crate) data: &'a [u8],
}

/// Verifies `signature` over `content` with the leaf signature key of
/// `sender` in the tree before the commit.
pub(crate) fn verify_sender(
    ops: &dyn SuiteOps,
    before: &Before<'_>,
    sender: u32,
    content: &[u8],
    signature: &[u8],
) -> Result<(), Refusal> {
    let node = before
        .tree
        .leaf(LeafIndex(sender))
        .ok_or("a sender that is not a member")?;
    ops.verify(&node.signature_key, content, signature)
        .map_err(|_| "a signature that does not verify")?;
    Ok(())
}

/// The most runs one component holds at once, bounding the state a group
/// replicates into every GroupContext and every Welcome.
///
/// This is a default, not a protocol constant: the draft requires an
/// application to bound each component's state and recommends this value
/// for a group that has set no bound of its own.
pub(crate) const DEFAULT_MAX_RUNS: usize = 16;

/// Checks that the member that signed an operation is the member that
/// sent the proposal carrying it.
///
/// An external sender, and the sender of an external commit, are refused
/// here: neither is a `Sender::Member` of the epoch the commit is sent
/// in, so neither can be the signer.
pub(crate) fn check_sender(proposal_sender: Sender, signed_by: u32) -> Result<(), Refusal> {
    match proposal_sender {
        Sender::Member(leaf) if leaf.0 == signed_by => Ok(()),
        Sender::Member(_) => Err("an operation signed by a member that did not send it".into()),
        _ => Err("an operation from a non-member".into()),
    }
}

pub(crate) fn participants(
    sender: Sender,
    listed: Vec<u32>,
    before: &Before<'_>,
) -> Result<Vec<(u32, Bytes)>, Refusal> {
    if !matches!(sender, Sender::Member(_)) {
        return Err("a run opened by a non-member".into());
    }
    let mut leaves = if listed.is_empty() {
        before.tree.leaves().map(|(i, _)| i.0).collect()
    } else {
        listed
    };
    let n = leaves.len();
    leaves.sort_unstable();
    leaves.dedup();
    if leaves.len() != n {
        return Err("a participant listed twice".into());
    }
    if leaves.len() < 2 {
        return Err("a run with fewer than two participants".into());
    }
    leaves
        .into_iter()
        .map(|leaf| {
            let node = before
                .tree
                .leaf(LeafIndex(leaf))
                .ok_or("a participant that is not a member")?;
            Ok((leaf, node.signature_key.clone()))
        })
        .collect()
}

/// Whether `leaves` is strictly increasing and at least two long, as a
/// run's participants are.
pub(crate) fn well_ordered(leaves: impl Iterator<Item = u32>) -> bool {
    let leaves: Vec<u32> = leaves.collect();
    leaves.len() >= 2 && leaves.windows(2).all(|w| w[0] < w[1])
}

/// Returns component `id`'s state in the group context `extensions`.
pub(crate) fn state(
    id: ComponentId,
    extensions: &emls::messages::Extensions,
) -> emls::Result<Option<Bytes>> {
    Ok(AppDataDictionary::from_extensions(extensions)?.and_then(|mut d| d.0.remove(&id)))
}

/// Decodes a component's state, `None` meaning the empty list.
pub(crate) fn decode_list<L: Decode + Default>(state: Option<&[u8]>) -> Result<L, Refusal> {
    match state {
        Some(s) => emls_codec::decode_exact(s).map_err(|_| "a malformed run list".into()),
        None => Ok(L::default()),
    }
}

/// Returns the updates to component `id` among a commit's proposals, in
/// order, with their senders. A removal of its state is left out: the
/// epoch check refuses one by its result.
pub(crate) fn updates_in(
    id: ComponentId,
    proposals: &[CommittedProposal],
) -> Result<Vec<(Sender, Bytes)>, Refusal> {
    let mut out = Vec::new();
    for p in proposals {
        let Proposal::Other {
            proposal_type,
            body,
        } = &p.proposal
        else {
            continue;
        };
        if *proposal_type != APP_DATA_UPDATE {
            continue;
        }
        let update: AppDataUpdate =
            emls_codec::decode_exact(body).map_err(|_| "a malformed AppDataUpdate")?;
        if update.component_id != id {
            continue;
        }
        if let AppDataOperation::Update(u) = update.op {
            out.push((p.sender, u));
        }
    }
    Ok(out)
}

/// Applies a commit's updates to a component's list of runs, given the
/// group before the commit; without the [`Full`] checks, its outcomes are
/// not to be used.
pub(crate) type Apply<'f, L, O> = &'f dyn Fn(
    &mut L,
    &[(Sender, &[u8])],
    &Before<'_>,
    Option<Full<'_>>,
) -> Result<Vec<O>, Refusal>;

/// The `validate_epoch` of component `id`, whose list of runs is an `L`:
/// checks the list's `shape`, and for an epoch a commit produces, applies
/// the commit's updates again with every check and requires the same
/// list. A commit may remove the list only when no run `is_open`.
pub(crate) fn validate_epoch<L: Decode + Default + PartialEq, O>(
    id: ComponentId,
    state: Option<&[u8]>,
    epoch: &EpochCheck<'_>,
    shape: &dyn Fn(&L, &dyn SuiteOps) -> Result<(), Refusal>,
    is_open: &dyn Fn(&L) -> bool,
    apply: Apply<'_, L, O>,
) -> Result<(), Refusal> {
    let list: L = decode_list(state)?;
    shape(&list, epoch.ops)?;
    let commit = match &epoch.source {
        EpochSource::Commit(commit) => commit,
        EpochSource::Created | EpochSource::Received => return Ok(()),
        // An epoch a later emls version adds may have a predecessor whose
        // list this would not check the transition from.
        _ => return Err("an epoch source this handler does not know".into()),
    };
    let previous = &commit.context.extensions;
    let mut expected: L = decode_list(state_of(id, previous)?.as_deref())?;
    if state.is_none() && is_open(&expected) {
        return Err("a commit that removes the run list while runs are open".into());
    }
    let updates = updates_in(id, commit.proposals)?;
    if !updates.is_empty() {
        let updates: Vec<(Sender, &[u8])> =
            updates.iter().map(|(s, u)| (*s, u.as_slice())).collect();
        let full = Full {
            ops: epoch.ops,
            group_id: &commit.context.group_id,
            now: epoch.now,
        };
        apply(
            &mut expected,
            &updates,
            &Before::new(commit.context, commit.tree),
            Some(full),
        )?;
    }
    if expected != list {
        return Err("a run list that the commit's updates do not produce".into());
    }
    Ok(())
}

/// Returns component `id`'s state in `extensions`, as a refusal if the
/// dictionary is malformed.
fn state_of(
    id: ComponentId,
    extensions: &emls::messages::Extensions,
) -> Result<Option<Bytes>, Refusal> {
    state(id, extensions).map_err(|_| "a malformed app_data_dictionary".into())
}

/// Replays a commit's updates to component `id` for the application: the
/// outcomes of the runs, from the group `before` the commit, whose
/// context holds the state the commit starts from, the commit's
/// `proposals`, and the time `now` it was processed at.
pub(crate) fn replay<L: Decode + Default, O>(
    id: ComponentId,
    ops: &dyn SuiteOps,
    before: &Before<'_>,
    proposals: &[CommittedProposal],
    now: u64,
    apply: Apply<'_, L, O>,
) -> Result<Vec<O>, Refusal> {
    let mut list: L = decode_list(state_of(id, &before.context.extensions)?.as_deref())?;
    let updates = updates_in(id, proposals)?;
    let updates: Vec<(Sender, &[u8])> = updates.iter().map(|(s, u)| (*s, u.as_slice())).collect();
    let full = Full {
        ops,
        group_id: &before.context.group_id,
        now,
    };
    apply(&mut list, &updates, before, Some(full))
}

/// The `update_in` of a component whose list of runs is an `L`: applies
/// `updates` to the `current` list without the checks that need the suite
/// or the time.
pub(crate) fn update_in<L: Decode + Encode + Default, O>(
    current: Option<&[u8]>,
    updates: &[(Sender, &[u8])],
    before: &Before<'_>,
    apply: Apply<'_, L, O>,
) -> Result<Bytes, Refusal> {
    let mut list: L = decode_list(current)?;
    apply(&mut list, updates, before, None)?;
    list.to_bytes()
        .map_err(|_| "a run list too large to encode".into())
}
