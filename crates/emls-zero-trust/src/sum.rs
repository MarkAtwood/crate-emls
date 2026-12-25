//! The secure sum profile (draft-atwood-mls-zt-secure-sum-00), profile 1
//! of the public key run component: participants learn the sum of their
//! private vectors of `u64`s, modulo 2^64, and no participant learns
//! another's vector unless all the others collude.
//!
//! Round 0 is an open round of HPKE run keys ([`key`]); round 1 an open
//! round of additive shares, each encrypted to its recipient's run key
//! ([`shares`]); round 2 a sealed round of totals ([`total`]). A
//! participant whose share does not decrypt complains instead of
//! committing in round 2, revealing its seed as evidence. The result is
//! [`result`].

use alloc::vec::Vec;
use emls::error::Refusal;
use emls::messages::Bytes;
use emls_codec::Encode;
use emls_crypto::{HpkeCiphertext, HpkePrivateKey, RandomSource, SuiteOps};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;
use crate::pk_run::{Check, Next, PkRunState, Profile, Round, RoundKind};

/// The profile's number.
pub const SECURE_SUM: u16 = 1;

/// The label of a share's encryption.
const SHARE_LABEL: &[u8] = b"sum share";

/// The most entries a vector may have.
pub const MAX_LENGTH: u16 = 1024;

/// The profile's parameters (`SumParameters`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct SumParameters {
    /// The number of entries in each vector, from 1 to [`MAX_LENGTH`].
    pub length: u16,
}

/// A round 0 body: the participant's run key (`SumKey`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct SumKey {
    /// The HPKE public key derived from the participant's seed.
    pub run_key: Bytes,
}

/// A round 1 body: one encrypted share per other participant, in the
/// order of the participants vector (`SumShares`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct SumShares {
    /// The shares.
    pub shares: Vec<HpkeCiphertext>,
}

/// A round 2 body: the participant's total (`SumTotal`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct SumTotal {
    /// The total, an entry per vector entry.
    pub totals: Vec<u64>,
}

/// A complaint's evidence: the complainer's seed (`SumComplaintEvidence`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct SumComplaintEvidence {
    /// The seed the complainer derived its run key from.
    pub seed: Bytes,
}

/// `SumShareContext`: the HPKE context of a share.
#[derive(emls_codec::Encode)]
struct SumShareContext<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The run's ID.
    run_id: &'a [u8],
    /// The sender's leaf.
    sender: u32,
    /// The recipient's leaf.
    recipient: u32,
}

/// The secure sum profile.
#[derive(Debug, Clone, Copy, Default)]
pub struct SecureSum;

impl SecureSum {
    /// The vector length of `run`.
    fn length(run: &PkRunState) -> Result<usize, Refusal> {
        let p: SumParameters =
            emls_codec::decode_exact(&run.parameters).map_err(|_| "malformed SumParameters")?;
        Ok(usize::from(p.length))
    }
}

impl Profile for SecureSum {
    fn number(&self) -> u16 {
        SECURE_SUM
    }

    fn open(&self, parameters: &[u8], _participants: usize) -> Result<Round, Refusal> {
        let p: SumParameters =
            emls_codec::decode_exact(parameters).map_err(|_| "malformed SumParameters")?;
        if !(1..=MAX_LENGTH).contains(&p.length) {
            return Err("a vector length out of range".into());
        }
        Ok(Round::all(RoundKind::Open))
    }

    fn check(
        &self,
        check: &Check<'_>,
        run: &PkRunState,
        _slot: usize,
        body: &[u8],
    ) -> Result<(), Refusal> {
        match run.rounds.len() {
            1 => {
                let key: SumKey =
                    emls_codec::decode_exact(body).map_err(|_| "a malformed SumKey")?;
                check
                    .ops
                    .kem_check_public_key(&key.run_key)
                    .map_err(|_| "a run key that is not a KEM public key")?;
                if run
                    .current()
                    .slots
                    .iter()
                    .any(|s| !s.body.is_empty() && s.body == body)
                {
                    return Err("a run key another participant already holds".into());
                }
            }
            2 => {
                let shares: SumShares =
                    emls_codec::decode_exact(body).map_err(|_| "malformed SumShares")?;
                if shares.shares.len() + 1 != run.participants.len() {
                    return Err("a share count that is not one per other participant".into());
                }
            }
            _ => {
                let total: SumTotal =
                    emls_codec::decode_exact(body).map_err(|_| "a malformed SumTotal")?;
                if total.totals.len() != Self::length(run)? {
                    return Err("a total of the wrong length".into());
                }
            }
        }
        Ok(())
    }

    fn complaint(
        &self,
        check: &Check<'_>,
        run: &PkRunState,
        complainer: usize,
        accused: usize,
        evidence: &[u8],
    ) -> Result<(), Refusal> {
        if run.rounds.len() < 3 || complainer == accused {
            return Err("a complaint before the shares are in".into());
        }
        // A participant complains instead of committing to its total, and
        // before any total is revealed, so that a run that aborts on a
        // complaint has published no total.
        let totals = &run.rounds[2].slots;
        if !totals[complainer].commitment.is_empty() || totals.iter().any(|s| !s.body.is_empty()) {
            return Err("a complaint after committing to a total or once one is revealed".into());
        }
        let evidence: SumComplaintEvidence =
            emls_codec::decode_exact(evidence).map_err(|_| "malformed complaint evidence")?;
        let (private, public) = check
            .ops
            .kem_derive_key_pair(&evidence.seed)
            .map_err(|_| "a seed that derives no key pair")?;
        let key: SumKey = emls_codec::decode_exact(&run.rounds[0].slots[complainer].body)
            .map_err(|_| "a malformed SumKey")?;
        if public != key.run_key {
            return Err("a seed that does not give the complainer's run key".into());
        }
        let length = Self::length(run)?;
        let opened = open_share(
            check.ops,
            check.group_id,
            run,
            accused,
            complainer,
            &private,
        );
        if opened.is_ok_and(|s| s.len() == length) {
            return Err("a complaint against a share that decrypts".into());
        }
        Ok(())
    }

    fn close(&self, run: &PkRunState) -> Result<Next, Refusal> {
        Ok(match run.rounds.len() {
            1 => Next::Round(Round::all(RoundKind::Open)),
            2 => Next::Round(Round::all(RoundKind::Sealed)),
            _ => Next::Done,
        })
    }
}

/// The index, in the shares of the participant at position `sender`, of
/// the share to the participant at position `recipient`: shares skip the
/// sender itself.
const fn share_index(sender: usize, recipient: usize) -> usize {
    if recipient > sender {
        recipient - 1
    } else {
        recipient
    }
}

/// Decrypts the share the participant at position `sender` sent the one at
/// `recipient` in `run`, with the recipient's run key `private`.
fn open_share(
    ops: &dyn SuiteOps,
    group_id: &[u8],
    run: &PkRunState,
    sender: usize,
    recipient: usize,
    private: &HpkePrivateKey,
) -> Result<Vec<u64>, Refusal> {
    let sent = run
        .rounds
        .get(1)
        .and_then(|r| r.slots.get(sender))
        .ok_or("a run without shares")?;
    let shares: SumShares =
        emls_codec::decode_exact(&sent.body).map_err(|_| "malformed SumShares")?;
    let ct = shares
        .shares
        .get(share_index(sender, recipient))
        .ok_or("a missing share")?;
    let context = share_context(group_id, run, sender, recipient)?;
    let plain = crate::safe_decrypt(ops, private, SHARE_LABEL, &context, ct)
        .map_err(|_| "a share that does not decrypt")?;
    let (entries, rest) = plain.as_chunks::<8>();
    if !rest.is_empty() {
        return Err("a share of the wrong length".into());
    }
    Ok(entries.iter().map(|c| u64::from_be_bytes(*c)).collect())
}

/// The encoded `SumShareContext` of the share from position `sender` to
/// position `recipient` in `run`.
fn share_context(
    group_id: &[u8],
    run: &PkRunState,
    sender: usize,
    recipient: usize,
) -> Result<Vec<u8>, Refusal> {
    let leaf = |i: usize| {
        run.participants
            .get(i)
            .map(|p| p.leaf_index)
            .ok_or("a position that is not a participant")
    };
    SumShareContext {
        group_id,
        run_id: &run.run_id,
        sender: leaf(sender)?,
        recipient: leaf(recipient)?,
    }
    .to_bytes()
    .map_err(|_| "a share context too long to encode".into())
}

/// A participant's secret for a run: the seed of its run key. Its `Debug`
/// does not show it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RunSecret {
    /// The seed, of `Nh` bytes.
    seed: Bytes,
}

impl core::fmt::Debug for RunSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("RunSecret").finish_non_exhaustive()
    }
}

/// Refuses a position `me` that is not one of `run`'s participants.
fn participant(run: &PkRunState, me: usize) -> Result<(), Error> {
    if me < run.participants.len() {
        Ok(())
    } else {
        Err(Error::NotParticipant)
    }
}

impl RunSecret {
    /// The complaint evidence that reveals the seed, for a participant
    /// whose share from another did not decrypt.
    ///
    /// # Errors
    ///
    /// Returns an encode error if the seed is too long to encode.
    pub fn evidence(&self) -> Result<Bytes, emls_codec::EncodeError> {
        SumComplaintEvidence {
            seed: self.seed.clone(),
        }
        .to_bytes()
    }
}

/// Returns a participant's run secret and its round 0 body.
///
/// # Errors
///
/// Returns [`Error::Randomness`] if `rng` fails and [`Error::Crypto`] if
/// the key cannot be derived.
pub fn key(ops: &dyn SuiteOps, rng: &mut dyn RandomSource) -> Result<(RunSecret, Bytes), Error> {
    let mut secret = RunSecret {
        seed: alloc::vec![0; ops.hash_len()],
    };
    rng.fill(&mut secret.seed).map_err(|_| Error::Randomness)?;
    let (_, run_key) = ops.kem_derive_key_pair(&secret.seed)?;
    let body = SumKey { run_key }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a key too long to encode"))?;
    Ok((secret, body))
}

/// Returns the round 1 body of the participant at position `me` in `run`
/// of group `group_id`, whose vector is `values`, and the share it keeps,
/// `s_ii`, which [`total`] needs and which is erased when dropped.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`,
/// [`Error::InvalidInput`] if `values` is not the run's vector length,
/// [`Error::Randomness`] if `rng` fails, and [`Error::Run`] if a run key
/// is malformed.
pub fn shares(
    ops: &dyn SuiteOps,
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
    values: &[u64],
) -> Result<(Bytes, Zeroizing<Vec<u64>>), Error> {
    participant(run, me)?;
    if values.len() != SecureSum::length(run)? {
        return Err(Error::InvalidInput("a vector of the wrong length"));
    }
    let mut own = Zeroizing::new(values.to_vec());
    let mut out = Vec::new();
    for j in (0..run.participants.len()).filter(|&j| j != me) {
        let mut plain = Zeroizing::new(Vec::with_capacity(values.len() * 8));
        for o in own.iter_mut() {
            let mut b = [0; 8];
            rng.fill(&mut b).map_err(|_| Error::Randomness)?;
            *o = o.wrapping_sub(u64::from_be_bytes(b));
            plain.extend_from_slice(&b);
            b.zeroize();
        }
        let key: SumKey = emls_codec::decode_exact(
            &run.rounds
                .first()
                .and_then(|r| r.slots.get(j))
                .ok_or(Refusal::from("a run without keys"))?
                .body,
        )
        .map_err(|_| Refusal::from("a malformed SumKey"))?;
        let context = share_context(group_id, run, me, j)?;
        out.push(crate::safe_encrypt(
            ops,
            &key.run_key,
            SHARE_LABEL,
            &context,
            &plain,
            rng,
        )?);
    }
    let body = SumShares { shares: out }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("shares too long to encode"))?;
    Ok((body, own))
}

/// Returns the round 2 body of the participant at position `me` in `run`
/// of group `group_id`: its kept share `own` plus every share sent to it.
///
/// # Errors
///
/// Returns [`Error::Blame`] naming the leaf of a participant whose share
/// does not decrypt to a vector of the run's length, against which the
/// participant complains with [`RunSecret::evidence`] instead of
/// committing. Returns [`Error::NotParticipant`] if `me` is not a
/// position of `run`, [`Error::Crypto`] if `secret` gives no key, and
/// [`Error::Run`] if `run` is malformed.
pub fn total(
    ops: &dyn SuiteOps,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
    secret: &RunSecret,
    own: &[u64],
) -> Result<Bytes, Error> {
    participant(run, me)?;
    let (private, _) = ops.kem_derive_key_pair(&secret.seed)?;
    let length = SecureSum::length(run)?;
    let mut totals = own.to_vec();
    for (i, sender) in run
        .participants
        .iter()
        .enumerate()
        .filter(|&(i, _)| i != me)
    {
        let share = open_share(ops, group_id, run, i, me, &private)
            .ok()
            .filter(|s| s.len() == length)
            .ok_or(Error::Blame {
                leaf_index: sender.leaf_index,
            })?;
        for (t, s) in totals.iter_mut().zip(share) {
            *t = t.wrapping_add(s);
        }
    }
    SumTotal { totals }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a total too long to encode"))
}

/// Returns the sum of a completed run's vectors, modulo 2^64: entry `k` is
/// the sum of entry `k` of every participant's total.
///
/// # Errors
///
/// Returns [`Error::Run`] if `run` is not a completed secure sum run.
pub fn result(run: &PkRunState) -> Result<Vec<u64>, Error> {
    let round = run
        .rounds
        .get(2)
        .ok_or(Refusal::from("a run without totals"))?;
    let mut sum = alloc::vec![0u64; SecureSum::length(run)?];
    for slot in &round.slots {
        let t: SumTotal = emls_codec::decode_exact(&slot.body)
            .map_err(|_| Refusal::from("a malformed SumTotal"))?;
        if t.totals.len() != sum.len() {
            return Err(Refusal::from("a total of the wrong length").into());
        }
        for (s, t) in sum.iter_mut().zip(t.totals) {
            *s = s.wrapping_add(t);
        }
    }
    Ok(sum)
}
