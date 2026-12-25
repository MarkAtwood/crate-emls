//! The boardroom ballot (profile 2) and anonymous veto (profile 4)
//! profiles of draft-atwood-mls-zt-ballot-00, over ristretto255.
//!
//! Both are two-round self-tallying protocols with no talliers: round 0
//! is an open round of keys with proofs of knowledge ([`keys`],
//! [`veto_key`]), and round 1 a sealed round of ballots ([`ballot`]) or
//! choices ([`veto_choice`]) with proofs. The results are [`tally`] and
//! [`objected`].

use alloc::vec::Vec;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use emls::error::Refusal;
use emls::messages::Bytes;
use emls_codec::Encode;
use emls_crypto::RandomSource;
use subtle::{Choice, ConditionallySelectable};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;
use crate::pk_run::{Check, Next, PkRunState, Profile, Round, RoundKind};
use crate::ristretto::{
    Element, ScalarBytes, check_key, element, hash_to_scalar, identity, point, prove_key,
    random_nonzero, random_scalar, scalar,
};

/// The boardroom ballot profile's number.
pub const BOARDROOM_BALLOT: u16 = 2;

/// The anonymous veto profile's number.
pub const ANONYMOUS_VETO: u16 = 4;

/// The most options a ballot may have.
pub const MAX_OPTIONS: u8 = 32;

/// The ballot profile's HashToScalar prefix.
const BALLOT_PREFIX: &[u8] = b"ballot-";

/// The veto profile's HashToScalar prefix.
const VETO_PREFIX: &[u8] = b"veto-";

/// The proof context slot of a ballot's sum proof.
const SUM_SLOT: u8 = 255;

/// The ballot profile's parameters (`BallotParameters`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct BallotParameters {
    /// The number of options, from 1 to [`MAX_OPTIONS`]: 1 for a yes or
    /// no question.
    pub options: u8,
}

/// A key with its proof of knowledge (`BallotKey`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct BallotKey {
    /// `X = x * G`.
    pub key: Element,
    /// The proof's challenge.
    pub c: ScalarBytes,
    /// The proof's response.
    pub z: ScalarBytes,
}

/// A ballot round 0 body: a key per slot (`BallotKeys`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct BallotKeys {
    /// The keys.
    pub keys: Vec<BallotKey>,
}

/// A slot's encrypted vote with its proof that the vote is 0 or 1
/// (`BallotEntry`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct BallotEntry {
    /// `B = x * Y + v * G`.
    pub b: Element,
    /// The challenge of the branch for 0.
    pub c0: ScalarBytes,
    /// The challenge of the branch for 1.
    pub c1: ScalarBytes,
    /// The response of the branch for 0.
    pub z0: ScalarBytes,
    /// The response of the branch for 1.
    pub z1: ScalarBytes,
}

/// The proof that a ballot's votes sum to one (`BallotSumProof`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct BallotSumProof {
    /// The challenge.
    pub c: ScalarBytes,
    /// A response per slot.
    pub z: Vec<ScalarBytes>,
}

/// A ballot round 1 body (`Ballot`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct Ballot {
    /// An entry per slot.
    pub entries: Vec<BallotEntry>,
    /// The sum proof, with two or more options.
    pub sum_proof: Option<BallotSumProof>,
}

/// A veto round 1 body (`VetoChoice`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct VetoChoice {
    /// `V = e * Y`.
    pub v: Element,
    /// The proof's challenge.
    pub c: ScalarBytes,
    /// The proof's response.
    pub z: ScalarBytes,
}

/// `ProofContext`.
#[derive(emls_codec::Encode)]
struct ProofContext<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The run's ID.
    run_id: &'a [u8],
    /// The epoch of the run's [`PkRunState`]. A `run_id` may be reused once
    /// its run has ended, so without the epoch every proof context of the
    /// ended run would be one of the new run's.
    opened: u64,
    /// The prover's leaf.
    leaf_index: u32,
    /// The slot, or [`SUM_SLOT`].
    slot: u8,
}

/// The serialized proof context of the participant at position `voter`
/// of `run` for `slot`.
fn ctx(group_id: &[u8], run: &PkRunState, voter: usize, slot: u8) -> Result<Vec<u8>, Refusal> {
    ProofContext {
        group_id,
        run_id: &run.run_id,
        opened: run.opened,
        leaf_index: run
            .participants
            .get(voter)
            .ok_or("a position that is not a participant")?
            .leaf_index,
        slot,
    }
    .to_bytes()
    .map_err(|_| "a proof context too long to encode".into())
}

/// Refuses a position `me` that is not one of `run`'s participants.
fn participant(run: &PkRunState, me: usize) -> Result<(), Error> {
    if me < run.participants.len() {
        Ok(())
    } else {
        Err(Error::NotParticipant)
    }
}

/// The number of slots per voter of a ballot with `options` options.
const fn slots(options: u8) -> usize {
    if options == 1 { 1 } else { options as usize }
}

/// The options of ballot `run`.
fn options(run: &PkRunState) -> Result<u8, Refusal> {
    let p: BallotParameters =
        emls_codec::decode_exact(&run.parameters).map_err(|_| "malformed BallotParameters")?;
    Ok(p.options)
}

/// Every voter's keys in `run`'s round 0, `[voter][slot]`, decoded as
/// `decode` reads each body, refusing a body without exactly `m` keys.
/// The structural pass stores bodies before any profile check, so this
/// is what keeps [`y_values`] from seeing a ragged list.
fn round0_keys(
    run: &PkRunState,
    m: usize,
    decode: impl Fn(&[u8]) -> Result<Vec<BallotKey>, Refusal>,
) -> Result<Vec<Vec<RistrettoPoint>>, Refusal> {
    run.rounds
        .first()
        .ok_or("a run without rounds")?
        .slots
        .iter()
        .map(|s| {
            let keys = decode(&s.body)?;
            if keys.len() != m {
                return Err("a key count that is not the slot count".into());
            }
            keys.iter().map(|k| point(&k.key)).collect()
        })
        .collect()
}

/// `Y_ik` for every voter `i` and slot `k` from the keys `X[i][k]`:
/// `(sum of X_jk for j < i) - (sum of X_jk for j > i)`. Every voter has
/// the same number of keys, which [`round0_keys`] ensures.
fn y_values(x: &[Vec<RistrettoPoint>]) -> Vec<Vec<RistrettoPoint>> {
    let slots = x.first().map_or(0, Vec::len);
    let total: Vec<RistrettoPoint> = (0..slots).map(|k| x.iter().map(|v| v[k]).sum()).collect();
    let mut before = alloc::vec![identity(); slots];
    x.iter()
        .map(|xi| {
            let y = (0..slots)
                .map(|k| before[k] - (total[k] - before[k] - xi[k]))
                .collect();
            for k in 0..slots {
                before[k] += xi[k];
            }
            y
        })
        .collect()
}

/// The keys and `Y` values of the voter at position `voter` of `run`,
/// whose round 0 bodies hold `m` keys each, read as `decode` reads them.
///
/// ponytail: decodes every voter's keys for each body checked, so a round
/// costs O(n^2 * m) decompressions over n voters; caching the round's keys
/// and `Y` values across the round's checks is the upgrade if groups grow
/// to hundreds of voters.
fn voter_keys(
    run: &PkRunState,
    voter: usize,
    m: usize,
    decode: impl Fn(&[u8]) -> Result<Vec<BallotKey>, Refusal>,
) -> Result<(Vec<RistrettoPoint>, Vec<RistrettoPoint>), Refusal> {
    let mut x = round0_keys(run, m, decode)?;
    let y = y_values(&x)
        .into_iter()
        .nth(voter)
        .ok_or("a position that is not a participant")?;
    Ok((x.swap_remove(voter), y))
}

/// Whether any `Y` value of `run`'s round 0, read as `decode` reads it,
/// is the identity, which fails the run.
fn any_identity_y(
    run: &PkRunState,
    m: usize,
    decode: impl Fn(&[u8]) -> Result<Vec<BallotKey>, Refusal>,
) -> Result<bool, Refusal> {
    let x = round0_keys(run, m, decode)?;
    Ok(y_values(&x).iter().flatten().any(|y| *y == identity()))
}

/// Decodes a ballot round 0 body.
fn ballot_keys(body: &[u8]) -> Result<Vec<BallotKey>, Refusal> {
    let k: BallotKeys = emls_codec::decode_exact(body).map_err(|_| "malformed BallotKeys")?;
    Ok(k.keys)
}

/// Decodes a veto round 0 body: a single key.
fn veto_keys(body: &[u8]) -> Result<Vec<BallotKey>, Refusal> {
    let k: BallotKey = emls_codec::decode_exact(body).map_err(|_| "a malformed BallotKey")?;
    Ok(alloc::vec![k])
}

/// The boardroom ballot profile.
#[derive(Debug, Clone, Copy, Default)]
pub struct BoardroomBallot;

impl Profile for BoardroomBallot {
    fn number(&self) -> u16 {
        BOARDROOM_BALLOT
    }

    fn open(&self, parameters: &[u8], _participants: usize) -> Result<Round, Refusal> {
        let p: BallotParameters =
            emls_codec::decode_exact(parameters).map_err(|_| "malformed BallotParameters")?;
        if !(1..=MAX_OPTIONS).contains(&p.options) {
            return Err("a number of options out of range".into());
        }
        Ok(Round::all(RoundKind::Open))
    }

    fn check(
        &self,
        check: &Check<'_>,
        run: &PkRunState,
        slot: usize,
        body: &[u8],
    ) -> Result<(), Refusal> {
        let m = slots(options(run)?);
        if run.rounds.len() == 1 {
            let keys = ballot_keys(body)?;
            if keys.len() != m {
                return Err("a key count that is not the slot count".into());
            }
            for (k, key) in keys.iter().enumerate() {
                let ctx = ctx(check.group_id, run, slot, k as u8)?;
                check_key(BALLOT_PREFIX, &ctx, &key.key, &key.c, &key.z)?;
            }
            return Ok(());
        }
        let ballot: Ballot = emls_codec::decode_exact(body).map_err(|_| "a malformed Ballot")?;
        let (x, y) = voter_keys(run, slot, m, ballot_keys)?;
        if ballot.entries.len() != m || ballot.sum_proof.is_some() != (m > 1) {
            return Err("a ballot that does not fit the options".into());
        }
        let mut b = Vec::with_capacity(m);
        for (k, e) in ballot.entries.iter().enumerate() {
            let ctx = ctx(check.group_id, run, slot, k as u8)?;
            b.push(check_bit(&ctx, &x[k], &y[k], e)?);
        }
        if let Some(proof) = &ballot.sum_proof {
            let ctx = ctx(check.group_id, run, slot, SUM_SLOT)?;
            check_sum(&ctx, &x, &y, &b, proof)?;
        }
        Ok(())
    }

    fn close(&self, run: &PkRunState) -> Result<Next, Refusal> {
        if run.rounds.len() > 1 {
            return Ok(Next::Done);
        }
        Ok(if any_identity_y(run, slots(options(run)?), ballot_keys)? {
            Next::Failed
        } else {
            Next::Round(Round::all(RoundKind::Sealed))
        })
    }
}

/// The hash input of a bit proof: `ctx || X || Y || B || R1_0 || R2_0 ||
/// R1_1 || R2_1`.
fn bit_challenge(
    ctx: &[u8],
    x: &RistrettoPoint,
    y: &RistrettoPoint,
    b: &Element,
    r: &[RistrettoPoint; 4],
) -> Scalar {
    let mut data = [ctx, &element(x), &element(y), b].concat();
    for p in r {
        data.extend_from_slice(&element(p));
    }
    hash_to_scalar(BALLOT_PREFIX, b"bit", &data)
}

/// Checks a slot's bit proof, and returns its `B`.
fn check_bit(
    ctx: &[u8],
    x: &RistrettoPoint,
    y: &RistrettoPoint,
    e: &BallotEntry,
) -> Result<RistrettoPoint, Refusal> {
    let b = point(&e.b)?;
    let (c0, c1, z0, z1) = (
        scalar(&e.c0)?,
        scalar(&e.c1)?,
        scalar(&e.z0)?,
        scalar(&e.z1)?,
    );
    let r = [
        z0 * G - c0 * x,
        z0 * y - c0 * b,
        z1 * G - c1 * x,
        z1 * y - c1 * (b - G),
    ];
    if c0 + c1 != bit_challenge(ctx, x, y, &e.b, &r) {
        return Err("a ballot bit proof that does not verify".into());
    }
    Ok(b)
}

/// The hash input of a sum proof: `ctx || X_0 .. || Y_0 .. || D || R_0 ..
/// || R_D`.
fn sum_challenge(
    ctx: &[u8],
    x: &[RistrettoPoint],
    y: &[RistrettoPoint],
    d: &RistrettoPoint,
    r: &[RistrettoPoint],
    rd: &RistrettoPoint,
) -> Scalar {
    let mut data = ctx.to_vec();
    for p in x.iter().chain(y).chain([d]).chain(r).chain([rd]) {
        data.extend_from_slice(&element(p));
    }
    hash_to_scalar(BALLOT_PREFIX, b"sum", &data)
}

/// Checks a ballot's sum proof over its `b` values.
fn check_sum(
    ctx: &[u8],
    x: &[RistrettoPoint],
    y: &[RistrettoPoint],
    b: &[RistrettoPoint],
    proof: &BallotSumProof,
) -> Result<(), Refusal> {
    if proof.z.len() != x.len() {
        return Err("a sum proof that does not fit the options".into());
    }
    let c = scalar(&proof.c)?;
    let z: Vec<Scalar> = proof.z.iter().map(scalar).collect::<Result<_, _>>()?;
    let d = b.iter().sum::<RistrettoPoint>() - G;
    let r: Vec<RistrettoPoint> = z.iter().zip(x).map(|(z, x)| z * G - c * x).collect();
    let rd = z.iter().zip(y).map(|(z, y)| z * y).sum::<RistrettoPoint>() - c * d;
    if c != sum_challenge(ctx, x, y, &d, &r, &rd) {
        return Err("a ballot sum proof that does not verify".into());
    }
    Ok(())
}

/// A voter's secret keys for a run: `x_ik` for each slot. Its `Debug`
/// does not show them.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VoterSecret {
    /// The secret keys.
    x: Vec<Scalar>,
}

impl core::fmt::Debug for VoterSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VoterSecret").finish_non_exhaustive()
    }
}

/// Returns the round 0 body of the voter at position `me` in ballot
/// `run` of group `group_id`, and the secret keys its ballot needs.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`,
/// [`Error::Randomness`] if `rng` fails, and [`Error::Run`] if `run` is
/// not a ballot run.
pub fn keys(
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
) -> Result<(VoterSecret, Bytes), Error> {
    participant(run, me)?;
    let m = slots(options(run)?);
    let mut secret = VoterSecret {
        x: Vec::with_capacity(m),
    };
    let mut keys = Vec::with_capacity(m);
    for k in 0..m {
        let xk = random_nonzero(rng)?;
        let (key, c, z) = prove_key(rng, BALLOT_PREFIX, &ctx(group_id, run, me, k as u8)?, &xk)?;
        keys.push(BallotKey { key, c, z });
        secret.x.push(xk);
    }
    let body = BallotKeys { keys }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("keys too long to encode"))?;
    Ok((secret, body))
}

/// Returns the round 1 body of the voter at position `me` in ballot `run`
/// of group `group_id`, voting for option `choice`: with one option, 1
/// for yes and 0 for no; with more, the option's index.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`,
/// [`Error::InvalidInput`] if `choice` is out of range or `secret` is not
/// for this ballot, [`Error::Randomness`] if `rng` fails, and
/// [`Error::Run`] if round 0 of `run` is not complete.
pub fn ballot(
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
    secret: &VoterSecret,
    choice: usize,
) -> Result<Bytes, Error> {
    participant(run, me)?;
    let m = slots(options(run)?);
    if choice >= m.max(2) || secret.x.len() != m {
        return Err(Error::InvalidInput("a choice out of range"));
    }
    let (x, y) = voter_keys(run, me, m, ballot_keys)?;
    let mut entries = Vec::with_capacity(m);
    let mut b = Vec::with_capacity(m);
    for k in 0..m {
        let v = u8::from(if m == 1 { choice == 1 } else { choice == k });
        let ctx = ctx(group_id, run, me, k as u8)?;
        let (entry, bk) = prove_bit(rng, &ctx, &secret.x[k], &x[k], &y[k], v)?;
        entries.push(entry);
        b.push(bk);
    }
    let sum_proof = if m > 1 {
        let ctx = ctx(group_id, run, me, SUM_SLOT)?;
        Some(prove_sum(rng, &ctx, &secret.x, &x, &y, &b)?)
    } else {
        None
    };
    Ballot { entries, sum_proof }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a ballot too long to encode"))
}

/// Returns the proof that the `b` values of secret keys `xs`, keys `x`
/// and `Y` values `y` sum to `G`, with context `ctx`. Whether they do is
/// up to the caller: the proof of any other sum fails to verify.
fn prove_sum(
    rng: &mut dyn RandomSource,
    ctx: &[u8],
    xs: &[Scalar],
    x: &[RistrettoPoint],
    y: &[RistrettoPoint],
    b: &[RistrettoPoint],
) -> Result<BallotSumProof, Error> {
    let d = b.iter().sum::<RistrettoPoint>() - G;
    let r: Vec<Scalar> = xs
        .iter()
        .map(|_| random_scalar(rng))
        .collect::<Result<_, _>>()?;
    let rp: Vec<RistrettoPoint> = r.iter().map(|r| r * G).collect();
    let rd = r.iter().zip(y).map(|(r, y)| r * y).sum();
    let c = sum_challenge(ctx, x, y, &d, &rp, &rd);
    let z = r
        .iter()
        .zip(xs)
        .map(|(r, x)| (r + c * x).to_bytes())
        .collect();
    Ok(BallotSumProof { c: c.to_bytes(), z })
}

/// Returns a slot's entry for vote `v`, 0 or 1, with its bit proof, and
/// its `B`. Both branches are computed and the real one selected in
/// constant time, so the work done does not depend on the vote.
fn prove_bit(
    rng: &mut dyn RandomSource,
    ctx: &[u8],
    xs: &Scalar,
    x: &RistrettoPoint,
    y: &RistrettoPoint,
    v: u8,
) -> Result<(BallotEntry, RistrettoPoint), Error> {
    let one = Choice::from(v & 1);
    let b = xs * y + Scalar::from(v & 1) * G;
    let be = element(&b);
    // The simulated branch is the vote not cast: u = 1 - v.
    let (sim_c, sim_z, w) = (
        random_scalar(rng)?,
        random_scalar(rng)?,
        random_scalar(rng)?,
    );
    let ug = Scalar::from(1 - (v & 1)) * G;
    let sim = (sim_z * G - sim_c * x, sim_z * y - sim_c * (b - ug));
    let real = (w * G, w * y);
    let pick = |c: Choice, a: &RistrettoPoint, b: &RistrettoPoint| {
        RistrettoPoint::conditional_select(a, b, c)
    };
    // Branch 0 is real when the vote is 0, branch 1 when it is 1.
    let r = [
        pick(one, &real.0, &sim.0),
        pick(one, &real.1, &sim.1),
        pick(one, &sim.0, &real.0),
        pick(one, &sim.1, &real.1),
    ];
    let c_real = bit_challenge(ctx, x, y, &be, &r) - sim_c;
    let z_real = w + c_real * xs;
    let c0 = Scalar::conditional_select(&c_real, &sim_c, one);
    let c1 = Scalar::conditional_select(&sim_c, &c_real, one);
    let z0 = Scalar::conditional_select(&z_real, &sim_z, one);
    let z1 = Scalar::conditional_select(&sim_z, &z_real, one);
    Ok((
        BallotEntry {
            b: be,
            c0: c0.to_bytes(),
            c1: c1.to_bytes(),
            z0: z0.to_bytes(),
            z1: z1.to_bytes(),
        },
        b,
    ))
}

/// Returns the tally of a completed ballot run: with one option, the
/// number of yes votes; with more, the count for each option.
///
/// # Errors
///
/// Returns [`Error::Run`] if `run` is not a completed ballot run, or no
/// count matches, which valid proofs rule out.
pub fn tally(run: &PkRunState) -> Result<Vec<u32>, Error> {
    let m = slots(options(run)?);
    let round = run
        .rounds
        .get(1)
        .ok_or(Refusal::from("a run without ballots"))?;
    let mut t = alloc::vec![identity(); m];
    for s in &round.slots {
        let ballot: Ballot =
            emls_codec::decode_exact(&s.body).map_err(|_| Refusal::from("a malformed Ballot"))?;
        for (tk, e) in t.iter_mut().zip(&ballot.entries) {
            *tk += point(&e.b)?;
        }
    }
    let n = round.slots.len() as u32;
    t.iter()
        .map(|tk| count(tk, n).ok_or_else(|| Refusal::from("a tally that matches no count").into()))
        .collect()
}

/// The count from 0 to `n` whose multiple of `G` is `total`.
fn count(total: &RistrettoPoint, n: u32) -> Option<u32> {
    let mut acc = identity();
    for count in 0..=n {
        if acc == *total {
            return Some(count);
        }
        acc += G;
    }
    None
}

/// The anonymous veto profile.
#[derive(Debug, Clone, Copy, Default)]
pub struct AnonymousVeto;

impl Profile for AnonymousVeto {
    fn number(&self) -> u16 {
        ANONYMOUS_VETO
    }

    fn open(&self, parameters: &[u8], _participants: usize) -> Result<Round, Refusal> {
        if !parameters.is_empty() {
            return Err("parameters for the veto, which has none".into());
        }
        Ok(Round::all(RoundKind::Open))
    }

    fn check(
        &self,
        check: &Check<'_>,
        run: &PkRunState,
        slot: usize,
        body: &[u8],
    ) -> Result<(), Refusal> {
        let ctx = ctx(check.group_id, run, slot, 0)?;
        if run.rounds.len() == 1 {
            let key = &veto_keys(body)?[0];
            check_key(VETO_PREFIX, &ctx, &key.key, &key.c, &key.z)?;
            return Ok(());
        }
        let choice: VetoChoice =
            emls_codec::decode_exact(body).map_err(|_| "a malformed VetoChoice")?;
        let (_, y) = voter_keys(run, slot, 1, veto_keys)?;
        check_veto(&ctx, &y[0], &choice)
    }

    fn close(&self, run: &PkRunState) -> Result<Next, Refusal> {
        if run.rounds.len() > 1 {
            return Ok(Next::Done);
        }
        Ok(if any_identity_y(run, 1, veto_keys)? {
            Next::Failed
        } else {
            Next::Round(Round::all(RoundKind::Sealed))
        })
    }
}

/// Checks a veto choice's proof with context `ctx` against the voter's
/// `y`.
fn check_veto(ctx: &[u8], y: &RistrettoPoint, choice: &VetoChoice) -> Result<(), Refusal> {
    let v = point(&choice.v)?;
    let (c, z) = (scalar(&choice.c)?, scalar(&choice.z)?);
    if v == identity() {
        return Err("a veto choice that is the identity".into());
    }
    if c != veto_challenge(ctx, y, &choice.v, &(z * y - c * v)) {
        return Err("a veto proof that does not verify".into());
    }
    Ok(())
}

/// Returns the choice `e * y` with its proof of knowledge of `e`, with
/// context `ctx`.
fn prove_veto(
    rng: &mut dyn RandomSource,
    ctx: &[u8],
    y: &RistrettoPoint,
    e: &Scalar,
) -> Result<VetoChoice, Error> {
    let v = element(&(e * y));
    let r = random_scalar(rng)?;
    let c = veto_challenge(ctx, y, &v, &(r * y));
    Ok(VetoChoice {
        v,
        c: c.to_bytes(),
        z: (r + c * e).to_bytes(),
    })
}

/// The challenge of a veto proof: `HashToScalar("veto", ctx || Y || V ||
/// R)`.
fn veto_challenge(ctx: &[u8], y: &RistrettoPoint, v: &Element, r: &RistrettoPoint) -> Scalar {
    hash_to_scalar(
        VETO_PREFIX,
        b"veto",
        &[ctx, &element(y), v, &element(r)].concat(),
    )
}

/// Returns the round 0 body of the voter at position `me` in veto `run` of
/// group `group_id`, and the secret key its choice needs.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`
/// and [`Error::Randomness`] if `rng` fails.
pub fn veto_key(
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
) -> Result<(VoterSecret, Bytes), Error> {
    participant(run, me)?;
    let secret = VoterSecret {
        x: alloc::vec![random_nonzero(rng)?],
    };
    let (key, c, z) = prove_key(rng, VETO_PREFIX, &ctx(group_id, run, me, 0)?, &secret.x[0])?;
    let body = BallotKey { key, c, z }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a key too long to encode"))?;
    Ok((secret, body))
}

/// Returns the round 1 body of the voter at position `me` in veto `run` of
/// group `group_id`: an objection if `object`. The random exponent of an
/// objection is drawn either way and the exponent used selected in
/// constant time, so the work done does not show the choice.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`,
/// [`Error::InvalidInput`] if `secret` is not a veto key,
/// [`Error::Randomness`] if `rng` fails, and [`Error::Run`] if round 0
/// of `run` is not complete.
pub fn veto_choice(
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
    secret: &VoterSecret,
    object: bool,
) -> Result<Bytes, Error> {
    participant(run, me)?;
    let x = secret
        .x
        .first()
        .ok_or(Error::InvalidInput("a secret without a key"))?;
    let (_, y) = voter_keys(run, me, 1, veto_keys)?;
    let objection = random_nonzero(rng)?;
    let mut e = Scalar::conditional_select(x, &objection, Choice::from(u8::from(object)));
    let choice = prove_veto(rng, &ctx(group_id, run, me, 0)?, &y[0], &e);
    e.zeroize();
    choice?
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a choice too long to encode"))
}

/// Whether anyone objected in a completed veto run.
///
/// # Errors
///
/// Returns [`Error::Run`] if `run` is not a completed veto run.
pub fn objected(run: &PkRunState) -> Result<bool, Error> {
    let round = run
        .rounds
        .get(1)
        .ok_or(Refusal::from("a run without choices"))?;
    let mut s = identity();
    for slot in &round.slots {
        let choice: VetoChoice = emls_codec::decode_exact(&slot.body)
            .map_err(|_| Refusal::from("a malformed VetoChoice"))?;
        s += point(&choice.v)?;
    }
    Ok(s != identity())
}

#[cfg(test)]
mod tests {
    //! The checks of the draft repository's ref/test_ballot.py and
    //! ref/test_veto.py, on this implementation's provers and checkers.

    use super::*;
    use emls_test_vectors::TestRng;

    /// A context for voter `i` and slot `k`, as the Python tests build it.
    fn c(i: u32, k: u8) -> Vec<u8> {
        ProofContext {
            group_id: b"group",
            run_id: b"run-1",
            opened: 7,
            leaf_index: i,
            slot: k,
        }
        .to_bytes()
        .expect("encodes")
    }

    /// The voters' secret keys, keys and `Y` values, `[voter][slot]`.
    type Voters = (
        Vec<Vec<Scalar>>,
        Vec<Vec<RistrettoPoint>>,
        Vec<Vec<RistrettoPoint>>,
    );

    /// Keys with checked proofs for `n` voters with `m` slots each.
    fn voters(rng: &mut TestRng, prefix: &[u8], n: u32, m: u8) -> Voters {
        let (mut xs, mut x) = (Vec::new(), Vec::new());
        for i in 0..n {
            let (mut row_s, mut row) = (Vec::new(), Vec::new());
            for k in 0..m {
                let s = random_nonzero(rng).expect("random");
                let (key, kc, kz) = prove_key(rng, prefix, &c(i, k), &s).expect("proves");
                row.push(check_key(prefix, &c(i, k), &key, &kc, &kz).expect("verifies"));
                row_s.push(s);
            }
            xs.push(row_s);
            x.push(row);
        }
        let y = y_values(&x);
        (xs, x, y)
    }

    /// Runs a ballot with `votes`, checking every proof, and returns the
    /// voters and their `B` values.
    fn run_vote(rng: &mut TestRng, votes: &[usize], m: u8) -> (Voters, Vec<Vec<RistrettoPoint>>) {
        let (xs, x, y) = voters(rng, BALLOT_PREFIX, votes.len() as u32, m);
        let mut ballots = Vec::new();
        for (i, &choice) in votes.iter().enumerate() {
            let i32 = i as u32;
            let mut b = Vec::new();
            for k in 0..m {
                let v = u8::from(if m == 1 {
                    choice == 1
                } else {
                    choice == usize::from(k)
                });
                let ku = usize::from(k);
                let (e, bk) = prove_bit(rng, &c(i32, k), &xs[i][ku], &x[i][ku], &y[i][ku], v)
                    .expect("proves");
                assert_eq!(
                    check_bit(&c(i32, k), &x[i][ku], &y[i][ku], &e).expect("verifies"),
                    bk
                );
                b.push(bk);
            }
            if m > 1 {
                let p =
                    prove_sum(rng, &c(i32, SUM_SLOT), &xs[i], &x[i], &y[i], &b).expect("proves");
                check_sum(&c(i32, SUM_SLOT), &x[i], &y[i], &b, &p).expect("verifies");
            }
            ballots.push(b);
        }
        ((xs, x, y), ballots)
    }

    /// The count for slot `k` of `ballots`.
    fn tally_of(ballots: &[Vec<RistrettoPoint>], k: usize) -> Option<u32> {
        count(&ballots.iter().map(|b| b[k]).sum(), ballots.len() as u32)
    }

    /// The masks `x_i * Y_i` sum to the identity.
    #[test]
    fn masks_cancel() {
        let rng = &mut TestRng::new(1);
        let ((xs, _, y), _) = run_vote(rng, &[0, 1, 1, 0, 1], 1);
        let sum: RistrettoPoint = (0..5).map(|i| xs[i][0] * y[i][0]).sum();
        assert_eq!(sum, identity());
    }

    /// Three yes votes of four tally three, and three no votes tally zero.
    #[test]
    fn yes_no_tally() {
        let rng = &mut TestRng::new(2);
        assert_eq!(tally_of(&run_vote(rng, &[1, 0, 1, 1], 1).1, 0), Some(3));
        assert_eq!(tally_of(&run_vote(rng, &[0, 0, 0], 1).1, 0), Some(0));
    }

    /// A three-option ballot tallies each option's votes.
    #[test]
    fn multi_option_tally() {
        let rng = &mut TestRng::new(3);
        let (_, ballots) = run_vote(rng, &[2, 0, 2, 1, 2], 3);
        let t: Vec<_> = (0..3).map(|k| tally_of(&ballots, k)).collect();
        assert_eq!(t, [Some(1), Some(1), Some(3)]);
    }

    /// The proof for a vote of 1 does not verify for `B + G`, a vote of 2.
    #[test]
    fn bit_proof_rejects_two() {
        let rng = &mut TestRng::new(4);
        let ((xs, x, y), _) = run_vote(rng, &[0, 0, 0], 1);
        let (mut e, b) =
            prove_bit(rng, &c(0, 0), &xs[0][0], &x[0][0], &y[0][0], 1).expect("proves");
        e.b = element(&(b + G));
        assert!(check_bit(&c(0, 0), &x[0][0], &y[0][0], &e).is_err());
    }

    /// A bit proof made by voter 0 does not verify as voter 1's.
    #[test]
    fn bit_proof_bound_to_leaf() {
        let rng = &mut TestRng::new(5);
        let ((xs, x, y), _) = run_vote(rng, &[0, 0], 1);
        let (e, _) = prove_bit(rng, &c(0, 0), &xs[0][0], &x[0][0], &y[0][0], 1).expect("proves");
        assert!(check_bit(&c(1, 0), &x[0][0], &y[0][0], &e).is_err());
    }

    /// The sum proof of a ballot with two ones does not verify.
    #[test]
    fn sum_proof_rejects_two_ones() {
        let rng = &mut TestRng::new(6);
        let ((xs, x, y), _) = run_vote(rng, &[0, 1, 2], 3);
        let b: Vec<RistrettoPoint> = [1, 1, 0]
            .iter()
            .enumerate()
            .map(|(k, &v)| {
                prove_bit(rng, &c(0, k as u8), &xs[0][k], &x[0][k], &y[0][k], v)
                    .expect("proves")
                    .1
            })
            .collect();
        let p = prove_sum(rng, &c(0, SUM_SLOT), &xs[0], &x[0], &y[0], &b).expect("proves");
        assert!(check_sum(&c(0, SUM_SLOT), &x[0], &y[0], &b, &p).is_err());
    }

    /// A key proved by voter 0 does not verify as voter 1's copy.
    #[test]
    fn key_proof_rejects_copy() {
        let rng = &mut TestRng::new(7);
        let s = random_nonzero(rng).expect("random");
        let (key, kc, kz) = prove_key(rng, BALLOT_PREFIX, &c(0, 0), &s).expect("proves");
        assert!(check_key(BALLOT_PREFIX, &c(1, 0), &key, &kc, &kz).is_err());
    }

    /// Runs a veto with `objections`, checking every proof, and returns the
    /// voters and their choices.
    fn run_veto(rng: &mut TestRng, objections: &[bool]) -> (Voters, Vec<RistrettoPoint>) {
        let (xs, x, y) = voters(rng, VETO_PREFIX, objections.len() as u32, 1);
        let v = objections
            .iter()
            .enumerate()
            .map(|(i, &o)| {
                let e = if o {
                    random_nonzero(rng).expect("random")
                } else {
                    xs[i][0]
                };
                let choice = prove_veto(rng, &c(i as u32, 0), &y[i][0], &e).expect("proves");
                check_veto(&c(i as u32, 0), &y[i][0], &choice).expect("verifies");
                point(&choice.v).expect("decodes")
            })
            .collect();
        ((xs, x, y), v)
    }

    /// Whether the choices `v` sum to other than the identity.
    fn vetoed(v: &[RistrettoPoint]) -> bool {
        v.iter().sum::<RistrettoPoint>() != identity()
    }

    /// No objection among five leaves the veto unexercised; one or two
    /// objections exercise it.
    #[test]
    fn veto_results() {
        let rng = &mut TestRng::new(8);
        assert!(!vetoed(&run_veto(rng, &[false; 5]).1));
        assert!(vetoed(&run_veto(rng, &[false, false, true, false]).1));
        assert!(vetoed(&run_veto(rng, &[true, false, true]).1));
    }

    /// A veto proof made by voter 0 does not verify as voter 1's.
    #[test]
    fn veto_proof_bound_to_voter() {
        let rng = &mut TestRng::new(9);
        let ((xs, _, y), _) = run_veto(rng, &[false; 3]);
        let choice = prove_veto(rng, &c(0, 0), &y[0][0], &xs[0][0]).expect("proves");
        assert!(check_veto(&c(1, 0), &y[0][0], &choice).is_err());
    }

    /// A choice the voter cannot open, the negation of the others' sum,
    /// does not verify with the proof of the voter's own choice.
    #[test]
    fn veto_proof_rejects_unknown_exponent() {
        let rng = &mut TestRng::new(10);
        let ((xs, _, y), v) = run_veto(rng, &[true, false, false]);
        let mut choice = prove_veto(rng, &c(2, 0), &y[2][0], &xs[2][0]).expect("proves");
        choice.v = element(&-(v[0] + v[1]));
        assert!(check_veto(&c(2, 0), &y[2][0], &choice).is_err());
    }
}
