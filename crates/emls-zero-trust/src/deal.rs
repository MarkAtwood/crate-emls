//! The shuffle and deal profile (draft-atwood-mls-zt-deal-00), profile 3
//! of the public key run component, over ristretto255: mental poker.
//!
//! Round 0 is an open round of keys ([`key`]), whose sum is the joint key
//! `PK`. Round 1 is a turn round in which each participant re-encrypts
//! and permutes the deck with a proof of a correct shuffle ([`shuffle`]).
//! Every later round is an open deal round, in which every participant
//! contributes the same targets with its decryption shares ([`deal`]);
//! a card dealt privately is read only by its recipient, who computes its
//! own share, and one dealt in public by all ([`cards`]). A deal round
//! with no targets ends the run.

use alloc::vec::Vec;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::{MultiscalarMul, VartimeMultiscalarMul};
use emls::error::Refusal;
use emls::messages::Bytes;
use emls_codec::Encode;
use emls_crypto::RandomSource;
use subtle::{ConditionallySelectable, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::Error;
use crate::pk_run::{Check, Next, PkRunState, Profile, Round, RoundKind};
use crate::ristretto::{
    Element, ScalarBytes, check_key, element, hash_to_element, hash_to_scalar, identity, point,
    prove_key, random_nonzero, random_scalar, scalar,
};

/// The profile's number.
pub const SHUFFLE_AND_DEAL: u16 = 3;

/// The recipient of a card dealt in public.
pub const PUBLIC: u32 = 0xFFFF_FFFF;

/// The fewest and most cards a deck may have.
pub const CARDS: core::ops::RangeInclusive<u16> = 2..=1024;

/// The profile's HashToScalar and HashToElement prefix.
const PREFIX: &[u8] = b"deal-";

/// The profile's parameters (`DealParameters`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct DealParameters {
    /// The deck size, within [`CARDS`].
    pub cards: u16,
}

/// A round 0 body: a key with its proof of knowledge (`DealKey`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct DealKey {
    /// `Y = y * G`.
    pub key: Element,
    /// The proof's challenge.
    pub c: ScalarBytes,
    /// The proof's response.
    pub z: ScalarBytes,
}

/// An ElGamal ciphertext under the joint key (`Ciphertext`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct Ciphertext {
    /// `A = s * G`.
    pub a: Element,
    /// `B = M + s * PK`.
    pub b: Element,
}

/// The proof of a correct shuffle (`ShuffleProof`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct ShuffleProof {
    /// The permutation commitments `C_1 .. C_m`.
    pub c_perm: Vec<Element>,
    /// The commitment chain `Ch_1 .. Ch_m`.
    pub ch: Vec<Element>,
    /// The challenge.
    pub c: ScalarBytes,
    /// `s1`.
    pub s1: ScalarBytes,
    /// `s2`.
    pub s2: ScalarBytes,
    /// `s3`.
    pub s3: ScalarBytes,
    /// `s4`.
    pub s4: ScalarBytes,
    /// `sh_1 .. sh_m`.
    pub sh: Vec<ScalarBytes>,
    /// `sp_1 .. sp_m`.
    pub sp: Vec<ScalarBytes>,
}

/// A round 1 body: the shuffled deck and its proof (`DealShuffle`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct DealShuffle {
    /// The deck.
    pub deck: Vec<Ciphertext>,
    /// The proof.
    pub proof: ShuffleProof,
}

/// A card to deal: a position in the shuffled deck and its recipient
/// (`DealTarget`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct DealTarget {
    /// The position, from 0.
    pub position: u32,
    /// The recipient's leaf, or [`PUBLIC`].
    pub recipient: u32,
}

/// A decryption share with its proof (`DealShare`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct DealShare {
    /// `D = y * A`.
    pub d: Element,
    /// The proof's challenge.
    pub c: ScalarBytes,
    /// The proof's response.
    pub z: ScalarBytes,
}

/// A target with the contributor's share for it (`DealItem`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct DealItem {
    /// The target.
    pub target: DealTarget,
    /// The share; absent for a card dealt privately to the contributor.
    pub share: Option<DealShare>,
}

/// A deal round body (`DealRound`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct DealRound {
    /// The items.
    pub items: Vec<DealItem>,
}

/// `RunCtx`: the group's and run's IDs, each as `opaque<V>`.
fn run_ctx(group_id: &[u8], run: &PkRunState) -> Result<Vec<u8>, Refusal> {
    #[derive(emls_codec::Encode)]
    struct RunCtx<'a> {
        group_id: &'a [u8],
        run_id: &'a [u8],
        /// The epoch of the run. Without it a reused `run_id` would give
        /// the new run the ended run's card encodings and generators, so
        /// its starting deck would be the same deck.
        opened: u64,
    }
    RunCtx {
        group_id,
        run_id: &run.run_id,
        opened: run.opened,
    }
    .to_bytes()
    .map_err(|_| "a run context too long to encode".into())
}

/// The proof context of the participant at position `who` of `run`, in
/// round `round`, about item `index`.
fn ctx(
    group_id: &[u8],
    run: &PkRunState,
    who: usize,
    round: u32,
    index: u32,
) -> Result<Vec<u8>, Refusal> {
    let leaf = run
        .participants
        .get(who)
        .ok_or("a position that is not a participant")?
        .leaf_index;
    let mut c = run_ctx(group_id, run)?;
    c.extend_from_slice(&leaf.to_be_bytes());
    c.extend_from_slice(&u32::to_be_bytes(round));
    c.extend_from_slice(&u32::to_be_bytes(index));
    Ok(c)
}

/// `M_k`, the encoding of card `k`.
fn card(rc: &[u8], k: u32) -> RistrettoPoint {
    hash_to_element(PREFIX, b"card", &[rc, &u32::to_be_bytes(k)].concat())
}

/// The commitment generators `H` and `H_1 .. H_m`.
fn generators(rc: &[u8], m: usize) -> (RistrettoPoint, Vec<RistrettoPoint>) {
    let gen_at = |i: u32| hash_to_element(PREFIX, b"gen", &[rc, &u32::to_be_bytes(i)].concat());
    (gen_at(0), (1..=m as u32).map(gen_at).collect())
}

/// The deck size of `run`.
fn cards_of(run: &PkRunState) -> Result<usize, Refusal> {
    let p: DealParameters =
        emls_codec::decode_exact(&run.parameters).map_err(|_| "malformed DealParameters")?;
    Ok(usize::from(p.cards))
}

/// Every participant's key in `run`'s round 0.
fn keys(run: &PkRunState) -> Result<Vec<RistrettoPoint>, Refusal> {
    run.rounds
        .first()
        .ok_or("a run without rounds")?
        .slots
        .iter()
        .map(|s| {
            let k: DealKey =
                emls_codec::decode_exact(&s.body).map_err(|_| "a malformed DealKey")?;
            point(&k.key)
        })
        .collect()
}

/// A decoded deck: `(A, B)` pairs.
type Deck = Vec<(RistrettoPoint, RistrettoPoint)>;

/// The starting deck of `run`: `(identity, M_k)` for each card.
fn starting_deck(rc: &[u8], m: usize) -> Deck {
    (0..m as u32).map(|k| (identity(), card(rc, k))).collect()
}

/// Decodes a deck.
fn decode_deck(deck: &[Ciphertext]) -> Result<Deck, Refusal> {
    deck.iter()
        .map(|c| Ok((point(&c.a)?, point(&c.b)?)))
        .collect()
}

/// Encodes a deck as the draft serializes it in a hash: every ciphertext,
/// `A` then `B`, in order.
fn serialize(deck: &Deck) -> Vec<u8> {
    deck.iter()
        .flat_map(|(a, b)| [element(a), element(b)])
        .flatten()
        .collect()
}

/// The deck the participant at position `slot` of `run` shuffles: the
/// previous participant's in round 1, or the starting deck.
fn input_deck(group_id: &[u8], run: &PkRunState, slot: usize) -> Result<Deck, Refusal> {
    if slot == 0 {
        return Ok(starting_deck(&run_ctx(group_id, run)?, cards_of(run)?));
    }
    let previous = run
        .rounds
        .get(1)
        .and_then(|r| r.slots.get(slot - 1))
        .ok_or("a shuffle before its turn")?;
    let s: DealShuffle =
        emls_codec::decode_exact(&previous.body).map_err(|_| "a malformed DealShuffle")?;
    decode_deck(&s.deck)
}

/// The shuffled deck of `run`: the last participant's in round 1.
fn final_deck(run: &PkRunState) -> Result<Deck, Refusal> {
    let last = run
        .rounds
        .get(1)
        .and_then(|r| r.slots.last())
        .ok_or("a run with no shuffles")?;
    let s: DealShuffle =
        emls_codec::decode_exact(&last.body).map_err(|_| "a malformed DealShuffle")?;
    decode_deck(&s.deck)
}

/// The shuffle profile's per-input challenges `u_j`, for `j` from 1 to
/// `m`, from `U`.
fn challenges(u_base: &[u8], m: usize) -> Vec<Scalar> {
    (1..=m as u32)
        .map(|j| {
            hash_to_scalar(
                PREFIX,
                b"shuffle-u",
                &[u_base, &u32::to_be_bytes(j)].concat(),
            )
        })
        .collect()
}

/// `U = ctx || inputs || outputs || C_1 || ... || C_m`.
fn u_base(ctx: &[u8], input: &Deck, output: &Deck, c_perm: &[Element]) -> Vec<u8> {
    let mut u = ctx.to_vec();
    u.extend_from_slice(&serialize(input));
    u.extend_from_slice(&serialize(output));
    for c in c_perm {
        u.extend_from_slice(c);
    }
    u
}

/// The shuffle proof's challenge `c`.
fn shuffle_challenge(
    u_base: &[u8],
    ch: &[Element],
    pk: &RistrettoPoint,
    t: &[RistrettoPoint],
) -> Scalar {
    let mut data = u_base.to_vec();
    for c in ch {
        data.extend_from_slice(c);
    }
    data.extend_from_slice(&element(pk));
    for p in t {
        data.extend_from_slice(&element(p));
    }
    hash_to_scalar(PREFIX, b"shuffle-c", &data)
}

/// `sum(s_i * P_i)` in variable time: for public scalars only, as the
/// checker's are.
fn msm(s: &[Scalar], p: &[RistrettoPoint]) -> RistrettoPoint {
    RistrettoPoint::vartime_multiscalar_mul(s, p)
}

/// `sum(s_i * P_i)` in constant time, for the prover's secret scalars.
fn msm_secret(s: &[Scalar], p: &[RistrettoPoint]) -> RistrettoPoint {
    RistrettoPoint::multiscalar_mul(s, p)
}

/// Checks a shuffle of `input` into `output` under `pk` with context
/// `ctx`.
fn check_shuffle(
    ctx: &[u8],
    rc: &[u8],
    input: &Deck,
    shuffled: &DealShuffle,
    pk: &RistrettoPoint,
) -> Result<(), Refusal> {
    let m = input.len();
    let p = &shuffled.proof;
    if [
        shuffled.deck.len(),
        p.c_perm.len(),
        p.ch.len(),
        p.sh.len(),
        p.sp.len(),
    ]
    .iter()
    .any(|&l| l != m)
    {
        return Err("a shuffle that does not fit the deck".into());
    }
    let output = decode_deck(&shuffled.deck)?;
    let c_perm: Vec<RistrettoPoint> = p.c_perm.iter().map(point).collect::<Result<_, _>>()?;
    let ch: Vec<RistrettoPoint> = p.ch.iter().map(point).collect::<Result<_, _>>()?;
    let [c, s1, s2, s3, s4] = [&p.c, &p.s1, &p.s2, &p.s3, &p.s4].map(scalar);
    let (c, s1, s2, s3, s4) = (c?, s1?, s2?, s3?, s4?);
    let sh: Vec<Scalar> = p.sh.iter().map(scalar).collect::<Result<_, _>>()?;
    let sp: Vec<Scalar> = p.sp.iter().map(scalar).collect::<Result<_, _>>()?;
    let (h, hs) = generators(rc, m);
    let ub = u_base(ctx, input, &output, &p.c_perm);
    let u = challenges(&ub, m);
    let uprod = u.iter().product::<Scalar>();
    let ins_a: Vec<RistrettoPoint> = input.iter().map(|x| x.0).collect();
    let ins_b: Vec<RistrettoPoint> = input.iter().map(|x| x.1).collect();
    let outs_a: Vec<RistrettoPoint> = output.iter().map(|x| x.0).collect();
    let outs_b: Vec<RistrettoPoint> = output.iter().map(|x| x.1).collect();
    let cbar = c_perm.iter().sum::<RistrettoPoint>() - hs.iter().sum::<RistrettoPoint>();
    let chat = ch[m - 1] - uprod * h;
    let ctil = msm(&u, &c_perm);
    let ap = msm(&u, &ins_a);
    let bp = msm(&u, &ins_b);
    let mut t = alloc::vec![
        s1 * G - c * cbar,
        s2 * G - c * chat,
        s3 * G + msm(&sp, &hs) - c * ctil,
        msm(&sp, &outs_a) - s4 * G - c * ap,
        msm(&sp, &outs_b) - s4 * pk - c * bp,
    ];
    for i in 0..m {
        let prev = if i == 0 { h } else { ch[i - 1] };
        t.push(sh[i] * G + sp[i] * prev - c * ch[i]);
    }
    if c != shuffle_challenge(&ub, &p.ch, pk, &t) {
        return Err("a shuffle proof that does not verify".into());
    }
    Ok(())
}

/// The targets of deal round `round` of `run`, from any body stored in it.
fn targets_of(run: &PkRunState, round: usize) -> Result<Option<Vec<DealTarget>>, Refusal> {
    let Some(body) = run
        .rounds
        .get(round)
        .ok_or("a deal round that does not exist")?
        .slots
        .iter()
        .find(|s| !s.body.is_empty())
        .map(|s| &s.body)
    else {
        return Ok(None);
    };
    let r: DealRound = emls_codec::decode_exact(body).map_err(|_| "a malformed DealRound")?;
    Ok(Some(r.items.iter().map(|i| i.target).collect()))
}

/// The shuffle and deal profile.
#[derive(Debug, Clone, Copy, Default)]
pub struct ShuffleAndDeal;

impl Profile for ShuffleAndDeal {
    fn number(&self) -> u16 {
        SHUFFLE_AND_DEAL
    }

    fn open(&self, parameters: &[u8], _participants: usize) -> Result<Round, Refusal> {
        let p: DealParameters =
            emls_codec::decode_exact(parameters).map_err(|_| "malformed DealParameters")?;
        if !CARDS.contains(&p.cards) {
            return Err("a deck size out of range".into());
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
        let round = run.round_index();
        let ctx = ctx(check.group_id, run, slot, round, 0)?;
        match round {
            0 => {
                let k: DealKey =
                    emls_codec::decode_exact(body).map_err(|_| "a malformed DealKey")?;
                check_key(PREFIX, &ctx, &k.key, &k.c, &k.z).map(|_| ())
            }
            1 => {
                let s: DealShuffle =
                    emls_codec::decode_exact(body).map_err(|_| "a malformed DealShuffle")?;
                let pk = keys(run)?.iter().sum();
                let rc = run_ctx(check.group_id, run)?;
                check_shuffle(&ctx, &rc, &input_deck(check.group_id, run, slot)?, &s, &pk)
            }
            _ => check_deal(check.group_id, run, slot, body),
        }
    }

    fn close(&self, run: &PkRunState) -> Result<Next, Refusal> {
        Ok(match run.rounds.len() {
            1 => Next::Round(Round::all(RoundKind::Turn)),
            2 => Next::Round(Round::all(RoundKind::Open)),
            n => match targets_of(run, n - 1)? {
                Some(t) if t.is_empty() => Next::Done,
                _ => Next::Round(Round::all(RoundKind::Open)),
            },
        })
    }
}

/// The challenge of a share proof: `HashToScalar("share", ctx || Y || A ||
/// D || R1 || R2)`.
fn share_challenge(
    ctx: &[u8],
    y: &RistrettoPoint,
    a: &RistrettoPoint,
    d: &Element,
    r1: &RistrettoPoint,
    r2: &RistrettoPoint,
) -> Scalar {
    let data = [ctx, &element(y), &element(a), d, &element(r1), &element(r2)].concat();
    hash_to_scalar(PREFIX, b"share", &data)
}

/// Returns the decryption share `y * a` of the holder of secret key `y`
/// and key `key`, with its proof under context `ctx`.
fn prove_share(
    rng: &mut dyn RandomSource,
    ctx: &[u8],
    y: &Scalar,
    key: &RistrettoPoint,
    a: &RistrettoPoint,
) -> Result<DealShare, Error> {
    let d = element(&(y * a));
    let r = random_scalar(rng)?;
    let c = share_challenge(ctx, key, a, &d, &(r * G), &(r * a));
    Ok(DealShare {
        d,
        c: c.to_bytes(),
        z: (r + c * y).to_bytes(),
    })
}

/// Checks a decryption share's proof under context `ctx` against the
/// sharer's key `key` and the card's `a`.
fn check_share(
    ctx: &[u8],
    key: &RistrettoPoint,
    a: &RistrettoPoint,
    share: &DealShare,
) -> Result<(), Refusal> {
    let d = point(&share.d)?;
    let (c, z) = (scalar(&share.c)?, scalar(&share.z)?);
    if c != share_challenge(ctx, key, a, &share.d, &(z * G - c * key), &(z * a - c * d)) {
        return Err("a decryption share proof that does not verify".into());
    }
    Ok(())
}

/// The number of the card in `table`, the encoded deck, that `b` minus
/// the sum `d` of every decryption share decrypts to, if any. Every
/// card is compared and the match selected in constant time, so the time
/// taken does not show a privately dealt card.
fn decrypt(table: &[Element], b: &RistrettoPoint, d: &RistrettoPoint) -> Option<u32> {
    let plain = element(&(b - d));
    let mut found = subtle::Choice::from(0);
    let mut k = 0u32;
    for (i, card) in (0u32..).zip(table) {
        let hit = card.ct_eq(&plain);
        k.conditional_assign(&i, hit);
        found |= hit;
    }
    bool::from(found).then_some(k)
}

/// The encoded deck of run context `rc` with `m` cards: `M_k` for each
/// card `k`.
fn table(rc: &[u8], m: u32) -> Vec<Element> {
    (0..m).map(|k| element(&card(rc, k))).collect()
}

/// Checks `targets` for deal round `round` of `run`: the draft's checks
/// 1 to 4. They equal the targets of any body already in the round, each
/// position is in the deck and listed once, each recipient is a
/// participant or [`PUBLIC`], and no position an earlier round dealt is
/// dealt privately.
///
/// ponytail: decodes every earlier deal round for each body checked, so a
/// run costs O(rounds^2 * n) decodes; keeping the dealt positions in the
/// run state is the upgrade if runs grow long.
fn check_targets(run: &PkRunState, round: usize, targets: &[DealTarget]) -> Result<(), Refusal> {
    if targets_of(run, round)?.is_some_and(|t| t != targets) {
        return Err("deal targets that differ from the round's".into());
    }
    let m = cards_of(run)?;
    let mut dealt_before = alloc::collections::BTreeSet::new();
    for earlier in 2..round {
        for t in targets_of(run, earlier)?.unwrap_or_default() {
            dealt_before.insert(t.position);
        }
    }
    let mut seen = alloc::collections::BTreeSet::new();
    for &DealTarget {
        position,
        recipient,
    } in targets
    {
        if position as usize >= m || !seen.insert(position) {
            return Err("a deal position out of the deck or listed twice".into());
        }
        if recipient != PUBLIC && run.position(recipient).is_none() {
            return Err("a deal recipient that is not a participant".into());
        }
        if recipient != PUBLIC && dealt_before.contains(&position) {
            return Err("a private deal of a position already dealt".into());
        }
    }
    Ok(())
}

/// Checks the deal round body of the participant at position `slot` of
/// `run` of group `group_id`: the draft's six checks.
fn check_deal(group_id: &[u8], run: &PkRunState, slot: usize, body: &[u8]) -> Result<(), Refusal> {
    let round = run.rounds.len() - 1;
    let body: DealRound = emls_codec::decode_exact(body).map_err(|_| "a malformed DealRound")?;
    let targets: Vec<DealTarget> = body.items.iter().map(|i| i.target).collect();
    check_targets(run, round, &targets)?;
    let deck = final_deck(run)?;
    let me = run.participants[slot].leaf_index;
    let y = keys(run)?[slot];
    for item in &body.items {
        let DealTarget {
            position,
            recipient,
        } = item.target;
        let Some(share) = &item.share else {
            if recipient == me {
                continue;
            }
            return Err("a deal item missing its share".into());
        };
        if recipient == me {
            return Err("a share for a card dealt privately to its contributor".into());
        }
        let ctx = ctx(group_id, run, slot, round as u32, position)?;
        check_share(&ctx, &y, &deck[position as usize].0, share)?;
    }
    Ok(())
}

/// A participant's secret key for a run, `y`. Its `Debug` does not show
/// it.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DealSecret {
    /// The secret key.
    y: Scalar,
}

impl core::fmt::Debug for DealSecret {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DealSecret").finish_non_exhaustive()
    }
}

/// Refuses a position `me` that is not one of `run`'s participants.
fn participant(run: &PkRunState, me: usize) -> Result<u32, Error> {
    run.participants
        .get(me)
        .map(|p| p.leaf_index)
        .ok_or(Error::NotParticipant)
}

/// Returns the round 0 body of the participant at position `me` in `run`
/// of group `group_id`, and its secret key.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`
/// and [`Error::Randomness`] if `rng` fails.
pub fn key(
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
) -> Result<(DealSecret, Bytes), Error> {
    participant(run, me)?;
    let secret = DealSecret {
        y: random_nonzero(rng)?,
    };
    let (key, c, z) = prove_key(rng, PREFIX, &ctx(group_id, run, me, 0, 0)?, &secret.y)?;
    let body = DealKey { key, c, z }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a key too long to encode"))?;
    Ok((secret, body))
}

/// Returns a random permutation of `0 .. m`, by Fisher-Yates.
///
/// ponytail: each swap index is a 64-bit random value reduced modulo
/// `i + 1`; with at most 1024 cards the bias is below 2^-54 per draw,
/// which needs no rejection loop.
fn permutation(rng: &mut dyn RandomSource, m: usize) -> Result<Vec<usize>, Error> {
    let mut psi: Vec<usize> = (0..m).collect();
    for i in (1..m).rev() {
        let mut b = [0; 8];
        rng.fill(&mut b).map_err(|_| Error::Randomness)?;
        let j = (u64::from_be_bytes(b) % (i as u64 + 1)) as usize;
        psi.swap(i, j);
    }
    Ok(psi)
}

/// Returns the round 1 body of the participant at position `me` in `run`
/// of group `group_id`: the deck before it, shuffled, with the proof.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`,
/// [`Error::Randomness`] if `rng` fails, and [`Error::Run`] if `run` is
/// not at the participant's turn of round 1.
pub fn shuffle(
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
) -> Result<Bytes, Error> {
    participant(run, me)?;
    let input = input_deck(group_id, run, me)?;
    let m = input.len();
    let pk: RistrettoPoint = keys(run)?.iter().sum();
    let rc = run_ctx(group_id, run)?;
    let ctx = ctx(group_id, run, me, 1, 0)?;
    let psi = permutation(rng, m)?;
    let s: Vec<Scalar> = (0..m)
        .map(|_| random_scalar(rng))
        .collect::<Result<_, _>>()?;
    let output: Deck = (0..m)
        .map(|i| {
            let (a, b) = input[psi[i]];
            (a + s[i] * G, b + s[i] * pk)
        })
        .collect();
    let proof = prove_shuffle(rng, &ctx, &rc, &input, &output, &psi, &s, &pk)?;
    let deck = output
        .iter()
        .map(|(a, b)| Ciphertext {
            a: element(a),
            b: element(b),
        })
        .collect();
    DealShuffle { deck, proof }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a shuffle too long to encode"))
}

/// Returns the proof, with context `ctx`, that `output` is `input`
/// permuted by `psi` (output `i` from input `psi[i]`) and re-encrypted
/// under `pk` with randomness `s`: the Terelius-Wikstrom proof as the
/// draft gives it. Whether it is so is up to the caller: the proof of
/// any other `output` fails to verify. Products with the secret nonces
/// are constant time.
///
/// ponytail: the witness arrays are indexed by the secret permutation,
/// so its memory access pattern depends on `psi`, as Fisher-Yates in
/// [`permutation`] does; a constant-time scan per index is the upgrade if
/// cache-timing observers of the shuffling device are in scope.
#[expect(
    clippy::too_many_arguments,
    reason = "the proof's witness and statement"
)]
fn prove_shuffle(
    rng: &mut dyn RandomSource,
    ctx: &[u8],
    rc: &[u8],
    input: &Deck,
    output: &Deck,
    psi: &[usize],
    s: &[Scalar],
    pk: &RistrettoPoint,
) -> Result<ShuffleProof, Error> {
    let m = input.len();
    let (h, hs) = generators(rc, m);
    // 1. Commit to the permutation, indexed by input.
    let mut r = alloc::vec![Scalar::ZERO; m];
    let mut c_perm = alloc::vec![identity(); m];
    for i in 0..m {
        let j = psi[i];
        r[j] = random_scalar(rng)?;
        c_perm[j] = r[j] * G + hs[i];
    }
    let c_perm_e: Vec<Element> = c_perm.iter().map(element).collect();
    // 2. Challenges per input.
    let ub = u_base(ctx, input, output, &c_perm_e);
    let u = challenges(&ub, m);
    let up: Vec<Scalar> = (0..m).map(|i| u[psi[i]]).collect();
    // 3. The commitment chain.
    let rh: Vec<Scalar> = (0..m)
        .map(|_| random_scalar(rng))
        .collect::<Result<_, _>>()?;
    let mut ch = Vec::with_capacity(m);
    let mut prev = h;
    for i in 0..m {
        prev = rh[i] * G + up[i] * prev;
        ch.push(prev);
    }
    // 4. Announcements.
    let w: Vec<Scalar> = (0..4)
        .map(|_| random_scalar(rng))
        .collect::<Result<_, _>>()?;
    let wh: Vec<Scalar> = (0..m)
        .map(|_| random_scalar(rng))
        .collect::<Result<_, _>>()?;
    let wp: Vec<Scalar> = (0..m)
        .map(|_| random_scalar(rng))
        .collect::<Result<_, _>>()?;
    let outs_a: Vec<RistrettoPoint> = output.iter().map(|x| x.0).collect();
    let outs_b: Vec<RistrettoPoint> = output.iter().map(|x| x.1).collect();
    let mut t = alloc::vec![
        w[0] * G,
        w[1] * G,
        w[2] * G + msm_secret(&wp, &hs),
        msm_secret(&wp, &outs_a) - w[3] * G,
        msm_secret(&wp, &outs_b) - w[3] * pk,
    ];
    for i in 0..m {
        let prev = if i == 0 { h } else { ch[i - 1] };
        t.push(wh[i] * G + wp[i] * prev);
    }
    let ch_e: Vec<Element> = ch.iter().map(element).collect();
    let c = shuffle_challenge(&ub, &ch_e, pk, &t);
    // 5. Responses.
    let mut v = alloc::vec![Scalar::ONE; m + 1];
    for i in (1..=m).rev() {
        v[i - 1] = up[i - 1] * v[i];
    }
    let rbar: Scalar = r.iter().sum();
    let rhat: Scalar = (0..m).map(|i| rh[i] * v[i + 1]).sum();
    let rr: Scalar = (0..m).map(|j| r[j] * u[j]).sum();
    let st: Scalar = (0..m).map(|i| s[i] * up[i]).sum();
    Ok(ShuffleProof {
        c_perm: c_perm_e,
        ch: ch_e,
        c: c.to_bytes(),
        s1: (w[0] + c * rbar).to_bytes(),
        s2: (w[1] + c * rhat).to_bytes(),
        s3: (w[2] + c * rr).to_bytes(),
        s4: (w[3] + c * st).to_bytes(),
        sh: (0..m).map(|i| (wh[i] + c * rh[i]).to_bytes()).collect(),
        sp: (0..m).map(|i| (wp[i] + c * up[i]).to_bytes()).collect(),
    })
}

/// Returns the deal round body of the participant at position `me` in
/// `run` of group `group_id` for `targets`, with its shares. The targets
/// are checked as the group checks them first, so that no share leaves
/// for a body the group would refuse: a share for a position dealt
/// privately before would reveal that card.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`,
/// [`Error::Randomness`] if `rng` fails, and [`Error::Run`] if `run` is
/// not at an open deal round or the group would refuse `targets`.
pub fn deal(
    rng: &mut dyn RandomSource,
    group_id: &[u8],
    run: &PkRunState,
    me: usize,
    secret: &DealSecret,
    targets: &[DealTarget],
) -> Result<Bytes, Error> {
    let leaf = participant(run, me)?;
    let round = run
        .rounds
        .len()
        .checked_sub(1)
        .filter(|&r| r >= 2)
        .ok_or(Refusal::from("not a deal round"))?;
    check_targets(run, round, targets)?;
    let deck = final_deck(run)?;
    let y = secret.y * G;
    let mut items = Vec::with_capacity(targets.len());
    for &target in targets {
        let share = if target.recipient == leaf {
            None
        } else {
            let a = deck[target.position as usize].0;
            let ctx = ctx(group_id, run, me, round as u32, target.position)?;
            Some(prove_share(rng, &ctx, &secret.y, &y, &a)?)
        };
        items.push(DealItem { target, share });
    }
    DealRound { items }
        .to_bytes()
        .map_err(|_| Error::InvalidInput("a deal too long to encode"))
}

/// Returns the cards of a closed deal round `round` of `run` of group
/// `group_id` that the participant at position `me`, with `secret`, can
/// read: every public target, and every target dealt privately to it,
/// each with its card number.
///
/// # Errors
///
/// Returns [`Error::NotParticipant`] if `me` is not a position of `run`,
/// and [`Error::Run`] if `round` is not a closed deal round, or a card
/// decrypts to no card, which valid proofs rule out.
pub fn cards(
    group_id: &[u8],
    run: &PkRunState,
    round: usize,
    me: usize,
    secret: &DealSecret,
) -> Result<Vec<(DealTarget, u32)>, Error> {
    let leaf = participant(run, me)?;
    if round < 2 || !run.rounds.get(round).is_some_and(|r| r.is_closed()) {
        return Err(Refusal::from("not a closed deal round").into());
    }
    let deck = final_deck(run)?;
    let bodies: Vec<DealRound> = run.rounds[round]
        .slots
        .iter()
        .map(|s| emls_codec::decode_exact(&s.body).map_err(|_| "a malformed DealRound".into()))
        .collect::<Result<_, Refusal>>()?;
    let table = table(&run_ctx(group_id, run)?, cards_of(run)? as u32);
    let malformed = || Error::Run("a deal round that does not match its targets".into());
    let mut out = Vec::new();
    for (n, item) in bodies
        .get(me)
        .ok_or_else(malformed)?
        .items
        .iter()
        .enumerate()
    {
        let target = item.target;
        if target.recipient != PUBLIC && target.recipient != leaf {
            continue;
        }
        let (a, b) = *deck.get(target.position as usize).ok_or_else(malformed)?;
        let mut d = identity();
        for (slot, body) in bodies.iter().enumerate() {
            d += match &body.items.get(n).ok_or_else(malformed)?.share {
                Some(s) => point(&s.d)?,
                None if slot == me => secret.y * a,
                None => return Err(malformed()),
            };
        }
        let k = decrypt(&table, &b, &d).ok_or(Refusal::from("a card that decrypts to no card"))?;
        out.push((target, k));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    //! The checks of the draft repository's ref/test_deal.py, on this
    //! implementation's provers and checkers.

    use super::*;
    use emls_test_vectors::TestRng;

    /// The deck size.
    const M: usize = 8;

    /// The run context of every test.
    fn rc() -> Vec<u8> {
        [&[5][..], b"group", &[8], b"run-deal"].concat()
    }

    /// A proof context for participant `i`, round `round` and item `index`.
    fn c(i: u32, round: u32, index: u32) -> Vec<u8> {
        [
            rc(),
            u32::to_be_bytes(i).to_vec(),
            u32::to_be_bytes(round).to_vec(),
            u32::to_be_bytes(index).to_vec(),
        ]
        .concat()
    }

    /// Shuffles `input` as participant `i` would, returning the output, its
    /// shuffle body and, for tampering, the witness.
    fn shuffle_as(
        rng: &mut TestRng,
        i: u32,
        input: &Deck,
        pk: &RistrettoPoint,
    ) -> (Deck, DealShuffle, Vec<usize>, Vec<Scalar>) {
        let psi = permutation(rng, input.len()).expect("random");
        let s: Vec<Scalar> = (0..input.len())
            .map(|_| random_scalar(rng).expect("random"))
            .collect();
        let output: Deck = (0..input.len())
            .map(|k| (input[psi[k]].0 + s[k] * G, input[psi[k]].1 + s[k] * pk))
            .collect();
        let proof =
            prove_shuffle(rng, &c(i, 1, 0), &rc(), input, &output, &psi, &s, pk).expect("proves");
        let body = DealShuffle {
            deck: encode(&output),
            proof,
        };
        (output, body, psi, s)
    }

    /// The deck as ciphertexts.
    fn encode(deck: &Deck) -> Vec<Ciphertext> {
        deck.iter()
            .map(|(a, b)| Ciphertext {
                a: element(a),
                b: element(b),
            })
            .collect()
    }

    /// `n` participants' secret keys and keys, the joint key, the starting
    /// deck and the deck after each has shuffled with a checked proof.
    fn setup(
        rng: &mut TestRng,
        n: u32,
    ) -> (Vec<(Scalar, RistrettoPoint)>, RistrettoPoint, Deck, Deck) {
        let keys: Vec<(Scalar, RistrettoPoint)> = (0..n)
            .map(|i| {
                let y = random_nonzero(rng).expect("random");
                let (key, kc, kz) = prove_key(rng, PREFIX, &c(i, 0, 0), &y).expect("proves");
                (
                    y,
                    check_key(PREFIX, &c(i, 0, 0), &key, &kc, &kz).expect("verifies"),
                )
            })
            .collect();
        let pk = keys.iter().map(|k| k.1).sum();
        let start = starting_deck(&rc(), M);
        let mut deck = start.clone();
        for i in 0..n {
            let (out, body, _, _) = shuffle_as(rng, i, &deck, &pk);
            check_shuffle(&c(i, 1, 0), &rc(), &deck, &body, &pk).expect("verifies");
            deck = out;
        }
        (keys, pk, start, deck)
    }

    /// Every position of the shuffled deck decrypts, with every share, to a
    /// different card.
    #[test]
    fn shuffled_deck_is_a_permutation() {
        let rng = &mut TestRng::new(1);
        let (keys, _, _, deck) = setup(rng, 3);
        let mut cards: Vec<u32> = deck
            .iter()
            .map(|(a, b)| {
                let d = keys.iter().map(|(y, _)| y * a).sum();
                decrypt(&table(&rc(), M as u32), b, &d).expect("a card")
            })
            .collect();
        cards.sort_unstable();
        assert_eq!(cards, (0..M as u32).collect::<Vec<_>>());
    }

    /// The others' checked shares alone do not decrypt a card dealt
    /// privately; with the recipient's own share, it does.
    #[test]
    fn private_deal() {
        let rng = &mut TestRng::new(2);
        let (keys, _, _, deck) = setup(rng, 3);
        let (a, b) = deck[0];
        let q = 1;
        let mut d = identity();
        for (i, (y, key)) in keys.iter().enumerate().filter(|&(i, _)| i != q) {
            let share = prove_share(rng, &c(i as u32, 2, 0), y, key, &a).expect("proves");
            check_share(&c(i as u32, 2, 0), key, &a, &share).expect("verifies");
            d += point(&share.d).expect("decodes");
        }
        assert_eq!(decrypt(&table(&rc(), M as u32), &b, &d), None);
        assert!(decrypt(&table(&rc(), M as u32), &b, &(d + keys[q].0 * a)).is_some());
    }

    /// The proof does not verify for an output deck with one plaintext
    /// changed, or with a card duplicated in place of another.
    #[test]
    fn shuffle_proof_rejects_changed_decks() {
        let rng = &mut TestRng::new(3);
        let (_, pk, _, deck) = setup(rng, 2);
        let (out, body, _, _) = shuffle_as(rng, 0, &deck, &pk);
        let mut replaced = body.clone();
        replaced.deck[3].b = element(&(out[3].1 + G));
        let mut duplicated = body;
        let s = random_scalar(rng).expect("random");
        duplicated.deck[1] = encode(&alloc::vec![(out[0].0 + s * G, out[0].1 + s * pk)])[0];
        for bad in [replaced, duplicated] {
            assert!(check_shuffle(&c(0, 1, 0), &rc(), &deck, &bad, &pk).is_err());
        }
    }

    /// A prover that changes a plaintext before proving, so that the hashes
    /// cover the bad deck, fails the proof equations.
    #[test]
    fn dishonest_prover_with_wrong_card_fails() {
        let rng = &mut TestRng::new(4);
        let (_, pk, _, deck) = setup(rng, 2);
        let (mut out, _, psi, s) = shuffle_as(rng, 0, &deck, &pk);
        out[0].1 += G;
        let proof =
            prove_shuffle(rng, &c(0, 1, 0), &rc(), &deck, &out, &psi, &s, &pk).expect("proves");
        let body = DealShuffle {
            deck: encode(&out),
            proof,
        };
        assert!(check_shuffle(&c(0, 1, 0), &rc(), &deck, &body, &pk).is_err());
    }

    /// A shuffle proved by participant 0 does not verify as participant 1's.
    #[test]
    fn shuffle_proof_bound_to_shuffler() {
        let rng = &mut TestRng::new(5);
        let (_, pk, _, deck) = setup(rng, 2);
        let (_, body, _, _) = shuffle_as(rng, 0, &deck, &pk);
        assert!(check_shuffle(&c(1, 1, 0), &rc(), &deck, &body, &pk).is_err());
    }

    /// A share changed to `D + G` does not verify with its proof.
    #[test]
    fn share_proof_rejects_wrong_share() {
        let rng = &mut TestRng::new(6);
        let (keys, _, _, deck) = setup(rng, 2);
        let a = deck[0].0;
        let (y, key) = keys[0];
        let mut share = prove_share(rng, &c(0, 2, 0), &y, &key, &a).expect("proves");
        share.d = element(&(point(&share.d).expect("decodes") + G));
        assert!(check_share(&c(0, 2, 0), &key, &a, &share).is_err());
    }
}
