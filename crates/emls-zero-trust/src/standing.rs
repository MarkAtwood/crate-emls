//! The standing value component (draft-atwood-mls-zero-trust-services-00),
//! component `0xF0B3` over ristretto255: a value a member keeps, secret
//! to its owner and auditable by everyone.
//!
//! The two run components produce a result and finish. A balance does not
//! fit that shape: it is created once, changed over many epochs, and
//! members join and leave while it stands. This component holds a
//! Pedersen commitment per value, raises it homomorphically, and proves
//! each secret change legal with a proof of partial knowledge.
//!
//! The design rests on one observation that removes most of the cost. A
//! value that starts at zero and only ever moves by amounts from declared
//! sets has a total bounded by how many times it moved, and that count is
//! public ([`bound`]). There is no range proof here, and no proof that a
//! value is not negative.
//!
//! # What the component enforces
//!
//! That a change the group cannot see is a change the group agreed to
//! allow, and nothing else. A public increment is visible, so whether its
//! amount is the one the application's rules call for is the
//! application's question. A secret increment is not, which is the one
//! case a proof buys something an application check cannot.
//!
//! # What is not here yet
//!
//! A card increment, the operation that ties a secret increment to a card
//! dealt by [`crate::deal`], is refused rather than checked. Its proof
//! reads the dealt position, the published decryption shares and the
//! owner's run key from the deal run's own state, which this module
//! cannot reach into yet; refusing it is the honest reading of a check it
//! cannot perform. Every other operation is implemented in full, and a
//! value that declares no `card_values` never needs one.

use alloc::sync::Arc;
use alloc::vec::Vec;
use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT as G;
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::VartimeMultiscalarMul;
use emls::error::Refusal;
use emls::messages::{Bytes, Credential, Proposal, Sender};
use emls::registry::EpochCheck;
use emls_codec::{Decode, DecodeError, Encode, EncodeError, Reader, Writer};
use emls_crypto::RandomSource;
use emls_extensions::{
    APP_DATA_UPDATE, AppDataOperation, AppDataUpdate, Before, Component, ComponentId,
};

use crate::Error;
use crate::ristretto::{
    Element, ScalarBytes, element, hash_to_element, hash_to_scalar, identity, point, random_scalar,
    scalar,
};
use crate::run::Full;

/// The component's ID, in the private-use range until IANA assigns one.
pub const STANDING_VALUE: ComponentId = ComponentId(0xF0B3);

/// This component's logic, to pass to [`emls_extensions::register`] with
/// the application's other components.
#[must_use]
pub fn component() -> (ComponentId, Arc<dyn Component>) {
    (STANDING_VALUE, Arc::new(Standing))
}

/// The component's HashToScalar and HashToElement prefix, so that a tag
/// derived here names this component and no other.
const PREFIX: &[u8] = b"standing-";

/// The label `SafeSignWithLabel` takes for every update.
pub const SIGN_LABEL: &[u8] = b"standing update";

/// The most entries an `IncrementSet` may hold.
pub const MAX_ALLOWED: usize = 64;

/// The most values one component holds at once, bounding the state a
/// group replicates into every GroupContext and every Welcome.
///
/// This is a default, not a protocol constant: the draft requires an
/// application to bound each component's state and recommends this value
/// for a group that has set no bound of its own.
pub(crate) const DEFAULT_MAX_VALUES: usize = 16;

/// A signed increment or total (`Amount`), as a magnitude below `2^63`
/// with a sign.
///
/// The wire form is a sign byte and a magnitude, which is why this is not
/// simply an `i64`: the encoding has a redundant negative zero, and
/// decoding normalises it so that every member holds one value for one
/// quantity. Encoding is always canonical.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub struct Amount(i64);

impl Amount {
    /// The amount `v`, or `None` if its magnitude is `2^63` or more,
    /// which no `Amount` encodes.
    #[must_use]
    pub const fn new(v: i64) -> Option<Self> {
        if v == i64::MIN { None } else { Some(Self(v)) }
    }

    /// The amount as an integer.
    #[must_use]
    pub const fn get(self) -> i64 {
        self.0
    }
}

impl Encode for Amount {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(u8::from(self.0 < 0));
        w.u64(self.0.unsigned_abs());
        Ok(())
    }
}

impl Decode for Amount {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let negative = r.u8()?;
        let magnitude = r.u64()?;
        if negative > 1 || magnitude > i64::MAX.unsigned_abs() {
            return Err(r.invalid("Amount"));
        }
        // A negative zero is a second encoding of zero; it decodes to the
        // one value, and encoding writes the canonical form back.
        let v = i64::try_from(magnitude).map_err(|_| r.invalid("Amount"))?;
        Ok(Self(if negative == 1 { -v } else { v }))
    }
}

/// A position already claimed by a card increment (`CardUse`).
///
/// A run's ID is free again once that run has ended, so a position is
/// named by the run's open epoch as well: without it a claim in an ended
/// run would block the same position in the run that next bore the ID.
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct CardUse {
    /// The deal run the card came from.
    pub run_id: Bytes,
    /// That run's open epoch.
    pub opened: u64,
    /// The position in the deal.
    pub position: u32,
}

/// What a value does when its owner has gone (`OnDeparture`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OnDeparture {
    /// The value becomes the bottom of its bound, so the group can
    /// finish without the member.
    Forfeit = 1,
    /// The commitment stays as it is, unopened, and the application says
    /// what the group does without the value.
    Retain = 2,
}

impl Encode for OnDeparture {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(*self as u8);
        Ok(())
    }
}

impl Decode for OnDeparture {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        match r.u8()? {
            1 => Ok(Self::Forfeit),
            2 => Ok(Self::Retain),
            _ => Err(r.invalid("OnDeparture")),
        }
    }
}

/// One value in the component's state (`StandingValue`).
///
/// `public_total` and `secret_updates` are in the clear and are what make
/// a value auditable while it is still secret: [`bound`] shows that they
/// bound it.
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct StandingValue {
    /// The leaf of the owning member.
    pub owner: u32,
    /// What the value counts.
    pub label: Bytes,
    /// The owner's credential in the epoch the create was checked in.
    ///
    /// This ties the value to a member and not to a leaf index, which MLS
    /// reuses: a removed member's leaf is blank and the next add takes
    /// it. Without this, a member added at a departed owner's leaf would
    /// be the value's owner to this component.
    pub owner_credential: Credential,
    /// The Pedersen commitment to the value.
    pub commitment: Element,
    /// The public increments, summed.
    pub public_total: Amount,
    /// How many secret increments of either kind have applied.
    pub secret_updates: u32,
    /// The legal secret increments (`IncrementSet`).
    pub allowed: Vec<Amount>,
    /// What each card of the deck is worth; empty without card
    /// increments.
    pub card_values: Vec<Amount>,
    /// The positions already claimed, one per card increment.
    pub used: Vec<CardUse>,
    /// What a departure does.
    pub on_departure: OnDeparture,
    /// 0, or 1 once a reveal has applied.
    pub revealed: u8,
    /// The value, exactly, once `revealed` is 1.
    pub revealed_value: Amount,
    /// 0, or 1 once a settle has applied.
    pub settled: u8,
    /// The epoch of the last change.
    pub epoch: u64,
}

/// The component's state (`StandingValueList`): sorted by owner and then
/// by label, with no duplicate pair.
#[derive(Debug, Clone, Default, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct StandingValueList {
    /// The values.
    pub values: Vec<StandingValue>,
}

/// What the value must lie within, with no range proof anywhere.
///
/// The commitment starts at zero, every secret increment is a member of a
/// declared set, and how many came from each set is public, so the total
/// is bounded by induction.
///
/// The two kinds of secret increment are counted apart because they draw
/// from different sets. A value raised both by set increments from
/// `allowed` and by card increments from `card_values` has a bound that
/// neither set gives alone, and one term over one set is too tight at one
/// end: too tight is unsound, because an honest reveal of a value outside
/// it is refused. In a [`StandingValue`], `card_updates` is the length of
/// `used` and `set_updates` is `secret_updates` less that length.
///
/// A count of zero contributes nothing and its set is never consulted, so
/// a value that takes no cards needs no `card_values`. The result is an
/// `i128` because the terms are not limited the way an [`Amount`] is:
/// `secret_updates` is a `u32`, so a product here reaches `2^95`.
#[must_use]
pub fn bound(
    public_total: Amount,
    set_updates: u32,
    allowed: &[Amount],
    card_updates: u32,
    card_values: &[Amount],
) -> (i128, i128) {
    let term = |count: u32, set: &[Amount]| {
        let (lo, hi) = match (set.iter().min(), set.iter().max()) {
            (Some(lo), Some(hi)) => (i128::from(lo.get()), i128::from(hi.get())),
            _ => (0, 0),
        };
        let n = i128::from(count);
        (n * lo, n * hi)
    };
    let (set_lo, set_hi) = term(set_updates, allowed);
    let (card_lo, card_hi) = term(card_updates, card_values);
    let base = i128::from(public_total.get());
    (base + set_lo + card_lo, base + set_hi + card_hi)
}

/// The bound of `value` as the component holds it.
#[must_use]
pub fn value_bound(value: &StandingValue) -> (i128, i128) {
    let cards = u32::try_from(value.used.len()).unwrap_or(u32::MAX);
    bound(
        value.public_total,
        value.secret_updates.saturating_sub(cards),
        &value.allowed,
        cards,
        &value.card_values,
    )
}

/// The commitment generator `H` for a value: `HashToElement("gen",
/// group_id || label)`.
///
/// `H` depends on the label and not on the owner, so that the commitments
/// of different members with the same label can be added. An application
/// in which several members each raise their own value in secret, and the
/// total is public, needs that; nothing needs a per-owner generator.
///
/// # Errors
///
/// Returns a [`Refusal`] if `group_id` or `label` is too long to encode.
fn generator(group_id: &[u8], label: &[u8]) -> Result<RistrettoPoint, Refusal> {
    let mut w = Writer::new();
    let too_long = |_| Refusal::from("a value whose generator inputs are too long to encode");
    w.opaque(group_id).map_err(too_long)?;
    w.opaque(label).map_err(too_long)?;
    Ok(hash_to_element(PREFIX, b"gen", w.as_bytes()))
}

/// The proof context of a value: `group_id || label || uint32(owner)`.
///
/// # Errors
///
/// Returns a [`Refusal`] if `group_id` or `label` is too long to encode.
fn value_context(group_id: &[u8], label: &[u8], owner: u32) -> Result<Vec<u8>, Refusal> {
    let mut w = Writer::new();
    let too_long = |_| Refusal::from("a value whose proof context is too long to encode");
    w.opaque(group_id).map_err(too_long)?;
    w.opaque(label).map_err(too_long)?;
    w.u32(owner);
    Ok(w.into_bytes())
}

/// `C = v * G + r * H`, the commitment to `v` with the randomiser `r`.
#[must_use]
fn commit(v: i64, r: &Scalar, h: &RistrettoPoint) -> RistrettoPoint {
    signed(v) * G + r * h
}

/// A signed integer as a Scalar: its magnitude, negated when it is
/// negative.
fn signed(v: i64) -> Scalar {
    let m = Scalar::from(v.unsigned_abs());
    if v < 0 { -m } else { m }
}

/// A proof that `C' - C` commits to one of `allowed` (`StandingSecret`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct StandingSecret {
    /// The new commitment.
    pub commitment: Element,
    /// One challenge per entry in `allowed`.
    pub c: Vec<ScalarBytes>,
    /// One response per entry in `allowed`.
    pub z: Vec<ScalarBytes>,
}

/// Proves that the increment from `c_prior` is `allowed[index]`, as a
/// proof of partial knowledge over the entries of `allowed`.
///
/// For each entry `k`, `D_k = D - allowed[k] * G` is `rho * H` exactly
/// when `k` is the index proved, so the prover can close one branch
/// honestly and must simulate the rest.
///
/// # Errors
///
/// Returns [`Error::Randomness`] if the random source fails, and
/// [`Error::NotParticipant`] if `index` is not an entry of `allowed`.
pub fn prove_secret(
    group_id: &[u8],
    value: &StandingValue,
    index: usize,
    randomiser: &ScalarBytes,
    rng: &mut dyn RandomSource,
) -> Result<StandingSecret, Error> {
    let allowed = &value.allowed;
    let h = &generator(group_id, &value.label)?;
    let context = &value_context(group_id, &value.label, value.owner)?;
    let c_prior = &point(&value.commitment)?;
    let rho = &scalar(randomiser)?;
    let value = *allowed.get(index).ok_or(Error::NotParticipant)?;
    let c_next = c_prior + commit(value.get(), rho, h);
    let d = c_next - c_prior;
    let w = random_scalar(rng)?;
    let mut cs = Vec::with_capacity(allowed.len());
    let mut zs = Vec::with_capacity(allowed.len());
    let mut announce = Vec::with_capacity(allowed.len());
    for (k, entry) in allowed.iter().enumerate() {
        if k == index {
            cs.push(Scalar::ZERO);
            zs.push(Scalar::ZERO);
            announce.push(w * h);
        } else {
            let c_k = random_scalar(rng)?;
            let z_k = random_scalar(rng)?;
            let d_k = d - signed(entry.get()) * G;
            announce.push(z_k * h - c_k * d_k);
            cs.push(c_k);
            zs.push(z_k);
        }
    }
    let c = challenge(context, c_prior, &c_next, &announce);
    let c_t = c - cs.iter().sum::<Scalar>();
    cs[index] = c_t;
    zs[index] = w + c_t * rho;
    Ok(StandingSecret {
        commitment: element(&c_next),
        c: cs.iter().map(Scalar::to_bytes).collect(),
        z: zs.iter().map(Scalar::to_bytes).collect(),
    })
}

/// Checks a [`StandingSecret`] against the commitment it replaces.
///
/// # Errors
///
/// Returns a [`Refusal`] if the proof's lengths do not match `allowed`,
/// if an element or scalar is malformed, or if the challenge does not
/// close.
pub fn check_secret(
    group_id: &[u8],
    value: &StandingValue,
    proof: &StandingSecret,
) -> Result<Element, Refusal> {
    let allowed = &value.allowed;
    if proof.c.len() != allowed.len() || proof.z.len() != allowed.len() {
        return Err("an increment proof whose length is not the allowed set's".into());
    }
    let h = &generator(group_id, &value.label)?;
    let context = &value_context(group_id, &value.label, value.owner)?;
    let c_prior = &point(&value.commitment)?;
    let c_next = point(&proof.commitment)?;
    let d = c_next - c_prior;
    let mut announce = Vec::with_capacity(allowed.len());
    let mut sum = Scalar::ZERO;
    for (k, entry) in allowed.iter().enumerate() {
        let c_k = scalar(&proof.c[k])?;
        let z_k = scalar(&proof.z[k])?;
        let d_k = d - signed(entry.get()) * G;
        announce.push(RistrettoPoint::vartime_multiscalar_mul(
            [z_k, -c_k],
            [*h, d_k],
        ));
        sum += c_k;
    }
    if sum != challenge(context, c_prior, &c_next, &announce) {
        return Err("an increment proof that does not verify".into());
    }
    Ok(proof.commitment)
}

/// `c = HashToScalar("increment", ctx || C || C' || Tcat)`.
fn challenge(
    context: &[u8],
    c_prior: &RistrettoPoint,
    c_next: &RistrettoPoint,
    announce: &[RistrettoPoint],
) -> Scalar {
    let mut data = Vec::with_capacity(context.len() + 32 * (2 + announce.len()));
    data.extend_from_slice(context);
    data.extend_from_slice(&element(c_prior));
    data.extend_from_slice(&element(c_next));
    for t in announce {
        data.extend_from_slice(&element(t));
    }
    hash_to_scalar(PREFIX, b"increment", &data)
}

/// `C = v * G + r * H`: the commitment to `v` with the randomiser `r`,
/// for the value `label` of the group `group_id`.
///
/// This is what a reveal opens, and what a member checks it against.
///
/// # Errors
///
/// Returns a [`Refusal`] if `randomiser` is not a scalar, or if
/// `group_id` or `label` is too long to encode.
pub fn commitment(
    group_id: &[u8],
    label: &[u8],
    value: Amount,
    randomiser: &ScalarBytes,
) -> Result<Element, Refusal> {
    let h = generator(group_id, label)?;
    Ok(element(&commit(value.get(), &scalar(randomiser)?, &h)))
}

/// The commitment a public increment of `delta` leaves: `C' = C + d * G`.
///
/// There is no proof and the owner takes no part: the commitment is
/// homomorphic, so a value can be paid into by a member that cannot read
/// it, and by one that can.
///
/// # Errors
///
/// Returns a [`Refusal`] if `prior` is not a group element.
pub fn add_public(prior: &Element, delta: Amount) -> Result<Element, Refusal> {
    Ok(element(&(point(prior)? + signed(delta.get()) * G)))
}

/// The identity, which commits to zero with a zero randomiser: what a
/// create leaves, so that every member can check the starting point
/// without being told anything.
#[must_use]
pub fn start() -> Element {
    element(&identity())
}

/// What a create declares (`StandingCreate`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct StandingCreate {
    /// The legal secret increments (`IncrementSet`).
    pub allowed: Vec<Amount>,
    /// What each card is worth; empty without card increments.
    pub card_values: Vec<Amount>,
    /// What a departure does.
    pub on_departure: OnDeparture,
}

/// An opening of a value's commitment (`StandingReveal`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct StandingReveal {
    /// The value.
    pub value: Amount,
    /// The randomiser it was committed with.
    pub randomiser: ScalarBytes,
}

/// A proof that an increment is what a dealt card is worth
/// (`StandingCard`).
#[derive(Debug, Clone, PartialEq, Eq, emls_codec::Encode, emls_codec::Decode)]
pub struct StandingCard {
    /// The deal run the card came from.
    pub run_id: Bytes,
    /// The position in the deal.
    pub position: u32,
    /// The new commitment.
    pub commitment: Element,
    /// One challenge per card in the deck.
    pub c: Vec<ScalarBytes>,
    /// One response per card for the run key.
    pub z1: Vec<ScalarBytes>,
    /// One response per card for the randomiser.
    pub z2: Vec<ScalarBytes>,
}

/// What an update does (the `StandingOperation` the update carries).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StandingBody {
    /// Create a value at zero.
    Create(StandingCreate),
    /// Add a public amount, which needs no proof and no owner.
    PublicIncrement(Amount),
    /// Raise the value by an undisclosed member of its allowed set.
    SecretIncrement(StandingSecret),
    /// Raise the value by what a dealt card is worth.
    CardIncrement(StandingCard),
    /// Disclose the value and its randomiser.
    Reveal(StandingReveal),
    /// Apply `on_departure` to a value whose owner has gone.
    Settle,
}

impl StandingBody {
    /// The operation's number, as the component's `StandingOperation`
    /// gives it.
    #[must_use]
    pub const fn operation(&self) -> u8 {
        match self {
            Self::Create(_) => 1,
            Self::PublicIncrement(_) => 2,
            Self::SecretIncrement(_) => 3,
            Self::CardIncrement(_) => 4,
            Self::Reveal(_) => 5,
            Self::Settle => 6,
        }
    }
}

/// One update to one value (`StandingUpdate`): what an AppDataUpdate
/// proposal for this component carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StandingUpdate {
    /// The leaf of the member that signs and sends it.
    ///
    /// The update carries this because the component is given the update
    /// and not the sender of the proposal that held it.
    pub sender: u32,
    /// The leaf of the value's owner.
    pub owner: u32,
    /// What the value counts.
    pub label: Bytes,
    /// What the update does.
    pub body: StandingBody,
    /// The sender's signature over [`update_content`].
    pub signature: Bytes,
}

impl StandingUpdate {
    /// Returns the AppDataUpdate proposal that carries the update.
    ///
    /// # Errors
    ///
    /// Returns an encode error if the update is too large to encode.
    pub fn proposal(&self) -> Result<Proposal, EncodeError> {
        Ok(Proposal::Other {
            proposal_type: APP_DATA_UPDATE,
            body: AppDataUpdate {
                component_id: STANDING_VALUE,
                op: AppDataOperation::Update(self.to_bytes()?),
            }
            .to_bytes()?,
        })
    }
}

impl Encode for StandingUpdate {
    fn encode(&self, w: &mut Writer) -> Result<(), EncodeError> {
        w.u8(self.body.operation());
        w.u32(self.sender);
        w.u32(self.owner);
        w.opaque(&self.label)?;
        match &self.body {
            StandingBody::Create(c) => c.encode(w)?,
            StandingBody::PublicIncrement(d) => d.encode(w)?,
            StandingBody::SecretIncrement(s) => s.encode(w)?,
            StandingBody::CardIncrement(c) => c.encode(w)?,
            StandingBody::Reveal(r) => r.encode(w)?,
            StandingBody::Settle => {}
        }
        w.opaque(&self.signature)
    }
}

impl Decode for StandingUpdate {
    fn decode(r: &mut Reader<'_>) -> Result<Self, DecodeError> {
        let operation = r.u8()?;
        let sender = r.u32()?;
        let owner = r.u32()?;
        let label = r.opaque()?.to_vec();
        let body = match operation {
            1 => StandingBody::Create(StandingCreate::decode(r)?),
            2 => StandingBody::PublicIncrement(Amount::decode(r)?),
            3 => StandingBody::SecretIncrement(StandingSecret::decode(r)?),
            4 => StandingBody::CardIncrement(StandingCard::decode(r)?),
            5 => StandingBody::Reveal(StandingReveal::decode(r)?),
            6 => StandingBody::Settle,
            _ => return Err(r.invalid("StandingOperation")),
        };
        Ok(Self {
            sender,
            owner,
            label,
            body,
            signature: r.opaque()?.to_vec(),
        })
    }
}

/// `StandingTBS`: what the sender of an update signs.
#[derive(emls_codec::Encode)]
struct StandingTbs<'a> {
    /// The group's ID.
    group_id: &'a [u8],
    /// The epoch the proposal is sent in.
    epoch: u64,
    /// The leaf of the signer.
    sender: u32,
    /// The leaf of the value's owner.
    owner: u32,
    /// What the value counts.
    label: &'a [u8],
    /// The operation, as this component numbers it.
    operation: u8,
    /// The commitment this update replaces.
    prior: &'a Element,
    /// The commitment it leaves.
    next: &'a Element,
}

/// Returns the content the sender of `update` signs, in group `group_id`
/// and epoch `epoch`, for an update that replaces `prior` with `next`.
///
/// `prior` is the value's commitment before the update and `next` the one
/// after: for a create both are [`start`], and for a reveal and a settle
/// `next` equals `prior`. Binding both is what keeps an update from
/// applying twice, since the commitment it names is gone once it has.
///
/// # Errors
///
/// Returns [`emls_crypto::CryptoError::InvalidLength`] if an input is
/// too long to
/// encode.
pub fn update_content(
    group_id: &[u8],
    epoch: u64,
    update: &StandingUpdate,
    prior: &Element,
    next: &Element,
) -> Result<Vec<u8>, emls_crypto::CryptoError> {
    let tbs = StandingTbs {
        group_id,
        epoch,
        sender: update.sender,
        owner: update.owner,
        label: &update.label,
        operation: update.body.operation(),
        prior,
        next,
    }
    .to_bytes()
    .map_err(|_| emls_crypto::CryptoError::InvalidLength)?;
    emls_extensions::safe::safe_sign_content(STANDING_VALUE, SIGN_LABEL, &tbs)
}

impl StandingValueList {
    /// The component's state in `extensions`, or an empty list when the
    /// component holds none yet.
    ///
    /// # Errors
    ///
    /// Returns an error if the dictionary or the list is malformed.
    pub fn from_extensions(extensions: &emls::messages::Extensions) -> emls::Result<Self> {
        Ok(match crate::run::state(STANDING_VALUE, extensions)? {
            Some(s) => emls_codec::decode_exact(&s)?,
            None => Self::default(),
        })
    }

    /// The value `(owner, label)` names.
    #[must_use]
    pub fn value(&self, owner: u32, label: &[u8]) -> Option<&StandingValue> {
        self.slot(owner, label).ok().map(|i| &self.values[i])
    }

    /// Where `(owner, label)` sits, or where it would be inserted: the
    /// list is sorted by owner and then by label, with no duplicate pair.
    fn slot(&self, owner: u32, label: &[u8]) -> Result<usize, usize> {
        self.values
            .binary_search_by(|v| (v.owner, v.label.as_slice()).cmp(&(owner, label)))
    }

    /// The value `(owner, label)` names.
    fn position(&self, owner: u32, label: &[u8]) -> Result<usize, Refusal> {
        self.slot(owner, label)
            .map_err(|_| "an update to a value that does not exist".into())
    }
}

/// The credential at leaf `leaf` before the commit, if a member holds it.
fn credential_at<'a>(before: &'a Before<'_>, leaf: u32) -> Option<&'a Credential> {
    before
        .tree
        .leaf(emls::tree::LeafIndex(leaf))
        .map(|node| &node.credential)
}

/// Applies one commit's updates to the list.
///
/// Updates apply in order, each to the state the earlier ones left, as
/// they do in the run components: the `prior` chain depends on it, since
/// two increments to one value may ride the same commit and the second
/// names the commitment the first left.
fn apply(
    list: &mut StandingValueList,
    updates: &[(Sender, &[u8])],
    before: &Before<'_>,
    full: Option<Full<'_>>,
) -> Result<Vec<()>, Refusal> {
    let epoch = before.context.epoch;
    for (sender, update) in updates {
        let update: StandingUpdate =
            emls_codec::decode_exact(update).map_err(|_| "a malformed StandingUpdate")?;
        crate::run::check_sender(*sender, update.sender)?;
        let prior = match list.slot(update.owner, &update.label) {
            Ok(i) => {
                let value = &list.values[i];
                if value.settled == 1 {
                    return Err("an update to a settled value".into());
                }
                value.commitment
            }
            Err(_) => start(),
        };
        let next = next_of(list, &update, &prior, before)?;
        if let Some(f) = full {
            let content = update_content(f.group_id, epoch, &update, &prior, &next)
                .map_err(|_| "an update too large to sign")?;
            crate::run::verify_sender(f.ops, before, update.sender, &content, &update.signature)?;
        }
        commit_update(list, &update, &next, before, epoch)?;
    }
    Ok(Vec::new())
}

/// The commitment an update leaves, checking everything about it that
/// does not depend on the group's suite operations.
///
/// This runs before the signature is checked, because the signature
/// covers the commitment the update leaves.
fn next_of(
    list: &StandingValueList,
    update: &StandingUpdate,
    prior: &Element,
    before: &Before<'_>,
) -> Result<Element, Refusal> {
    let owner_only = |value: &StandingValue| -> Result<(), Refusal> {
        if update.sender != value.owner {
            return Err("an owner-only operation from another member".into());
        }
        // A leaf index is reused, so the credential is what says the
        // owner is still the member the value was created for.
        match credential_at(before, value.owner) {
            Some(c) if *c == value.owner_credential => Ok(()),
            _ => Err("an owner-only operation after the owner's leaf changed hands".into()),
        }
    };
    match &update.body {
        StandingBody::Create(create) => {
            if list.slot(update.owner, &update.label).is_ok() {
                return Err("a create for a value that already exists".into());
            }
            if list.values.len() >= DEFAULT_MAX_VALUES {
                return Err("a create past the bound on the value list".into());
            }
            if credential_at(before, update.owner).is_none() {
                return Err("a create for an owner that is not a member".into());
            }
            check_set(&create.allowed)?;
            if !create.card_values.is_empty() && create.card_values.len() < 2 {
                return Err("a create whose card values are not a deck".into());
            }
            Ok(start())
        }
        StandingBody::PublicIncrement(delta) => {
            let i = list.position(update.owner, &update.label)?;
            let value = &list.values[i];
            total(value.public_total, *delta)?;
            if value.revealed == 1 {
                total(value.revealed_value, *delta)?;
            }
            add_public(prior, *delta)
        }
        StandingBody::SecretIncrement(secret) => {
            let i = list.position(update.owner, &update.label)?;
            let value = &list.values[i];
            owner_only(value)?;
            if value.revealed == 1 {
                return Err("a secret increment to a value already revealed".into());
            }
            check_secret(&before.context.group_id, value, secret)
        }
        StandingBody::CardIncrement(_) => {
            let i = list.position(update.owner, &update.label)?;
            owner_only(&list.values[i])?;
            Err("a card increment, which this version does not check".into())
        }
        StandingBody::Reveal(reveal) => {
            let i = list.position(update.owner, &update.label)?;
            let value = &list.values[i];
            owner_only(value)?;
            if value.revealed == 1 {
                return Err("a reveal of a value already revealed".into());
            }
            let h = generator(&before.context.group_id, &update.label)?;
            let r = scalar(&reveal.randomiser)?;
            if element(&commit(reveal.value.get(), &r, &h)) != *prior {
                return Err("a reveal that does not open the value's commitment".into());
            }
            let (lo, hi) = value_bound(value);
            let v = i128::from(reveal.value.get());
            if v < lo || v > hi {
                return Err("a reveal of a value outside its bound".into());
            }
            Ok(*prior)
        }
        StandingBody::Settle => {
            let i = list.position(update.owner, &update.label)?;
            let value = &list.values[i];
            // Either way the member that created the value no longer
            // holds its leaf, so no further operation could be authentic.
            match credential_at(before, value.owner) {
                Some(c) if *c == value.owner_credential => {
                    Err("a settle of a value whose owner still holds its leaf".into())
                }
                _ => Ok(*prior),
            }
        }
    }
}

/// Applies an update whose `next` [`next_of`] has checked.
fn commit_update(
    list: &mut StandingValueList,
    update: &StandingUpdate,
    next: &Element,
    before: &Before<'_>,
    epoch: u64,
) -> Result<(), Refusal> {
    let applied = epoch.saturating_add(1);
    match &update.body {
        StandingBody::Create(create) => {
            let credential = credential_at(before, update.owner)
                .ok_or("a create for an owner that is not a member")?
                .clone();
            let at = list
                .slot(update.owner, &update.label)
                .err()
                .ok_or("a create for a value that already exists")?;
            list.values.insert(
                at,
                StandingValue {
                    owner: update.owner,
                    label: update.label.clone(),
                    owner_credential: credential,
                    commitment: *next,
                    public_total: Amount::default(),
                    secret_updates: 0,
                    allowed: create.allowed.clone(),
                    card_values: create.card_values.clone(),
                    used: Vec::new(),
                    on_departure: create.on_departure,
                    revealed: 0,
                    revealed_value: Amount::default(),
                    settled: 0,
                    epoch: applied,
                },
            );
            return Ok(());
        }
        StandingBody::CardIncrement(_) => {
            return Err("a card increment, which this version does not apply".into());
        }
        _ => {}
    }
    let i = list.position(update.owner, &update.label)?;
    let value = &mut list.values[i];
    match &update.body {
        StandingBody::PublicIncrement(delta) => {
            value.public_total = total(value.public_total, *delta)?;
            if value.revealed == 1 {
                value.revealed_value = total(value.revealed_value, *delta)?;
            }
        }
        StandingBody::SecretIncrement(_) => {
            value.secret_updates = value
                .secret_updates
                .checked_add(1)
                .ok_or("a value with more secret increments than a uint32 holds")?;
        }
        StandingBody::Reveal(reveal) => {
            value.revealed = 1;
            value.revealed_value = reveal.value;
        }
        StandingBody::Settle => {
            value.settled = 1;
            // A revealed value is already known exactly, so a forfeit
            // would replace a disclosed value, proven against its
            // commitment, with the bottom of a bound: a weaker statement
            // about the same quantity.
            if value.revealed == 0 && value.on_departure == OnDeparture::Forfeit {
                let (lo, _) = value_bound(value);
                value.revealed = 1;
                value.revealed_value = Amount::new(
                    i64::try_from(lo)
                        .map_err(|_| Refusal::from("a forfeit whose bound no Amount holds"))?,
                )
                .ok_or("a forfeit whose bound no Amount holds")?;
            }
        }
        StandingBody::Create(_) | StandingBody::CardIncrement(_) => unreachable!("handled above"),
    }
    value.commitment = *next;
    value.epoch = applied;
    Ok(())
}

/// The sum of two amounts, refused if it leaves what an `Amount` holds.
fn total(a: Amount, b: Amount) -> Result<Amount, Refusal> {
    a.get()
        .checked_add(b.get())
        .and_then(Amount::new)
        .ok_or_else(|| "an amount past what an Amount holds".into())
}

/// An `IncrementSet`: non-empty, no more than [`MAX_ALLOWED`] entries,
/// sorted ascending with no duplicates.
fn check_set(allowed: &[Amount]) -> Result<(), Refusal> {
    if allowed.is_empty() {
        return Err("an empty increment set".into());
    }
    if allowed.len() > MAX_ALLOWED {
        return Err("an increment set with too many entries".into());
    }
    if allowed.windows(2).any(|w| w[0] >= w[1]) {
        return Err("an increment set that is not sorted with no duplicates".into());
    }
    Ok(())
}

/// The standing value component's logic.
#[derive(Debug)]
struct Standing;

impl Component for Standing {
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
            STANDING_VALUE,
            state,
            epoch,
            &check_shape,
            &|list: &StandingValueList| list.values.iter().any(|v| v.settled == 0),
            &apply,
        )
    }
}

/// What every value in the list must look like, whatever produced it.
fn check_shape(list: &StandingValueList, _ops: &dyn emls_crypto::SuiteOps) -> Result<(), Refusal> {
    if list.values.len() > DEFAULT_MAX_VALUES {
        return Err("a value list past its bound".into());
    }
    if list
        .values
        .windows(2)
        .any(|w| (w[0].owner, &w[0].label) >= (w[1].owner, &w[1].label))
    {
        return Err("a value list that is not sorted by owner and label".into());
    }
    for v in &list.values {
        check_set(&v.allowed)?;
        if v.revealed > 1 || v.settled > 1 {
            return Err("a value whose flags are not 0 or 1".into());
        }
        if v.revealed == 0 && v.revealed_value != Amount::default() {
            return Err("a value with a revealed amount it has not revealed".into());
        }
        if v.used.len() > v.secret_updates as usize {
            return Err("a value with more cards claimed than secret increments".into());
        }
        if !v.used.is_empty() && v.card_values.is_empty() {
            return Err("a value with cards claimed and no card values".into());
        }
    }
    Ok(())
}
