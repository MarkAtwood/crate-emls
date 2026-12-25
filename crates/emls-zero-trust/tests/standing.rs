//! Standing values in a group of three: a value is created, raised in
//! public and in secret, revealed and settled, with every member holding
//! the same state, and each rule of the draft refuses the update that
//! breaks it.

extern crate alloc;

mod common;

use common::{
    GROUP_ID, Member, commit, commit_all, context_extensions, env, group, refusal, registry,
};
use emls::messages::Proposal;
use emls_test_vectors::TestRng;
use emls_zero_trust::standing::{
    Amount, OnDeparture, StandingBody, StandingCreate, StandingReveal, StandingValue, add_public,
    bound, commitment, prove_secret, start,
};

/// What every test's value counts.
const LABEL: &[u8] = b"victory points";

/// The set every test's value declares.
fn allowed() -> Vec<Amount> {
    vec![amount(0), amount(1)]
}

/// A randomiser: `n` little-endian, which is always below the group
/// order, where a repeated byte need not be.
fn rho(n: u8) -> [u8; 32] {
    let mut r = [0u8; 32];
    r[0] = n;
    r
}

/// Removes the owner at leaf 1 and returns the members that remain. The
/// removed member cannot process the commit that removes it, which is why
/// this does not go through `commit_all`.
fn remove_owner(env: &emls::Env<'_>, rng: &mut TestRng, members: &mut Vec<Member>) {
    let remove = Proposal::Remove(emls::tree::LeafIndex(1));
    let out = commit(env, rng, &mut members[0], vec![remove]).expect("removes");
    let _ = members[0].group.merge(out.staged.clone()).expect("merges");
    for m in &mut members[2..] {
        let _ = m
            .group
            .process(env, &out.message, &emls::group::NoPsks)
            .expect("processes");
    }
    members.remove(1);
}

/// An amount, which the tests only ever build from small integers.
fn amount(v: i64) -> Amount {
    Amount::new(v).expect("a representable amount")
}

/// A create of [`LABEL`] for `owner`, sent by `m`.
fn create_for(m: &Member, owner: u32, on_departure: OnDeparture) -> Proposal {
    m.st_update(
        owner,
        LABEL,
        StandingBody::Create(StandingCreate {
            allowed: allowed(),
            card_values: Vec::new(),
            on_departure,
        }),
        &start(),
        &start(),
    )
}

/// A public increment of `delta` to `owner`'s value, sent by `m`.
fn pay(m: &Member, owner: u32, delta: i64) -> Proposal {
    let prior = m.value(owner, LABEL).expect("the value exists").commitment;
    let next = add_public(&prior, amount(delta)).expect("a group element");
    m.st_update(
        owner,
        LABEL,
        StandingBody::PublicIncrement(amount(delta)),
        &prior,
        &next,
    )
}

/// A secret increment of `allowed[index]` to `m`'s own value, with the
/// randomiser `rho`.
fn raise(m: &Member, rng: &mut TestRng, index: usize, rho: &[u8; 32]) -> Proposal {
    let value = m.value(m.leaf(), LABEL).expect("the value exists");
    let proof = prove_secret(GROUP_ID, &value, index, rho, rng).expect("proves");
    let next = proof.commitment;
    m.st_update(
        m.leaf(),
        LABEL,
        StandingBody::SecretIncrement(proof),
        &value.commitment,
        &next,
    )
}

/// A reveal of `m`'s own value as `v` with the randomiser `rho`.
fn open(m: &Member, v: i64, rho: &[u8; 32]) -> Proposal {
    let prior = m
        .value(m.leaf(), LABEL)
        .expect("the value exists")
        .commitment;
    m.st_update(
        m.leaf(),
        LABEL,
        StandingBody::Reveal(StandingReveal {
            value: amount(v),
            randomiser: *rho,
        }),
        &prior,
        &prior,
    )
}

/// A settle of `owner`'s value, sent by `m`.
fn settle(m: &Member, owner: u32) -> Proposal {
    let prior = m.value(owner, LABEL).expect("the value exists").commitment;
    m.st_update(owner, LABEL, StandingBody::Settle, &prior, &prior)
}

/// A group of three with the value of member 1 already created.
fn with_value(env: &emls::Env<'_>, rng: &mut TestRng, on_departure: OnDeparture) -> Vec<Member> {
    let mut members = group(env, rng, 3, context_extensions(&[]));
    let p = create_for(&members[1], 1, on_departure);
    commit_all(env, rng, &mut members, 1, vec![p]).expect("creates");
    members
}

/// The value as member 0 holds it, which every member agrees on.
fn value_of(members: &[Member], owner: u32) -> StandingValue {
    let v = members[0].value(owner, LABEL).expect("the value exists");
    for m in &members[1..] {
        assert_eq!(m.value(owner, LABEL).as_ref(), Some(&v));
    }
    v
}

#[test]
fn a_create_starts_at_zero_for_every_member() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(1);
    let members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let value = value_of(&members, 1);
    assert_eq!(value.commitment, start());
    assert_eq!(value.public_total, amount(0));
    assert_eq!(value.secret_updates, 0);
    assert_eq!(value.revealed, 0);
    assert_eq!(value.settled, 0);
    assert_eq!(value.allowed, allowed());
    assert_eq!(value.owner, 1);
    // The value is tied to the owner's credential and not to its leaf,
    // which MLS reuses.
    assert_eq!(
        value.owner_credential,
        members[1]
            .group
            .state()
            .tree()
            .leaf(emls::tree::LeafIndex(1))
            .expect("a member")
            .credential
    );
}

#[test]
fn any_member_may_pay_into_a_value_it_cannot_read() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(2);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let p = pay(&members[2], 1, 5);
    commit_all(&env, &mut rng, &mut members, 2, vec![p]).expect("pays");
    let value = value_of(&members, 1);
    assert_eq!(value.public_total, amount(5));
    assert_eq!(value.secret_updates, 0);
    assert_eq!(value_bound_of(&value), (5, 5));
}

/// The value's bound as the component computes it.
fn value_bound_of(value: &StandingValue) -> (i128, i128) {
    emls_zero_trust::standing::value_bound(value)
}

#[test]
fn a_secret_increment_moves_the_value_inside_its_bound() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(3);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let r = rho(7);
    let p = raise(&members[1], &mut rng, 1, &r);
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("raises");
    let value = value_of(&members, 1);
    assert_eq!(value.secret_updates, 1);
    assert_eq!(value.public_total, amount(0));
    assert_eq!(value_bound_of(&value), (0, 1));
    assert_ne!(value.commitment, start());
    // The commitment opens to the amount proved and to nothing else.
    assert_eq!(
        commitment(GROUP_ID, LABEL, amount(1), &r).expect("commits"),
        value.commitment
    );
}

#[test]
fn only_the_owner_may_raise_a_value_in_secret() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(4);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    // Member 2 signs an increment to member 1's value, with member 1's
    // own proof: the proof is sound and the sender is not the owner.
    let value = members[1].value(1, LABEL).expect("the value exists");
    let proof = prove_secret(GROUP_ID, &value, 1, &rho(9), &mut rng).expect("proves");
    let next = proof.commitment;
    let p = members[2].st_update(
        1,
        LABEL,
        StandingBody::SecretIncrement(proof),
        &value.commitment,
        &next,
    );
    let out = commit(&env, &mut rng, &mut members[2], vec![p]);
    assert_eq!(refusal(out), "an owner-only operation from another member");
}

#[test]
fn a_reveal_records_the_value_and_refuses_one_outside_the_bound() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(5);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let r = rho(11);
    let p = raise(&members[1], &mut rng, 1, &r);
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("raises");
    // A reveal of the wrong value does not open the commitment.
    let wrong = open(&members[1], 0, &r);
    assert_eq!(
        refusal(commit(&env, &mut rng, &mut members[1], vec![wrong])),
        "a reveal that does not open the value's commitment"
    );
    let p = open(&members[1], 1, &r);
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("reveals");
    let value = value_of(&members, 1);
    assert_eq!(value.revealed, 1);
    assert_eq!(value.revealed_value, amount(1));
    assert_eq!(value.commitment, start_of(&members, 1));
}

/// The value's commitment, which a reveal leaves alone.
fn start_of(members: &[Member], owner: u32) -> [u8; 32] {
    members[0]
        .value(owner, LABEL)
        .expect("the value exists")
        .commitment
}

#[test]
fn a_public_increment_keeps_a_revealed_value_current() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(6);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let r = rho(13);
    let p = raise(&members[1], &mut rng, 1, &r);
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("raises");
    let p = open(&members[1], 1, &r);
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("reveals");
    let p = pay(&members[0], 1, 4);
    commit_all(&env, &mut rng, &mut members, 0, vec![p]).expect("pays");
    let value = value_of(&members, 1);
    assert_eq!(value.revealed_value, amount(5));
    assert_eq!(value.public_total, amount(4));
}

#[test]
fn a_revealed_value_takes_no_more_secret_increments() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(7);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let p = open(&members[1], 0, &rho(0));
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("reveals");
    let p = raise(&members[1], &mut rng, 1, &rho(17));
    assert_eq!(
        refusal(commit(&env, &mut rng, &mut members[1], vec![p])),
        "a secret increment to a value already revealed"
    );
}

#[test]
fn a_settle_waits_for_the_owner_to_go() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(8);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let p = settle(&members[0], 1);
    assert_eq!(
        refusal(commit(&env, &mut rng, &mut members[0], vec![p])),
        "a settle of a value whose owner still holds its leaf"
    );
}

#[test]
fn an_update_to_a_settled_value_is_refused() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(9);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let p = pay(&members[0], 1, 3);
    commit_all(&env, &mut rng, &mut members, 0, vec![p]).expect("pays");
    // Remove the owner, then settle, then try to pay in again.
    remove_owner(&env, &mut rng, &mut members);
    let p = settle(&members[0], 1);
    commit_all(&env, &mut rng, &mut members, 0, vec![p]).expect("settles");
    let value = value_of(&members, 1);
    assert_eq!(value.settled, 1);
    // Forfeit pays the bottom of the bound, which is the public total.
    assert_eq!(value.revealed, 1);
    assert_eq!(value.revealed_value, amount(3));
    let p = pay(&members[0], 1, 1);
    assert_eq!(
        refusal(commit(&env, &mut rng, &mut members[0], vec![p])),
        "an update to a settled value"
    );
}

#[test]
fn a_settle_leaves_a_revealed_value_as_it_was() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(10);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let r = rho(19);
    let p = raise(&members[1], &mut rng, 1, &r);
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("raises");
    let p = open(&members[1], 1, &r);
    commit_all(&env, &mut rng, &mut members, 1, vec![p]).expect("reveals");
    remove_owner(&env, &mut rng, &mut members);
    let p = settle(&members[0], 1);
    commit_all(&env, &mut rng, &mut members, 0, vec![p]).expect("settles");
    let value = value_of(&members, 1);
    assert_eq!(value.settled, 1);
    // Not the bottom of the bound, which would be 0: the disclosed value.
    assert_eq!(value.revealed_value, amount(1));
}

#[test]
fn an_update_names_the_commitment_it_replaces() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(11);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    // An increment built against the current commitment, then applied
    // after another has moved it, signs a prior that is no longer there.
    let stale = pay(&members[0], 1, 2);
    let first = pay(&members[2], 1, 1);
    commit_all(&env, &mut rng, &mut members, 2, vec![first]).expect("pays");
    assert_eq!(
        refusal(commit(&env, &mut rng, &mut members[0], vec![stale])),
        "a signature that does not verify"
    );
}

#[test]
fn two_increments_in_one_commit_chain() {
    let registry = registry();
    let env = env(&registry, 100);
    let mut rng = TestRng::new(12);
    let mut members = with_value(&env, &mut rng, OnDeparture::Forfeit);
    let first = pay(&members[0], 1, 2);
    // The second names what the first leaves, which is what ordering buys.
    let prior = add_public(&start(), amount(2)).expect("a group element");
    let next = add_public(&prior, amount(3)).expect("a group element");
    let second = members[0].st_update(
        1,
        LABEL,
        StandingBody::PublicIncrement(amount(3)),
        &prior,
        &next,
    );
    commit_all(&env, &mut rng, &mut members, 0, vec![first, second]).expect("pays twice");
    assert_eq!(value_of(&members, 1).public_total, amount(5));
}

#[test]
fn the_bound_takes_a_term_for_each_kind_of_secret_increment() {
    // Settlers of Catan: a set of {0, 1} for what a player awards itself
    // and a deck worth up to 2 for what it drew. Three set increments and
    // two card increments reach 3 * 1 + 2 * 2 = 7, which one term over
    // allowed caps at 5: too tight, so an honest reveal of 7 is refused.
    let cards = vec![amount(0), amount(0), amount(0), amount(1), amount(2)];
    assert_eq!(bound(amount(0), 3, &allowed(), 2, &cards), (0, 7));
    assert_eq!(bound(amount(0), 5, &allowed(), 0, &[]), (0, 5));
    // And one term over the deck is too loose the other way.
    assert_eq!(bound(amount(0), 0, &allowed(), 5, &cards), (0, 10));
}

#[test]
fn the_bound_is_computed_in_wide_arithmetic() {
    // An Amount holds a magnitude below 2^63, but the terms are not so
    // limited: secret_updates is a u32, so a product reaches 2^95.
    let big = vec![amount(0), amount(i64::MAX)];
    let (_, hi) = bound(amount(0), u32::MAX, &big, 0, &[]);
    assert!(hi > i128::from(u64::MAX));
    assert!(hi > 2i128.pow(94));
}
