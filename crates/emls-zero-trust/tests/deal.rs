//! Shuffle and deal in a group of three: every participant shuffles in
//! turn, private cards are read only by their holders and public ones by
//! all, a deal round with no targets ends the run, and tampered shuffles
//! and deals that break the draft's rules are refused.

extern crate alloc;

mod common;

use common::{
    GROUP_ID, Member, commit, context_extensions, contribute_all, env, group, open_pk, pk_run,
    refusal, registry,
};
use emls_codec::Encode;
use emls_test_vectors::TestRng;
use emls_zero_trust::deal::{
    self, DealParameters, DealRound, DealSecret, DealShuffle, DealTarget, PUBLIC, SHUFFLE_AND_DEAL,
};
use emls_zero_trust::pk_run::Outcome;

/// The run every test opens.
const RUN: &[u8] = b"cards";

/// The deck size.
const CARDS: u16 = 6;

/// Three members with a deal open and its keys contributed, and their
/// secrets.
fn keyed(env: &emls::Env<'_>, rng: &mut TestRng) -> (Vec<Member>, Vec<DealSecret>) {
    let mut members = group(env, rng, 3, context_extensions(&[]));
    let params = DealParameters { cards: CARDS }.to_bytes().expect("encodes");
    open_pk(env, rng, &mut members, RUN, SHUFFLE_AND_DEAL, params);
    let run = pk_run(&members[0], RUN).expect("open");
    let (secrets, bodies): (Vec<_>, Vec<_>) = (0..3)
        .map(|i| deal::key(rng, GROUP_ID, &run, i).expect("keys"))
        .unzip();
    contribute_all(env, rng, &mut members, RUN, 0, bodies);
    (members, secrets)
}

/// Member `i`'s signed `body` for the current round, as a proposal.
fn contribution(members: &[Member], i: usize, body: &[u8]) -> emls::messages::Proposal {
    let round = pk_run(&members[0], RUN).expect("open").round_index();
    common::contribute(RUN, round, [(&members[i], body)])
}

/// [`keyed`], then every member's shuffle in turn, each in its own commit.
fn shuffled(env: &emls::Env<'_>, rng: &mut TestRng) -> (Vec<Member>, Vec<DealSecret>) {
    let (mut members, secrets) = keyed(env, rng);
    for i in 0..3 {
        let run = pk_run(&members[0], RUN).expect("open");
        let body = deal::shuffle(rng, GROUP_ID, &run, i).expect("shuffles");
        let p = contribution(&members, i, &body);
        common::commit_all(env, rng, &mut members, i, vec![p]).expect("shuffles");
    }
    (members, secrets)
}

/// Every member's deal round body for `targets`.
fn deals(
    rng: &mut TestRng,
    members: &[Member],
    secrets: &[DealSecret],
    targets: &[DealTarget],
) -> Vec<Vec<u8>> {
    let run = pk_run(&members[0], RUN).expect("open");
    (0..members.len())
        .map(|i| deal::deal(rng, GROUP_ID, &run, i, &secrets[i], targets).expect("deals"))
        .collect()
}

/// Cards 0 and 1 go privately to members 0 and 1 and card 2 is shown: each
/// holder reads its own card and the public one, the three are distinct
/// cards of the deck, the public card is the same for all, and a later
/// deal round with no targets completes the run.
#[test]
fn private_cards_reach_only_their_holders() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(1);
    let (mut members, secrets) = shuffled(&env, rng);
    let targets = [
        DealTarget {
            position: 0,
            recipient: members[0].leaf(),
        },
        DealTarget {
            position: 1,
            recipient: members[1].leaf(),
        },
        DealTarget {
            position: 2,
            recipient: PUBLIC,
        },
    ];
    let bodies = deals(rng, &members, &secrets, &targets);
    let found = contribute_all(&env, rng, &mut members, RUN, 2, bodies);
    let [Outcome::RoundClosed(run)] = found.as_slice() else {
        panic!("a closed round: {found:?}")
    };
    let seen: Vec<Vec<(DealTarget, u32)>> = (0..3)
        .map(|i| deal::cards(GROUP_ID, run, 2, i, &secrets[i]).expect("reads"))
        .collect();
    assert_eq!(
        seen[0].iter().map(|c| c.0).collect::<Vec<_>>(),
        vec![targets[0], targets[2]]
    );
    assert_eq!(
        seen[1].iter().map(|c| c.0).collect::<Vec<_>>(),
        vec![targets[1], targets[2]]
    );
    assert_eq!(
        seen[2].iter().map(|c| c.0).collect::<Vec<_>>(),
        vec![targets[2]]
    );
    let public = seen[2][0].1;
    assert!(seen.iter().all(|s| s.last().expect("public").1 == public));
    let mut cards = vec![seen[0][0].1, seen[1][0].1, public];
    cards.sort_unstable();
    cards.dedup();
    assert_eq!(cards.len(), 3);
    assert!(cards.iter().all(|&c| c < u32::from(CARDS)));

    let bodies = deals(rng, &members, &secrets, &[]);
    let found = contribute_all(&env, rng, &mut members, RUN, 0, bodies);
    assert!(
        matches!(found.as_slice(), [Outcome::Completed(_)]),
        "{found:?}"
    );
    assert_eq!(pk_run(&members[1], RUN), None);
}

/// A shuffle whose deck or proof is tampered with is refused.
#[test]
fn tampered_shuffles_are_refused() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(2);
    let (mut members, _) = keyed(&env, rng);
    let run = pk_run(&members[0], RUN).expect("open");
    let body = deal::shuffle(rng, GROUP_ID, &run, 0).expect("shuffles");
    let good: DealShuffle = emls_codec::decode_exact(&body).expect("decodes");
    let mut swapped = good.clone();
    swapped.deck.swap(0, 1);
    let mut proof = good;
    proof.proof.sp[3][0] ^= 1;
    for s in [swapped, proof] {
        let p = contribution(&members, 0, &s.to_bytes().expect("encodes"));
        assert_eq!(
            refusal(commit(&env, rng, &mut members[0], vec![p])),
            "a shuffle proof that does not verify"
        );
    }
}

/// Deal rounds keep the draft's rules: the same targets in every body, a
/// proven share from everyone but a private recipient, no share for one's
/// own private card, and no private deal of a position already dealt.
#[test]
fn deal_rounds_keep_the_rules() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(3);
    let (mut members, secrets) = shuffled(&env, rng);
    let to = |position, recipient| DealTarget {
        position,
        recipient,
    };
    let first = [to(0, members[0].leaf())];
    let bodies = deals(rng, &members, &secrets, &first);
    let run = pk_run(&members[0], RUN).expect("open");

    // Member 1 lists other targets than member 0 already did.
    let p0 = contribution(&members, 0, &bodies[0]);
    let other = deal::deal(rng, GROUP_ID, &run, 1, &secrets[1], &[to(1, PUBLIC)]).expect("deals");
    let p1 = contribution(&members, 1, &other);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p0, p1])),
        "deal targets that differ from the round's"
    );

    // Member 1 shares a card dealt privately to itself, leaves a share
    // out, or sends a share whose proof does not verify.
    let mut own: DealRound = emls_codec::decode_exact(&bodies[1]).expect("decodes");
    let mut missing = own.clone();
    missing.items[0].share = None;
    let mut forged = own.clone();
    forged.items[0].share.as_mut().expect("a share").z[0] ^= 1;
    own.items[0].target = to(0, members[1].leaf());
    let p = contribution(&members, 1, &own.to_bytes().expect("encodes"));
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "a share for a card dealt privately to its contributor"
    );
    let p = contribution(&members, 1, &missing.to_bytes().expect("encodes"));
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "a deal item missing its share"
    );
    let p = contribution(&members, 1, &forged.to_bytes().expect("encodes"));
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "a decryption share proof that does not verify"
    );

    contribute_all(&env, rng, &mut members, RUN, 0, bodies);
    // Dealing the card again privately would publish member 0's share of
    // it: its own helper refuses, and so does the group.
    let run = pk_run(&members[0], RUN).expect("open");
    let again = [to(0, members[2].leaf())];
    let refused = deal::deal(rng, GROUP_ID, &run, 0, &secrets[0], &again);
    assert!(
        matches!(refused, Err(emls_zero_trust::Error::Run(_))),
        "{refused:?}"
    );
    let shown = deal::deal(rng, GROUP_ID, &run, 0, &secrets[0], &[to(0, PUBLIC)]).expect("deals");
    let mut forged: DealRound = emls_codec::decode_exact(&shown).expect("decodes");
    forged.items[0].target = again[0];
    let p = contribution(&members, 0, &forged.to_bytes().expect("encodes"));
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "a private deal of a position already dealt"
    );
    // Showing the privately dealt card in public is allowed.
    let shown = deals(rng, &members, &secrets, &[to(0, PUBLIC)]);
    let found = contribute_all(&env, rng, &mut members, RUN, 1, shown);
    let [Outcome::RoundClosed(run)] = found.as_slice() else {
        panic!("a closed round: {found:?}")
    };
    let private = deal::cards(GROUP_ID, run, 2, 0, &secrets[0]).expect("reads")[0].1;
    let public = deal::cards(GROUP_ID, run, 3, 2, &secrets[2]).expect("reads")[0].1;
    assert_eq!(private, public);
}

/// The helpers refuse a position that is not a participant, and a
/// participant's secret's `Debug` does not show its key.
#[test]
fn helpers_refuse_a_stranger_and_hide_secrets() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(4);
    let (members, secrets) = keyed(&env, rng);
    let run = pk_run(&members[0], RUN).expect("open");
    for result in [
        deal::key(rng, GROUP_ID, &run, 3).map(|_| ()),
        deal::shuffle(rng, GROUP_ID, &run, 3).map(|_| ()),
    ] {
        assert!(
            matches!(result, Err(emls_zero_trust::Error::NotParticipant)),
            "{result:?}"
        );
    }
    assert_eq!(format!("{:?}", secrets[0]), "DealSecret { .. }");
}
