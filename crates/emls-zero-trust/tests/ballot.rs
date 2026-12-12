//! Boardroom ballots and anonymous vetoes in a group of three: tallies
//! and objections come out right, and a tampered key, bit proof or sum
//! proof is refused.

extern crate alloc;

mod common;

use common::{
    GROUP_ID, Member, commit, commit_sealed, context_extensions, contribute, contribute_all, env,
    group, open_pk, pk_run, refusal, registry, seal_all,
};
use emls_codec::Encode;
use emls_test_vectors::TestRng;
use emls_zero_trust::ballot::{
    self, ANONYMOUS_VETO, BOARDROOM_BALLOT, Ballot, BallotKeys, BallotParameters, VoterSecret,
};
use emls_zero_trust::pk_run::{Outcome, PkRunState};

/// The run every test opens.
const RUN: &[u8] = b"vote";

/// Three members with a ballot of `options` options open, its keys
/// contributed, and the voters' secrets.
fn keyed(env: &emls::Env<'_>, rng: &mut TestRng, options: u8) -> (Vec<Member>, Vec<VoterSecret>) {
    let mut members = group(env, rng, 3, context_extensions(&[]));
    let params = BallotParameters { options }.to_bytes().expect("encodes");
    open_pk(env, rng, &mut members, RUN, BOARDROOM_BALLOT, params);
    let run = pk_run(&members[0], RUN).expect("open");
    let (secrets, bodies): (Vec<_>, Vec<_>) = (0..3)
        .map(|i| ballot::keys(rng, GROUP_ID, &run, i).expect("keys"))
        .unzip();
    let found = contribute_all(env, rng, &mut members, RUN, 1, bodies);
    assert!(matches!(found.as_slice(), [Outcome::RoundClosed(_)]));
    (members, secrets)
}

/// Each voter's ballot for `choices[i]`.
fn ballots(
    rng: &mut TestRng,
    run: &PkRunState,
    secrets: &[VoterSecret],
    choices: &[usize],
) -> Vec<Vec<u8>> {
    choices
        .iter()
        .enumerate()
        .map(|(i, &c)| ballot::ballot(rng, GROUP_ID, run, i, &secrets[i], c).expect("votes"))
        .collect()
}

/// The completed run among `found`.
fn completed(found: &[Outcome]) -> &PkRunState {
    let [Outcome::Completed(run)] = found else {
        panic!("a completed run: {found:?}")
    };
    run
}

/// A yes or no question with two yes votes tallies two, and a three-way
/// choice tallies each option's votes.
#[test]
fn ballots_tally() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(1);
    for (options, choices, want) in [
        (1, vec![1, 0, 1], vec![2]),
        (3, vec![0, 2, 2], vec![1, 0, 2]),
    ] {
        let (mut members, secrets) = keyed(&env, rng, options);
        let run = pk_run(&members[0], RUN).expect("open");
        let bodies = ballots(rng, &run, &secrets, &choices);
        let found = seal_all(&env, rng, &mut members, RUN, bodies);
        assert_eq!(ballot::tally(completed(&found)).expect("tallies"), want);
    }
}

/// Commits `bodies` to the sealed round and returns why member 0's commit
/// of their reveals is refused.
fn reveal_refusal(
    env: &emls::Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    bodies: Vec<Vec<u8>>,
) -> String {
    let reveal = commit_sealed(env, rng, members, RUN, bodies);
    refusal(commit(env, rng, &mut members[0], vec![reveal]))
}

/// A ballot whose bit proof or sum proof is tampered with is refused when
/// it is revealed.
#[test]
fn tampered_ballots_are_refused() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(2);
    type Tamper = fn(&mut Ballot);
    let cases: [(Tamper, &str); 2] = [
        (
            |b| b.entries[1].c0[0] ^= 1,
            "a ballot bit proof that does not verify",
        ),
        (
            |b| b.sum_proof.as_mut().expect("three options").z[0][0] ^= 1,
            "a ballot sum proof that does not verify",
        ),
    ];
    for (tamper, reason) in cases {
        let (mut members, secrets) = keyed(&env, rng, 3);
        let run = pk_run(&members[0], RUN).expect("open");
        let mut bodies = ballots(rng, &run, &secrets, &[0, 1, 2]);
        let mut b: Ballot = emls_codec::decode_exact(&bodies[0]).expect("decodes");
        tamper(&mut b);
        bodies[0] = b.to_bytes().expect("encodes");
        assert_eq!(reveal_refusal(&env, rng, &mut members, bodies), reason);
    }
}

/// A key whose proof is tampered with, or the wrong number of keys, is
/// refused.
#[test]
fn keys_must_be_proven_and_one_per_slot() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(3);
    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let params = BallotParameters { options: 2 }.to_bytes().expect("encodes");
    open_pk(&env, rng, &mut members, RUN, BOARDROOM_BALLOT, params);
    let run = pk_run(&members[0], RUN).expect("open");
    let (_, body) = ballot::keys(rng, GROUP_ID, &run, 0).expect("keys");
    let keys: BallotKeys = emls_codec::decode_exact(&body).expect("decodes");
    let mut forged = keys.clone();
    forged.keys[1].z[0] ^= 1;
    let mut short = keys;
    short.keys.pop();
    for (keys, reason) in [
        (forged, "a key proof that does not verify"),
        (short, "a key count that is not the slot count"),
    ] {
        let p = contribute(RUN, 0, [(&members[0], keys.to_bytes().expect("encodes"))]);
        assert_eq!(refusal(commit(&env, rng, &mut members[0], vec![p])), reason);
    }
}

/// A round 0 that closes with a body holding too few or too many keys is
/// refused when the round closes, before any key is checked, so the
/// members that apply the commit refuse it rather than fail.
#[test]
fn a_closing_round_with_a_wrong_key_count_is_refused() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(5);
    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let params = BallotParameters { options: 3 }.to_bytes().expect("encodes");
    open_pk(&env, rng, &mut members, RUN, BOARDROOM_BALLOT, params);
    let run = pk_run(&members[0], RUN).expect("open");
    let bodies: Vec<Vec<u8>> = (0..3)
        .map(|i| ballot::keys(rng, GROUP_ID, &run, i).expect("keys").1)
        .collect();
    for (voter, change) in [(1, -1), (0, 1)] {
        let mut keys: BallotKeys = emls_codec::decode_exact(&bodies[voter]).expect("decodes");
        if change < 0 {
            keys.keys.pop();
        } else {
            keys.keys.push(keys.keys[0].clone());
        }
        let mut wrong = bodies.clone();
        wrong[voter] = keys.to_bytes().expect("encodes");
        let p = contribute(RUN, 0, members.iter().zip(&wrong));
        assert_eq!(
            refusal(commit(&env, rng, &mut members[2], vec![p])),
            "a key count that is not the slot count"
        );
    }
}

/// A veto in which no one objects reports no objection; one in which one
/// voter objects reports an objection; a tampered choice is refused.
#[test]
fn a_veto_reports_whether_anyone_objected() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(4);
    for (objections, want) in [
        ([false, false, false], Some(false)),
        ([false, true, false], Some(true)),
        ([false; 3], None),
    ] {
        let mut members = group(&env, rng, 3, context_extensions(&[]));
        open_pk(&env, rng, &mut members, RUN, ANONYMOUS_VETO, vec![]);
        let run = pk_run(&members[0], RUN).expect("open");
        let (secrets, bodies): (Vec<_>, Vec<_>) = (0..3)
            .map(|i| ballot::veto_key(rng, GROUP_ID, &run, i).expect("keys"))
            .unzip();
        contribute_all(&env, rng, &mut members, RUN, 0, bodies);
        let run = pk_run(&members[0], RUN).expect("open");
        let mut choices: Vec<Vec<u8>> = objections
            .iter()
            .enumerate()
            .map(|(i, &o)| {
                ballot::veto_choice(rng, GROUP_ID, &run, i, &secrets[i], o).expect("chooses")
            })
            .collect();
        let Some(want) = want else {
            let mut c: ballot::VetoChoice = emls_codec::decode_exact(&choices[2]).expect("decodes");
            c.z[0] ^= 1;
            choices[2] = c.to_bytes().expect("encodes");
            assert_eq!(
                reveal_refusal(&env, rng, &mut members, choices),
                "a veto proof that does not verify"
            );
            continue;
        };
        let found = seal_all(&env, rng, &mut members, RUN, choices);
        assert_eq!(ballot::objected(completed(&found)).expect("decides"), want);
    }
}

/// The helpers refuse a position that is not a voter, and a voter's
/// secret's `Debug` does not show its keys.
#[test]
fn helpers_refuse_a_stranger_and_hide_secrets() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(6);
    let (members, secrets) = keyed(&env, rng, 2);
    let run = pk_run(&members[0], RUN).expect("open");
    let stranger = ballot::keys(rng, GROUP_ID, &run, 3);
    assert!(
        matches!(stranger, Err(emls_zero_trust::Error::NotParticipant)),
        "{stranger:?}"
    );
    let stranger = ballot::ballot(rng, GROUP_ID, &run, 3, &secrets[0], 0);
    assert!(
        matches!(stranger, Err(emls_zero_trust::Error::NotParticipant)),
        "{stranger:?}"
    );
    assert_eq!(format!("{:?}", secrets[0]), "VoterSecret { .. }");
}
