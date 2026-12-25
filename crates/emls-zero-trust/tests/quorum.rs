//! A round's quorum, the epoch it opened in, and a run's extensions.
//!
//! The quorum is the component's rule, not the profile's, because the
//! component decides when a round closes and what an abort blames. These
//! tests pin the three things that follow: a round below unanimity closes
//! on its quorum and leaves the rest out, a quorum the run cannot satisfy
//! rejects the commit that would open the round, and a sealed round seals
//! at its quorum of commitments.

extern crate alloc;

mod common;

use alloc::sync::Arc;
use common::{
    Member, commit, commit_all, commit_outcomes_with, context_extensions, env, group, ops, pk_run,
    refusal, registry_with,
};
use emls::error::Refusal;
use emls::messages::Proposal;
use emls_test_vectors::TestRng;
use emls_zero_trust::pk_run::{
    Check, Next, Outcome, PkOpen, PkOperation, PkReveal, PkRunState, PkUpdate, Profile, Quorum,
    Round, RoundKind,
};
use emls_zero_trust::run::RunExtension;

/// The run every test here opens.
const RUN: &[u8] = b"quorum run";

/// The threshold profile's number, outside the assigned profiles.
const THRESHOLD: u16 = 0xFF01;

/// The profile whose quorum the parameters choose, as a single byte.
///
/// Its first round is open, its second sealed, and the run completes when
/// the second closes. Both rounds use the quorum from the parameters, so
/// one test profile covers a quorum below unanimity, a quorum of zero and
/// a quorum above the participant count.
#[derive(Debug)]
struct Threshold;

impl Profile for Threshold {
    fn number(&self) -> u16 {
        THRESHOLD
    }

    fn open(&self, parameters: &[u8], _: usize) -> Result<Round, Refusal> {
        let [quorum] = parameters else {
            return Err("parameters that are not one byte".into());
        };
        Ok(Round::of(RoundKind::Open, u32::from(*quorum)))
    }

    fn check(&self, _: &Check<'_>, _: &PkRunState, _: usize, _: &[u8]) -> Result<(), Refusal> {
        Ok(())
    }

    fn close(&self, run: &PkRunState) -> Result<Next, Refusal> {
        let quorum = run.current().quorum;
        Ok(match run.rounds.len() {
            1 => Next::Round(Round::of(RoundKind::Sealed, quorum)),
            _ => Next::Done,
        })
    }
}

/// The profiles these tests register.
fn profiles() -> Vec<Arc<dyn Profile>> {
    vec![Arc::new(Threshold)]
}

/// An open update for [`RUN`] with `parameters`, and the extensions in
/// `extensions`.
fn open_with(m: &Member, parameters: Vec<u8>, extensions: Vec<RunExtension>) -> Proposal {
    PkUpdate::Open {
        run_id: RUN.to_vec(),
        open: m.pk_open(
            RUN,
            PkOpen {
                sender: 0,
                profile: THRESHOLD,
                context: b"quorum".to_vec(),
                participants: vec![],
                parameters,
                deadline: 1000,
                extensions,
                signature: vec![],
            },
        ),
    }
    .proposal()
    .expect("encodes")
}

/// An open update for [`RUN`] whose rounds take `quorum` bodies.
fn open(m: &Member, quorum: u8) -> Proposal {
    open_with(m, vec![quorum], vec![])
}

/// A contribute update for [`RUN`] in round `round`.
fn contribute(round: u32, bodies: &[(&Member, &[u8])]) -> Proposal {
    common::contribute(RUN, round, bodies.iter().copied())
}

/// Three members, with [`RUN`] open and its rounds taking `quorum`
/// bodies.
fn running(env: &emls::Env<'_>, rng: &mut TestRng, quorum: u8) -> Vec<Member> {
    let mut members = group(env, rng, 3, context_extensions(&[]));
    let p = open(&members[0], quorum);
    commit_all(env, rng, &mut members, 0, vec![p]).expect("opens");
    members
}

/// A round of three participants with a quorum of two closes on the
/// second body, and the third participant's slot stays empty.
#[test]
fn a_round_closes_on_its_quorum() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(1);
    let mut members = running(&env, rng, 2);

    let first = {
        let [a, ..] = &members[..] else {
            unreachable!()
        };
        contribute(0, &[(a, b"a")])
    };
    let found = commit_outcomes_with(profiles(), &env, rng, &mut members, 0, vec![first]);
    assert!(
        found.is_empty(),
        "one body does not close the round: {found:?}"
    );

    let second = {
        let [_, b, ..] = &members[..] else {
            unreachable!()
        };
        contribute(0, &[(b, b"b")])
    };
    let found = commit_outcomes_with(profiles(), &env, rng, &mut members, 0, vec![second]);
    let [Outcome::RoundClosed(closed)] = &found[..] else {
        panic!("the round closed: {found:?}")
    };
    assert_eq!(closed.current().quorum, 2);
    let bodies: Vec<&[u8]> = closed
        .current()
        .slots
        .iter()
        .map(|s| s.body.as_slice())
        .collect();
    assert_eq!(bodies, [b"a".as_slice(), b"b".as_slice(), b"".as_slice()]);

    // The run went on to a second round, which the quorum carried over to.
    let run = pk_run(&members[0], RUN).expect("the run is open");
    assert_eq!(run.rounds.len(), 2);
    assert_eq!(run.current().quorum, 2);
}

/// A participant may still contribute to a round the quorum has not
/// closed, so a quorum does not race the participants it does not need.
#[test]
fn a_quorum_does_not_shut_out_an_earlier_participant() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(2);
    let mut members = running(&env, rng, 3);

    let p = {
        let [_, _, c] = &members[..] else {
            unreachable!()
        };
        contribute(0, &[(c, b"c")])
    };
    commit_all(&env, rng, &mut members, 0, vec![p]).expect("the last participant may be first");
    let run = pk_run(&members[0], RUN).expect("the run is open");
    assert_eq!(run.current().slots[2].body, b"c");
}

/// A quorum of zero rejects the commit that would open the round: no
/// round can be closed by nobody.
#[test]
fn a_quorum_of_zero_is_refused() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(3);
    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let p = open(&members[0], 0);
    let result = commit(&env, rng, &mut members[0], vec![p]);
    assert!(refusal(result).contains("quorum of zero"));
}

/// A quorum above the participant count rejects the commit: the round
/// could never close.
#[test]
fn a_quorum_above_the_participants_is_refused() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(4);
    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let p = open(&members[0], 4);
    let result = commit(&env, rng, &mut members[0], vec![p]);
    assert!(refusal(result).contains("quorum above the participant count"));
}

/// A sealed round seals at its quorum of commitments: the participants
/// that opened them are fixed, so a later commitment is refused, and the
/// quorum of reveals closes the round.
#[test]
fn a_sealed_round_seals_at_its_quorum() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(5);
    let mut members = running(&env, rng, 2);

    // Close the open round, which leaves a sealed round with quorum 2.
    let p = {
        let [a, b, _] = &members[..] else {
            unreachable!()
        };
        contribute(0, &[(a, b"a"), (b, b"b")])
    };
    commit_all(&env, rng, &mut members, 0, vec![p]).expect("closes the open round");

    // Two commitments reach the seal.
    let (nonce, body) = (vec![0u8; ops().hash_len()], b"sealed".to_vec());
    let sealing = {
        let [a, b, _] = &members[..] else {
            unreachable!()
        };
        let commitments = [a, b]
            .into_iter()
            .map(|m| {
                let c = m.seal(RUN, 1, &nonce, &body);
                m.signed(RUN, 1, PkOperation::Commit, &c)
            })
            .collect();
        PkUpdate::Commit {
            run_id: RUN.to_vec(),
            commitments,
        }
        .proposal()
        .expect("encodes")
    };
    commit_all(&env, rng, &mut members, 0, vec![sealing]).expect("seals the round");

    // The third participant is too late: the seal is reached.
    let late = {
        let [_, _, c] = &members[..] else {
            unreachable!()
        };
        let commitment = c.seal(RUN, 1, &nonce, &body);
        PkUpdate::Commit {
            run_id: RUN.to_vec(),
            commitments: vec![c.signed(RUN, 1, PkOperation::Commit, &commitment)],
        }
        .proposal()
        .expect("encodes")
    };
    let result = commit(&env, rng, &mut members[0], vec![late]);
    assert!(refusal(result).contains("sealed"));

    // The quorum of reveals completes the run.
    let opening = {
        let [a, b, _] = &members[..] else {
            unreachable!()
        };
        PkUpdate::Reveal {
            run_id: RUN.to_vec(),
            reveals: [a, b]
                .into_iter()
                .map(|m| PkReveal {
                    leaf_index: m.leaf(),
                    nonce: nonce.clone(),
                    body: body.clone(),
                })
                .collect(),
        }
        .proposal()
        .expect("encodes")
    };
    let found = commit_outcomes_with(profiles(), &env, rng, &mut members, 0, vec![opening]);
    let [Outcome::Completed(_)] = &found[..] else {
        panic!("the run completed: {found:?}")
    };
}

/// Every round records the epoch it was appended in: the first round the
/// run's own, a later round the epoch of the commit that closed the one
/// before it.
#[test]
fn a_round_records_the_epoch_it_opened_in() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(6);
    let mut members = running(&env, rng, 3);

    let run = pk_run(&members[0], RUN).expect("the run is open");
    assert_eq!(run.rounds[0].opened, run.opened);
    let opened = run.opened;

    let p = {
        let [a, b, c] = &members[..] else {
            unreachable!()
        };
        contribute(0, &[(a, b"a"), (b, b"b"), (c, b"c")])
    };
    commit_all(&env, rng, &mut members, 0, vec![p]).expect("closes the first round");

    let run = pk_run(&members[0], RUN).expect("the run is open");
    assert_eq!(
        run.rounds[0].opened, opened,
        "the first round keeps its epoch"
    );
    assert!(
        run.rounds[1].opened > opened,
        "the second round opened later: {} is not after {opened}",
        run.rounds[1].opened
    );
}

/// An open carrying an extension is refused, because this implementation
/// supports no extension type. A member refuses rather than ignores, so
/// that members never apply different rules to one run.
#[test]
fn an_unsupported_extension_is_refused() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(7);
    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let extension = RunExtension {
        extension_type: 1,
        extension_data: b"whatever".to_vec(),
    };
    let p = open_with(&members[0], vec![3], vec![extension]);
    let result = commit(&env, rng, &mut members[0], vec![p]);
    assert!(refusal(result).contains("extension type that is not supported"));
}

/// Two extensions of one type are refused before the type itself is
/// considered, so a duplicate is caught even once a type is supported.
#[test]
fn a_duplicate_extension_type_is_refused() {
    let registry = registry_with(profiles());
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(8);
    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let twice = vec![
        RunExtension {
            extension_type: 7,
            extension_data: vec![],
        },
        RunExtension {
            extension_type: 7,
            extension_data: vec![1],
        },
    ];
    let p = open_with(&members[0], vec![3], twice);
    let result = commit(&env, rng, &mut members[0], vec![p]);
    assert!(refusal(result).contains("duplicate extension type"));
}

/// [`Quorum::All`] and an explicit quorum of the participant count mean
/// the same round.
#[test]
fn all_is_the_participant_count() {
    assert_eq!(Round::all(RoundKind::Open).quorum, Quorum::All);
    assert_eq!(Round::of(RoundKind::Open, 3).quorum, Quorum::Of(3));
}
