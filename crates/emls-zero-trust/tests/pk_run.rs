//! The public key run component's own rules, with a test profile of a
//! turn round, a sealed round and an open round: round order, signatures,
//! sealed-round commitments, the rule that a closing commit carries
//! nothing more for its run, complaints, aborts and failures.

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
use emls_zero_trust::commit_reveal::new_nonce;
use emls_zero_trust::pk_run::{
    Check, Next, Outcome, PkComplaint, PkOpen, PkOperation, PkReveal, PkRunState, PkUpdate,
    Profile, Round, RoundKind, complaint_data,
};

/// The test profile's number.
const STEPS: u16 = 0x7001;

/// The run every test opens.
const RUN: &[u8] = b"pk run";

/// The deadline of every test's run.
const DEADLINE: u64 = 1000;

/// A profile of three rounds: a turn round, a sealed round and an open
/// round. It refuses the body `b"bad"`, fails the run if the last round
/// holds `b"fail"`, and accepts a complaint whose evidence is
/// `b"guilty"`.
#[derive(Debug)]
struct Steps;

impl Profile for Steps {
    fn number(&self) -> u16 {
        STEPS
    }

    fn open(&self, parameters: &[u8], _: usize) -> Result<Round, Refusal> {
        if !parameters.is_empty() {
            return Err("parameters for a profile that has none".into());
        }
        Ok(Round::all(RoundKind::Turn))
    }

    fn check(&self, _: &Check<'_>, _: &PkRunState, _: usize, body: &[u8]) -> Result<(), Refusal> {
        if body == b"bad" {
            return Err("a bad body".into());
        }
        Ok(())
    }

    fn complaint(
        &self,
        _: &Check<'_>,
        _: &PkRunState,
        _: usize,
        _: usize,
        evidence: &[u8],
    ) -> Result<(), Refusal> {
        if evidence != b"guilty" {
            return Err("no evidence".into());
        }
        Ok(())
    }

    fn close(&self, run: &PkRunState) -> Result<Next, Refusal> {
        Ok(match run.rounds.len() {
            1 => Next::Round(Round::all(RoundKind::Sealed)),
            2 => Next::Round(Round::all(RoundKind::Open)),
            _ if run.current().slots.iter().any(|s| s.body == b"fail") => Next::Failed,
            _ => Next::Done,
        })
    }
}

/// A registry with the test profile.
fn registry() -> emls::registry::Registry {
    registry_with(vec![Arc::new(Steps)])
}

/// The profiles the outcomes are computed with.
fn profiles() -> Vec<Arc<dyn Profile>> {
    vec![Arc::new(Steps)]
}

/// An open update for [`RUN`] of `profile` over every member.
fn open(m: &Member, profile: u16) -> Proposal {
    open_as(m, RUN, profile)
}

/// An open update for run `run_id` of `profile` over every member.
fn open_as(m: &Member, run_id: &[u8], profile: u16) -> Proposal {
    PkUpdate::Open {
        run_id: run_id.to_vec(),
        open: m.pk_open(
            run_id,
            PkOpen {
                sender: 0,
                profile,
                context: b"steps".to_vec(),
                participants: vec![],
                parameters: vec![],
                deadline: DEADLINE,
                extensions: vec![],
                signature: vec![],
            },
        ),
    }
    .proposal()
    .expect("encodes")
}

/// A contribute update for [`RUN`] with each member's body, signed for
/// round `round`.
fn contribute(round: u32, bodies: &[(&Member, &[u8])]) -> Proposal {
    common::contribute(RUN, round, bodies.iter().copied())
}

/// A sealed body: its nonce and the body.
struct Sealed {
    /// The nonce.
    nonce: Vec<u8>,
    /// The body.
    body: Vec<u8>,
}

impl Sealed {
    /// `m`'s signed commitment to the body in round 1.
    fn commitment(&self, m: &Member) -> emls_zero_trust::pk_run::PkSigned {
        let c = m.seal(RUN, 1, &self.nonce, &self.body);
        m.signed(RUN, 1, PkOperation::Commit, &c)
    }

    /// `m`'s reveal.
    fn reveal(&self, m: &Member) -> PkReveal {
        PkReveal {
            leaf_index: m.leaf(),
            nonce: self.nonce.clone(),
            body: self.body.clone(),
        }
    }
}

/// A commit update for [`RUN`].
fn commits(commitments: Vec<emls_zero_trust::pk_run::PkSigned>) -> Proposal {
    PkUpdate::Commit {
        run_id: RUN.to_vec(),
        commitments,
    }
    .proposal()
    .expect("encodes")
}

/// A reveal update for [`RUN`].
fn reveals(reveals: Vec<PkReveal>) -> Proposal {
    PkUpdate::Reveal {
        run_id: RUN.to_vec(),
        reveals,
    }
    .proposal()
    .expect("encodes")
}

/// `by`'s complaint against `accused` with `evidence` in round `round`.
fn complain(by: &Member, accused: u32, evidence: &[u8], round: u32) -> Proposal {
    let data = complaint_data(accused, evidence).expect("encodes");
    let content = by.content(RUN, round, PkOperation::Complain, &data);
    PkUpdate::Complain {
        run_id: RUN.to_vec(),
        complaint: PkComplaint {
            leaf_index: by.leaf(),
            accused,
            evidence: evidence.to_vec(),
            signature: by.sign(&content),
        },
    }
    .proposal()
    .expect("encodes")
}

/// An abort update for [`RUN`].
fn abort(m: &Member) -> Proposal {
    PkUpdate::Abort {
        run_id: RUN.to_vec(),
        abort: m.pk_abort(RUN, b""),
    }
    .proposal()
    .expect("encodes")
}

/// The run [`RUN`] as member `m` holds it.
fn run(m: &Member) -> Option<PkRunState> {
    pk_run(m, RUN)
}

/// Commits `proposals` as member `by` and returns the outcomes member 0
/// computes.
fn commit_outcomes(
    env: &emls::Env<'_>,
    rng: &mut TestRng,
    members: &mut [Member],
    by: usize,
    proposals: Vec<Proposal>,
) -> Vec<Outcome> {
    commit_outcomes_with(profiles(), env, rng, members, by, proposals)
}

/// Three members with [`RUN`] open and, if `turned`, its turn round
/// closed.
fn running(env: &emls::Env<'_>, rng: &mut TestRng, turned: bool) -> Vec<Member> {
    let mut members = group(env, rng, 3, context_extensions(&[]));
    let p = open(&members[0], STEPS);
    commit_all(env, rng, &mut members, 0, vec![p]).expect("opens");
    if turned {
        let [a, b, c] = &members[..] else {
            unreachable!()
        };
        let p = contribute(0, &[(a, b"a0"), (b, b"b0"), (c, b"c0")]);
        commit_all(env, rng, &mut members, 0, vec![p]).expect("closes the turn round");
    }
    members
}

/// The bodies of every slot of each of `run`'s rounds.
fn bodies(run: &PkRunState) -> Vec<Vec<Vec<u8>>> {
    run.rounds
        .iter()
        .map(|r| r.slots.iter().map(|s| s.body.clone()).collect())
        .collect()
}

/// A run passes through its three rounds: the turn round takes bodies in
/// the participants' order only, the sealed round takes commitments and
/// then, in a later commit, reveals, and the open round's last body
/// completes the run, whose state every outcome carries.
#[test]
fn a_run_passes_through_its_rounds() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(1);
    let mut members = running(&env, rng, false);
    let [a, b, c] = &members[..] else {
        unreachable!()
    };
    let (pa, pb, pc) = (
        contribute(0, &[(a, b"a0")]),
        contribute(0, &[(b, b"b0")]),
        contribute(0, &[(c, b"c0")]),
    );
    assert_eq!(
        refusal(commit(&env, rng, &mut members[1], vec![pb.clone()])),
        "a contribution out of turn"
    );
    commit_all(&env, rng, &mut members, 1, vec![pa, pb]).expect("contributes");
    let found = commit_outcomes(&env, rng, &mut members, 2, vec![pc]);
    let [Outcome::RoundClosed(closed)] = found.as_slice() else {
        panic!("a closed round: {found:?}")
    };
    assert_eq!(
        bodies(closed),
        vec![vec![b"a0".to_vec(), b"b0".to_vec(), b"c0".to_vec()]]
    );

    let sealed: Vec<Sealed> = [&b"a1"[..], b"b1", b"c1"]
        .iter()
        .map(|b| Sealed {
            nonce: new_nonce(ops(), rng).expect("random"),
            body: b.to_vec(),
        })
        .collect();
    let early = contribute(1, &[(&members[0], b"a1")]);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![early])),
        "a contribution to a sealed round"
    );
    let [a, b, c] = &members[..] else {
        unreachable!()
    };
    let all = commits(vec![
        sealed[0].commitment(a),
        sealed[1].commitment(b),
        sealed[2].commitment(c),
    ]);
    let first = reveals(vec![sealed[0].reveal(a)]);
    assert_eq!(
        refusal(commit(
            &env,
            rng,
            &mut members[0],
            vec![all.clone(), first.clone()]
        )),
        "a reveal in a round not committed to before the commit"
    );
    commit_all(&env, rng, &mut members, 0, vec![all]).expect("commits");
    let [a, b, c] = &members[..] else {
        unreachable!()
    };
    let rest = reveals(vec![sealed[1].reveal(b), sealed[2].reveal(c)]);
    let wrong = reveals(vec![PkReveal {
        body: b"other".to_vec(),
        ..sealed[0].reveal(a)
    }]);
    let again = reveals(vec![
        sealed[0].reveal(a),
        sealed[1].reveal(b),
        sealed[2].reveal(c),
        sealed[0].reveal(a),
    ]);
    for (proposal, reason) in [
        (wrong, "a reveal that does not match its commitment"),
        (
            again,
            "a contribution in the commit that closed the run's round",
        ),
    ] {
        assert_eq!(
            refusal(commit(&env, rng, &mut members[0], vec![proposal])),
            reason
        );
    }
    commit_all(&env, rng, &mut members, 0, vec![first, rest]).expect("reveals");
    assert_eq!(run(&members[0]).expect("open").rounds.len(), 3);

    let [a, b, c] = &members[..] else {
        unreachable!()
    };
    let last = contribute(2, &[(c, b"c2"), (a, b"a2"), (b, b"b2")]);
    let found = commit_outcomes(&env, rng, &mut members, 1, vec![last]);
    let [Outcome::Completed(done)] = found.as_slice() else {
        panic!("a completed run: {found:?}")
    };
    assert_eq!(
        bodies(done)[2],
        vec![b"a2".to_vec(), b"b2".to_vec(), b"c2".to_vec()]
    );
    assert_eq!(run(&members[2]), None);
}

/// A commit that closes a round carries nothing more for the run: neither
/// a body after the closing one in the same update, nor an update for the
/// next round.
#[test]
fn a_closing_commit_carries_nothing_more_for_the_run() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(2);
    let mut members = running(&env, rng, false);
    let [a, b, c] = &members[..] else {
        unreachable!()
    };
    let extra = contribute(0, &[(a, b"a0"), (b, b"b0"), (c, b"c0"), (a, b"again")]);
    let next = commits(vec![a.signed(RUN, 1, PkOperation::Commit, &[7; 32])]);
    let closing = contribute(0, &[(a, b"a0"), (b, b"b0"), (c, b"c0")]);
    for proposals in [vec![extra], vec![closing, next]] {
        assert_eq!(
            refusal(commit(&env, rng, &mut members[0], proposals)),
            "a contribution in the commit that closed the run's round"
        );
    }
}

/// The profile's check, the participant's signature, and the round its
/// signature names are all required of a body.
#[test]
fn bodies_are_checked_and_signed_for_their_round() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(3);
    let mut members = running(&env, rng, false);
    let a = &members[0];
    let mut forged = a.signed(RUN, 0, PkOperation::Contribute, b"a0");
    forged.signature = members[1]
        .signed(RUN, 0, PkOperation::Contribute, b"a0")
        .signature;
    let cases = [
        (contribute(0, &[(a, b"bad")]), "a bad body"),
        (
            contribute(1, &[(a, b"a0")]),
            "a contribution whose signature does not verify",
        ),
        (
            PkUpdate::Contribute {
                run_id: RUN.to_vec(),
                bodies: vec![forged],
            }
            .proposal()
            .expect("encodes"),
            "a contribution whose signature does not verify",
        ),
        (
            open_as(&members[0], b"other", 0x7002),
            "a run of an unknown profile",
        ),
        (open(&members[0], STEPS), "a run ID already in use"),
    ];
    for (proposal, reason) in cases {
        assert_eq!(
            refusal(commit(&env, rng, &mut members[0], vec![proposal])),
            reason
        );
    }
}

/// A complaint with the evidence the profile accepts aborts the run and
/// blames only the accused; one the profile rejects, or one not signed by
/// the complainer, is refused.
#[test]
fn a_valid_complaint_aborts_the_run_and_blames_the_accused() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(4);
    let mut members = running(&env, rng, true);
    let accused = members[2].leaf();
    let weak = complain(&members[0], accused, b"hearsay", 1);
    let stale = complain(&members[0], accused, b"guilty", 0);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[1], vec![weak])),
        "no evidence"
    );
    assert_eq!(
        refusal(commit(&env, rng, &mut members[1], vec![stale])),
        "a contribution whose signature does not verify"
    );
    let valid = complain(&members[0], accused, b"guilty", 1);
    let found = commit_outcomes(&env, rng, &mut members, 1, vec![valid]);
    let [Outcome::Aborted { blamed, .. }] = found.as_slice() else {
        panic!("an aborted run: {found:?}")
    };
    assert_eq!(blamed, &vec![accused]);
    assert_eq!(run(&members[0]), None);
}

/// An abort waits for the deadline; in a sealed round still missing
/// commitments it blames those without one.
#[test]
fn an_abort_in_a_sealed_round_blames_missing_commitments() {
    let registry = registry();
    let early = env(&registry, DEADLINE);
    let late = env(&registry, DEADLINE + 1);
    let rng = &mut TestRng::new(5);
    let mut members = running(&early, rng, true);
    let sealed = Sealed {
        nonce: new_nonce(ops(), rng).expect("random"),
        body: b"b1".to_vec(),
    };
    let one = commits(vec![sealed.commitment(&members[1])]);
    commit_all(&early, rng, &mut members, 1, vec![one]).expect("commits");
    // Built after the commit above, so it is signed for the epoch the
    // commit carrying it is sent in.
    let early_abort = abort(&members[0]);
    assert_eq!(
        refusal(commit(&early, rng, &mut members[0], vec![early_abort])),
        "an abort before the run's deadline"
    );
    let late_abort = abort(&members[0]);
    let found = commit_outcomes(&late, rng, &mut members, 0, vec![late_abort]);
    let [Outcome::Aborted { blamed, .. }] = found.as_slice() else {
        panic!("an aborted run: {found:?}")
    };
    assert_eq!(blamed, &vec![members[0].leaf(), members[2].leaf()]);
}

/// A profile that fails the run when a round closes removes it with no
/// one blamed.
#[test]
fn a_profile_can_fail_a_run() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(6);
    let mut members = running(&env, rng, true);
    let sealed: Vec<Sealed> = (0..3)
        .map(|_| Sealed {
            nonce: new_nonce(ops(), rng).expect("random"),
            body: b"x".to_vec(),
        })
        .collect();
    let all = commits(
        members
            .iter()
            .zip(&sealed)
            .map(|(m, s)| s.commitment(m))
            .collect(),
    );
    commit_all(&env, rng, &mut members, 0, vec![all]).expect("commits");
    let all = reveals(
        members
            .iter()
            .zip(&sealed)
            .map(|(m, s)| s.reveal(m))
            .collect(),
    );
    commit_all(&env, rng, &mut members, 0, vec![all]).expect("reveals");
    let [a, b, c] = &members[..] else {
        unreachable!()
    };
    let last = contribute(2, &[(a, b"ok"), (b, b"fail"), (c, b"ok")]);
    let found = commit_outcomes(&env, rng, &mut members, 0, vec![last]);
    assert!(
        matches!(found.as_slice(), [Outcome::Failed(_)]),
        "{found:?}"
    );
    assert_eq!(run(&members[1]), None);
}

/// A run that reuses the ID of a run that ended does not accept that
/// run's signed bodies: they bind the epoch the old run opened in.
#[test]
fn a_reused_run_id_refuses_the_old_runs_bodies() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(7);
    let mut members = running(&env, rng, false);
    let first = run(&members[0]).expect("open").opened;
    let old = contribute(0, &[(&members[0], b"a0")]);
    commit_all(&env, rng, &mut members, 0, vec![old.clone()]).expect("contributes");
    let valid = complain(&members[0], members[2].leaf(), b"guilty", 0);
    commit_all(&env, rng, &mut members, 1, vec![valid]).expect("aborts");
    let p = open(&members[1], STEPS);
    commit_all(&env, rng, &mut members, 1, vec![p]).expect("reopens");
    assert_ne!(run(&members[0]).expect("open").opened, first);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[1], vec![old])),
        "a contribution whose signature does not verify"
    );
}

/// A profile's check can be run outside a group with [`Check::new`].
#[test]
fn a_profile_can_be_checked_outside_a_group() {
    let check = Check::new(ops(), b"group");
    let state = PkRunState {
        profile: STEPS,
        run_id: RUN.to_vec(),
        opened: 0,
        context: vec![],
        parameters: vec![],
        deadline: DEADLINE,
        extensions: vec![],
        participants: vec![],
        rounds: vec![],
    };
    assert!(Steps.check(&check, &state, 0, b"good").is_ok());
    assert!(Steps.check(&check, &state, 0, b"bad").is_err());
}

/// Two profiles with the same number are a registration mistake, which
/// the component refuses to build rather than keep only one of them.
#[test]
#[should_panic(expected = "profile numbers should be unique")]
fn duplicate_profile_numbers_are_refused() {
    let _ = emls_zero_trust::pk_run::component(vec![
        Arc::new(Steps) as Arc<dyn Profile>,
        Arc::new(Steps),
    ]);
}
