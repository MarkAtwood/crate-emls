//! Commit-reveal runs in a group of three: a run completes with the same
//! values and output for every member, and each rule of the draft refuses
//! the commit that breaks it.

extern crate alloc;

mod common;

use common::{
    GROUP_ID, Member, Snapshot, commit, commit_all, context_extensions, create, env, group, join,
    key_package, ops, refusal, registry,
};
use emls::messages::Proposal;
use emls_codec::Encode;
use emls_test_vectors::TestRng;
use emls_zero_trust::commit_reveal::{
    COMMIT_REVEAL, Completed, Outcome, RunCommitment, RunList, RunOpen, RunParticipant, RunReveal,
    RunState, RunUpdate, commitment, commitment_content, new_nonce, outcomes,
};

/// The run every test opens.
const RUN: &[u8] = b"run 1";

/// The deadline every test's run has.
const DEADLINE: u64 = 1000;

/// An open update for [`RUN`] over `participants` (empty for all), with
/// values up to 8 bytes.
fn open(participants: Vec<u32>) -> Proposal {
    RunUpdate::Open {
        run_id: RUN.to_vec(),
        open: RunOpen {
            context: b"who presents first".to_vec(),
            participants,
            max_value_length: 8,
            deadline: DEADLINE,
        },
    }
    .proposal()
    .expect("encodes")
}

/// A participant's secret input: its nonce and value.
struct Input {
    /// The nonce.
    nonce: Vec<u8>,
    /// The value.
    value: Vec<u8>,
}

impl Input {
    /// A fresh nonce and `value`.
    fn new(rng: &mut TestRng, value: &[u8]) -> Self {
        Self {
            nonce: new_nonce(ops(), rng).expect("random"),
            value: value.to_vec(),
        }
    }

    /// `m`'s signed commitment to the input.
    fn commitment(&self, m: &Member) -> RunCommitment {
        let run = m.cr_run(RUN);
        let c =
            commitment(ops(), GROUP_ID, &run, m.leaf(), &self.nonce, &self.value).expect("encodes");
        let content = commitment_content(GROUP_ID, &run, m.leaf(), &c).expect("encodes");
        RunCommitment {
            leaf_index: m.leaf(),
            signature: m.sign(&content),
            commitment: c,
        }
    }

    /// `m`'s reveal of the input.
    fn reveal(&self, m: &Member) -> RunReveal {
        RunReveal {
            leaf_index: m.leaf(),
            nonce: self.nonce.clone(),
            value: self.value.clone(),
        }
    }
}

/// A commit update for [`RUN`].
fn commits(commitments: Vec<RunCommitment>) -> Proposal {
    RunUpdate::Commit {
        run_id: RUN.to_vec(),
        commitments,
    }
    .proposal()
    .expect("encodes")
}

/// A reveal update for [`RUN`].
fn reveals(reveals: Vec<RunReveal>) -> Proposal {
    RunUpdate::Reveal {
        run_id: RUN.to_vec(),
        reveals,
    }
    .proposal()
    .expect("encodes")
}

/// An abort update for [`RUN`], with `time_proof`.
fn abort(time_proof: &[u8]) -> Proposal {
    RunUpdate::Abort {
        run_id: RUN.to_vec(),
        time_proof: time_proof.to_vec(),
    }
    .proposal()
    .expect("encodes")
}

/// The run list member `m` holds.
fn runs(m: &Member) -> RunList {
    RunList::from_extensions(&m.group.state().context().extensions).expect("decodes")
}

/// Three members with [`RUN`] open over all of them, and their inputs,
/// committed but not revealed if `seal`.
fn running(env: &emls::Env<'_>, rng: &mut TestRng, seal: bool) -> (Vec<Member>, Vec<Input>) {
    let mut members = group(env, rng, 3, context_extensions(&[]));
    commit_all(env, rng, &mut members, 0, vec![open(vec![])]).expect("opens");
    let inputs: Vec<Input> = [&b"rock"[..], b"paper", b"scissors"]
        .iter()
        .map(|v| Input::new(rng, v))
        .collect();
    if seal {
        let all = members
            .iter()
            .zip(&inputs)
            .map(|(m, i)| i.commitment(m))
            .collect();
        commit_all(env, rng, &mut members, 1, vec![commits(all)]).expect("seals");
    }
    (members, inputs)
}

/// A run over every member completes: each commits, one member carries
/// another's signed commitment, and after the seal each reveals. Every
/// member then has the same values and output, and the run is gone from
/// the run list.
#[test]
fn a_run_completes_with_the_same_output_for_every_member() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(1);
    let (mut members, inputs) = running(&env, rng, false);
    let open = runs(&members[0]);
    let run = open.run(RUN).expect("open");
    assert_eq!(run.participants.len(), 3);
    assert!(!run.is_sealed());

    let first = vec![inputs[0].commitment(&members[0])];
    commit_all(&env, rng, &mut members, 0, vec![commits(first)]).expect("commits");
    // Member 1 carries member 2's commitment along with its own.
    let rest = vec![
        inputs[1].commitment(&members[1]),
        inputs[2].commitment(&members[2]),
    ];
    commit_all(&env, rng, &mut members, 1, vec![commits(rest)]).expect("seals");
    assert!(runs(&members[2]).run(RUN).expect("open").is_sealed());

    let snapshots: Vec<Snapshot> = members.iter().map(Snapshot::of).collect();
    let all = members
        .iter()
        .zip(&inputs)
        .map(|(m, i)| i.reveal(m))
        .collect();
    let proposals = commit_all(&env, rng, &mut members, 2, vec![reveals(all)]).expect("completes");
    assert!(runs(&members[0]).runs.is_empty());

    let outputs: Vec<_> = snapshots
        .iter()
        .map(|s| {
            let found = outcomes(ops(), &s.before(), &proposals, 1).expect("valid");
            let [Outcome::Completed(done)] = found.as_slice() else {
                panic!("one completed run: {found:?}")
            };
            assert_eq!(done.run_id, RUN);
            assert_eq!(
                done.values,
                vec![
                    (0, b"rock".to_vec()),
                    (1, b"paper".to_vec()),
                    (2, b"scissors".to_vec())
                ]
            );
            done.output(ops(), b"order", b"", 32)
                .expect("derives")
                .as_bytes()
                .to_vec()
        })
        .collect();
    assert!(outputs.iter().all(|o| *o == outputs[0]));
}

/// A reveal in the commit that seals the run is refused: the run must be
/// sealed before the commit that carries a reveal.
#[test]
fn a_reveal_in_the_sealing_commit_is_refused() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(2);
    let (mut members, inputs) = running(&env, rng, false);
    let all = members
        .iter()
        .zip(&inputs)
        .map(|(m, i)| i.commitment(m))
        .collect();
    let reveal = vec![inputs[0].reveal(&members[0])];
    assert_eq!(
        refusal(commit(
            &env,
            rng,
            &mut members[0],
            vec![commits(all), reveals(reveal)]
        )),
        "a reveal for a run not sealed before the commit"
    );
}

/// A commitment whose signature is not the participant's, and a reveal
/// that does not open the participant's commitment, are refused; a
/// commitment copied from another participant is accepted, but cannot be
/// opened.
#[test]
fn commitments_are_signed_and_reveals_must_match() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(3);
    let (mut members, inputs) = running(&env, rng, false);
    let mut forged = inputs[1].commitment(&members[1]);
    forged.signature = inputs[1].commitment(&members[0]).signature;
    assert_eq!(
        refusal(commit(
            &env,
            rng,
            &mut members[0],
            vec![commits(vec![forged])]
        )),
        "a commitment whose signature does not verify"
    );

    // Member 2 copies member 0's commitment and signs it as its own.
    let mut copied = inputs[0].commitment(&members[0]);
    copied.leaf_index = members[2].leaf();
    let run = members[2].cr_run(RUN);
    let content =
        commitment_content(GROUP_ID, &run, copied.leaf_index, &copied.commitment).expect("encodes");
    copied.signature = members[2].sign(&content);
    let all = vec![
        inputs[0].commitment(&members[0]),
        inputs[1].commitment(&members[1]),
        copied,
    ];
    commit_all(&env, rng, &mut members, 0, vec![commits(all)]).expect("seals");
    let stolen = RunReveal {
        leaf_index: members[2].leaf(),
        ..inputs[0].reveal(&members[0])
    };
    assert_eq!(
        refusal(commit(
            &env,
            rng,
            &mut members[0],
            vec![reveals(vec![stolen])]
        )),
        "a reveal that does not match its commitment"
    );
}

/// Each rule about opening a run refuses its commit: a participant listed
/// twice, one that is not a member, fewer than two participants, and a run
/// ID already in use.
#[test]
fn opening_rules() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(4);
    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let m = &mut members[0];
    for (participants, reason) in [
        (vec![0, 1, 1], "a participant listed twice"),
        (vec![0, 7], "a participant that is not a member"),
        (vec![2], "a run with fewer than two participants"),
    ] {
        assert_eq!(
            refusal(commit(&env, rng, m, vec![open(participants)])),
            reason
        );
    }
    assert_eq!(
        refusal(commit(
            &env,
            rng,
            m,
            vec![open(vec![0, 1]), open(vec![1, 2])]
        )),
        "a run ID already in use"
    );
}

/// A value longer than the run allows is refused, and so is a second
/// commitment from one participant.
#[test]
fn values_and_commitments_are_bounded() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(5);
    let (mut members, _) = running(&env, rng, false);
    let long = Input::new(rng, b"too long!");
    let short = Input::new(rng, b"ok");
    let c = short.commitment(&members[0]);
    assert_eq!(
        refusal(commit(
            &env,
            rng,
            &mut members[0],
            vec![commits(vec![c.clone(), c.clone()])]
        )),
        "a participant that has already committed"
    );
    let all = vec![
        long.commitment(&members[0]),
        short.commitment(&members[1]),
        short.commitment(&members[2]),
    ];
    commit_all(&env, rng, &mut members, 0, vec![commits(all)]).expect("seals");
    let reveal = vec![long.reveal(&members[0])];
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![reveals(reveal)])),
        "a value longer than the run allows"
    );
}

/// An abort is refused until the member's clock is past the deadline;
/// after it, an abort before the seal blames those with no commitment,
/// and one after the seal blames those that have not revealed. An abort
/// with a time proof is refused, since no time source is supported.
#[test]
fn aborts_wait_for_the_deadline_and_blame_who_held_up_the_run() {
    let registry = registry();
    let early = env(&registry, DEADLINE);
    let late = env(&registry, DEADLINE + 1);
    let rng = &mut TestRng::new(6);

    let (mut members, inputs) = running(&early, rng, false);
    let first = vec![inputs[0].commitment(&members[0])];
    commit_all(&early, rng, &mut members, 0, vec![commits(first)]).expect("commits");
    assert_eq!(
        refusal(commit(&early, rng, &mut members[0], vec![abort(b"")])),
        "an abort before the run's deadline"
    );
    assert_eq!(
        refusal(commit(&late, rng, &mut members[0], vec![abort(b"proof")])),
        "an abort with a time proof, which is not supported"
    );
    let snapshot = Snapshot::of(&members[1]);
    let proposals = commit_all(&late, rng, &mut members, 0, vec![abort(b"")]).expect("aborts");
    let found = outcomes(ops(), &snapshot.before(), &proposals, DEADLINE + 1).expect("valid");
    assert_eq!(
        found,
        vec![Outcome::Aborted {
            run_id: RUN.to_vec(),
            context: b"who presents first".to_vec(),
            sealed: false,
            blamed: vec![1, 2],
        }]
    );
    assert!(runs(&members[2]).runs.is_empty());

    let (mut members, inputs) = running(&late, rng, true);
    let one = vec![inputs[1].reveal(&members[1])];
    commit_all(&late, rng, &mut members, 1, vec![reveals(one)]).expect("reveals");
    let blamed = runs(&members[0]).run(RUN).expect("open").blamed();
    assert_eq!(blamed, vec![0, 2]);
}

/// The leaf signature key a participant had when the run opened signs its
/// commitment: after it leaves and a new member takes its leaf, the new
/// member's signature is refused.
#[test]
fn a_new_member_at_a_participants_leaf_cannot_commit_for_it() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(7);
    let (mut members, inputs) = running(&env, rng, false);
    let gone = members.pop().expect("three members");
    let remove = Proposal::Remove(gone.group.own_leaf());
    let (add, (kp, sig)) = key_package(&env, rng, 3);
    commit_all(&env, rng, &mut members, 0, vec![remove]).expect("removes");
    let out = commit(&env, rng, &mut members[0], vec![add]).expect("adds");
    let _ = members[0].group.merge(out.staged).expect("merges");
    let _ = members[1]
        .group
        .process(&env, &out.message, &emls::group::NoPsks)
        .expect("follows");
    let newcomer = join(&env, &out.welcome.expect("a Welcome"), kp, sig).expect("joins");
    assert_eq!(newcomer.leaf(), gone.leaf());
    // The run, opened before the newcomer joined, came with the Welcome.
    assert_eq!(runs(&newcomer), runs(&members[0]));
    assert_eq!(
        refusal(commit(
            &env,
            rng,
            &mut members[0],
            vec![commits(vec![inputs[2].commitment(&newcomer)])]
        )),
        "a commitment whose signature does not verify"
    );
}

/// A commit that removes the run list while a run is open is refused, and
/// a group cannot be created with a run list that breaks the draft's
/// invariants.
#[test]
fn the_run_list_is_guarded() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(8);
    let (mut members, _) = running(&env, rng, false);
    let remove = Proposal::Other {
        proposal_type: emls_extensions::APP_DATA_UPDATE,
        body: emls_extensions::AppDataUpdate {
            component_id: COMMIT_REVEAL,
            op: emls_extensions::AppDataOperation::Remove,
        }
        .to_bytes()
        .expect("encodes"),
    };
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![remove])),
        "a commit that removes the run list while runs are open"
    );

    let mut lonely = runs(&members[0]);
    lonely.runs[0].participants.truncate(1);
    let state = vec![(COMMIT_REVEAL, lonely.to_bytes().expect("encodes"))];
    assert_eq!(
        refusal(create(&env, rng, context_extensions(&state))),
        "a run whose participants are not sorted, unique and at least two"
    );
}

/// A completed run of one participant, for the derivations.
fn completed(seed: u64) -> Completed {
    let rng = &mut TestRng::new(seed);
    let run = RunState {
        run_id: RUN.to_vec(),
        opened: 0,
        context: vec![],
        max_value_length: 0,
        deadline: DEADLINE,
        participants: vec![RunParticipant {
            leaf_index: 0,
            signature_key: vec![],
            commitment: vec![],
            nonce: new_nonce(ops(), rng).expect("random"),
            value: vec![],
        }],
    };
    Completed::from_run(ops(), GROUP_ID, run).expect("complete")
}

/// Uniform integers are refused outside 1 to 2^32 and fall below `n`
/// inside it; a shuffle is a permutation that depends on its label and
/// the run, and is the same for every member.
#[test]
fn derivations_stay_in_range() {
    let done = completed(1);
    for n in [0, (1 << 32) + 1] {
        assert!(done.integer(ops(), b"die", n).is_err(), "{n}");
    }
    for n in [1, 2, 6, 1 << 32] {
        for label in [&b"a"[..], b"b", b"c"] {
            assert!(done.integer(ops(), label, n).expect("draws") < n);
        }
    }
    let shuffled = |done: &Completed, label: &[u8]| {
        let mut order: Vec<u32> = (0..32).collect();
        done.shuffle(ops(), label, &mut order).expect("shuffles");
        order
    };
    let order = shuffled(&done, b"order");
    let mut sorted = order.clone();
    sorted.sort_unstable();
    assert_eq!(sorted, (0..32).collect::<Vec<_>>());
    assert_eq!(shuffled(&completed(1), b"order"), order);
    assert_ne!(shuffled(&done, b"other"), order);
    assert_ne!(shuffled(&completed(2), b"order"), order);
    let mut none: [u8; 0] = [];
    done.shuffle(ops(), b"order", &mut none).expect("shuffles");
}

/// A run that reuses the ID of a run that completed does not accept that
/// run's signed commitments: they bind the epoch the old run opened in,
/// so no participant can replay another's old commitment and then choose
/// its own input knowing the revealed value.
#[test]
fn a_reused_run_id_refuses_the_old_runs_commitments() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(9);
    let (mut members, inputs) = running(&env, rng, true);
    let first = members[0].cr_run(RUN).opened;
    let old = inputs[0].commitment(&members[0]);
    let all = members
        .iter()
        .zip(&inputs)
        .map(|(m, i)| i.reveal(m))
        .collect();
    commit_all(&env, rng, &mut members, 2, vec![reveals(all)]).expect("completes");
    commit_all(&env, rng, &mut members, 1, vec![open(vec![])]).expect("reopens");
    assert_ne!(members[0].cr_run(RUN).opened, first);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[1], vec![commits(vec![old])])),
        "a commitment whose signature does not verify"
    );
    let fresh = vec![inputs[0].commitment(&members[0])];
    commit_all(&env, rng, &mut members, 1, vec![commits(fresh)]).expect("commits");
}
