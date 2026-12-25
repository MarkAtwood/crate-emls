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

/// An open of [`RUN`] over `participants` (empty for all), with values up
/// to 8 bytes, signed by `m`.
fn open_signed(m: &Member, participants: Vec<u32>) -> RunOpen {
    m.cr_open(
        RUN,
        RunOpen {
            sender: 0,
            context: b"who presents first".to_vec(),
            participants,
            max_value_length: 8,
            deadline: DEADLINE,
            extensions: vec![],
            signature: vec![],
        },
    )
}

/// The proposal that carries `open` for [`RUN`].
fn open_proposal(open: RunOpen) -> Proposal {
    RunUpdate::Open {
        run_id: RUN.to_vec(),
        open,
    }
    .proposal()
    .expect("encodes")
}

/// An open update for [`RUN`] over `participants` (empty for all), signed
/// by `m`, which must be the member that sends the commit carrying it.
fn open(m: &Member, participants: Vec<u32>) -> Proposal {
    open_proposal(open_signed(m, participants))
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
fn abort(m: &Member, time_proof: &[u8]) -> Proposal {
    RunUpdate::Abort {
        run_id: RUN.to_vec(),
        abort: m.cr_abort(RUN, time_proof),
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
    let p = open(&members[0], vec![]);
    commit_all(env, rng, &mut members, 0, vec![p]).expect("opens");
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
        let p = open(m, participants);
        assert_eq!(refusal(commit(&env, rng, m, vec![p])), reason);
    }
    let two = vec![open(m, vec![0, 1]), open(m, vec![1, 2])];
    assert_eq!(
        refusal(commit(&env, rng, m, two)),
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
    // Built after the commit above, so each is signed for the epoch the
    // commit carrying it is sent in.
    let early_abort = abort(&members[0], b"");
    let proof_abort = abort(&members[0], b"proof");
    assert_eq!(
        refusal(commit(&early, rng, &mut members[0], vec![early_abort])),
        "an abort before the run's deadline"
    );
    assert_eq!(
        refusal(commit(&late, rng, &mut members[0], vec![proof_abort])),
        "an abort with a time proof, which is not supported"
    );
    let snapshot = Snapshot::of(&members[1]);
    let plain = abort(&members[0], b"");
    let proposals = commit_all(&late, rng, &mut members, 0, vec![plain]).expect("aborts");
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
        extensions: vec![],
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
    let p = open(&members[1], vec![]);
    commit_all(&env, rng, &mut members, 1, vec![p]).expect("reopens");
    assert_ne!(members[0].cr_run(RUN).opened, first);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[1], vec![commits(vec![old])])),
        "a commitment whose signature does not verify"
    );
    let fresh = vec![inputs[0].commitment(&members[0])];
    commit_all(&env, rng, &mut members, 1, vec![commits(fresh)]).expect("commits");
}

/// An open of run `run_id` over every member, signed by `m`.
fn open_id(m: &Member, run_id: &[u8]) -> Proposal {
    RunUpdate::Open {
        run_id: run_id.to_vec(),
        open: m.cr_open(
            run_id,
            RunOpen {
                sender: 0,
                context: b"many".to_vec(),
                participants: vec![],
                max_value_length: 8,
                deadline: DEADLINE,
                extensions: vec![],
                signature: vec![],
            },
        ),
    }
    .proposal()
    .expect("encodes")
}

/// An open carries a signature, so a member that is not the sender cannot
/// open a run and nor can anyone outside the group. The draft requires it
/// because AppDataUpdate processing hands the component the update and not
/// the proposal's sender, and because an external sender may send one.
#[test]
fn an_open_is_signed_by_the_member_that_sends_it() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(11);
    let mut members = group(&env, rng, 3, context_extensions(&[]));

    // A signature that does not verify.
    let mut forged = open_signed(&members[0], vec![]);
    forged.signature = vec![0; forged.signature.len()];
    let p = open_proposal(forged);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "a signature that does not verify"
    );

    // Member 1 signs it, member 0 sends it: the signer is not the sender.
    let others = open_signed(&members[1], vec![]);
    let p = open_proposal(others);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "an operation signed by a member that did not send it"
    );

    // Signed and sent by the same member, it opens.
    let p = open(&members[0], vec![]);
    commit_all(&env, rng, &mut members, 0, vec![p]).expect("opens");
}

/// An abort is signed the same way, so a party that is not a member cannot
/// end a run it is not in.
#[test]
fn an_abort_is_signed_by_the_member_that_sends_it() {
    let registry = registry();
    let late = env(&registry, DEADLINE + 1);
    let rng = &mut TestRng::new(12);
    let (mut members, _) = running(&late, rng, false);

    let mut forged = members[0].cr_abort(RUN, b"");
    forged.signature = vec![0; forged.signature.len()];
    let p = RunUpdate::Abort {
        run_id: RUN.to_vec(),
        abort: forged,
    }
    .proposal()
    .expect("encodes");
    assert_eq!(
        refusal(commit(&late, rng, &mut members[0], vec![p])),
        "a signature that does not verify"
    );

    let p = RunUpdate::Abort {
        run_id: RUN.to_vec(),
        abort: members[1].cr_abort(RUN, b""),
    }
    .proposal()
    .expect("encodes");
    assert_eq!(
        refusal(commit(&late, rng, &mut members[0], vec![p])),
        "an operation signed by a member that did not send it"
    );
}

/// The run list is bounded, so a member that may open a run cannot grow
/// the state every member replicates without limit.
#[test]
fn the_run_list_is_bounded() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(13);
    let mut members = group(&env, rng, 3, context_extensions(&[]));

    // Sixteen runs in one commit is the bound exactly.
    let full: Vec<Proposal> = (0u8..16)
        .map(|i| open_id(&members[0], &[b'r', i]))
        .collect();
    commit_all(&env, rng, &mut members, 0, full).expect("opens sixteen");

    let one_more = open_id(&members[0], b"r16");
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![one_more])),
        "more concurrent runs than the bound allows"
    );
}
