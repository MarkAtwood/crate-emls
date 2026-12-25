//! Secure sum runs in a group of three: the totals sum to the inputs, a
//! participant whose share does not decrypt complains with its seed and
//! the sender is blamed, and a complaint against a good share is refused.

extern crate alloc;

mod common;

use common::{
    GROUP_ID, Member, commit, commit_all, context_extensions, env, group, ops, pk_run, refusal,
    registry, seal_all,
};
use emls::messages::Proposal;
use emls_codec::Encode;
use emls_test_vectors::TestRng;
use emls_zero_trust::Error;
use emls_zero_trust::pk_run::{
    Outcome, PkComplaint, PkOpen, PkOperation, PkRunList, PkRunState, PkUpdate, complaint_data,
};
use emls_zero_trust::sum::{self, RunSecret, SECURE_SUM, SumParameters, SumShares};

/// The run every test opens.
const RUN: &[u8] = b"salaries";

/// The run [`RUN`] as member `m` holds it.
fn run(m: &Member) -> PkRunState {
    pk_run(m, RUN).expect("open")
}

/// A contribute update for [`RUN`] in round `round`.
fn contribute(round: u32, bodies: Vec<(&Member, Vec<u8>)>) -> Proposal {
    common::contribute(RUN, round, bodies)
}

/// Three members with a two-entry sum open, their run secrets, and round
/// 0 closed.
fn keyed(env: &emls::Env<'_>, rng: &mut TestRng) -> (Vec<Member>, Vec<RunSecret>) {
    let mut members = group(env, rng, 3, context_extensions(&[]));
    let open = PkUpdate::Open {
        run_id: RUN.to_vec(),
        open: members[0].pk_open(
            RUN,
            PkOpen {
                sender: 0,
                profile: SECURE_SUM,
                context: b"average salary".to_vec(),
                participants: vec![],
                parameters: SumParameters { length: 2 }.to_bytes().expect("encodes"),
                deadline: 1000,
                extensions: vec![],
                signature: vec![],
            },
        ),
    }
    .proposal()
    .expect("encodes");
    commit_all(env, rng, &mut members, 0, vec![open]).expect("opens");
    let (secrets, keys): (Vec<_>, Vec<_>) = (0..3)
        .map(|_| sum::key(ops(), rng).expect("derives"))
        .unzip();
    let p = contribute(0, members.iter().zip(keys).collect());
    commit_all(env, rng, &mut members, 1, vec![p]).expect("keys");
    (members, secrets)
}

/// Each member's input, with a count of 1, sums to the total of the inputs
/// and the count; signed values wrap as two's complement.
#[test]
fn the_totals_sum_to_the_inputs() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(1);
    let (mut members, secrets) = keyed(&env, rng);
    let inputs = [[50_000, 1], [70_000, 1], [(-5_i64) as u64, 1]];
    let state = run(&members[0]);
    let (bodies, kept): (Vec<_>, Vec<_>) = inputs
        .iter()
        .enumerate()
        .map(|(i, v)| sum::shares(ops(), rng, GROUP_ID, &state, i, v).expect("shares"))
        .unzip();
    let p = contribute(1, members.iter().zip(bodies).collect());
    commit_all(&env, rng, &mut members, 2, vec![p]).expect("shares");

    let state = run(&members[1]);
    let totals: Vec<Vec<u8>> = (0..3)
        .map(|i| sum::total(ops(), GROUP_ID, &state, i, &secrets[i], &kept[i]).expect("decrypts"))
        .collect();
    let found = seal_all(&env, rng, &mut members, RUN, totals);
    let [Outcome::Completed(done)] = found.as_slice() else {
        panic!("a completed run: {found:?}")
    };
    assert_eq!(sum::result(done).expect("sums"), vec![119_995, 3]);
}

/// `by`'s complaint against `accused` with `evidence`, in round 2.
fn complain(by: &Member, accused: u32, evidence: &[u8]) -> Proposal {
    let data = complaint_data(accused, evidence).expect("encodes");
    let content = by.content(RUN, 2, PkOperation::Complain, &data);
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

/// Member 1 sends member 2 a share that does not decrypt: member 2's
/// total names member 1, its complaint with its seed aborts the run with
/// member 1 blamed, and a complaint against member 0's good share is
/// refused, as is one with another's seed.
#[test]
fn a_bad_share_is_proven_by_complaint() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(2);
    let (mut members, secrets) = keyed(&env, rng);
    let state = run(&members[0]);
    let mut bodies: Vec<Vec<u8>> = (0..3)
        .map(|i| {
            sum::shares(ops(), rng, GROUP_ID, &state, i, &[1, 2])
                .expect("shares")
                .0
        })
        .collect();
    let mut bad: SumShares = emls_codec::decode_exact(&bodies[1]).expect("decodes");
    bad.shares[1].ciphertext[0] ^= 1;
    bodies[1] = bad.to_bytes().expect("encodes");
    let p = contribute(1, members.iter().zip(bodies).collect());
    commit_all(&env, rng, &mut members, 0, vec![p]).expect("shares");

    let state = run(&members[2]);
    let blamed = sum::total(ops(), GROUP_ID, &state, 2, &secrets[2], &[0, 0]);
    assert!(
        matches!(blamed, Err(Error::Blame { leaf_index }) if leaf_index == members[1].leaf()),
        "{blamed:?}"
    );
    let evidence = secrets[2].evidence().expect("encodes");
    let wrong_seed = secrets[1].evidence().expect("encodes");
    for (accused, evidence, reason) in [
        (0, &evidence, "a complaint against a share that decrypts"),
        (
            1,
            &wrong_seed,
            "a seed that does not give the complainer's run key",
        ),
    ] {
        let p = complain(&members[2], members[accused].leaf(), evidence);
        assert_eq!(refusal(commit(&env, rng, &mut members[0], vec![p])), reason);
    }
    let p = complain(&members[2], members[1].leaf(), &evidence);
    commit_all(&env, rng, &mut members, 0, vec![p]).expect("aborts");
    assert!(
        PkRunList::from_extensions(&members[0].group.state().context().extensions)
            .expect("decodes")
            .runs
            .is_empty()
    );
}

/// Each round's body check: a run key must be a KEM public key that no
/// other participant holds, and a participant sends one share per other
/// participant.
#[test]
fn each_rounds_bodies_are_checked() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(3);
    let (mut members, _) = keyed(&env, rng);
    let state = run(&members[0]);
    let mut short: SumShares = emls_codec::decode_exact(
        &sum::shares(ops(), rng, GROUP_ID, &state, 0, &[1, 2])
            .expect("shares")
            .0,
    )
    .expect("decodes");
    short.shares.pop();
    let p = contribute(1, vec![(&members[0], short.to_bytes().expect("encodes"))]);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "a share count that is not one per other participant"
    );

    let mut members = group(&env, rng, 3, context_extensions(&[]));
    let open = PkUpdate::Open {
        run_id: RUN.to_vec(),
        open: members[0].pk_open(
            RUN,
            PkOpen {
                sender: 0,
                profile: SECURE_SUM,
                context: vec![],
                participants: vec![],
                parameters: SumParameters { length: 1 }.to_bytes().expect("encodes"),
                deadline: 1000,
                extensions: vec![],
                signature: vec![],
            },
        ),
    }
    .proposal()
    .expect("encodes");
    commit_all(&env, rng, &mut members, 0, vec![open]).expect("opens");
    let (_, key) = sum::key(ops(), rng).expect("derives");
    let not_a_key = sum::SumKey {
        run_key: vec![1; 5],
    }
    .to_bytes()
    .expect("encodes");
    let twice = contribute(0, vec![(&members[0], key.clone()), (&members[1], key)]);
    let bad = contribute(0, vec![(&members[0], not_a_key)]);
    for (p, reason) in [
        (twice, "a run key another participant already holds"),
        (bad, "a run key that is not a KEM public key"),
    ] {
        assert_eq!(refusal(commit(&env, rng, &mut members[0], vec![p])), reason);
    }
}

/// What a participant sends does not depend on its input: with the same
/// randomness, inputs 10 and 11 give the same encrypted shares, and only
/// the share it keeps differs, by the difference of the inputs.
#[test]
fn sent_shares_reveal_nothing_of_the_input() {
    let registry = registry();
    let env = env(&registry, 1);
    let (members, _) = keyed(&env, &mut TestRng::new(4));
    let state = run(&members[0]);
    let share = |v: u64| {
        sum::shares(ops(), &mut TestRng::new(5), GROUP_ID, &state, 0, &[v, 1]).expect("shares")
    };
    let ((sent_a, kept_a), (sent_b, kept_b)) = (share(10), share(11));
    assert_eq!(sent_a, sent_b);
    assert_eq!(kept_b[0].wrapping_sub(kept_a[0]), 1);
    assert_eq!(kept_a[1], kept_b[1]);
}

/// A participant complains instead of committing to its total: once it
/// has committed, its complaint is refused, so a run that aborts on a
/// complaint has published no total.
#[test]
fn a_complaint_after_committing_is_refused() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(5);
    let (mut members, secrets) = keyed(&env, rng);
    let state = run(&members[0]);
    let mut bodies: Vec<Vec<u8>> = (0..3)
        .map(|i| {
            sum::shares(ops(), rng, GROUP_ID, &state, i, &[1, 2])
                .expect("shares")
                .0
        })
        .collect();
    let mut bad: SumShares = emls_codec::decode_exact(&bodies[1]).expect("decodes");
    bad.shares[1].ciphertext[0] ^= 1;
    bodies[1] = bad.to_bytes().expect("encodes");
    let p = contribute(1, members.iter().zip(bodies).collect());
    commit_all(&env, rng, &mut members, 0, vec![p]).expect("shares");
    let nonce = emls_zero_trust::commit_reveal::new_nonce(ops(), rng).expect("random");
    let c = members[2].seal(RUN, 2, &nonce, b"any total");
    let commitment = PkUpdate::Commit {
        run_id: RUN.to_vec(),
        commitments: vec![members[2].signed(RUN, 2, PkOperation::Commit, &c)],
    };
    commit_all(
        &env,
        rng,
        &mut members,
        0,
        vec![commitment.proposal().expect("encodes")],
    )
    .expect("commits");
    let evidence = secrets[2].evidence().expect("encodes");
    let p = complain(&members[2], members[1].leaf(), &evidence);
    assert_eq!(
        refusal(commit(&env, rng, &mut members[0], vec![p])),
        "a complaint after committing to a total or once one is revealed"
    );
}

/// The helpers refuse a position that is not a participant, and a run
/// secret's `Debug` does not show the seed.
#[test]
fn helpers_refuse_a_stranger_and_hide_secrets() {
    let registry = registry();
    let env = env(&registry, 1);
    let rng = &mut TestRng::new(6);
    let (members, secrets) = keyed(&env, rng);
    let state = run(&members[0]);
    let stranger = sum::shares(ops(), rng, GROUP_ID, &state, 3, &[1, 2]);
    assert!(
        matches!(stranger, Err(Error::NotParticipant)),
        "{stranger:?}"
    );
    let stranger = sum::total(ops(), GROUP_ID, &state, 3, &secrets[0], &[0, 0]);
    assert!(
        matches!(stranger, Err(Error::NotParticipant)),
        "{stranger:?}"
    );
    assert_eq!(format!("{:?}", secrets[0]), "RunSecret { .. }");
}
