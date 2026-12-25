//! Test vectors for the zero-trust components, for other implementations
//! to check against: `tests/vectors/*.json`. Each test rebuilds its file
//! from fixed inputs and requires it to match; run with
//! `EMLS_WRITE_VECTORS=1` to write the files instead, after a deliberate
//! change.

use emls_codec::Encode;
use emls_crypto::{CryptoProvider, RandomSource, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use emls_zero_trust::ballot::{self, ANONYMOUS_VETO, BOARDROOM_BALLOT, BallotParameters};
use emls_zero_trust::commit_reveal::{
    Completed, RunParticipant, RunState, commitment, commitment_content,
};
use emls_zero_trust::deal::{self, DealParameters, DealTarget, SHUFFLE_AND_DEAL};
use emls_zero_trust::pk_run::{
    PkOpen, PkOperation, PkParticipant, PkRound, PkRunState, PkSlot, abort_content, complaint_data,
    open_content, seal, signed_content,
};
use emls_zero_trust::run::RunAbort;
use emls_zero_trust::standing;
use emls_zero_trust::sum::{self, SECURE_SUM, SumParameters};
use serde_json::{Value, json};
use std::path::PathBuf;

/// The cipher suites the vectors cover.
const SUITES: &[u16] = &[1, 2, 3];

/// The epoch every vector's run opened in.
const OPENED: u64 = 7;

/// Requires `vectors` to match the file `name`, or writes it there when
/// `EMLS_WRITE_VECTORS` is set.
#[track_caller]
fn check(name: &str, vectors: &Value) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/vectors")
        .join(name);
    let text = serde_json::to_string_pretty(vectors).expect("serializes") + "\n";
    if std::env::var_os("EMLS_WRITE_VECTORS").is_some() {
        std::fs::create_dir_all(path.parent().expect("a directory")).expect("creates");
        std::fs::write(&path, text).expect("writes");
        return;
    }
    let stored = std::fs::read_to_string(&path).expect("the vector file exists");
    assert!(stored == text, "{name} differs from what the code produces");
}

/// The suite's operations.
fn ops(suite: u16) -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(emls::messages::CipherSuite(suite))
        .expect("implemented")
}

/// `n` bytes from `rng`.
fn random(rng: &mut TestRng, n: usize) -> Vec<u8> {
    let mut b = vec![0; n];
    rng.fill(&mut b).expect("random");
    b
}

/// A completed commit-reveal run of three participants per suite: each
/// participant's commitment, the content it signs and its signature, and
/// the run's seed and outputs for two labels.
#[test]
fn commit_reveal() {
    let group_id = GROUP_ID.to_vec();
    let run_id = b"vector run 0001".to_vec();
    let context = b"who presents first".to_vec();
    let values: [&[u8]; 3] = [b"rock", b"", b"scissors"];
    let leaves = [0u32, 3, 4];
    let cases: Vec<Value> = SUITES
        .iter()
        .map(|&suite| {
            let ops = ops(suite);
            let rng = &mut TestRng::new(u64::from(suite));
            let mut run = RunState {
                run_id: run_id.clone(),
                opened: OPENED,
                context: context.clone(),
                max_value_length: 8,
                deadline: 0,
                extensions: Vec::new(),
                participants: Vec::new(),
            };
            let mut shown = Vec::new();
            for (&leaf, value) in leaves.iter().zip(values) {
                let (sig, public) = ops.signature_key_pair(rng).expect("key generation");
                let nonce = random(rng, ops.hash_len());
                let c = commitment(ops, &group_id, &run, leaf, &nonce, value).expect("encodes");
                let content = commitment_content(&group_id, &run, leaf, &c).expect("encodes");
                let signature = ops.sign(&sig, &content).expect("signs");
                ops.verify(&public, &content, &signature).expect("verifies");
                shown.push(json!({
                    "leaf_index": leaf,
                    "signature_key": hex::encode(&public),
                    "nonce": hex::encode(&nonce),
                    "value": hex::encode(value),
                    "commitment": hex::encode(&c),
                    "signed_content": hex::encode(&content),
                    "signature": hex::encode(&signature),
                }));
                run.participants.push(RunParticipant {
                    leaf_index: leaf,
                    signature_key: public,
                    commitment: c,
                    nonce,
                    value: value.to_vec(),
                });
            }
            let done = Completed::from_run(ops, &group_id, run).expect("complete");
            let outputs: Vec<Value> = [(&b"order"[..], &b""[..], 32), (b"seat", b"table 2", 7)]
                .iter()
                .map(|&(label, ctx, len)| {
                    let out = done.output(ops, label, ctx, len).expect("derives");
                    json!({
                        "label": hex::encode(label),
                        "context": hex::encode(ctx),
                        "length": len,
                        "output": hex::encode(out.as_bytes()),
                    })
                })
                .collect();
            let integers: Vec<Value> = [1, 6, 1000, 1 << 32]
                .iter()
                .map(|&n| {
                    let v = done.integer(ops, b"die", n).expect("draws");
                    json!({"label": hex::encode(b"die"), "n": n, "value": v})
                })
                .collect();
            let mut order: Vec<u32> = (0..10).collect();
            done.shuffle(ops, b"speakers", &mut order)
                .expect("shuffles");
            json!({
                "cipher_suite": suite,
                "group_id": hex::encode(&group_id),
                "run_id": hex::encode(&run_id),
                "opened": OPENED,
                "context": hex::encode(&context),
                "participants": shown,
                "run_seed": hex::encode(done.seed().as_bytes()),
                "outputs": outputs,
                "integers": integers,
                "shuffle": {"label": hex::encode(b"speakers"), "n": 10, "order": order},
            })
        })
        .collect();
    check("commit-reveal.json", &Value::Array(cases));
}

/// A public key run of `profile` with `parameters` over `leaves`, with no
/// rounds yet.
fn pk_state(profile: u16, parameters: Vec<u8>, leaves: &[u32]) -> PkRunState {
    PkRunState {
        profile,
        run_id: b"vector pk run".to_vec(),
        opened: OPENED,
        context: b"vector".to_vec(),
        parameters,
        deadline: 0,
        extensions: vec![],
        participants: leaves
            .iter()
            .map(|&leaf_index| PkParticipant {
                leaf_index,
                signature_key: vec![],
            })
            .collect(),
        rounds: vec![],
    }
}

/// Appends a round holding `bodies` to `run`.
///
/// The vectors cover profiles whose rounds every participant closes, so
/// the quorum is the participant count.
fn push(run: &mut PkRunState, bodies: &[Vec<u8>]) {
    run.rounds.push(PkRound {
        opened: OPENED,
        quorum: u32::try_from(run.participants.len()).expect("a small participant count"),
        slots: bodies
            .iter()
            .map(|b| PkSlot {
                commitment: vec![],
                body: b.clone(),
            })
            .collect(),
    });
}

/// Appends an empty round to `run`, for the participants to fill.
fn push_empty(run: &mut PkRunState) {
    let n = run.participants.len();
    push(run, &vec![vec![]; n]);
    for s in &mut run.rounds.last_mut().expect("pushed").slots {
        s.body.clear();
    }
}

/// Hex of each body.
fn hexes(bodies: &[Vec<u8>]) -> Vec<String> {
    bodies.iter().map(hex::encode).collect()
}

/// The vector fields every public key run vector shares.
fn pk_fields(run: &PkRunState) -> serde_json::Map<String, Value> {
    let mut m = serde_json::Map::new();
    m.insert("group_id".into(), json!(hex::encode(GROUP_ID)));
    m.insert("run_id".into(), json!(hex::encode(&run.run_id)));
    m.insert("opened".into(), json!(run.opened));
    m.insert(
        "leaves".into(),
        json!(
            run.participants
                .iter()
                .map(|p| p.leaf_index)
                .collect::<Vec<_>>()
        ),
    );
    m.insert("parameters".into(), json!(hex::encode(&run.parameters)));
    m
}

/// The group ID of the public key run vectors.
const GROUP_ID: &[u8] = b"vector group";

/// The content a participant signs and a sealed-round commitment, per
/// suite, for a body, a commitment and a complaint.
#[test]
fn pk_run_signing() {
    let cases: Vec<Value> = SUITES
        .iter()
        .map(|&suite| {
            let ops = ops(suite);
            let rng = &mut TestRng::new(10 + u64::from(suite));
            let nonce = random(rng, ops.hash_len());
            let body = b"a body".to_vec();
            let mut run = pk_state(SECURE_SUM, vec![], &[3, 5]);
            for _ in 0..3 {
                push_empty(&mut run);
            }
            let commitment = seal(ops, GROUP_ID, &run, 5, &nonce, &body).expect("encodes");
            let data = complaint_data(3, b"evidence").expect("encodes");
            let signed = |op, d: &[u8]| {
                hex::encode(signed_content(GROUP_ID, &run, 5, op, d).expect("encodes"))
            };
            // An open and an abort are signed by their sender over
            // RunSenderTBS, not by a participant over PkSignedTBS, so each
            // takes the epoch the proposal is sent in rather than a round.
            let open = PkOpen {
                sender: 5,
                profile: SECURE_SUM,
                context: b"a vector run".to_vec(),
                participants: vec![3, 5],
                parameters: vec![],
                deadline: 1000,
                extensions: vec![],
                signature: vec![],
            };
            let abort = RunAbort {
                sender: 5,
                time_proof: vec![],
                signature: vec![],
            };
            json!({
                "cipher_suite": suite,
                "group_id": hex::encode(GROUP_ID),
                "run_id": hex::encode(b"vector pk run"),
                "opened": OPENED,
                "round": 2,
                "leaf_index": 5,
                "nonce": hex::encode(&nonce),
                "body": hex::encode(&body),
                "commitment": hex::encode(&commitment),
                "contribute_signed_content": signed(PkOperation::Contribute, &body),
                "commit_signed_content": signed(PkOperation::Commit, &commitment),
                "complaint_accused": 3,
                "complaint_evidence": hex::encode(b"evidence"),
                "complaint_data": hex::encode(&data),
                "complain_signed_content": signed(PkOperation::Complain, &data),
                "sender": 5,
                "sent_in": OPENED,
                "open_profile": open.profile,
                "open_context": hex::encode(&open.context),
                "open_participants": [3, 5],
                "open_deadline": 1000,
                "open_signed_content": hex::encode(
                    open_content(GROUP_ID, &run.run_id, OPENED, &open).expect("encodes"),
                ),
                "abort_signed_content": hex::encode(
                    abort_content(GROUP_ID, &run.run_id, OPENED, &abort).expect("encodes"),
                ),
            })
        })
        .collect();
    check("pk-run.json", &Value::Array(cases));
}

/// A three-option boardroom ballot and a yes or no one, and an anonymous
/// veto with and without an objection, over three voters: every body of
/// both rounds and the result.
#[test]
fn ballot() {
    let rng = &mut TestRng::new(20);
    let leaves = [0, 3, 4];
    let mut cases = Vec::new();
    for (options, choices) in [(3u8, [2usize, 0, 2]), (1, [1, 1, 0])] {
        let params = BallotParameters { options }.to_bytes().expect("encodes");
        let mut run = pk_state(BOARDROOM_BALLOT, params, &leaves);
        push_empty(&mut run);
        let (secrets, keys): (Vec<_>, Vec<_>) = (0..3)
            .map(|i| ballot::keys(rng, GROUP_ID, &run, i).expect("keys"))
            .unzip();
        run.rounds.clear();
        push(&mut run, &keys);
        push_empty(&mut run);
        let ballots: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                ballot::ballot(rng, GROUP_ID, &run, i, &secrets[i], choices[i]).expect("votes")
            })
            .collect();
        run.rounds.pop();
        push(&mut run, &ballots);
        let mut m = pk_fields(&run);
        m.insert("profile".into(), json!(BOARDROOM_BALLOT));
        m.insert("choices".into(), json!(choices));
        m.insert("keys".into(), json!(hexes(&keys)));
        m.insert("ballots".into(), json!(hexes(&ballots)));
        m.insert("tally".into(), json!(ballot::tally(&run).expect("tallies")));
        cases.push(Value::Object(m));
    }
    for objections in [[false, false, false], [false, true, false]] {
        let mut run = pk_state(ANONYMOUS_VETO, vec![], &leaves);
        push_empty(&mut run);
        let (secrets, keys): (Vec<_>, Vec<_>) = (0..3)
            .map(|i| ballot::veto_key(rng, GROUP_ID, &run, i).expect("keys"))
            .unzip();
        run.rounds.clear();
        push(&mut run, &keys);
        push_empty(&mut run);
        let choices: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                ballot::veto_choice(rng, GROUP_ID, &run, i, &secrets[i], objections[i])
                    .expect("chooses")
            })
            .collect();
        run.rounds.pop();
        push(&mut run, &choices);
        let mut m = pk_fields(&run);
        m.insert("profile".into(), json!(ANONYMOUS_VETO));
        m.insert("objections".into(), json!(objections));
        m.insert("keys".into(), json!(hexes(&keys)));
        m.insert("choices".into(), json!(hexes(&choices)));
        m.insert(
            "objected".into(),
            json!(ballot::objected(&run).expect("decides")),
        );
        cases.push(Value::Object(m));
    }
    check("ballot.json", &Value::Array(cases));
}

/// A deal of five cards over three participants: the keys, each shuffle,
/// one deal round dealing a card to each of two participants and one in
/// public, and the cards each participant reads.
#[test]
fn deal() {
    let rng = &mut TestRng::new(30);
    let leaves = [0, 3, 4];
    let params = DealParameters { cards: 5 }.to_bytes().expect("encodes");
    let mut run = pk_state(SHUFFLE_AND_DEAL, params, &leaves);
    push_empty(&mut run);
    let (secrets, keys): (Vec<_>, Vec<_>) = (0..3)
        .map(|i| deal::key(rng, GROUP_ID, &run, i).expect("keys"))
        .unzip();
    run.rounds.clear();
    push(&mut run, &keys);
    push_empty(&mut run);
    for i in 0..3 {
        let body = deal::shuffle(rng, GROUP_ID, &run, i).expect("shuffles");
        run.rounds[1].slots[i].body = body;
    }
    let shuffles: Vec<Vec<u8>> = run.rounds[1].slots.iter().map(|s| s.body.clone()).collect();
    let targets = [
        DealTarget {
            position: 4,
            recipient: 0,
        },
        DealTarget {
            position: 0,
            recipient: 3,
        },
        DealTarget {
            position: 2,
            recipient: deal::PUBLIC,
        },
    ];
    push_empty(&mut run);
    let deals: Vec<Vec<u8>> = (0..3)
        .map(|i| deal::deal(rng, GROUP_ID, &run, i, &secrets[i], &targets).expect("deals"))
        .collect();
    run.rounds.pop();
    push(&mut run, &deals);
    let read: Vec<Value> = (0..3)
        .map(|i| {
            let cards = deal::cards(GROUP_ID, &run, 2, i, &secrets[i]).expect("reads");
            json!(
                cards
                    .iter()
                    .map(|(t, k)| json!({"position": t.position, "card": k}))
                    .collect::<Vec<_>>()
            )
        })
        .collect();
    let mut m = pk_fields(&run);
    m.insert("profile".into(), json!(SHUFFLE_AND_DEAL));
    m.insert("keys".into(), json!(hexes(&keys)));
    m.insert("shuffles".into(), json!(hexes(&shuffles)));
    m.insert("deal_round_2".into(), json!(hexes(&deals)));
    m.insert("cards_read".into(), json!(read));
    check("deal.json", &Value::Array(vec![Value::Object(m)]));
}

/// A secure sum of two-entry vectors over three participants, per suite:
/// each round's bodies, the shares' plaintexts as each recipient opens
/// them, and the result.
#[test]
fn secure_sum() {
    let cases: Vec<Value> = SUITES
        .iter()
        .map(|&suite| {
            let ops = ops(suite);
            let rng = &mut TestRng::new(40 + u64::from(suite));
            let params = SumParameters { length: 2 }.to_bytes().expect("encodes");
            let mut run = pk_state(SECURE_SUM, params, &[0, 3, 4]);
            let (secrets, keys): (Vec<_>, Vec<_>) =
                (0..3).map(|_| sum::key(ops, rng).expect("derives")).unzip();
            push(&mut run, &keys);
            push_empty(&mut run);
            let inputs: [[u64; 2]; 3] = [[50_000, 1], [70_000, 1], [(-5_i64) as u64, 1]];
            let (shares, kept): (Vec<_>, Vec<_>) = (0..3)
                .map(|i| sum::shares(ops, rng, GROUP_ID, &run, i, &inputs[i]).expect("shares"))
                .unzip();
            run.rounds.pop();
            push(&mut run, &shares);
            let totals: Vec<Vec<u8>> = (0..3)
                .map(|i| sum::total(ops, GROUP_ID, &run, i, &secrets[i], &kept[i]).expect("opens"))
                .collect();
            push(&mut run, &totals);
            let mut m = pk_fields(&run);
            m.insert("cipher_suite".into(), json!(suite));
            m.insert("profile".into(), json!(SECURE_SUM));
            m.insert("inputs".into(), json!(inputs));
            m.insert(
                "complaint_evidence".into(),
                json!(
                    secrets
                        .iter()
                        .map(|s| hex::encode(s.evidence().expect("encodes")))
                        .collect::<Vec<_>>()
                ),
            );
            m.insert("keys".into(), json!(hexes(&keys)));
            m.insert("shares".into(), json!(hexes(&shares)));
            let kept: Vec<&[u64]> = kept.iter().map(|k| k.as_slice()).collect();
            m.insert("kept".into(), json!(kept));
            m.insert("totals".into(), json!(hexes(&totals)));
            m.insert("result".into(), json!(sum::result(&run).expect("sums")));
            Value::Object(m)
        })
        .collect();
    check("secure-sum.json", &Value::Array(cases));
}

/// The group every standing value vector belongs to.
const STANDING_GROUP: &[u8] = b"vector group";

/// What the standing value counts.
const STANDING_LABEL: &[u8] = b"victory points";

/// The leaf that owns it.
const STANDING_OWNER: u32 = 5;

/// A value as the component would hold it, for the proofs to run against.
fn standing_value(commitment: [u8; 32], allowed: Vec<standing::Amount>) -> standing::StandingValue {
    standing::StandingValue {
        owner: STANDING_OWNER,
        label: STANDING_LABEL.to_vec(),
        owner_credential: emls::messages::Credential::Basic {
            identity: b"owner".to_vec(),
        },
        commitment,
        public_total: standing::Amount::new(0).expect("representable"),
        secret_updates: 0,
        allowed,
        card_values: Vec::new(),
        used: Vec::new(),
        on_departure: standing::OnDeparture::Forfeit,
        revealed: 0,
        revealed_value: standing::Amount::new(0).expect("representable"),
        settled: 0,
        epoch: OPENED,
    }
}

/// An amount, from an integer every vector keeps small.
fn amount(v: i64) -> standing::Amount {
    standing::Amount::new(v).expect("representable")
}

/// The standing value component: the generator a label gives, a
/// commitment and its public increment, a set-membership proof, the
/// bound, and the content an update's sender signs.
///
/// One case and not one per cipher suite: every derivation here is
/// ristretto255 and the signed content is an encoding, so none of it
/// varies with the group's suite. Only the signature over that content
/// would, and these vectors record the content.
#[test]
fn standing_value_vectors() {
    let rng = &mut TestRng::new(40);
    let allowed = vec![amount(-1), amount(0), amount(2)];
    let randomiser = {
        let mut r = [0u8; 32];
        r[0] = 9;
        r
    };
    // A commitment to 7, and what a public increment of 4 leaves.
    let committed = standing::commitment(STANDING_GROUP, STANDING_LABEL, amount(7), &randomiser)
        .expect("commits");
    let paid = standing::add_public(&committed, amount(4)).expect("a group element");
    // A secret increment of allowed[2] from the commitment to 7.
    let value = standing_value(committed, allowed.clone());
    let secret_rho = {
        let mut r = [0u8; 32];
        r[0] = 11;
        r
    };
    let proof =
        standing::prove_secret(STANDING_GROUP, &value, 2, &secret_rho, rng).expect("proves");
    assert_eq!(
        standing::check_secret(STANDING_GROUP, &value, &proof).expect("verifies"),
        proof.commitment,
        "the proof verifies against the value it was made for"
    );
    let update = standing::StandingUpdate {
        sender: STANDING_OWNER,
        owner: STANDING_OWNER,
        label: STANDING_LABEL.to_vec(),
        body: standing::StandingBody::SecretIncrement(proof.clone()),
        signature: Vec::new(),
    };
    let reveal = standing::StandingUpdate {
        sender: STANDING_OWNER,
        owner: STANDING_OWNER,
        label: STANDING_LABEL.to_vec(),
        body: standing::StandingBody::Reveal(standing::StandingReveal {
            value: amount(7),
            randomiser,
        }),
        signature: Vec::new(),
    };
    let cards = vec![amount(0), amount(1), amount(2)];
    let (lo, hi) = standing::bound(amount(3), 2, &allowed, 2, &cards);
    let vectors = json!([{
        "group_id": hex::encode(STANDING_GROUP),
        "label": hex::encode(STANDING_LABEL),
        "owner": STANDING_OWNER,
        "epoch": OPENED,
        "start": hex::encode(standing::start()),
        "value": 7,
        "randomiser": hex::encode(randomiser),
        "commitment": hex::encode(committed),
        "public_delta": 4,
        "after_public": hex::encode(paid),
        "allowed": allowed.iter().map(|a| a.get()).collect::<Vec<_>>(),
        "secret_index": 2,
        "secret_randomiser": hex::encode(secret_rho),
        "secret_commitment": hex::encode(proof.commitment),
        "secret_c": proof.c.iter().map(hex::encode).collect::<Vec<_>>(),
        "secret_z": proof.z.iter().map(hex::encode).collect::<Vec<_>>(),
        "secret_signed_content": hex::encode(
            standing::update_content(STANDING_GROUP, OPENED, &update, &committed, &proof.commitment)
                .expect("encodes"),
        ),
        "reveal_signed_content": hex::encode(
            standing::update_content(STANDING_GROUP, OPENED, &reveal, &committed, &committed)
                .expect("encodes"),
        ),
        "bound_public_total": 3,
        "bound_set_updates": 2,
        "bound_card_updates": 2,
        "bound_card_values": cards.iter().map(|a| a.get()).collect::<Vec<_>>(),
        "bound_lo": lo as i64,
        "bound_hi": hi as i64,
    }]);
    check("standing.json", &vectors);
}
