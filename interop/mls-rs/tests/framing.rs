//! Message protection across emls and mls-rs: handshake messages that
//! mls-rs sends as PrivateMessages (RFC 9420 §6.3), padding in both
//! directions (§6.3.1), and application data delivered out of order and
//! late, across epoch changes and beyond each side's retention (§9.1,
//! §15.2). Every member agrees on the epoch authenticator and an exported
//! secret after every step.

mod common;

use common::*;
use emls::Error;
use emls::group::{CommitOptions, Received};
use emls::messages::{MlsMessage, MlsMessageBody, WireFormat};
use emls::padding::Padding;
use emls::registry::Registry;
use emls::secret_tree::{RatchetConfig, SecretTreeError};
use emls::state::Policy;
use emls_test_vectors::TestRng;
use mls_rs::client_builder::MlsConfig;

/// Whether `m` is a PrivateMessage.
fn private(m: &MlsMessage) -> bool {
    matches!(m.body, MlsMessageBody::PrivateMessage(_))
}

/// The length of a PrivateMessage's ciphertext.
fn ciphertext_len(m: &MlsMessage) -> usize {
    let MlsMessageBody::PrivateMessage(pm) = &m.body else {
        panic!("expected a PrivateMessage")
    };
    pm.ciphertext.len()
}

/// An emls member `alice` and an mls-rs member `bob` configured by
/// `options`, in a group emls created.
fn pair<'r>(
    env: &emls::Env<'r>,
    rng: &mut TestRng,
    options: &MlsRsOptions,
) -> (Emls, mls_rs::Group<impl MlsConfig + use<'r>>) {
    let mut alice = Emls::new(rng, "alice");
    alice.create(env, rng, b"framing");
    let bob = mls_rs_client_with(rustcrypto(), "bob", options);
    let (_, welcome) = alice.commit_proposals(env, rng, vec![mls_rs_add(&bob)]);
    let (bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins");
    agree(&[&alice, &bob_group]);
    (alice, bob_group)
}

/// mls-rs sends its proposals and commits as PrivateMessages
/// (`encrypt_control_messages`), padded with its default step function:
/// emls caches an encrypted Add and Update and commits them by reference,
/// and follows mls-rs's encrypted commits with a path and with a Remove.
#[test]
fn mls_rs_handshakes_as_private_messages() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(301);
    let options = MlsRsOptions {
        encrypt_handshakes: true,
        ..MlsRsOptions::default()
    };
    let (mut alice, mut bob_group) = pair(&env, rng, &options);

    let carol = mls_rs_client("carol");
    let carol_kp = carol
        .generate_key_package_message(Default::default(), Default::default(), mls_rs_now())
        .expect("KeyPackage");
    for proposal in [
        bob_group.propose_add(carol_kp, vec![]).expect("proposes"),
        bob_group.propose_update(vec![]).expect("proposes"),
    ] {
        let proposal = to_emls(&proposal);
        assert!(private(&proposal));
        assert!(matches!(
            alice.process(&env, &proposal),
            Received::Proposal { .. }
        ));
    }
    let (commit, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut bob_group, &commit);
    let (mut carol_group, _) = carol
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("joins");
    agree(&[&alice, &bob_group, &carol_group]);

    let (commit, _) = mls_rs_commit(&mut bob_group);
    assert!(private(&commit));
    alice.process(&env, &commit);
    mls_rs_receive(&mut carol_group, &commit);
    agree(&[&alice, &bob_group, &carol_group]);

    let out = bob_group
        .commit_builder()
        .remove_member(carol_group.current_member_index())
        .expect("removes")
        .build()
        .expect("commits");
    bob_group.apply_pending_commit().expect("merges");
    let commit = to_emls(&out.commit_message);
    assert!(private(&commit));
    alice.process(&env, &commit);
    assert!(removed(mls_rs_receive(&mut carol_group, &commit)));
    agree(&[&alice, &bob_group]);
}

/// Padding goes both ways (§6.3.1): mls-rs reads emls's application data
/// and commit padded with zero bytes, and emls reads mls-rs's padded
/// application data and encrypted commit. mls-rs exposes only its default
/// padding, a step function; `PaddingMode` is not exported, so Padme and
/// no padding cannot be chosen from outside the crate.
#[test]
fn padding_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(302);
    let options = MlsRsOptions {
        encrypt_handshakes: true,
        ..MlsRsOptions::default()
    };
    let (mut alice, mut bob_group) = pair(&env, rng, &options);

    // emls pads; mls-rs reads.
    let plain = alice.send(&env, rng, b"padded");
    let padded = alice.send_padded(&env, rng, b"padded", 1000);
    assert_eq!(ciphertext_len(&padded), ciphertext_len(&plain) + 1000);
    assert_eq!(mls_rs_read(&mut bob_group, &plain), b"padded");
    assert_eq!(mls_rs_read(&mut bob_group, &padded), b"padded");
    let (commit, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            padding: Padding::Bytes(777),
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);

    // mls-rs pads; emls reads. The step function pads a short message to
    // a larger ciphertext than emls's unpadded one.
    let m = mls_rs_send(&mut bob_group, b"padded");
    assert!(ciphertext_len(&m) > ciphertext_len(&plain));
    assert_eq!(alice.read(&env, &m), b"padded");
    let (commit, _) = mls_rs_commit(&mut bob_group);
    assert!(private(&commit));
    alice.process(&env, &commit);
    agree(&[&alice, &bob_group]);
}

/// emls's step function pads as mls-rs's default padding does: for
/// application data of each length from 0 to 600 bytes, emls's message
/// padded by `Padding::StepFunction` has a ciphertext as long as mls-rs's.
/// Both sign with Ed25519 and send no authenticated data, so the two
/// contents are equally long, and only the padding could differ. Lengths
/// that the step function puts in one bucket also give one ciphertext
/// length.
#[test]
fn step_function_padding_matches_mls_rs() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(304);
    let (mut alice, mut bob_group) = pair(&env, rng, &MlsRsOptions::default());

    let mut lengths = std::collections::BTreeSet::new();
    for n in 0..=600 {
        let data = vec![b'x'; n];
        let ours = alice.send_padded(&env, rng, &data, Padding::StepFunction);
        let theirs = mls_rs_send(&mut bob_group, &data);
        assert_eq!(ciphertext_len(&ours), ciphertext_len(&theirs), "{n} bytes");
        assert_eq!(mls_rs_read(&mut bob_group, &ours), data);
        assert_eq!(alice.read(&env, &theirs), data);
        lengths.insert(ciphertext_len(&ours));
    }
    // Below 128 bytes of content the step function pads to multiples of
    // 32, and above to four sizes per power of two, so 601 lengths of
    // data give a dozen or so lengths of ciphertext.
    assert!(lengths.len() < 30, "{} ciphertext lengths", lengths.len());
}

/// Application data out of order within an epoch (§9.1): emls, with its
/// default tolerance of 5 generations, reads mls-rs's messages newest
/// first down to 5 generations back and refuses the 6th as too old;
/// raising the tolerance lets it read 19 back. mls-rs, whose window is
/// 1024, reads 20 of emls's messages in reverse.
#[test]
fn out_of_order_within_an_epoch() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(303);
    let (mut alice, mut bob_group) = pair(&env, rng, &MlsRsOptions::default());

    let messages: Vec<MlsMessage> = (0..10u8)
        .map(|i| mls_rs_send(&mut bob_group, &[i]))
        .collect();
    assert_eq!(alice.read(&env, &messages[9]), [9]);
    for i in (4..9u8).rev() {
        assert_eq!(alice.read(&env, &messages[usize::from(i)]), [i]);
    }
    let err = alice
        .try_process(&env, &messages[3])
        .expect_err("generation 3 is 6 behind the newest");
    assert!(
        matches!(err, Error::SecretTree(SecretTreeError::GenerationTooOld(3))),
        "{err:?}"
    );

    let policy = Policy {
        ratchet: RatchetConfig {
            out_of_order_tolerance: 64,
            ..RatchetConfig::default()
        },
        ..Policy::default()
    };
    let _ = alice.group().set_policy(policy).expect("sets the policy");
    let messages: Vec<MlsMessage> = (0..20u8)
        .map(|i| mls_rs_send(&mut bob_group, &[i]))
        .collect();
    for (i, m) in messages.iter().enumerate().rev() {
        assert_eq!(alice.read(&env, m), [u8::try_from(i).expect("small")]);
    }

    let messages: Vec<MlsMessage> = (0..20u8).map(|i| alice.send(&env, rng, &[i])).collect();
    for (i, m) in messages.iter().enumerate().rev() {
        assert_eq!(
            mls_rs_read(&mut bob_group, m),
            [u8::try_from(i).expect("small")]
        );
    }
    agree(&[&alice, &bob_group]);
}

/// Application data that arrives after the epoch it was sent in has ended
/// (§15.2): each side reads the other's data from the previous epoch,
/// after processing the commit that ended it. emls refuses data from an
/// epoch older than it keeps, 2 past epochs by default. (mls-rs trims its
/// past epochs only when the group is written to storage, which these
/// tests never do, so its bound is not exercised.)
#[test]
fn late_across_epochs() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(304);
    let (mut alice, mut bob_group) = pair(&env, rng, &MlsRsOptions::default());

    // mls-rs's data, read by emls one epoch late.
    let epoch = bob_group.current_epoch();
    let late = mls_rs_send(&mut bob_group, b"late from mls-rs");
    let (commit, _) = alice.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);
    assert!(matches!(
        alice.process(&env, &late),
        Received::Application { epoch: e, ref data, .. } if e == epoch && data == b"late from mls-rs"
    ));

    // emls's data, read by mls-rs one epoch late.
    let late = alice.send(&env, rng, b"late from emls");
    let (commit, _) = mls_rs_commit(&mut bob_group);
    alice.process(&env, &commit);
    agree(&[&alice, &bob_group]);
    assert_eq!(mls_rs_read(&mut bob_group, &late), b"late from emls");

    // Data three epochs old: emls keeps two past epochs and refuses it.
    let old = mls_rs_send(&mut bob_group, b"too old for emls");
    for _ in 0..3 {
        let (commit, _) = mls_rs_commit(&mut bob_group);
        alice.process(&env, &commit);
    }
    agree(&[&alice, &bob_group]);
    assert!(alice.try_process(&env, &old).is_err());
}
