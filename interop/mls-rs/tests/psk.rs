//! Pre-shared keys across emls and mls-rs (RFC 9420 §8.4): external and
//! resumption PSKs, by value and by reference, in commits and Welcomes;
//! and the two uses of resumption PSKs that create a new group, branching
//! (§11.3) and reinitialization (§11.2), with a suite change. Every member
//! agrees on the epoch authenticator and an exported secret after every
//! step.

mod common;

use common::*;
use emls::group::{CommitOptions, Received};
use emls::messages::{
    CipherSuite, Extensions, MlsMessageBody, PreSharedKeyId, Proposal, ProtocolVersion, Psk,
    ReInit, ResumptionPskUsage, WireFormat,
};
use emls::registry::Registry;
use emls_test_vectors::TestRng;
use mls_rs::group::{CommitEffect, ReceivedMessage};
use mls_rs::psk::{ExternalPskId, PreSharedKey};
use mls_rs::time::MlsTime;
use mls_rs::{ExtensionList, MlsMessage as MlsRsMessage};

/// The ID of the external PSK both sides hold.
const PSK_ID: &[u8] = b"shared external psk";
/// Its value.
const PSK: &[u8] = b"an external pre-shared key, 32 b";

/// An mls-rs client options holding the external PSK.
fn with_psk(suite: CipherSuite) -> MlsRsOptions {
    let mut options = MlsRsOptions {
        suite,
        ..MlsRsOptions::default()
    };
    options.psks.insert(
        ExternalPskId::new(PSK_ID.to_vec()),
        PreSharedKey::new(PSK.to_vec()),
    );
    options
}

/// An external PreSharedKey proposal for [`PSK_ID`] with a fresh nonce of
/// the suite's hash length.
fn external_psk(rng: &mut TestRng, suite: CipherSuite) -> Proposal {
    let mut nonce = vec![0u8; ops(suite).hash_len()];
    emls_crypto::RandomSource::fill(rng, &mut nonce).expect("randomness");
    Proposal::Psk(PreSharedKeyId {
        psk: Psk::External {
            psk_id: PSK_ID.to_vec(),
        },
        psk_nonce: nonce,
    })
}

/// External PSKs flow both ways, with both sides agreeing on the epoch
/// secrets the PSK goes into: emls commits one by value together with an
/// Add, and the joining mls-rs member needs it from its Welcome (§12.4.3.1);
/// mls-rs commits one by value; each side proposes one the other commits
/// by reference.
#[test]
fn external_psks_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(101);
    let options = with_psk(SUITE_1);
    let mut alice = Emls::new(rng, "alice");
    alice.psks.insert(PSK_ID.to_vec(), PSK.to_vec());
    alice.create(&env, rng, b"external psk");
    let bob = mls_rs_client_with(rustcrypto(), "bob", &options);
    let carol = mls_rs_client_with(rustcrypto(), "carol", &options);

    // emls: Add and PSK by value; the joiner uses the PSK from its Welcome.
    let psk = external_psk(rng, SUITE_1);
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob), psk]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins with the PSK");
    agree(&[&alice, &bob_group]);

    // mls-rs: PSK by value.
    let out = bob_group
        .commit_builder()
        .add_external_psk(ExternalPskId::new(PSK_ID.to_vec()))
        .expect("adds the PSK")
        .build()
        .expect("mls-rs commits");
    bob_group.apply_pending_commit().expect("merges");
    alice.process(&env, &to_emls(&out.commit_message));
    agree(&[&alice, &bob_group]);

    // mls-rs proposes the PSK; emls commits it by reference, with an Add.
    let proposal = bob_group
        .propose_external_psk(ExternalPskId::new(PSK_ID.to_vec()), vec![])
        .expect("mls-rs proposes");
    assert!(matches!(
        alice.process(&env, &to_emls(&proposal)),
        Received::Proposal { .. }
    ));
    let (commit, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&carol)]);
    mls_rs_receive(&mut bob_group, &commit);
    let (mut carol_group, _) = carol
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins");
    agree(&[&alice, &bob_group, &carol_group]);

    // emls proposes the PSK; mls-rs commits it by reference.
    let psk = external_psk(rng, SUITE_1);
    let proposal = alice.propose(&env, rng, psk, WireFormat::PUBLIC_MESSAGE);
    mls_rs_receive(&mut bob_group, &proposal);
    mls_rs_receive(&mut carol_group, &proposal);
    let (commit, _) = mls_rs_commit(&mut bob_group);
    alice.process(&env, &commit);
    mls_rs_receive(&mut carol_group, &commit);
    agree(&[&alice, &bob_group, &carol_group]);
}

/// Resumption PSKs (§8.6) flow both ways: emls injects the current
/// epoch's resumption secret by value, mls-rs injects that of the epoch
/// before the current one, which emls must still hold, and each side
/// proposes one that the other commits by reference.
#[test]
fn resumption_psks_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(102);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"resumption psk");
    let bob = mls_rs_client("bob");
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins");
    agree(&[&alice, &bob_group]);

    // emls: the current epoch's resumption PSK, by value.
    let psk = alice
        .state()
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Application)
        .expect("a PSK ID");
    let (commit, _) = alice.commit_proposals(&env, rng, vec![Proposal::Psk(psk)]);
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);

    // mls-rs: the previous epoch's, by value.
    let previous = bob_group.current_epoch() - 1;
    let out = bob_group
        .commit_builder()
        .add_resumption_psk(previous)
        .expect("adds the PSK")
        .build()
        .expect("mls-rs commits");
    bob_group.apply_pending_commit().expect("merges");
    alice.process(&env, &to_emls(&out.commit_message));
    agree(&[&alice, &bob_group]);

    // mls-rs proposes one; emls commits it by reference.
    let epoch = bob_group.current_epoch();
    let proposal = bob_group
        .propose_resumption_psk(epoch, vec![])
        .expect("mls-rs proposes");
    alice.process(&env, &to_emls(&proposal));
    let (commit, _) = alice.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut bob_group, &commit);
    agree(&[&alice, &bob_group]);

    // emls proposes one; mls-rs commits it by reference.
    let psk = alice
        .state()
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Application)
        .expect("a PSK ID");
    let proposal = alice.propose(&env, rng, Proposal::Psk(psk), WireFormat::PUBLIC_MESSAGE);
    mls_rs_receive(&mut bob_group, &proposal);
    let (commit, _) = mls_rs_commit(&mut bob_group);
    alice.process(&env, &commit);
    agree(&[&alice, &bob_group]);
}

/// Each side branches a subgroup of a shared group (§11.3) that the other
/// joins: mls-rs's `branch` with an emls member's new KeyPackage, which
/// emls joins checking it against the old group; and an emls subgroup
/// whose first commit carries a branch PSK, which mls-rs joins with
/// `join_subgroup`. The subgroup's members agree.
#[test]
fn branches_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(103);
    let alice = mls_rs_client("alice");
    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates");
    let mut bob = Emls::new(rng, "bob");
    let (bob_kp, bob_private) = bob.mls_rs_key_package(&env, rng);
    let out = alice_group
        .commit_builder()
        .add_member(bob_kp)
        .expect("adds emls")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("commits");
    alice_group.apply_pending_commit().expect("merges");
    bob.join(&env, &to_emls(&out.welcome_messages[0]), &bob_private);
    agree(&[&bob, &alice_group]);

    // mls-rs branches; emls joins with a new KeyPackage of the same
    // identity.
    let mut bob2 = Emls::new(rng, "bob");
    bob2.outlive_the_clock();
    let (bob2_kp, bob2_private) = bob2.mls_rs_key_package(&env, rng);
    let (alice_branch, welcomes) = alice_group
        .branch(b"mls-rs branch".to_vec(), vec![bob2_kp], mls_rs_now())
        .expect("mls-rs branches");
    bob2.join_with(
        &env,
        &to_emls(&welcomes[0]),
        &bob2_private,
        None,
        bob.group.as_ref(),
    );
    agree(&[&bob2, &alice_branch]);

    // emls branches; mls-rs joins with `join_subgroup`.
    let mut bob3 = Emls::new(rng, "bob");
    bob3.create(&env, rng, b"emls branch");
    let psk = bob
        .state()
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Branch)
        .expect("a PSK ID");
    let alice_kp = mls_rs_add(&alice);
    let (_, welcome) = bob3.commit_from(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Psk(psk), alice_kp],
            ..CommitOptions::default()
        },
        bob.group.as_ref(),
    );
    let (alice_sub, _) = alice_group
        .join_subgroup(&to_mls_rs(&welcome.expect("a Welcome")), None, mls_rs_now())
        .expect("mls-rs joins emls's branch");
    agree(&[&bob3, &alice_sub]);
}

/// The new group's suite for the reinitializations: suite 7, from suite 1.
const NEW_SUITE: CipherSuite = SUITE_7;

/// The mls-rs ReInit commit effect, if `received` is one.
fn reinit_effect(received: ReceivedMessage) -> bool {
    matches!(
        received,
        ReceivedMessage::Commit(d) if matches!(d.effect, CommitEffect::ReInit(_))
    )
}

/// mls-rs reinitializes a group shared with an emls member into suite 7
/// (§11.2): emls follows the ReInit commit, joins the new group from
/// mls-rs's Welcome with a suite-7 KeyPackage, checking the reinit PSK
/// against the old group, and both agree in the new group.
#[test]
fn mls_rs_reinitializes_with_a_suite_change() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(104);
    let alice = mls_rs_client("alice");
    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates");
    let mut bob = Emls::new(rng, "bob");
    bob.capabilities.cipher_suites = vec![SUITE_1, NEW_SUITE];
    let (bob_kp, bob_private) = bob.mls_rs_key_package(&env, rng);
    let out = alice_group
        .commit_builder()
        .add_member(bob_kp)
        .expect("adds emls")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("commits");
    alice_group.apply_pending_commit().expect("merges");
    bob.join(&env, &to_emls(&out.welcome_messages[0]), &bob_private);
    agree(&[&bob, &alice_group]);

    let out = alice_group
        .commit_builder()
        .reinit(
            Some(b"reinitialized by mls-rs".to_vec()),
            mls_rs::ProtocolVersion::MLS_10,
            mls_rs_suite(NEW_SUITE),
            ExtensionList::new(),
        )
        .expect("adds the ReInit")
        .build()
        .expect("mls-rs commits the ReInit");
    alice_group.apply_pending_commit().expect("merges");
    let Received::Commit {
        reinit: Some(reinit),
        ..
    } = bob.process(&env, &to_emls(&out.commit_message))
    else {
        panic!("expected a ReInit commit")
    };
    assert_eq!(reinit.cipher_suite, NEW_SUITE);
    agree(&[&bob, &alice_group]);

    let mut bob7 = Emls::new_in(rng, "bob", NEW_SUITE);
    bob7.outlive_the_clock();
    let (bob7_kp, bob7_private) = bob7.mls_rs_key_package(&env, rng);
    let (secret, identity) = mls_rs_identity(&rustcrypto(), NEW_SUITE, "alice");
    let reinit_client = alice_group
        .get_reinit_client(Some(secret), Some(identity))
        .expect("a reinit client");
    let (alice7, welcomes) = reinit_client
        .commit(vec![bob7_kp], ExtensionList::new(), mls_rs_now())
        .expect("mls-rs creates the new group");
    bob7.join_with(
        &env,
        &to_emls(&welcomes[0]),
        &bob7_private,
        None,
        bob.group.as_ref(),
    );
    agree(&[&bob7, &alice7]);
}

/// emls reinitializes a group shared with an mls-rs member into suite 7
/// (§11.2): it commits the ReInit by value, mls-rs follows, and emls
/// creates the new group with a reinit PSK and an Add of mls-rs's
/// suite-7 KeyPackage, which mls-rs joins as its reinit client.
#[test]
fn emls_reinitializes_with_a_suite_change() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(105);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"reinitialized by emls");
    let bob = mls_rs_client("bob");
    let (_, welcome) = alice.commit_proposals(&env, rng, vec![mls_rs_add(&bob)]);
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins");
    agree(&[&alice, &bob_group]);

    let reinit = ReInit {
        group_id: b"the new group".to_vec(),
        version: ProtocolVersion::MLS10,
        cipher_suite: NEW_SUITE,
        extensions: Extensions::default(),
    };
    let (commit, _) = alice.commit_proposals(&env, rng, vec![Proposal::ReInit(reinit.clone())]);
    assert!(reinit_effect(mls_rs_receive(&mut bob_group, &commit)));
    agree(&[&alice, &bob_group]);

    let (secret, identity) = mls_rs_identity(&rustcrypto(), NEW_SUITE, "bob");
    let reinit_client = bob_group
        .get_reinit_client(Some(secret), Some(identity))
        .expect("a reinit client");
    let bob7_kp: MlsRsMessage = reinit_client
        .generate_key_package(mls_rs_now())
        .expect("a suite-7 KeyPackage");
    let MlsMessageBody::KeyPackage(bob7_kp) = to_emls(&bob7_kp).body else {
        panic!("expected a KeyPackage")
    };

    let mut alice7 = Emls::new_in(rng, "alice", NEW_SUITE);
    alice7.create(&env, rng, &reinit.group_id);
    let psk = alice
        .state()
        .resumption_psk_id(&env, rng, ResumptionPskUsage::Reinit)
        .expect("a PSK ID");
    assert_eq!(psk.psk_nonce.len(), ops(NEW_SUITE).hash_len());
    let (_, welcome) = alice7.commit_from(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Psk(psk), Proposal::Add(Box::new(bob7_kp))],
            ..CommitOptions::default()
        },
        alice.group.as_ref(),
    );
    let (bob7, _) = reinit_client
        .join(&to_mls_rs(&welcome.expect("a Welcome")), None, mls_rs_now())
        .expect("mls-rs joins emls's new group");
    agree(&[&alice7, &bob7]);
}
