//! emls and mls-rs members share groups: each side creates groups the other
//! joins by Welcome and by external commit, both send commits with paths,
//! removals and application data, and every member of a group agrees on the
//! epoch authenticator and exported secrets after every step.
//!
//! Neither implementation is the reference: a disagreement is adjudicated
//! against RFC 9420, not settled by matching the other side.

mod common;

use common::*;
use emls::group::{CommitOptions, Received};
use emls::messages::{MlsMessageBody, Proposal, WireFormat};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls_test_vectors::TestRng;
use mls_rs::CipherSuiteProvider;
use mls_rs::CryptoProvider;
use mls_rs::group::ReceivedMessage;
use mls_rs::identity::SigningIdentity;
use mls_rs::identity::basic::BasicCredential;
use mls_rs::time::MlsTime;

/// emls creates the group; an mls-rs member joins by Welcome; both send
/// data and commits with paths; emls removes the mls-rs member.
#[test]
fn emls_creates_mls_rs_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"emls-first");
    let bob = mls_rs_client("bob");

    let MlsMessageBody::KeyPackage(kp) = mls_rs_key_package(&bob).body else {
        panic!("expected a KeyPackage")
    };
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp))],
            ..CommitOptions::default()
        },
    );
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins emls's group");
    agree(&[&alice, &bob_group]);

    // Application data both ways.
    let m = alice.send(&env, rng, b"from emls");
    let ReceivedMessage::ApplicationMessage(got) = mls_rs_receive(&mut bob_group, &m) else {
        panic!("expected application data")
    };
    assert_eq!(got.data(), b"from emls");
    let m = to_emls(
        &bob_group
            .encrypt_application_message(b"from mls-rs", vec![])
            .expect("encrypts"),
    );
    assert!(
        matches!(alice.process(&env, &m), Received::Application { ref data, .. } if data == b"from mls-rs")
    );

    // mls-rs commits with a path; emls follows.
    let out = bob_group.commit(vec![]).expect("mls-rs commits");
    bob_group.apply_pending_commit().expect("mls-rs merges");
    alice.process(&env, &to_emls(&out.commit_message));
    agree(&[&alice, &bob_group]);

    // emls commits with a path in a PrivateMessage; mls-rs follows.
    let (m, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            wire_format: WireFormat::PRIVATE_MESSAGE,
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut bob_group, &m);
    agree(&[&alice, &bob_group]);

    // emls removes the mls-rs member.
    let (m, _) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(1))],
            ..CommitOptions::default()
        },
    );
    assert!(
        removed(mls_rs_receive(&mut bob_group, &m)),
        "mls-rs sees its removal"
    );
}

/// mls-rs creates the group and adds an emls member and another mls-rs
/// member; the emls member commits, is updated around, and removes the
/// other mls-rs member.
#[test]
fn mls_rs_creates_emls_joins() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let alice = mls_rs_client("alice");
    let carol = mls_rs_client("carol");
    let mut bob = Emls::new(rng, "bob");
    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates");

    let bob_kp = bob.key_package(&env, rng);
    let carol_kp = carol
        .generate_key_package_message(Default::default(), Default::default(), mls_rs_now())
        .expect("KeyPackage");
    let out = alice_group
        .commit_builder()
        .add_member(to_mls_rs(&message(MlsMessageBody::KeyPackage(
            bob_kp.key_package.clone(),
        ))))
        .expect("adds emls")
        .add_member(carol_kp)
        .expect("adds mls-rs")
        .commit_time(MlsTime::from(NOW))
        .build()
        .expect("mls-rs commits");
    alice_group.apply_pending_commit().expect("merges");
    let welcome = &out.welcome_messages[0];
    bob.join(&env, &to_emls(welcome), &bob_kp);
    let (mut carol_group, _) = carol
        .join_group(None, welcome, mls_rs_now())
        .expect("joins");
    agree(&[&bob, &alice_group, &carol_group]);

    // The emls member commits with a path; both mls-rs members follow.
    let (m, _) = bob.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut alice_group, &m);
    mls_rs_receive(&mut carol_group, &m);
    agree(&[&bob, &alice_group, &carol_group]);

    // mls-rs sends data; the emls member decrypts it.
    let m = to_emls(
        &carol_group
            .encrypt_application_message(b"hi bob", vec![])
            .expect("encrypts"),
    );
    assert!(
        matches!(bob.process(&env, &m), Received::Application { ref data, .. } if data == b"hi bob")
    );

    // The emls member removes the other mls-rs member.
    let carol_leaf = carol_group.current_member_index();
    let (m, _) = bob.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Remove(LeafIndex(carol_leaf))],
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut alice_group, &m);
    assert!(removed(mls_rs_receive(&mut carol_group, &m)));
    agree(&[&bob, &alice_group]);

    // mls-rs proposes an update; the emls member commits it by reference.
    let proposal = to_emls(&alice_group.propose_update(vec![]).expect("proposes"));
    assert!(matches!(
        bob.process(&env, &proposal),
        Received::Proposal { .. }
    ));
    let (m, _) = bob.commit(&env, rng, CommitOptions::default());
    mls_rs_receive(&mut alice_group, &m);
    agree(&[&bob, &alice_group]);
}

/// Each side joins the other's group by external commit.
#[test]
fn external_joins_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(3);

    // emls joins an mls-rs group.
    let alice = mls_rs_client("alice");
    let mut alice_group = alice
        .create_group(Default::default(), Default::default(), mls_rs_now())
        .expect("mls-rs creates");
    let info = alice_group
        .group_info_message_allowing_ext_commit(true)
        .expect("GroupInfo");
    let mut bob = Emls::new(rng, "bob");
    let commit = bob.join_external(&env, rng, &to_emls(&info), None);
    mls_rs_receive(&mut alice_group, &commit);
    agree(&[&bob, &alice_group]);

    // mls-rs joins an emls group.
    let mut dave = Emls::new(rng, "dave");
    dave.create(&env, rng, b"emls-external");
    let gi = dave.group_info(&env, rng);
    let erin = mls_rs_client("erin");
    let (mut erin_group, commit) = erin
        .external_commit_builder()
        .expect("builder")
        .build(gi)
        .expect("mls-rs joins externally");
    dave.process(&env, &to_emls(&commit));
    agree(&[&dave, &erin_group]);
    let m = dave.send(&env, rng, b"welcome erin");
    let ReceivedMessage::ApplicationMessage(got) = mls_rs_receive(&mut erin_group, &m) else {
        panic!("expected application data")
    };
    assert_eq!(got.data(), b"welcome erin");
}

/// Signature keys rotate both ways (RFC 9420 §7.3, §12.1.2). emls rotates
/// its key in an Update that mls-rs commits, then in its own commit that
/// adds another mls-rs member, whose Welcome GroupInfo the new key signs;
/// mls-rs follows both and reads emls's data signed by the newest key.
/// mls-rs rotates in its own commit; emls follows and reads its data.
#[test]
fn signature_keys_rotate_both_ways() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(8);
    let mut alice = Emls::new(rng, "alice");
    alice.create(&env, rng, b"rotation");
    let bob = mls_rs_client("bob");
    let MlsMessageBody::KeyPackage(kp) = mls_rs_key_package(&bob).body else {
        panic!("expected a KeyPackage")
    };
    let (_, welcome) = alice.commit(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp))],
            ..CommitOptions::default()
        },
    );
    let (mut bob_group, _) = bob
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins");

    // emls rotates in an Update; mls-rs commits it.
    let (update, (new_sig, new_public)) = alice.rotate_in_update(&env, rng);
    mls_rs_receive(&mut bob_group, &update);
    let out = bob_group.commit(vec![]).expect("mls-rs commits the Update");
    bob_group.apply_pending_commit().expect("mls-rs merges");
    alice.process(&env, &to_emls(&out.commit_message));
    alice.sig = new_sig;
    alice.public = new_public;
    agree(&[&alice, &bob_group]);
    let m = alice.send(&env, rng, b"new key");
    let ReceivedMessage::ApplicationMessage(got) = mls_rs_receive(&mut bob_group, &m) else {
        panic!("expected application data")
    };
    assert_eq!(got.data(), b"new key");

    // emls rotates in its own commit, which adds Carol.
    let carol = mls_rs_client("carol");
    let MlsMessageBody::KeyPackage(kp) = mls_rs_key_package(&carol).body else {
        panic!("expected a KeyPackage")
    };
    let (commit, welcome) = alice.commit_rotating(
        &env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(kp))],
            ..CommitOptions::default()
        },
    );
    mls_rs_receive(&mut bob_group, &commit);
    let (mut carol_group, _) = carol
        .join_group(None, &to_mls_rs(&welcome.expect("a Welcome")), mls_rs_now())
        .expect("mls-rs joins with the GroupInfo signed by the new key");
    agree(&[&alice, &bob_group, &carol_group]);
    let m = alice.send(&env, rng, b"newer key");
    for group in [&mut bob_group, &mut carol_group] {
        let ReceivedMessage::ApplicationMessage(got) = mls_rs_receive(group, &m) else {
            panic!("expected application data")
        };
        assert_eq!(got.data(), b"newer key");
    }

    // mls-rs rotates in its own commit; emls and Carol follow.
    let cs = mls_rs_crypto_rustcrypto::RustCryptoProvider::default()
        .cipher_suite_provider(mls_rs::CipherSuite::CURVE25519_AES128)
        .expect("suite 1 is implemented");
    let (secret, public) = cs.signature_key_generate().expect("key generation");
    let identity = SigningIdentity::new(
        BasicCredential::new(b"bob".to_vec()).into_credential(),
        public,
    );
    let out = bob_group
        .commit_builder()
        .set_new_signing_identity(secret, identity)
        .build()
        .expect("mls-rs commits its rotation");
    bob_group.apply_pending_commit().expect("mls-rs merges");
    alice.process(&env, &to_emls(&out.commit_message));
    mls_rs_receive(&mut carol_group, &to_emls(&out.commit_message));
    agree(&[&alice, &bob_group, &carol_group]);
    let m = to_emls(
        &bob_group
            .encrypt_application_message(b"mls-rs's new key", vec![])
            .expect("encrypts"),
    );
    assert!(
        matches!(alice.process(&env, &m), Received::Application { ref data, .. } if data == b"mls-rs's new key")
    );
}
