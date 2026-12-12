//! Evidence of what a member sent (RFC 9420 §6.1): a receiver of
//! application data can hand a third party the sender's signature and the
//! content it signed, which the third party verifies with the sender's
//! signature key and the group context of the epoch it was sent in,
//! without being in the group.

extern crate alloc;

mod common;

use common::{commit, deliver, ops, send_app, three};
use emls::group::{CommitOptions, Received};
use emls::messages::{Content, Proposal, Sender};
use emls::protect::{ApplicationEvidence, verify_application_evidence};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_codec::{Encode as _, decode_exact};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Bob receives Alice's message and hands its evidence, as bytes, with
/// the epoch's group context, to a third party, who verifies it with
/// Alice's signature key. It holds for a message from a past epoch too.
/// Changed content, another key, or another group's or epoch's context
/// does not verify.
#[test]
fn a_receiver_hands_on_verifiable_evidence() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let sent_in = alice.group.state().epoch();
    let alice_key = alice
        .group
        .signature_key_in(sent_in, LeafIndex(0))
        .expect("Alice's key")
        .to_vec();
    let bob_key = alice
        .group
        .signature_key_in(sent_in, LeafIndex(1))
        .expect("Bob's key")
        .to_vec();
    let message = send_app(&env, rng, &mut alice, b"I owe Bob 10");
    let received = deliver(&env, &mut bob, &message);
    let evidence = bob
        .group
        .application_evidence(&received)
        .expect("application data has evidence");
    assert_eq!(evidence.content.sender, Sender::Member(LeafIndex(0)));
    assert_eq!(
        evidence.content.content,
        Content::Application(b"I owe Bob 10".to_vec())
    );
    let context = bob
        .group
        .context_in(sent_in)
        .expect("the current epoch")
        .clone();

    let handed = decode_exact::<ApplicationEvidence>(&evidence.to_bytes().expect("encodes"))
        .expect("decodes");
    assert_eq!(handed, evidence);
    verify_application_evidence(ops(), &handed, &alice_key, &context).expect("verifies");

    let mut changed = handed.clone();
    changed.content.content = Content::Application(b"I owe Bob 99".to_vec());
    assert_eq!(
        verify_application_evidence(ops(), &changed, &alice_key, &context),
        Err(Error::Check(Check::Signature))
    );
    assert_eq!(
        verify_application_evidence(ops(), &handed, &bob_key, &context),
        Err(Error::Check(Check::Signature))
    );
    let mut another_group = context.clone();
    another_group.group_id = b"another group".to_vec();
    assert_eq!(
        verify_application_evidence(ops(), &handed, &alice_key, &another_group),
        Err(Error::Check(Check::FrameMismatch))
    );

    // A late message, received after the epoch it was sent in ended.
    let late = send_app(&env, rng, &mut alice, b"late");
    let (m, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &m);
    deliver(&env, &mut carol, &m);
    let late = deliver(&env, &mut carol, &late);
    let late_evidence = carol
        .group
        .application_evidence(&late)
        .expect("application data has evidence");
    let then = carol.group.context_in(sent_in).expect("a kept past epoch");
    assert_eq!(then, &context);
    verify_application_evidence(ops(), &late_evidence, &alice_key, then).expect("verifies");
    let now = carol
        .group
        .context_in(carol.group.state().epoch())
        .expect("the current epoch");
    assert_eq!(
        verify_application_evidence(ops(), &late_evidence, &alice_key, now),
        Err(Error::Check(Check::FrameMismatch))
    );
}

/// Only application data has evidence: a received proposal has none, and
/// evidence whose content is not application data from a member is
/// refused before its signature is checked.
#[test]
fn only_application_data_is_evidence() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let message = send_app(&env, rng, &mut alice, b"hello");
    let received = deliver(&env, &mut bob, &message);
    let evidence = bob
        .group
        .application_evidence(&received)
        .expect("application data has evidence");
    let proposal = common::propose(&env, rng, &mut alice, Proposal::Remove(LeafIndex(2)));
    let received = deliver(&env, &mut bob, &proposal);
    assert!(matches!(received, Received::Proposal { .. }));
    assert_eq!(bob.group.application_evidence(&received), None);
    let context = bob.group.state().context().clone();
    let key = bob
        .group
        .signature_key_in(context.epoch, LeafIndex(0))
        .expect("Alice's key")
        .to_vec();
    let mut proposal = evidence.clone();
    proposal.content.content = Content::Proposal(Proposal::Remove(LeafIndex(2)));
    let mut external = evidence;
    external.content.sender = Sender::NewMemberCommit;
    for other in [proposal, external] {
        assert_eq!(
            verify_application_evidence(ops(), &other, &key, &context),
            Err(Error::Check(Check::WrongMessageType))
        );
    }
}
