//! A message for an epoch other than the current one is refused with a
//! check that says what to do with it: hold a message from a future epoch
//! (`FutureEpoch`), drop one from a past epoch (`PastEpoch`), ignore the
//! commit that started the current epoch when it arrives again
//! (`DuplicateCommit`), and report another authenticated commit for the
//! epoch just left (`ConflictingCommit`), which means members may have
//! forked. A commit that overtakes a proposal it names is refused until
//! the proposal arrives, and the member can ask which are missing. A
//! refused message changes nothing.

extern crate alloc;

mod common;

use common::{Member, agree, commit, deliver, ops, propose, send_app, three};
use emls::group::{CommitOptions, NoPsks, Received};
use emls::messages::{MlsMessage, MlsMessageBody, Proposal};
use emls::registry::Registry;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// Asserts that `member` refuses `message` with `check` and is unchanged.
#[track_caller]
fn refused(env: &Env<'_>, member: &mut Member, message: &MlsMessage, check: Check) {
    let before = common::copy(env, &member.group);
    assert_eq!(
        member
            .group
            .process(env, message, &NoPsks)
            .expect_err("refused"),
        Error::Check(check)
    );
    assert_eq!(member.group, before);
}

/// A commit from `member` that it does not merge: the message another
/// member's commit can race.
fn unmerged_commit(env: &Env<'_>, rng: &mut TestRng, member: &Member) -> MlsMessage {
    let group = common::copy(env, &member.group);
    let step = group
        .commit(env, rng, CommitOptions::default(), &NoPsks)
        .expect("starts");
    drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
    .expect("completes")
    .message
}

/// Alice's commit and Carol's race for the same epoch; Bob follows
/// Alice's. Bob holds application data from the next epoch until he has
/// the commit, ignores Alice's commit when it comes again, reports
/// Carol's as conflicting, refuses Carol's with a corrupted membership tag
/// by that check, and drops both once he is two epochs on.
#[test]
fn messages_from_other_epochs_are_classified() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(91);
    let [mut alice, mut bob, carol] = three(&env, rng);
    let from_carol = unmerged_commit(&env, rng, &carol);
    let (from_alice, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    let early = send_app(&env, rng, &mut alice, b"early");

    refused(&env, &mut bob, &early, Check::FutureEpoch);
    deliver(&env, &mut bob, &from_alice);
    assert!(matches!(
        deliver(&env, &mut bob, &early),
        Received::Application { .. }
    ));
    agree(&env, &[&alice, &bob]);

    refused(&env, &mut bob, &from_alice, Check::DuplicateCommit);
    refused(&env, &mut alice, &from_alice, Check::DuplicateCommit);
    refused(&env, &mut bob, &from_carol, Check::ConflictingCommit);
    let mut forged = from_carol.clone();
    let MlsMessageBody::PublicMessage(pm) = &mut forged.body else {
        panic!("commits are public by default")
    };
    pm.auth.signature[0] ^= 1;
    refused(&env, &mut bob, &forged, Check::MembershipTag);

    let (next, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &next);
    refused(&env, &mut bob, &from_alice, Check::PastEpoch);
    refused(&env, &mut bob, &from_carol, Check::PastEpoch);
}

/// Carol's commit names Bob's proposal, which reaches Alice only after the
/// commit. Alice refuses the commit as naming an unknown proposal, names
/// exactly Bob's proposal as missing without changing state, and follows
/// the commit once the proposal arrives.
#[test]
fn a_commit_can_overtake_its_proposals() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(92);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let proposal = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(0)));
    let Received::Proposal { reference, .. } = deliver(&env, &mut carol, &proposal) else {
        panic!("a proposal")
    };
    let (message, _) = commit(&env, rng, &mut carol, CommitOptions::default());

    refused(&env, &mut alice, &message, Check::UnknownProposal);
    let before = common::copy(&env, &alice.group);
    assert_eq!(
        alice
            .group
            .missing_proposals(&env, &message)
            .expect("a commit for this epoch"),
        vec![reference.clone()]
    );
    assert_eq!(alice.group, before);
    deliver(&env, &mut alice, &proposal);
    assert_eq!(
        alice
            .group
            .missing_proposals(&env, &message)
            .expect("a commit"),
        Vec::<emls::messages::ProposalRef>::new()
    );
    assert!(matches!(
        deliver(&env, &mut alice, &message),
        Received::Removed { .. }
    ));
    deliver(&env, &mut bob, &message);
    agree(&env, &[&bob, &carol]);
}
