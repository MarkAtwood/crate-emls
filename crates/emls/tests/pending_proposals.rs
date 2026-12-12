//! RFC 9420 §12.4: "A group member that has observed one or more valid
//! proposals within an epoch MUST send a Commit message before sending
//! application data." A member holding cached proposals, received or its
//! own, refuses to frame or send application data until a commit has
//! covered them.

extern crate alloc;

mod common;

use common::{commit, deliver, propose, send_app, three};
use emls::group::CommitOptions;
use emls::messages::{Extensions, Proposal};
use emls::registry::Registry;
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The error for application data while proposals are pending.
const COMMIT_FIRST: Error = Error::Check(Check::CommitRequired);

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// Bob proposes a change. Bob, who sent it, and Alice, who received it,
/// each refuse to frame application data, and Carol, until it reaches
/// her, may. Once Alice commits the proposal, every member sends again.
#[test]
fn application_data_waits_for_a_commit_of_pending_proposals() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, mut carol] = three(&env, rng);

    let proposal = propose(
        &env,
        rng,
        &mut bob,
        Proposal::GroupContextExtensions(Extensions::default()),
    );
    deliver(&env, &mut alice, &proposal);
    for member in [&alice, &bob] {
        let framed = member
            .group
            .frame_application(&env, b"hi".to_vec(), Vec::new())
            .map(|_| ());
        assert_eq!(framed, Err(COMMIT_FIRST));
    }
    send_app(&env, rng, &mut carol, b"not seen yet");
    deliver(&env, &mut carol, &proposal);

    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    deliver(&env, &mut carol, &message);
    for member in [&mut alice, &mut bob, &mut carol] {
        send_app(&env, rng, member, b"after the commit");
    }
}

/// Application data framed before a proposal arrived is refused when it
/// is sent, and the group is left unchanged.
#[test]
fn application_data_framed_before_a_proposal_is_not_sent() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(2);
    let [mut alice, mut bob, _carol] = three(&env, rng);

    let unsigned = alice
        .group
        .frame_application(&env, b"hi".to_vec(), Vec::new())
        .expect("no proposal is pending yet");
    let signature = common::ops()
        .sign(&alice.sig, &unsigned.request().content)
        .expect("signs");
    let proposal = propose(&env, rng, &mut bob, Proposal::Remove(LeafIndex(2)));
    deliver(&env, &mut alice, &proposal);
    let before = common::copy(&env, &alice.group);
    let sent = alice
        .group
        .send(&env, rng, unsigned, signature, 0)
        .map(|_| ());
    assert_eq!(sent, Err(COMMIT_FIRST));
    assert_eq!(alice.group, before);
}
