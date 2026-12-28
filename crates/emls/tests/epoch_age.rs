//! Past epochs are kept by count (`Policy::past_epochs`) and, when the
//! policy sets `past_epoch_max_age`, by age too (OpenMLS #1966): a past
//! epoch whose end lies further back than the bound, by the caller's
//! clock (`Env::now`), is refused to late messages, erased when the next
//! epoch starts, and erased on request in between. Without the bound,
//! retention is by count alone.

extern crate alloc;

mod common;

use common::{Member, commit, deliver, send_app, three};
use emls::group::{CommitOptions, NoPsks, Received};
use emls::messages::MlsMessage;
use emls::registry::Registry;
use emls::state::{PartKey, Policy};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The test environment at time `now`.
fn at(registry: &Registry, now: u64) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now,
    }
}

/// Gives `member` a policy keeping five past epochs, each for at most
/// `max_age` seconds after it ended.
fn bound_age(registry: &Registry, member: &mut Member, max_age: Option<u64>) {
    let changes = member
        .group
        .set_policy(
            Policy::default()
                .with_past_epochs(5)
                .with_past_epoch_max_age(max_age),
        )
        .expect("encodes");
    member.persist(&changes, registry);
}

/// Moves the group to a new epoch at `env`'s time by a commit from
/// `committer`, delivered to `others`.
fn next_epoch(
    env: &Env<'_>,
    rng: &mut TestRng,
    committer: &mut Member,
    others: &mut [&mut Member],
) {
    let (m, _) = commit(env, rng, committer, CommitOptions::default());
    for o in others {
        deliver(env, o, &m);
    }
}

/// Processes `message` at `member`, persisting the result.
fn process(env: &Env<'_>, member: &mut Member, message: &MlsMessage) -> Result<Received, Error> {
    let (received, changes) = member.group.process(env, message, &NoPsks)?;
    member.persist(&changes, env.registry);
    Ok(received)
}

/// The first epoch ends at time 50. Carol, keeping past epochs for 100
/// seconds, reads a late message from it at 150, the bound's last second,
/// and refuses another at 200, unchanged, though she still holds the
/// epoch; asked to expire past
/// epochs at 200, she erases it. Bob, keeping past epochs by count only,
/// keeps it however late, and erases nothing when asked.
#[test]
fn a_past_epoch_expires_by_age() {
    let registry = Registry::new();
    let rng = &mut TestRng::new(120);
    let [mut alice, mut bob, mut carol] = three(&at(&registry, 1), rng);
    bound_age(&registry, &mut carol, Some(100));
    bound_age(&registry, &mut bob, None);
    let first = alice.group.state().epoch();
    let early = send_app(&at(&registry, 1), rng, &mut alice, b"early");
    let late = send_app(&at(&registry, 1), rng, &mut alice, b"late");
    next_epoch(
        &at(&registry, 50),
        rng,
        &mut alice,
        &mut [&mut bob, &mut carol],
    );

    assert!(matches!(
        process(&at(&registry, 150), &mut carol, &early),
        Ok(Received::Application { epoch, .. }) if epoch == first
    ));
    let before = common::copy(&at(&registry, 150), &carol.group);
    assert_eq!(
        carol
            .group
            .process(&at(&registry, 200), &late, &NoPsks)
            .unwrap_err(),
        Error::Check(Check::PastEpoch)
    );
    assert_eq!(carol.group, before);
    assert!(carol.store.contains_key(&PartKey::Epoch(first)));

    let changes = carol
        .group
        .expire_past_epochs(&at(&registry, 200))
        .expect("expires");
    assert!(changes.erase.contains(&PartKey::Epoch(first)));
    carol.persist(&changes, &registry);
    assert!(!carol.store.contains_key(&PartKey::Epoch(first)));
    assert_eq!(carol.group.signature_key_in(first, LeafIndex(0)), None);

    let changes = bob
        .group
        .expire_past_epochs(&at(&registry, u64::MAX))
        .expect("expires");
    assert!(changes.is_empty());
    assert!(matches!(
        process(&at(&registry, u64::MAX), &mut bob, &late),
        Ok(Received::Application { epoch, .. }) if epoch == first
    ));
}

/// A new epoch erases the past epochs that have outlived the bound by
/// then, and keeps the one just ended: the first epoch ends at 50 and the
/// second at 300, so at 300 Carol keeps the second and erases the first.
/// Alice, who made both commits, ends each epoch when she makes the
/// commit: at 120 her first epoch has not expired yet, though the epochs
/// that ended when the group was set up, at 1, have.
#[test]
fn a_new_epoch_erases_aged_past_epochs() {
    let registry = Registry::new();
    let rng = &mut TestRng::new(121);
    let [mut alice, mut bob, mut carol] = three(&at(&registry, 1), rng);
    bound_age(&registry, &mut carol, Some(100));
    bound_age(&registry, &mut alice, Some(100));
    let first = alice.group.state().epoch();
    next_epoch(
        &at(&registry, 50),
        rng,
        &mut alice,
        &mut [&mut bob, &mut carol],
    );
    let second = carol.group.state().epoch();
    let changes = alice
        .group
        .expire_past_epochs(&at(&registry, 120))
        .expect("expires");
    assert!(!changes.erase.contains(&PartKey::Epoch(first)));
    alice.persist(&changes, &registry);
    next_epoch(
        &at(&registry, 300),
        rng,
        &mut alice,
        &mut [&mut bob, &mut carol],
    );
    for member in [&alice, &carol] {
        assert!(!member.store.contains_key(&PartKey::Epoch(first)));
        assert!(member.store.contains_key(&PartKey::Epoch(second)));
    }
    assert!(bob.store.contains_key(&PartKey::Epoch(first)));
}
