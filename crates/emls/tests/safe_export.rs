//! The exporter tree (draft-ietf-mls-extensions-11 §4.4): every member
//! derives the same secret for a component, once per epoch, and the
//! stored parts lose the key material each export consumed.

extern crate alloc;

mod common;

use common::{commit, deliver, three};
use emls::Env;
use emls::error::Check;
use emls::group::CommitOptions;
use emls::messages::ComponentId;
use emls::registry::Registry;
use emls::state::PartKey;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// Members agree on a component's secret, which differs between
/// components and between epochs; a component exports once per epoch;
/// the changes of an export erase the node it was derived from and the
/// stored parts still rebuild the group; and a new epoch starts a fresh
/// tree.
#[test]
fn members_export_each_component_once_per_epoch() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let epoch = alice.group.state().epoch();

    let (a, changes) = alice
        .group
        .safe_export(&env, ComponentId(0x8001))
        .expect("exports");
    assert!(
        changes
            .erase
            .iter()
            .any(|k| matches!(k, PartKey::ExportNode(e, n) if *e == epoch && n.depth == 0)),
        "the root is consumed"
    );
    assert!(
        changes.put.iter().all(|(k, _)| *k == PartKey::Version
            || matches!(k, PartKey::ExportNode(e, n) if *e == epoch && n.depth > 0)),
        "only the siblings of the path are written"
    );
    alice.persist(&changes, &registry);
    let (b, changes) = bob
        .group
        .safe_export(&env, ComponentId(0x8001))
        .expect("exports");
    bob.persist(&changes, &registry);
    assert_eq!(a.as_bytes(), b.as_bytes());
    assert_eq!(
        alice
            .group
            .safe_export(&env, ComponentId(0x8001))
            .unwrap_err(),
        emls::Error::Check(Check::SafeExportConsumed)
    );
    let (other, changes) = alice
        .group
        .safe_export(&env, ComponentId(0x8002))
        .expect("exports");
    alice.persist(&changes, &registry);
    assert_ne!(other.as_bytes(), a.as_bytes());

    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    let (next_a, changes) = alice
        .group
        .safe_export(&env, ComponentId(0x8001))
        .expect("a new epoch");
    alice.persist(&changes, &registry);
    let (next_b, _) = bob
        .group
        .safe_export(&env, ComponentId(0x8001))
        .expect("a new epoch");
    assert_eq!(next_a.as_bytes(), next_b.as_bytes());
    assert_ne!(next_a.as_bytes(), a.as_bytes());
}

/// A member that missed exporting in an epoch can still take a
/// component's secret from it while the group keeps it, once, the same
/// secret another member exported in that epoch; the export changes only
/// that epoch's exporter tree. An epoch not reached yet or no longer kept
/// has no secrets to give.
#[test]
fn a_kept_past_epoch_exports_each_component_once() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(2);
    let [mut alice, mut bob, _carol] = three(&env, rng);
    let past = alice.group.state().epoch();
    let (in_time, changes) = alice
        .group
        .safe_export(&env, ComponentId(0x8001))
        .expect("exports");
    alice.persist(&changes, &registry);
    let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut bob, &message);
    let current = bob.group.state().epoch();

    let (late, changes) = bob
        .group
        .safe_export_in(&env, past, ComponentId(0x8001))
        .expect("the past epoch is kept");
    assert_eq!(late.as_bytes(), in_time.as_bytes());
    assert!(!changes.is_empty());
    assert!(
        changes
            .erase
            .iter()
            .chain(changes.put.iter().map(|(k, _)| k))
            .all(|k| *k == PartKey::Version || matches!(k, PartKey::ExportNode(e, _) if *e == past)),
        "only the past epoch's exporter tree changes"
    );
    bob.persist(&changes, &registry);
    assert_eq!(
        bob.group
            .safe_export_in(&env, past, ComponentId(0x8001))
            .unwrap_err(),
        emls::Error::Check(Check::SafeExportConsumed)
    );
    let (now, changes) = bob
        .group
        .safe_export_in(&env, current, ComponentId(0x8001))
        .expect("the current epoch");
    bob.persist(&changes, &registry);
    let (also_now, changes) = alice
        .group
        .safe_export(&env, ComponentId(0x8001))
        .expect("exports");
    alice.persist(&changes, &registry);
    assert_eq!(now.as_bytes(), also_now.as_bytes());
    assert_eq!(
        bob.group
            .safe_export_in(&env, current + 1, ComponentId(0x8001))
            .unwrap_err(),
        emls::Error::Check(Check::FutureEpoch)
    );

    for _ in 0..=emls::state::Policy::default().past_epochs {
        let (message, _) = commit(&env, rng, &mut alice, CommitOptions::default());
        deliver(&env, &mut bob, &message);
    }
    let before = common::copy(&env, &bob.group);
    assert_eq!(
        bob.group
            .safe_export_in(&env, current, ComponentId(0x8002))
            .unwrap_err(),
        emls::Error::Check(Check::PastEpoch)
    );
    assert_eq!(bob.group, before);
}
