//! Driver futures are `Send` when the store, signer, randomness and PSK
//! store are, so members and hubs can run on a work-stealing executor.
//!
//! These are compile-time assertions: the test passes by compiling.

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, StagedCommit};
use emls::hub::{HubGroup, Staged};
use emls::messages::{GroupInfo, MlsMessage, Proposal, Welcome, WireFormat};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::KeySigner;
use emls_driver::{Driver, MemoryStore};
use emls_test_vectors::TestRng;

/// Requires `T: Send`.
const fn send<T: Send>(_: &T) {}

/// The inputs a driver call borrows or takes.
struct Inputs<'a> {
    /// The protocol environment.
    env: Env<'a>,
    /// A `Send` randomness source.
    rng: TestRng,
    /// A member's group.
    group: Group,
    /// A hub's group.
    hub: HubGroup,
    /// An in-memory signer.
    signer: KeySigner<'a>,
    /// A received message.
    message: MlsMessage,
    /// A Welcome to join from.
    welcome: Welcome,
    /// The joiner's KeyPackage and keys.
    input: JoinInput<'a>,
    /// Parameters of a new group.
    params: CreateParams,
    /// A GroupInfo to follow.
    group_info: GroupInfo,
    /// A proposal to send.
    proposal: Proposal,
    /// A member's staged commit.
    staged_commit: StagedCommit,
    /// A hub's staged message.
    staged: Staged,
}

/// Builds every driver operation's future with a [`MemoryStore`], a
/// [`KeySigner`], a [`TestRng`] and [`NoPsks`], and requires each to be
/// `Send`. It never polls them.
fn build_futures(driver: &mut Driver<MemoryStore>, i: Inputs<'_>, registry: &Registry) {
    let Inputs {
        env,
        mut rng,
        mut group,
        mut hub,
        signer,
        message,
        welcome,
        input,
        params,
        group_info,
        proposal,
        staged_commit,
        staged,
    } = i;
    send(&driver.load(registry, b"g"));
    send(&driver.create(&env, &mut rng, params, &signer));
    send(&driver.join(&env, &welcome, input, &NoPsks));
    send(&driver.process(&env, &mut group, &message, &NoPsks));
    send(&driver.send_application(
        &env,
        &mut rng,
        &mut group,
        Vec::new(),
        Vec::new(),
        0,
        &signer,
    ));
    send(&driver.send_proposal(
        &env,
        &mut rng,
        &mut group,
        proposal,
        WireFormat::PUBLIC_MESSAGE,
        Vec::new(),
        &signer,
    ));
    send(&driver.commit(
        &env,
        &mut rng,
        &mut group,
        CommitOptions::default(),
        &NoPsks,
        &signer,
    ));
    send(&driver.merge(&mut group, staged_commit));
    send(&driver.follow(&env, &group_info, None, Policy::default()));
    send(&driver.load_hub(registry, b"g"));
    send(&driver.apply(&mut hub, staged));
}

/// Every driver operation's future is `Send` when its store, signer,
/// randomness and PSK store are: [`build_futures`] compiles.
#[test]
fn driver_futures_are_send() {
    let _: fn(&mut Driver<MemoryStore>, Inputs<'_>, &Registry) = build_futures;
}
