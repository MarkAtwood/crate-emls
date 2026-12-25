//! The hooks clients that act as one need (draft-ietf-mls-virtual-clients):
//! two *emulators* of one virtual client hold the same secrets, derived
//! here from fixed labels in place of the draft's emulation group, and
//! reproduce each other's KeyPackage, Update, commit and external commit,
//! and tell each other's application messages apart by a computed reuse
//! guard. Alice and Carol, ordinary members, see nothing unusual. Key
//! material that cannot be used, or is missing, is refused.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{
    MAX_LIFETIME, Member, SUITE, agree, commit, create, credential, deliver, group_info,
    key_package, ops, send_app,
};
use emls::error::KeyMaterialError;
use emls::group::{
    CommitOptions, ExternalFollow, ExternalInit, ExternalJoinParams, Group, JoinInput, LeafChange,
    NoPsks, Received,
};
use emls::key_package::{
    KeyPackageParams, NewKeyPackage, create_key_package, create_key_package_with_seeds,
};
use emls::messages::{
    Capabilities, Extensions, GroupInfo, MlsMessage, MlsMessageBody, Proposal, WireFormat,
};
use emls::protect::ReuseGuard;
use emls::registry::Registry;
use emls::seed::{FirstPathSecret, KeyPackageSeeds, KeySeed, PathSeeds};
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto::{Secret, SignaturePrivateKey};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// An environment with `registry`.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// The secret both emulators derive for `label`: a stand-in for the
/// draft's derivation from the emulation group. Its 32 bytes are the
/// suite's `Nh` and `Nsk`.
fn derived(label: &str) -> Vec<u8> {
    ops().hash(label.as_bytes())
}

/// A key seed derived for `label`.
fn key_seed(label: &str) -> KeySeed {
    KeySeed::new(derived(label))
}

/// The path material derived for the operation `label`.
fn path_seeds(label: &str) -> PathSeeds {
    PathSeeds {
        leaf_key: key_seed(&format!("{label} leaf")),
        first_path_secret: FirstPathSecret::new(derived(&format!("{label} path"))),
    }
}

/// Commit options that derive the commit's path from `label`, as an
/// emulator commits for the virtual client.
fn derived_commit(label: &str, wire_format: WireFormat) -> CommitOptions {
    let PathSeeds {
        leaf_key,
        first_path_secret,
    } = path_seeds(label);
    CommitOptions {
        wire_format,
        leaf: Some(LeafChange {
            encryption_key_seed: Some(leaf_key),
            ..LeafChange::default()
        }),
        first_path_secret: Some(first_path_secret),
        ..CommitOptions::default()
    }
}

/// The virtual client's KeyPackage parameters, with its signature key.
fn vc_params(public: &[u8]) -> KeyPackageParams {
    KeyPackageParams {
        cipher_suite: SUITE,
        credential: credential("vc"),
        signature_key: public.to_vec(),
        capabilities: Capabilities::default(),
        lifetime: MAX_LIFETIME,
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
    }
}

/// The KeyPackage seeds both emulators derive for KeyPackage `index`.
fn kp_seeds(index: u32) -> KeyPackageSeeds {
    KeyPackageSeeds {
        init_key: key_seed(&format!("kp {index} init")),
        encryption_key: key_seed(&format!("kp {index} encryption")),
    }
}

/// One emulator's KeyPackage `index` for the virtual client, with the
/// shared signature key `sig`.
fn vc_key_package(
    env: &Env<'_>,
    sig: &SignaturePrivateKey,
    public: &[u8],
    index: u32,
) -> NewKeyPackage {
    let step = create_key_package_with_seeds(env, vc_params(public), kp_seeds(index))
        .expect("KeyPackage starts");
    // Making a KeyPackage from seeds draws no randomness: a generator
    // that would make every run differ changes nothing.
    drive(
        step,
        env,
        &mut TestRng::new(index.into()),
        &KeySigner {
            ops: ops(),
            key: sig,
        },
    )
    .expect("KeyPackage completes")
}

/// Alice and Carol, ordinary members, and two emulators of one virtual
/// client at leaf 2, both joined from the one Welcome that added the
/// KeyPackage the first made.
fn group_with_vc(env: &Env<'_>, rng: &mut TestRng) -> [Member; 4] {
    let mut alice = create(env, rng, b"vc group", "alice", Extensions::default());
    let (carol_kp, carol_sig) = key_package(env, rng, "carol");
    let (vc_sig, vc_pub) = ops().signature_key_pair(rng).expect("key generation");
    let first = vc_key_package(env, &vc_sig, &vc_pub, 0);
    let second = vc_key_package(env, &vc_sig, &vc_pub, 0);
    assert_eq!(first, second, "both emulators make the same KeyPackage");
    let (_, welcome) = commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![
                Proposal::Add(Box::new(carol_kp.key_package.clone())),
                Proposal::Add(Box::new(first.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("adds produce a Welcome").body else {
        panic!("expected a Welcome")
    };
    let join = |kp: &NewKeyPackage, sig: SignaturePrivateKey| {
        let joined = Group::join(
            env,
            &welcome,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .expect("joins");
        let mut m = Member {
            group: joined.group,
            sig,
            store: BTreeMap::new(),
        };
        m.persist(&joined.changes, env.registry);
        m
    };
    let carol = join(&carol_kp, carol_sig);
    let e1 = join(&first, vc_sig.clone());
    let e2 = join(&second, vc_sig);
    assert_eq!(e1.group.own_leaf(), LeafIndex(2));
    assert_eq!(e1.group, e2.group, "the emulators hold one state");
    [alice, carol, e1, e2]
}

/// Makes a commit from `member` and merges it, returning the message.
fn commit_from(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    options: CommitOptions,
) -> MlsMessage {
    commit(env, rng, member, options).0
}

/// Two emulators make the same KeyPackage from the same seeds, and either
/// one's private keys open the Welcome made for it. With other seeds the
/// KeyPackage differs, and without seeds the keys are drawn at random.
#[test]
fn emulators_make_the_same_key_package() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(1);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let first = vc_key_package(&env, &sig, &public, 0);
    let second = vc_key_package(&env, &sig, &public, 0);
    assert_eq!(first, second);
    let other = vc_key_package(&env, &sig, &public, 1);
    assert_ne!(other.key_package.init_key, first.key_package.init_key);
    assert_ne!(
        other.key_package.leaf_node.encryption_key,
        first.key_package.leaf_node.encryption_key
    );

    let random = drive(
        create_key_package(&env, rng, vc_params(&public)).expect("starts"),
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("completes");
    assert_ne!(random.key_package.init_key, first.key_package.init_key);

    // Both emulators join, and Carol, an ordinary member, agrees with them.
    let [alice, carol, e1, e2] = group_with_vc(&env, &mut TestRng::new(2));
    agree(&env, &[&alice, &carol, &e1, &e2]);
}

/// One emulator commits from the virtual client's leaf with a derived
/// path; the other follows the commit with the same material and holds
/// the committer's keys. Alice and Carol process the commit as any other.
/// Then the second emulator's application data reaches everyone, the
/// first emulator included.
#[test]
fn an_emulator_follows_the_other_emulators_commit() {
    let registry = Registry::new();
    let env = env(&registry);
    for wire_format in [WireFormat::PUBLIC_MESSAGE, WireFormat::PRIVATE_MESSAGE] {
        let rng = &mut TestRng::new(3);
        let [mut alice, mut carol, mut e1, mut e2] = group_with_vc(&env, rng);
        let message = commit_from(&env, rng, &mut e1, derived_commit("commit 1", wire_format));
        for m in [&mut alice, &mut carol] {
            assert!(matches!(
                deliver(&env, m, &message),
                Received::Commit {
                    committer: LeafIndex(2),
                    external: false,
                    ..
                }
            ));
        }
        let (received, changes) = e2
            .group
            .follow_own_commit(&env, &message, &NoPsks, Some(path_seeds("commit 1")))
            .expect("follows");
        assert!(matches!(
            received,
            Received::Commit {
                committer: LeafIndex(2),
                ..
            }
        ));
        e2.persist(&changes, env.registry);
        agree(&env, &[&alice, &carol, &e1, &e2]);
        assert_eq!(e1.group.leaf_private_key(), e2.group.leaf_private_key());
        assert_eq!(
            e1.group.state().tree(),
            e2.group.state().tree(),
            "the same tree"
        );

        // The emulators' path keys are the committer's: the next commit,
        // by Alice, encrypts to them, and each emulator follows it.
        let next = commit_from(&env, rng, &mut alice, CommitOptions::default());
        for m in [&mut carol, &mut e1, &mut e2] {
            deliver(&env, m, &next);
        }
        agree(&env, &[&alice, &carol, &e1, &e2]);

        let data = send_app(&env, rng, &mut e2, b"from the second emulator");
        for m in [&mut alice, &mut carol, &mut e1] {
            let Received::Application { sender, data, .. } = deliver(&env, m, &data) else {
                panic!("expected application data");
            };
            assert_eq!(sender, LeafIndex(2));
            assert_eq!(data, b"from the second emulator");
        }
    }
}

/// An emulator that frames an Update from the same seed as the other
/// emulator frames the same proposal; recording it as sent, without
/// sending it again, lets it follow the commit that covers the other's
/// Update.
#[test]
fn emulators_frame_the_same_update() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(4);
    let [mut alice, mut carol, mut e1, mut e2] = group_with_vc(&env, rng);
    let update = |m: &mut Member, rng: &mut TestRng| {
        let step = m
            .group
            .frame_update(
                &env,
                rng,
                LeafChange {
                    encryption_key_seed: Some(key_seed("update 1")),
                    ..LeafChange::default()
                },
                WireFormat::PUBLIC_MESSAGE,
                Vec::new(),
            )
            .expect("frames");
        let unsigned = drive(
            step,
            &env,
            &mut TestRng::new(0),
            &KeySigner {
                ops: ops(),
                key: &m.sig,
            },
        )
        .expect("signs the leaf");
        let signature = ops()
            .sign(&m.sig, &unsigned.request().content)
            .expect("signs");
        let sent = m
            .group
            .send(&env, &mut TestRng::new(0), unsigned, signature, 0)
            .expect("sends");
        m.persist(&sent.changes, env.registry);
        sent.message
    };
    let from_e1 = update(&mut e1, rng);
    let from_e2 = update(&mut e2, rng);
    assert_eq!(from_e1, from_e2, "the same Update proposal");
    for m in [&mut alice, &mut carol] {
        deliver(&env, m, &from_e1);
    }
    let next = commit_from(&env, rng, &mut alice, CommitOptions::default());
    for m in [&mut carol, &mut e1, &mut e2] {
        deliver(&env, m, &next);
    }
    agree(&env, &[&alice, &carol, &e1, &e2]);
    assert_eq!(e1.group.leaf_private_key(), e2.group.leaf_private_key());
}

/// External join material derived for the operation `label`, with the
/// external init `init` made beforehand.
fn derived_join(label: &str, public: &[u8], init: ExternalInit) -> ExternalJoinParams {
    let PathSeeds {
        leaf_key,
        first_path_secret,
    } = path_seeds(label);
    ExternalJoinParams {
        credential: credential("vc"),
        signature_key: public.to_vec(),
        capabilities: Capabilities::default(),
        leaf_extensions: Extensions::default(),
        resync: None,
        authenticated_data: Vec::new(),
        policy: Policy::default(),
        pending: Vec::new(),
        psks: Vec::new(),
        encryption_key_seed: Some(leaf_key),
        first_path_secret: Some(first_path_secret),
        external_init: Some(init),
        proposals: Vec::new(),
    }
}

/// Joins by external commit as `sig`, returning the joiner and the
/// commit.
fn join_external(
    env: &Env<'_>,
    rng: &mut TestRng,
    gi: &GroupInfo,
    params: ExternalJoinParams,
    sig: &SignaturePrivateKey,
) -> Result<(Member, MlsMessage), Error> {
    let step = Group::join_external(env, rng, gi, None, params, &NoPsks)?;
    let joined = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: sig,
        },
    )?;
    let mut member = Member {
        group: joined.group,
        sig: sig.clone(),
        store: BTreeMap::new(),
    };
    member.persist(&joined.changes, env.registry);
    Ok((member, joined.message))
}

/// The second emulator follows the first's external commit, given the
/// init secret the first made, from the GroupInfo the first joined from:
/// once when the virtual client is not yet a member, and once when it
/// resynchronizes its leaf and the second emulator is a member already.
/// Alice and Carol process the commit as any external commit.
#[test]
fn an_emulator_follows_the_other_emulators_external_commit() {
    let registry = Registry::new();
    let env = env(&registry);
    for resync in [false, true] {
        let rng = &mut TestRng::new(5);
        let [mut alice, mut carol, e1, e2] = group_with_vc(&env, rng);
        // Without resync the virtual client joins a group of Alice and
        // Carol only; with it, its emulators are members at leaf 2.
        let [mut alice, mut carol] = if resync {
            [alice, carol]
        } else {
            let removal = commit_from(
                &env,
                rng,
                &mut alice,
                CommitOptions {
                    proposals: vec![Proposal::Remove(LeafIndex(2))],
                    ..CommitOptions::default()
                },
            );
            deliver(&env, &mut carol, &removal);
            [alice, carol]
        };
        let gi = group_info(&env, &alice, true);
        let public = e1
            .group
            .state()
            .tree()
            .leaf(LeafIndex(2))
            .expect("the virtual client's leaf")
            .signature_key
            .clone();
        let init = ExternalInit::new(&env, rng, &gi).expect("encapsulates");
        let init_secret = Secret::new(init.init_secret().as_bytes().to_vec());
        let mut params = derived_join("external 1", &public, init);
        if resync {
            params.resync = Some(LeafIndex(2));
        }
        let (mut j1, message) = join_external(&env, rng, &gi, params, &e1.sig).expect("joins");
        for m in [&mut alice, &mut carol] {
            assert!(matches!(
                deliver(&env, m, &message),
                Received::Commit { external: true, .. }
            ));
        }
        let followed = Group::follow_external_commit(
            &env,
            &gi,
            None,
            &message,
            ExternalFollow {
                init_secret,
                seeds: path_seeds("external 1"),
                pending: Vec::new(),
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .expect("follows");
        assert_eq!(followed.consumed, None);
        let mut j2 = Member {
            group: followed.group,
            sig: e2.sig.clone(),
            store: BTreeMap::new(),
        };
        j2.persist(&followed.changes, env.registry);
        assert_eq!(j1.group.own_leaf(), j2.group.own_leaf());
        assert_eq!(j1.group.leaf_private_key(), j2.group.leaf_private_key());
        agree(&env, &[&alice, &carol, &j1, &j2]);

        let data = send_app(&env, rng, &mut j2, b"after the external commit");
        for m in [&mut alice, &mut carol, &mut j1] {
            assert!(matches!(
                deliver(&env, m, &data),
                Received::Application { .. }
            ));
        }
        let next = commit_from(&env, rng, &mut carol, CommitOptions::default());
        for m in [&mut alice, &mut j1, &mut j2] {
            deliver(&env, m, &next);
        }
        agree(&env, &[&alice, &carol, &j1, &j2]);
        drop((e1, e2));
    }
}

/// The reuse guard each emulator computes: the nonce's first four bytes
/// with the last one replaced by the emulator's number, a toy stand-in
/// for the draft's FF1 permutation that keeps the emulators' guards apart
/// and lets a receiver read the number back.
fn guard_for(emulator: u8) -> ReuseGuard {
    ReuseGuard::new(move |nonce, _sender| [nonce[0], nonce[1], nonce[2], emulator])
}

/// An emulator's application data carries the reuse guard it computes
/// from the key-schedule nonce; a receiver gets the guard and the nonce
/// back and tells which emulator sent the message. Without a guard
/// function the guard is random.
#[test]
fn a_computed_reuse_guard_reaches_the_receiver() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(6);
    let [mut alice, _carol, mut e1, _e2] = group_with_vc(&env, rng);
    for emulator in [7u8, 9] {
        let unsigned = e1
            .group
            .frame_application(&env, b"hi".to_vec(), Vec::new())
            .expect("frames")
            .with_reuse_guard(guard_for(emulator))
            .expect("a PrivateMessage takes a reuse guard");
        let signature = ops()
            .sign(&e1.sig, &unsigned.request().content)
            .expect("signs");
        let sent = e1
            .group
            .send(&env, rng, unsigned, signature, 0)
            .expect("sends");
        e1.persist(&sent.changes, env.registry);
        let Received::Application {
            guard: Some(guard), ..
        } = deliver(&env, &mut alice, &sent.message)
        else {
            panic!("expected application data with a reuse guard");
        };
        let nonce = guard.nonce.as_bytes();
        assert_eq!(guard.reuse_guard, [nonce[0], nonce[1], nonce[2], emulator]);
    }

    let random = send_app(&env, rng, &mut e1, b"random guard");
    let Received::Application {
        guard: Some(guard), ..
    } = deliver(&env, &mut alice, &random)
    else {
        panic!("expected application data with a reuse guard");
    };
    let nonce = guard.nonce.as_bytes();
    assert_ne!(guard.reuse_guard[..3], nonce[..3], "a random guard");
}

/// A commit sent as a PrivateMessage takes its reuse guard from the
/// caller's function, given the sender's leaf, and receivers decrypt it.
#[test]
fn a_commit_uses_the_computed_reuse_guard() {
    use alloc::sync::Arc;
    use core::sync::atomic::{AtomicU32, Ordering};
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(7);
    let [mut alice, mut carol, mut e1, mut e2] = group_with_vc(&env, rng);
    // Each call records itself as `1000 * nonce length + sender leaf`.
    let calls = Arc::new([AtomicU32::new(0), AtomicU32::new(0)]);
    let seen = Arc::clone(&calls);
    let guard = ReuseGuard::new(move |nonce, sender| {
        let call = 1000 * u32::try_from(nonce.len()).expect("a short nonce") + sender.0;
        seen[0].fetch_add(1, Ordering::Relaxed);
        seen[1].store(call, Ordering::Relaxed);
        [1, 2, 3, 4]
    });
    let message = commit_from(
        &env,
        rng,
        &mut e1,
        CommitOptions {
            reuse_guard: Some(guard),
            ..derived_commit("commit 1", WireFormat::PRIVATE_MESSAGE)
        },
    );
    assert_eq!(calls[0].load(Ordering::Relaxed), 1, "called once");
    assert_eq!(
        calls[1].load(Ordering::Relaxed),
        12_002,
        "with the 12-byte nonce and leaf 2"
    );
    for m in [&mut alice, &mut carol] {
        deliver(&env, m, &message);
    }
    let (_, changes) = e2
        .group
        .follow_own_commit(&env, &message, &NoPsks, Some(path_seeds("commit 1")))
        .expect("follows");
    e2.persist(&changes, env.registry);
    agree(&env, &[&alice, &carol, &e1, &e2]);
}

/// The error for unusable key material.
const fn refused(reason: KeyMaterialError) -> Error {
    Error::KeyMaterial(reason)
}

/// Seeds of the wrong length are refused before anything is made: a key
/// seed shorter than the KEM's secret, a path secret that is not the
/// hash length, and an init secret that is not either; so are two
/// KeyPackage seeds that make the init key the encryption key.
#[test]
fn unusable_seeds_are_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(8);
    let [alice, _carol, e1, _e2] = group_with_vc(&env, rng);
    let (_, public) = ops().signature_key_pair(rng).expect("key generation");
    let short = || KeySeed::new(vec![7; 31]);
    let with_seeds =
        |seeds| create_key_package_with_seeds(&env, vc_params(&public), seeds).map(|_| ());
    assert_eq!(
        with_seeds(KeyPackageSeeds {
            init_key: short(),
            encryption_key: key_seed("e"),
        }),
        Err(refused(KeyMaterialError::KeySeedLength))
    );
    assert_eq!(
        with_seeds(KeyPackageSeeds {
            init_key: key_seed("same"),
            encryption_key: key_seed("same"),
        }),
        Err(Error::Check(Check::InitKeyReused))
    );
    // A longer seed is a valid DeriveKeyPair input.
    assert_eq!(
        with_seeds(KeyPackageSeeds {
            init_key: KeySeed::new(vec![7; 64]),
            encryption_key: key_seed("e"),
        }),
        Ok(())
    );

    let leaf = |seed| {
        Some(LeafChange {
            encryption_key_seed: Some(seed),
            ..LeafChange::default()
        })
    };
    let commit_with = |options| {
        e1.group
            .commit(&env, &mut TestRng::new(0), options, &NoPsks)
    };
    assert_eq!(
        commit_with(CommitOptions {
            leaf: leaf(short()),
            ..CommitOptions::default()
        })
        .map(|_| ()),
        Err(refused(KeyMaterialError::KeySeedLength))
    );
    for bad in [vec![1; 31], vec![1; 33]] {
        assert_eq!(
            commit_with(CommitOptions {
                first_path_secret: Some(FirstPathSecret::new(bad)),
                ..CommitOptions::default()
            })
            .map(|_| ()),
            Err(refused(KeyMaterialError::SecretLength))
        );
    }
    assert_eq!(
        e1.group
            .frame_update(
                &env,
                rng,
                LeafChange {
                    encryption_key_seed: Some(short()),
                    ..LeafChange::default()
                },
                WireFormat::PUBLIC_MESSAGE,
                Vec::new(),
            )
            .map(|_| ()),
        Err(refused(KeyMaterialError::KeySeedLength))
    );

    let gi = group_info(&env, &alice, true);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let mut params = derived_join(
        "external",
        &public,
        ExternalInit::new(&env, rng, &gi).expect("encapsulates"),
    );
    params.encryption_key_seed = Some(short());
    assert_eq!(
        join_external(&env, rng, &gi, params, &sig).map(|_| ()),
        Err(refused(KeyMaterialError::KeySeedLength))
    );
    let mut params = derived_join(
        "external",
        &public,
        ExternalInit::new(&env, rng, &gi).expect("encapsulates"),
    );
    params.first_path_secret = Some(FirstPathSecret::new(vec![1; 16]));
    assert_eq!(
        join_external(&env, rng, &gi, params, &sig).map(|_| ()),
        Err(refused(KeyMaterialError::SecretLength))
    );
}

/// An external init made for one GroupInfo is refused for another: the
/// members would derive another init secret from its `kem_output`.
#[test]
fn an_external_init_for_another_epoch_is_refused() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(9);
    let [mut alice, mut carol, _e1, _e2] = group_with_vc(&env, rng);
    let old = group_info(&env, &alice, true);
    let init = ExternalInit::new(&env, rng, &old).expect("encapsulates");
    let next = commit_from(&env, rng, &mut alice, CommitOptions::default());
    deliver(&env, &mut carol, &next);
    let gi = group_info(&env, &alice, true);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let mut params = derived_join("external", &public, init);
    params.credential = credential("dave");
    assert_eq!(
        join_external(&env, rng, &gi, params, &sig).map(|_| ()),
        Err(refused(KeyMaterialError::ExternalInitGroup))
    );
}

/// Following an emulator's commit takes the material its path came from:
/// without it, the commit is refused as before, as it is to
/// [`Group::process`]; with other material, the derived keys do not
/// match; material for a commit without a path is refused; and only a
/// commit from the member's own leaf is followed this way. Each refusal
/// leaves the group as it was, so the right material still follows.
#[test]
fn following_an_own_commit_needs_the_right_material() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(10);
    let [mut alice, _carol, mut e1, mut e2] = group_with_vc(&env, rng);
    let before = common::copy(&env, &e2.group);
    let message = commit_from(
        &env,
        rng,
        &mut e1,
        derived_commit("commit 1", WireFormat::PUBLIC_MESSAGE),
    );
    let follow = |g: &mut Group, seeds| g.follow_own_commit(&env, &message, &NoPsks, seeds);
    assert_eq!(
        e2.group.process(&env, &message, &NoPsks).map(|_| ()),
        Err(Error::Check(Check::OwnCommit))
    );
    assert_eq!(
        follow(&mut e2.group, None).map(|_| ()),
        Err(Error::Check(Check::OwnCommit))
    );
    assert_eq!(
        follow(&mut e2.group, Some(path_seeds("commit 2"))).map(|_| ()),
        Err(Error::Check(Check::PathKeyMismatch))
    );
    let mixed = PathSeeds {
        leaf_key: key_seed("commit 1 leaf"),
        first_path_secret: FirstPathSecret::new(derived("commit 2 path")),
    };
    assert_eq!(
        follow(&mut e2.group, Some(mixed)).map(|_| ()),
        Err(Error::Check(Check::PathKeyMismatch))
    );
    assert_eq!(e2.group, before, "refusals change nothing");
    let (_, changes) = follow(&mut e2.group, Some(path_seeds("commit 1"))).expect("follows");
    e2.persist(&changes, env.registry);
    deliver(&env, &mut alice, &message);

    // Alice's commit is not the member's own.
    let from_alice = commit_from(&env, rng, &mut alice, CommitOptions::default());
    assert_eq!(
        e2.group
            .follow_own_commit(&env, &from_alice, &NoPsks, Some(path_seeds("x")))
            .map(|_| ()),
        Err(Error::Check(Check::WrongMessageType))
    );
    for m in [&mut e1, &mut e2] {
        deliver(&env, m, &from_alice);
    }

    // A commit without a path needs no material, and refuses some.
    let (dave, _) = key_package(&env, rng, "dave");
    let pathless = commit_from(
        &env,
        rng,
        &mut e1,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(dave.key_package))],
            force_path: false,
            ..CommitOptions::default()
        },
    );
    assert_eq!(
        e2.group
            .follow_own_commit(&env, &pathless, &NoPsks, Some(path_seeds("commit 3")))
            .map(|_| ()),
        Err(refused(KeyMaterialError::UnusedPathSeeds))
    );
    let (_, changes) = e2
        .group
        .follow_own_commit(&env, &pathless, &NoPsks, None)
        .expect("follows a pathless commit");
    e2.persist(&changes, env.registry);
    deliver(&env, &mut alice, &pathless);
    agree(&env, &[&alice, &e1, &e2]);
}

/// Following an external commit takes the committer's init secret and
/// path material: another init secret fails the confirmation tag, other
/// path material the path keys, a secret of the wrong length is refused
/// as such, and only an external commit is followed.
#[test]
fn following_an_external_commit_needs_the_right_material() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(11);
    let [mut alice, _carol, e1, _e2] = group_with_vc(&env, rng);
    let gi = group_info(&env, &alice, true);
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let init = ExternalInit::new(&env, rng, &gi).expect("encapsulates");
    let init_secret = init.init_secret().as_bytes().to_vec();
    let mut params = derived_join("external 1", &public, init);
    params.credential = credential("dave");
    let (_, message) = join_external(&env, rng, &gi, params, &sig).expect("joins");
    let follow = |message: &MlsMessage, init: Vec<u8>, seeds| {
        Group::follow_external_commit(
            &env,
            &gi,
            None,
            message,
            ExternalFollow {
                init_secret: Secret::new(init),
                seeds,
                pending: Vec::new(),
                policy: Policy::default(),
            },
            &NoPsks,
        )
        .map(|_| ())
    };
    assert_eq!(
        follow(&message, derived("another init"), path_seeds("external 1")),
        Err(Error::Check(Check::ConfirmationTag))
    );
    assert_eq!(
        follow(&message, init_secret.clone(), path_seeds("external 2")),
        Err(Error::Check(Check::PathKeyMismatch))
    );
    assert_eq!(
        follow(&message, vec![0; 16], path_seeds("external 1")),
        Err(refused(KeyMaterialError::SecretLength))
    );
    let from_alice = commit_from(&env, rng, &mut alice, CommitOptions::default());
    assert_eq!(
        follow(&from_alice, init_secret.clone(), path_seeds("external 1")),
        Err(Error::Check(Check::WrongMessageType))
    );
    assert_eq!(
        follow(&message, init_secret, path_seeds("external 1")),
        Ok(())
    );
    drop(e1);
}

/// A first path secret alone sends a path, as setting the leaf does: a
/// commit that would otherwise have none carries one derived from it.
#[test]
fn a_first_path_secret_sends_a_path() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(12);
    let [_alice, _carol, mut e1, _e2] = group_with_vc(&env, rng);
    let (dave, _) = key_package(&env, rng, "dave");
    let options = |first_path_secret| CommitOptions {
        proposals: vec![Proposal::Add(Box::new(dave.key_package.clone()))],
        force_path: false,
        first_path_secret,
        ..CommitOptions::default()
    };
    let has_path = |message: &MlsMessage| {
        let MlsMessageBody::PublicMessage(pm) = &message.body else {
            panic!("a PublicMessage");
        };
        let emls::messages::Content::Commit(commit) = &pm.content.content else {
            panic!("a commit");
        };
        commit.path.is_some()
    };
    let mut without = Member {
        group: common::copy(&env, &e1.group),
        sig: e1.sig.clone(),
        store: e1.store.clone(),
    };
    assert!(!has_path(&commit_from(
        &env,
        rng,
        &mut without,
        options(None)
    )));
    let secret = FirstPathSecret::new(derived("commit 1 path"));
    assert!(has_path(&commit_from(
        &env,
        rng,
        &mut e1,
        options(Some(secret))
    )));
}
