//! `TreeHealth` and `LeafAges` on the tree of a real group: the predicted
//! cost of a member's commit is the number of HPKE ciphertexts in the
//! UpdatePath the core then sends, and the candidates follow the group's
//! commits.

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Content, Credential, Extensions, Lifetime, MlsMessage,
    MlsMessageBody, Proposal,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;
use emls_tree_health::{LeafAges, TreeHealth};

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// A member's group and signature key.
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
}

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements the mandatory suite")
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// Commits `options` from `member` and merges; returns the commit and any
/// Welcome.
fn commit(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    options: CommitOptions,
) -> (MlsMessage, Option<MlsMessage>) {
    let step = member
        .group
        .commit(env, rng, options, &NoPsks)
        .expect("commit starts");
    let out = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
    .expect("commit completes");
    let _ = member.group.merge(out.staged).expect("merges");
    (out.message, out.welcome)
}

/// The number of HPKE ciphertexts in a PublicMessage commit's UpdatePath.
fn ciphertexts(message: &MlsMessage) -> u32 {
    let MlsMessageBody::PublicMessage(public) = &message.body else {
        panic!("expected a PublicMessage")
    };
    let Content::Commit(commit) = &public.content.content else {
        panic!("expected a commit")
    };
    let path = commit.path.as_ref().expect("the commit has a path");
    let total: usize = path
        .nodes
        .iter()
        .map(|n| n.encrypted_path_secret.len())
        .sum();
    u32::try_from(total).expect("a small count")
}

/// Alice (leaf 0) adds Bob, Carol and Dave; returns the four members.
fn four(env: &Env<'_>, rng: &mut TestRng) -> Vec<Member> {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"health".to_vec(),
            cipher_suite: SUITE,
            credential: credential("alice"),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )
    .expect("creation starts");
    let key = KeySigner {
        ops: ops(),
        key: &sig,
    };
    let group = drive(step, env, rng, &key).expect("creates").group;
    let mut alice = Member { group, sig };

    let mut joiners = Vec::new();
    for name in ["bob", "carol", "dave"] {
        let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            env,
            rng,
            KeyPackageParams {
                cipher_suite: SUITE,
                credential: credential(name),
                signature_key: public,
                capabilities: Capabilities::default(),
                lifetime: MAX_LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("KeyPackage starts");
        let key = KeySigner {
            ops: ops(),
            key: &sig,
        };
        let kp = drive(step, env, rng, &key).expect("KeyPackage completes");
        joiners.push((kp, sig));
    }
    let adds = joiners
        .iter()
        .map(|(kp, _)| Proposal::Add(Box::new(kp.key_package.clone())))
        .collect();
    let (_, welcome) = commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: adds,
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("adds produce a Welcome").body else {
        panic!("expected a Welcome")
    };
    let mut members = vec![alice];
    for (kp, sig) in joiners {
        let group = Group::join(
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
        .expect("joins")
        .group;
        members.push(Member { group, sig });
    }
    members
}

/// Commits a path from member `from` and has every other member process
/// it; returns the number of ciphertexts the commit carried.
fn commit_path(env: &Env<'_>, rng: &mut TestRng, members: &mut [Member], from: usize) -> u32 {
    let (message, _) = commit(env, rng, &mut members[from], CommitOptions::default());
    for (i, m) in members.iter_mut().enumerate() {
        if i != from {
            let _ = m
                .group
                .process(env, &message, &NoPsks)
                .expect("the commit processes");
        }
    }
    ciphertexts(&message)
}

/// Alice's adding commit sets the parents on her path only, so node 5,
/// above Carol and Dave, stays blank: Bob's commit costs one ciphertext
/// more than in a healed tree and does not heal it, while Carol's does.
/// Each predicted cost matches the commit the core sends, and the leaf
/// ages single out the members that have not committed since joining.
#[test]
fn predictions_match_the_groups_commits() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(1);
    let mut members = four(&env, rng);
    let mut ages = LeafAges::new();
    let observe = |ages: &mut LeafAges, members: &[Member]| {
        let state = members[0].group.state();
        ages.observe(state.tree(), state.epoch());
    };
    observe(&mut ages, &members);

    let health = TreeHealth::new(members[0].group.state().tree());
    assert_eq!(health.blank_parents(), 1);
    assert_eq!(
        health.update_candidates(),
        vec![(LeafIndex(2), 2), (LeafIndex(3), 2)]
    );
    let predicted = health.path_cost(LeafIndex(1)).expect("Bob is a member");
    assert_eq!(predicted, 3);
    assert_eq!(commit_path(&env, rng, &mut members, 1), predicted);
    observe(&mut ages, &members);

    let health = TreeHealth::new(members[0].group.state().tree());
    assert_eq!(
        health.update_candidates(),
        vec![(LeafIndex(2), 2), (LeafIndex(3), 2)]
    );
    let predicted = health.path_cost(LeafIndex(2)).expect("Carol is a member");
    assert_eq!(predicted, 2);
    assert_eq!(commit_path(&env, rng, &mut members, 2), predicted);
    observe(&mut ages, &members);

    let health = TreeHealth::new(members[0].group.state().tree());
    assert_eq!(health.update_candidates(), Vec::new());
    assert_eq!(health.root_resolution_len(), 1);
    assert_eq!(health.path_cost(LeafIndex(3)), Some(2));
    assert_eq!(commit_path(&env, rng, &mut members, 3), 2);

    // As of epoch 3, the last observed, Alice and Dave have kept their
    // epoch-1 keys for two epochs.
    let stale: Vec<_> = ages.stale(3, 1).collect();
    assert_eq!(stale, vec![(LeafIndex(0), 2), (LeafIndex(3), 2)]);
}
