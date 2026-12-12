//! Groups in each cipher suite the RustCrypto backend implements, those of
//! RFC 9420 and of draft-ietf-mls-pq-ciphersuites-08: the core runs them
//! unchanged. Alice adds Bob and Carol, Bob commits a path update, Carol
//! sends application data, and all three agree on every epoch.

use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, Received};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The RFC 9420 suites, all of which the backend implements.
const RFC_SUITES: [CipherSuite; 7] = [
    CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519,
    CipherSuite::MLS_128_DHKEMP256_AES128GCM_SHA256_P256,
    CipherSuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_ED25519,
    CipherSuite::MLS_256_DHKEMX448_AES256GCM_SHA512_ED448,
    CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521,
    CipherSuite::MLS_256_DHKEMX448_CHACHA20POLY1305_SHA512_ED448,
    CipherSuite::MLS_256_DHKEMP384_AES256GCM_SHA384_P384,
];

/// The draft's suites, all of which the backend implements.
const PQ_SUITES: [CipherSuite; 11] = [
    CipherSuite::MLS_128_MLKEM768X25519_AES128GCM_SHA256_ED25519,
    CipherSuite::MLS_128_MLKEM768X25519_AES256GCM_SHA384_ED25519,
    CipherSuite::MLS_128_MLKEM768P256_AES128GCM_SHA256_P256,
    CipherSuite::MLS_128_MLKEM768P256_AES256GCM_SHA384_P256,
    CipherSuite::MLS_192_MLKEM1024P384_AES256GCM_SHA384_P384,
    CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_ED25519,
    CipherSuite::MLS_128_MLKEM768_AES256GCM_SHA384_P256,
    CipherSuite::MLS_192_MLKEM1024_AES256GCM_SHA384_P384,
    CipherSuite::MLS_128_MLKEM768X25519_CHACHA20POLY1305_SHA384_MLDSA44,
    CipherSuite::MLS_192_MLKEM768_AES256GCM_SHA384_MLDSA65,
    CipherSuite::MLS_256_MLKEM1024_AES256GCM_SHA384_MLDSA87,
];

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

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// Commits `options` from `member`, merges, and returns the commit and any
/// Welcome.
fn commit(
    env: &Env<'_>,
    ops: &dyn SuiteOps,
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
            ops,
            key: &member.sig,
        },
    )
    .expect("commit completes");
    let _ = member.group.merge(out.staged).expect("merges");
    (out.message, out.welcome)
}

/// Asserts that `members` share the epoch and its authenticator.
#[track_caller]
fn agree(members: &[&Member]) {
    for m in &members[1..] {
        assert_eq!(m.group.state().epoch(), members[0].group.state().epoch());
        assert_eq!(
            m.group.epoch_authenticator(),
            members[0].group.epoch_authenticator()
        );
    }
}

/// Runs the scenario in `suite`.
fn run(suite: CipherSuite) {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let ops = RustCryptoProvider
        .suite(suite)
        .expect("the backend implements the suite");
    let rng = &mut TestRng::new(u64::from(suite.0));

    let (sig, public) = ops.signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        &env,
        rng,
        CreateParams {
            group_id: b"suites".to_vec(),
            cipher_suite: suite,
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
    let group = drive(step, &env, rng, &KeySigner { ops, key: &sig })
        .expect("creates")
        .group;
    let mut alice = Member { group, sig };

    let mut joiners = Vec::new();
    for name in ["bob", "carol"] {
        let (sig, public) = ops.signature_key_pair(rng).expect("key generation");
        let step = create_key_package(
            &env,
            rng,
            KeyPackageParams {
                cipher_suite: suite,
                credential: credential(name),
                signature_key: public,
                capabilities: Capabilities::default(),
                lifetime: MAX_LIFETIME,
                leaf_extensions: Extensions::default(),
                extensions: Extensions::default(),
            },
        )
        .expect("KeyPackage starts");
        let kp =
            drive(step, &env, rng, &KeySigner { ops, key: &sig }).expect("KeyPackage completes");
        joiners.push((kp, sig));
    }
    let adds = joiners
        .iter()
        .map(|(kp, _)| Proposal::Add(Box::new(kp.key_package.clone())))
        .collect();
    let (_, welcome) = commit(
        &env,
        ops,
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
    let mut joined = joiners.into_iter().map(|(kp, sig)| {
        let group = Group::join(
            &env,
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
        Member { group, sig }
    });
    let mut bob = joined.next().expect("Bob joined");
    let mut carol = joined.next().expect("Carol joined");
    agree(&[&alice, &bob, &carol]);

    let (update, _) = commit(
        &env,
        ops,
        rng,
        &mut bob,
        CommitOptions {
            force_path: true,
            ..CommitOptions::default()
        },
    );
    for m in [&mut alice, &mut carol] {
        let (received, _) = m
            .group
            .process(&env, &update, &NoPsks)
            .expect("the update processes");
        assert!(matches!(received, Received::Commit { .. }), "{received:?}");
    }
    agree(&[&alice, &bob, &carol]);

    let unsigned = carol
        .group
        .frame_application(&env, b"in every suite".to_vec(), Vec::new())
        .expect("frames");
    let signature = ops
        .sign(&carol.sig, &unsigned.request().content)
        .expect("signs");
    let sent = carol
        .group
        .send(&env, rng, unsigned, signature, 0)
        .expect("sends");
    for m in [&mut alice, &mut bob] {
        let (received, _) = m
            .group
            .process(&env, &sent.message, &NoPsks)
            .expect("decrypts");
        let Received::Application { data, .. } = received else {
            panic!("expected application data, got {received:?}")
        };
        assert_eq!(data, b"in every suite");
    }
}

/// Every RFC 9420 suite runs the scenario, with agreement at
/// each epoch.
#[test]
fn every_rfc_suite_runs_a_group() {
    for suite in RFC_SUITES {
        run(suite);
    }
}

/// Every draft suite runs the scenario, with agreement at each epoch.
#[test]
fn every_pq_suite_runs_a_group() {
    for suite in PQ_SUITES {
        run(suite);
    }
}
