//! Helpers shared by the tests that run groups of members end to end.
#![allow(dead_code, reason = "each test binary uses a different subset")]

pub(crate) mod counting;

use alloc::{collections::BTreeMap, vec::Vec};
use emls::Env;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks, PskStore, Received};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package, key_package_ref};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, GroupInfo, GroupSecrets, KeyPackage,
    Lifetime, MlsMessage, MlsMessageBody, PreSharedKeyId, Proposal, Psk, Welcome,
};
use emls::registry::Registry;
use emls::schedule;
use emls::state::{Changes, PartKey, Policy};
use emls::step::{KeySigner, drive};
use emls::welcome::{
    Recipient, build_welcome, decrypt_group_info, decrypt_group_secrets,
    group_info_signature_content,
};
use emls_crypto::{CryptoProvider, Secret, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The suite used.
pub(crate) const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// A member: its group, signing key and store of persisted parts.
pub(crate) struct Member {
    /// The group.
    pub(crate) group: Group,
    /// Its signature key.
    pub(crate) sig: SignaturePrivateKey,
    /// What it has persisted.
    pub(crate) store: BTreeMap<PartKey, Vec<u8>>,
}

impl Member {
    /// Persists `changes` and checks that the store rebuilds the group.
    pub(crate) fn persist(&mut self, changes: &Changes, registry: &Registry) {
        changes.apply_to(&mut self.store);
        let rebuilt =
            Group::from_parts(self.store.iter().map(|(k, v)| (k, v.as_slice())), registry)
                .expect("the store rebuilds");
        assert_eq!(rebuilt, self.group, "store diverged from the live group");
    }
}

/// The suite's operations.
pub(crate) fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("the backend implements the mandatory-to-implement suite")
}

/// A credential for `name`.
pub(crate) fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
pub(crate) const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// A KeyPackage for `name`.
pub(crate) fn key_package(
    env: &Env<'_>,
    rng: &mut TestRng,
    name: &str,
) -> (NewKeyPackage, SignaturePrivateKey) {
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
    let kp = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("KeyPackage completes");
    (kp, sig)
}

/// A GroupInfo for `member`'s current epoch, signed by it, with the
/// ratchet tree if `include_tree`. Signing a GroupInfo draws no
/// randomness, so the generator is a fixed one.
pub(crate) fn group_info(env: &Env<'_>, member: &Member, include_tree: bool) -> GroupInfo {
    let step = member
        .group
        .frame_group_info(
            env,
            if include_tree {
                emls::group::RatchetTreeExtension::Included
            } else {
                emls::group::RatchetTreeExtension::Omitted
            },
        )
        .expect("GroupInfo frames");
    drive(
        step,
        env,
        &mut TestRng::new(0),
        &KeySigner {
            ops: ops(),
            key: &member.sig,
        },
    )
    .expect("GroupInfo completes")
}

/// Delivers `message` to `member`, persisting the result.
pub(crate) fn deliver(env: &Env<'_>, member: &mut Member, message: &MlsMessage) -> Received {
    let (received, changes) = member
        .group
        .process(env, message, &NoPsks)
        .expect("message processes");
    if !matches!(received, Received::Removed { .. }) {
        member.persist(&changes, env.registry);
    }
    received
}

/// Sends application data from `member`.
pub(crate) fn send_app(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    data: &[u8],
) -> MlsMessage {
    let unsigned = member
        .group
        .frame_application(env, data.to_vec(), b"aad".to_vec())
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 16)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent.message
}

/// Sends `proposal` from `member` as a PublicMessage and persists the
/// send.
pub(crate) fn propose(
    env: &Env<'_>,
    rng: &mut TestRng,
    member: &mut Member,
    proposal: Proposal,
) -> MlsMessage {
    let unsigned = member
        .group
        .frame_proposal(
            env,
            proposal,
            emls::messages::WireFormat::PUBLIC_MESSAGE,
            Vec::new(),
        )
        .expect("frames");
    let signature = ops()
        .sign(&member.sig, &unsigned.request().content)
        .expect("signs");
    let sent = member
        .group
        .send(env, rng, unsigned, signature, 0)
        .expect("sends");
    member.persist(&sent.changes, env.registry);
    sent.message
}

/// Commits from `member` and merges at once.
pub(crate) fn commit(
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
    let (_, changes) = member.group.merge(out.staged).expect("merges");
    member.persist(&changes, env.registry);
    (out.message, out.welcome)
}

/// Asserts that all members agree on the epoch's secrets.
#[track_caller]
pub(crate) fn agree(env: &Env<'_>, members: &[&Member]) {
    let first = members[0];
    for m in &members[1..] {
        assert_eq!(m.group.state().epoch(), first.group.state().epoch());
        assert_eq!(
            m.group.epoch_authenticator(),
            first.group.epoch_authenticator()
        );
        assert_eq!(
            m.group
                .export(env, b"test", b"ctx", 32)
                .expect("32-byte exports are in range"),
            first
                .group
                .export(env, b"test", b"ctx", 32)
                .expect("32-byte exports are in range")
        );
    }
}

/// Creates a one-member group named `group_id` for `name` with the given
/// group context extensions.
pub(crate) fn create(
    env: &Env<'_>,
    rng: &mut TestRng,
    group_id: &[u8],
    name: &str,
    extensions: Extensions,
) -> Member {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: group_id.to_vec(),
            cipher_suite: SUITE,
            credential: credential(name),
            signature_key: public,
            capabilities: Capabilities::default(),
            lifetime: MAX_LIFETIME,
            leaf_extensions: Extensions::default(),
            extensions,
            policy: Policy::default(),
        },
    )
    .expect("creation starts");
    let created = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creation completes");
    let mut member = Member {
        group: created.group,
        sig,
        store: BTreeMap::new(),
    };
    member.persist(&created.changes, env.registry);
    member
}

/// A group of Alice (leaf 0), Bob (leaf 1) and Carol (leaf 2).
pub(crate) fn three(env: &Env<'_>, rng: &mut TestRng) -> [Member; 3] {
    let mut alice = create(env, rng, b"writes", "alice", Extensions::default());
    let (bob_kp, bob_sig) = key_package(env, rng, "bob");
    let (carol_kp, carol_sig) = key_package(env, rng, "carol");
    let (_, welcome) = commit(
        env,
        rng,
        &mut alice,
        CommitOptions {
            proposals: vec![
                Proposal::Add(Box::new(bob_kp.key_package.clone())),
                Proposal::Add(Box::new(carol_kp.key_package.clone())),
            ],
            ..CommitOptions::default()
        },
    );
    let MlsMessageBody::Welcome(welcome) = welcome.expect("adds produce a Welcome").body else {
        panic!("expected a Welcome")
    };
    let join = |kp: &NewKeyPackage, sig| {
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
    let bob = join(&bob_kp, bob_sig);
    let carol = join(&carol_kp, carol_sig);
    [alice, bob, carol]
}

/// The PSK secret (RFC 9420 §8.4) of `ids` in their order, with each
/// value looked up in `store`.
///
/// # Panics
///
/// Panics if `store` lacks one of the PSKs.
pub(crate) fn psk_secret(ids: &[PreSharedKeyId], store: &dyn PskStore) -> Secret {
    let values: Vec<(PreSharedKeyId, &[u8])> = ids
        .iter()
        .map(|id| {
            let value = match &id.psk {
                Psk::External { psk_id } => store.external(psk_id),
                Psk::Application {
                    component_id,
                    psk_id,
                } => store.application(*component_id, psk_id),
                Psk::Resumption {
                    psk_group_id,
                    psk_epoch,
                    ..
                } => store.resumption(psk_group_id, *psk_epoch),
            };
            (id.clone(), value.expect("the store holds every PSK"))
        })
        .collect();
    schedule::psk_secret(ops(), &values).expect("PSK secrets derive")
}

/// Opens `welcome` as `opener`, lets `edit` change its group secrets and
/// GroupInfo, re-signs the GroupInfo with `signer` if given, and seals
/// the result for `to` alone, so that a test can make a Welcome break
/// one rule while keeping it decryptable. PSK values, before and after
/// the edit, come from `psks`.
///
/// # Panics
///
/// Panics if `welcome` does not open for `opener`, or `psks` lacks a PSK.
pub(crate) fn rewrap(
    welcome: &Welcome,
    opener: &NewKeyPackage,
    to: &KeyPackage,
    psks: &dyn PskStore,
    signer: Option<&SignaturePrivateKey>,
    edit: impl FnOnce(&mut GroupSecrets, &mut GroupInfo),
) -> Welcome {
    let ops = ops();
    let opener_ref = key_package_ref(ops, &opener.key_package).expect("KeyPackages hash");
    let mut secrets =
        decrypt_group_secrets(ops, welcome, SUITE, &opener_ref, &opener.private.init_key)
            .expect("the Welcome is for the opener");
    let psk = psk_secret(&secrets.psks, psks);
    let mut info = decrypt_group_info(ops, welcome, &secrets.joiner_secret, psk.as_bytes())
        .expect("the GroupInfo decrypts");
    edit(&mut secrets, &mut info);
    if let Some(key) = signer {
        let content = group_info_signature_content(&info).expect("GroupInfos encode");
        info.signature = ops.sign(key, &content).expect("signs");
    }
    let psk = psk_secret(&secrets.psks, psks);
    let welcome_secret = schedule::welcome_secret(ops, &secrets.joiner_secret, psk.as_bytes())
        .expect("the welcome secret derives");
    let to_ref = key_package_ref(ops, to).expect("KeyPackages hash");
    build_welcome(
        ops,
        welcome_secret.as_bytes(),
        &info,
        &[Recipient {
            key_package_ref: &to_ref,
            init_key: &to.init_key,
            secrets: &secrets,
        }],
        &mut TestRng::new(0),
    )
    .expect("the Welcome seals")
}

/// A second copy of `group`, rebuilt from its own parts as a restart
/// would rebuild it. `Group` is not `Clone`, since a copy that sends
/// reuses the original's keys; tests copy only to compare or to show a
/// copy is refused.
pub(crate) fn copy(env: &Env<'_>, group: &Group) -> Group {
    let parts = group.state().to_parts().expect("a group's state encodes");
    Group::from_parts(
        parts.put.iter().map(|(k, v)| (k, v.as_slice())),
        env.registry,
    )
    .expect("a group's own parts rebuild it")
}
