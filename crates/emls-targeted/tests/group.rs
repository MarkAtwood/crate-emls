//! Draft-02 targeted messages between members of a real group: a message
//! sealed by one member opens for its recipient with the right sender
//! and data, also after the group has moved on while it keeps the
//! message's epoch, and does not open for another member or once the
//! epoch is no longer kept.

use emls::error::Check;
use emls::group::{CommitOptions, CreateParams, Group, JoinInput, NoPsks};
use emls::key_package::{KeyPackageParams, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Env, Error};
use emls_codec::Encode;
use emls_crypto::{CryptoProvider, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_targeted::{open_in_group, seal_in_group};
use emls_test_vectors::TestRng;

/// The suite used.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// How long, in seconds, the joiners keep a past epoch usable after it
/// ends.
const MAX_AGE: u64 = 100;

/// The longest lifetime the default policy admits, from the Unix
/// epoch on.
const MAX_LIFETIME: Lifetime = Lifetime {
    not_before: 0,
    not_after: emls::state::DEFAULT_MAX_LEAF_LIFETIME,
};

/// The suite's operations.
fn ops() -> &'static dyn SuiteOps {
    RustCryptoProvider
        .suite(SUITE)
        .expect("suite 1 is implemented")
}

/// A basic credential for `name`.
fn credential(name: &str) -> Credential {
    Credential::Basic {
        identity: name.as_bytes().to_vec(),
    }
}

/// A member's group and signature key.
#[derive(Debug)]
struct Member {
    /// The group.
    group: Group,
    /// Its signature key.
    sig: SignaturePrivateKey,
}

impl Member {
    /// Seals `data` to `recipient`, signs it, and returns the encoded
    /// MLSMessage as the wire carries it.
    fn send(&self, env: &Env<'_>, rng: &mut TestRng, recipient: u32, data: &[u8]) -> Vec<u8> {
        let unsigned = seal_in_group(
            env,
            &self.group,
            LeafIndex(recipient),
            b"aad".to_vec(),
            data,
            16,
            rng,
        )
        .expect("seals");
        let signature = ops()
            .sign(&self.sig, unsigned.signature_content())
            .expect("signs");
        unsigned
            .finish(ops(), signature)
            .expect("finishes")
            .to_bytes()
            .expect("encodes")
    }

    /// Commits `proposals` and merges.
    fn commit(
        &mut self,
        env: &Env<'_>,
        rng: &mut TestRng,
        proposals: Vec<Proposal>,
    ) -> emls::group::CommitOutput {
        let options = CommitOptions {
            proposals,
            ..CommitOptions::default()
        };
        let step = self
            .group
            .commit(env, rng, options, &NoPsks)
            .expect("commits");
        let out = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &self.sig,
            },
        )
        .expect("signs");
        let _ = self.group.merge(out.staged.clone()).expect("merges");
        out
    }
}

/// Alice's group with Bob and Carol added, all in the same epoch.
fn group(env: &Env<'_>, rng: &mut TestRng) -> (Member, Member, Member) {
    let (sig, public) = ops().signature_key_pair(rng).expect("key generation");
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"targeted".to_vec(),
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
    .expect("starts");
    let group = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )
    .expect("creates")
    .group;
    let mut alice = Member { group, sig };
    let mut joiners = Vec::new();
    let mut adds = Vec::new();
    for name in ["bob", "carol"] {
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
        .expect("starts");
        let kp = drive(
            step,
            env,
            rng,
            &KeySigner {
                ops: ops(),
                key: &sig,
            },
        )
        .expect("creates");
        adds.push(Proposal::Add(Box::new(kp.key_package.clone())));
        joiners.push((kp, sig));
    }
    let out = alice.commit(env, rng, adds);
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("a Welcome").body else {
        panic!("a Welcome message")
    };
    let mut joined = joiners.into_iter().map(|(kp, sig)| {
        let group = Group::join(
            env,
            &welcome,
            JoinInput {
                key_package: &kp.key_package,
                private: &kp.private,
                ratchet_tree: None,
                policy: Policy {
                    past_epoch_max_age: Some(MAX_AGE),
                    ..Policy::default()
                },
            },
            &NoPsks,
        )
        .expect("joins")
        .group;
        Member { group, sig }
    });
    let bob = joined.next().expect("bob joined");
    let carol = joined.next().expect("carol joined");
    (alice, bob, carol)
}

/// Decodes `bytes` through `registry` as an MLSMessage.
fn decode(registry: &Registry, bytes: &[u8]) -> MlsMessage {
    registry.decode(bytes).expect("decodes as an MLSMessage")
}

/// Alice's message to Bob opens for Bob as hers, with its data and AAD,
/// and opens again the same when delivered twice, since opening keeps no
/// state (draft-02 §8.7); Bob's reply opens for Alice; Carol, not the
/// recipient, is refused.
#[test]
fn members_exchange_targeted_messages() {
    let mut registry = Registry::new();
    emls_targeted::register(&mut registry);
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(7);
    let (alice, bob, carol) = group(&env, rng);

    let to_bob = decode(&registry, &alice.send(&env, rng, 1, b"for bob only"));
    let opened = open_in_group(&env, &bob.group, &to_bob).expect("Bob opens it");
    assert_eq!(opened.sender_leaf_index, LeafIndex(0));
    assert_eq!(opened.application_data, b"for bob only");
    assert_eq!(opened.authenticated_data, b"aad");
    assert_eq!(opened.padding, 16);
    let again = open_in_group(&env, &bob.group, &to_bob).expect("a replay opens too");
    assert_eq!(again.application_data, opened.application_data);
    assert_eq!(
        open_in_group(&env, &carol.group, &to_bob).expect_err("not Carol's"),
        Error::Check(Check::AddOnRule(
            "a targeted message for another member".into()
        ))
    );

    let to_alice = decode(&registry, &bob.send(&env, rng, 0, b"reply"));
    let opened = open_in_group(&env, &alice.group, &to_alice).expect("Alice opens it");
    assert_eq!(
        (opened.sender_leaf_index, opened.application_data.as_slice()),
        (LeafIndex(1), &b"reply"[..])
    );
}

/// A message sealed in one epoch opens for its recipient after the group
/// has moved on, while the group keeps that epoch, verified with the
/// sender's key from that epoch even though the sender has since been
/// removed (§6.1). Once the epoch is no longer kept, it is refused as from
/// a past epoch.
#[test]
fn a_kept_past_epoch_opens() {
    let mut registry = Registry::new();
    emls_targeted::register(&mut registry);
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(8);
    let (alice, mut bob, mut carol) = group(&env, rng);
    let sealed_earlier = decode(&registry, &alice.send(&env, rng, 1, b"before"));
    let follow = |bob: &mut Member, out: &emls::group::CommitOutput| {
        let _ = bob
            .group
            .process(&env, &out.message, &NoPsks)
            .expect("Bob follows");
    };
    let out = carol.commit(&env, rng, vec![Proposal::Remove(LeafIndex(0))]);
    follow(&mut bob, &out);
    let opened = open_in_group(&env, &bob.group, &sealed_earlier).expect("a kept epoch");
    assert_eq!(
        (opened.sender_leaf_index, opened.application_data.as_slice()),
        (LeafIndex(0), &b"before"[..])
    );

    for _ in 0..2 {
        let out = carol.commit(&env, rng, Vec::new());
        follow(&mut bob, &out);
    }
    assert_eq!(
        open_in_group(&env, &bob.group, &sealed_earlier).expect_err("no longer kept"),
        Error::Check(Check::PastEpoch)
    );
}

/// Sealing to a leaf outside the tree is refused before anything is
/// encrypted, including an index that names a member's leaf with the top
/// bit set (2^31 + i), which would otherwise find leaf i.
#[test]
fn a_missing_recipient_is_refused() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 1,
    };
    let rng = &mut TestRng::new(9);
    let (alice, _bob, _carol) = group(&env, rng);
    for recipient in [LeafIndex(9), LeafIndex((1 << 31) | 1)] {
        let err = seal_in_group(&env, &alice.group, recipient, Vec::new(), b"x", 0, rng)
            .expect_err("no such member");
        assert_eq!(
            err,
            Error::Check(Check::AddOnRule("the recipient is not a member".into()))
        );
    }
}

/// A past epoch that has outlived `Policy::past_epoch_max_age` is refused
/// to targeted messages as to late PrivateMessages, though not yet
/// erased: the same message opens at the bound and is refused one second
/// later, with no commit or expiry between.
#[test]
fn an_outlived_past_epoch_is_refused() {
    let mut registry = Registry::new();
    emls_targeted::register(&mut registry);
    let at = |now| Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now,
    };
    let rng = &mut TestRng::new(9);
    let (alice, mut bob, mut carol) = group(&at(1), rng);
    let sealed_earlier = decode(&registry, &alice.send(&at(1), rng, 1, b"before"));
    let out = carol.commit(&at(1), rng, Vec::new());
    let _ = bob
        .group
        .process(&at(1), &out.message, &NoPsks)
        .expect("Bob follows");
    open_in_group(&at(1 + MAX_AGE), &bob.group, &sealed_earlier).expect("within the bound");
    assert_eq!(
        open_in_group(&at(2 + MAX_AGE), &bob.group, &sealed_earlier).expect_err("outlived"),
        Error::Check(Check::PastEpoch)
    );
}
