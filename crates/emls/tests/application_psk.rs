//! Application PSKs (draft-ietf-mls-extensions-11 §4.5): a PreSharedKey
//! proposal naming a component's PSK injects the value the members'
//! stores give for that component and ID.

extern crate alloc;

mod common;

use common::{agree, ops, three};
use emls::Env;
use emls::Error;
use emls::error::Check;
use emls::group::{CommitOptions, NoPsks, PskStore, Received};
use emls::messages::{CipherSuite, ComponentId, PreSharedKeyId, Proposal, Psk};
use emls::registry::Registry;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls_codec::{Encode, decode_exact};
use emls_crypto::RandomSource;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// Holds one application PSK.
struct AppPsk {
    /// The component.
    component_id: ComponentId,
    /// The PSK's ID.
    psk_id: &'static [u8],
    /// The value.
    value: &'static [u8],
}

impl PskStore for AppPsk {
    fn external(&self, _: &[u8]) -> Option<&[u8]> {
        None
    }

    fn application(&self, component_id: ComponentId, psk_id: &[u8]) -> Option<&[u8]> {
        (component_id == self.component_id && psk_id == self.psk_id).then_some(self.value)
    }
}

/// The application PSK ID for component 0x8001's `"room-key"`.
fn psk_id() -> PreSharedKeyId {
    PreSharedKeyId {
        psk: Psk::Application {
            component_id: ComponentId(0x8001),
            psk_id: b"room-key".to_vec(),
        },
        psk_nonce: vec![9; 32],
    }
}

/// `PreSharedKeyID` with `psktype` 3 encodes the component ID as a
/// `uint16` and the ID as `opaque<V>` before the nonce.
#[test]
fn application_psk_ids_encode_as_the_draft_specifies() {
    let bytes = psk_id().to_bytes().expect("encodes");
    let mut want = vec![3, 0x80, 0x01, 8];
    want.extend(b"room-key");
    want.push(32);
    want.extend([9; 32]);
    assert_eq!(bytes, want);
    assert_eq!(
        decode_exact::<PreSharedKeyId>(&bytes).expect("decodes"),
        psk_id()
    );
}

/// A commit injecting an application PSK is followed by members whose
/// store holds it, who then agree on the epoch; a member whose store
/// holds the same ID for another component cannot follow it.
#[test]
fn members_holding_the_psk_follow_the_commit() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(1);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let holder = AppPsk {
        component_id: ComponentId(0x8001),
        psk_id: b"room-key",
        value: b"shared",
    };
    let other_component = AppPsk {
        component_id: ComponentId(0x8002),
        ..holder
    };
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![Proposal::Psk(psk_id())],
                ..CommitOptions::default()
            },
            &holder,
        )
        .expect("Alice holds the PSK");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commits");
    let (_, changes) = alice.group.merge(out.staged).expect("merges");
    alice.persist(&changes, &registry);
    let (received, changes) = bob
        .group
        .process(&env, &out.message, &holder)
        .expect("Bob holds the PSK");
    assert!(matches!(received, Received::Commit { .. }));
    bob.persist(&changes, &registry);
    assert_eq!(
        carol
            .group
            .process(&env, &out.message, &other_component)
            .unwrap_err(),
        Error::Check(Check::PskUnknown)
    );
    agree(&env, &[&alice, &bob]);
}

/// A member that a commit removes still refuses it when the commit
/// injects a PSK the member does not hold (RFC 9420 §12.4.2: "Verify that
/// all PreSharedKey proposals in the proposals vector are available"), as
/// every remaining member does, rather than accepting its removal from an
/// epoch no remaining member enters.
#[test]
fn a_removed_member_checks_the_psks() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(2);
    let [alice, mut bob, mut carol] = three(&env, rng);
    let holder = AppPsk {
        component_id: ComponentId(0x8001),
        psk_id: b"room-key",
        value: b"shared",
    };
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![Proposal::Remove(LeafIndex(2)), Proposal::Psk(psk_id())],
                ..CommitOptions::default()
            },
            &holder,
        )
        .expect("Alice holds the PSK");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commits");
    assert_eq!(
        bob.group.process(&env, &out.message, &NoPsks).unwrap_err(),
        Error::Check(Check::PskUnknown)
    );
    assert_eq!(
        carol
            .group
            .process(&env, &out.message, &NoPsks)
            .unwrap_err(),
        Error::Check(Check::PskUnknown)
    );
    let (received, _) = carol
        .group
        .process(&env, &out.message, &holder)
        .expect("Carol holds the PSK");
    assert!(matches!(received, Received::Removed { .. }));
}

/// RFC 9420 §8.4: a PSK's nonce is "a fresh random value of length
/// KDF.Nh", and §12.1.4: it "MUST be randomly sampled".
/// `PreSharedKeyId::with_fresh_nonce` draws it from the caller's random
/// source, as many bytes as the suite's hash: 32 for a SHA-256 suite, 64
/// for a SHA-512 one, for external and application PSKs alike. A suite
/// the provider lacks is refused, and a commit carrying such an ID is
/// followed.
#[test]
fn psk_ids_get_fresh_nonces_of_the_suites_length() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(3);
    let external = Psk::External {
        psk_id: b"shared".to_vec(),
    };
    for (suite, len) in [
        (common::SUITE, 32),
        (CipherSuite::MLS_256_DHKEMP521_AES256GCM_SHA512_P521, 64),
    ] {
        for psk in [external.clone(), psk_id().psk] {
            let mut drawn = vec![0; len];
            rng.clone().fill(&mut drawn).expect("draws");
            let id = PreSharedKeyId::with_fresh_nonce(&env, rng, suite, psk.clone())
                .expect("a supported suite");
            assert_eq!(id.psk, psk);
            assert_eq!(id.psk_nonce, drawn, "{suite:?}");
        }
    }
    assert_eq!(
        PreSharedKeyId::with_fresh_nonce(&env, rng, CipherSuite(0xff00), external),
        Err(Error::UnsupportedCipherSuite(CipherSuite(0xff00)))
    );

    let [mut alice, mut bob, _] = three(&env, rng);
    let holder = AppPsk {
        component_id: ComponentId(0x8001),
        psk_id: b"room-key",
        value: b"shared",
    };
    let id = PreSharedKeyId::with_fresh_nonce(&env, rng, common::SUITE, psk_id().psk)
        .expect("a supported suite");
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![Proposal::Psk(id)],
                ..CommitOptions::default()
            },
            &holder,
        )
        .expect("Alice holds the PSK");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("commits");
    let (_, changes) = alice.group.merge(out.staged).expect("merges");
    alice.persist(&changes, &registry);
    let (_, changes) = bob
        .group
        .process(&env, &out.message, &holder)
        .expect("Bob follows");
    bob.persist(&changes, &registry);
    agree(&env, &[&alice, &bob]);
}

/// A cached PreSharedKey proposal naming a PSK the committer does not
/// hold is left out of its commit and reported as skipped, rather than
/// failing every commit of the epoch; the rest of the group follows the
/// commit.
#[test]
fn a_cached_psk_proposal_the_committer_lacks_is_skipped() {
    let registry = Registry::new();
    let env = Env {
        crypto: &RustCryptoProvider,
        registry: &registry,
        now: 0,
    };
    let rng = &mut TestRng::new(3);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let proposal = common::propose(&env, rng, &mut bob, Proposal::Psk(psk_id()));
    for member in [&mut alice, &mut carol] {
        assert!(matches!(
            common::deliver(&env, member, &proposal),
            Received::Proposal { .. }
        ));
    }
    let step = alice
        .group
        .commit(&env, rng, CommitOptions::default(), &NoPsks)
        .expect("the commit starts");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("the commit completes without the PSK");
    assert_eq!(out.skipped.len(), 1);
    let (_, changes) = alice.group.merge(out.staged).expect("merges");
    alice.persist(&changes, &registry);
    for member in [&mut bob, &mut carol] {
        assert!(matches!(
            common::deliver(&env, member, &out.message),
            Received::Commit { .. }
        ));
    }
    agree(&env, &[&alice, &bob, &carol]);
}
