//! An external commit may carry PreSharedKey proposals (RFC 9420
//! §12.4.3.2): the joiner injects PSKs it shares with the group, and
//! members follow the commit only if they hold them. A resyncing member
//! may do the same. A GroupInfo without `external_pub` admits no external
//! commit at all.

extern crate alloc;

mod common;

use alloc::collections::BTreeMap;
use common::{Member, agree, credential, group_info, key_package, ops, three};
use emls::group::{
    CommitOptions, ExternalJoinParams, Group, JoinInput, NoPsks, PskStore, Received,
};
use emls::messages::{
    Capabilities, Extensions, GroupInfo, MlsMessage, MlsMessageBody, PreSharedKeyId, Proposal, Psk,
};
use emls::registry::Registry;
use emls::state::Policy;
use emls::step::{KeySigner, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error};
use emls_crypto::SignaturePrivateKey;
use emls_crypto_rustcrypto::RustCryptoProvider;
use emls_test_vectors::TestRng;

/// The test environment.
fn env(registry: &Registry) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now: 1,
    }
}

/// The ID of the external PSK `"shared"`, with a fixed nonce of the
/// suite's hash length.
fn psk_id() -> PreSharedKeyId {
    PreSharedKeyId {
        psk: Psk::External {
            psk_id: b"shared".to_vec(),
        },
        psk_nonce: vec![7; 32],
    }
}

/// A store holding the external PSK `"shared"`.
fn store() -> BTreeMap<Vec<u8>, Vec<u8>> {
    BTreeMap::from([(b"shared".to_vec(), b"the shared secret".to_vec())])
}

/// Starts an external join of `gi`'s group as `name` with the key pair
/// `(sig, public)`, removing `resync` and injecting `psks`, whose values
/// are looked up in `store`; returns the joined member and its commit.
#[allow(clippy::too_many_arguments, reason = "the inputs of one join")]
fn join(
    env: &Env<'_>,
    rng: &mut TestRng,
    gi: &GroupInfo,
    name: &str,
    (sig, public): (SignaturePrivateKey, Vec<u8>),
    resync: Option<LeafIndex>,
    psks: Vec<PreSharedKeyId>,
    store: &dyn PskStore,
) -> Result<(Member, MlsMessage), Error> {
    let step = Group::join_external(
        env,
        rng,
        gi,
        None,
        ExternalJoinParams {
            credential: credential(name),
            signature_key: public,
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync,
            authenticated_data: Vec::new(),
            policy: Policy::default(),
            pending: Vec::new(),
            psks,
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        store,
    )?;
    let joined = drive(
        step,
        env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &sig,
        },
    )?;
    let mut member = Member {
        group: joined.group,
        sig,
        store: BTreeMap::new(),
    };
    member.persist(&joined.changes, env.registry);
    Ok((member, joined.message))
}

/// Processes `message` for `member` with the PSKs of `psks`, persisting
/// the result.
fn deliver_with(
    env: &Env<'_>,
    member: &mut Member,
    message: &MlsMessage,
    psks: &dyn PskStore,
) -> Result<Received, Error> {
    let (received, changes) = member.group.process(env, message, psks)?;
    member.persist(&changes, env.registry);
    Ok(received)
}

/// Dave joins by external commit with an external PSK. The commit
/// carries the PreSharedKey proposal by value; members holding the PSK
/// follow it into the epoch Dave computed, and one that lacks it refuses
/// it, keeping its group. A joiner that lacks the PSK cannot start.
#[test]
fn an_external_commit_injects_a_psk() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(600);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let gi = group_info(&env, &alice, true);
    let keys = ops().signature_key_pair(rng).expect("key generation");
    assert_eq!(
        join(
            &env,
            rng,
            &gi,
            "dave",
            keys.clone(),
            None,
            vec![psk_id()],
            &NoPsks,
        )
        .err(),
        Some(Error::Check(Check::PskUnknown))
    );
    let (dave, commit) = join(&env, rng, &gi, "dave", keys, None, vec![psk_id()], &store())
        .expect("Dave joins with the PSK");
    let MlsMessage {
        body: emls::messages::MlsMessageBody::PublicMessage(pm),
        ..
    } = &commit
    else {
        panic!("an external commit is a PublicMessage")
    };
    let emls::messages::Content::Commit(c) = &pm.content.content else {
        panic!("a commit")
    };
    assert!(c.proposals.iter().any(|p| matches!(
        p,
        emls::messages::ProposalOrRef::Proposal(emls::messages::Proposal::Psk(id)) if *id == psk_id()
    )));

    let kept = common::copy(&env, &carol.group);
    assert_eq!(
        carol.group.process(&env, &commit, &NoPsks).unwrap_err(),
        Error::Check(Check::PskUnknown)
    );
    assert_eq!(carol.group, kept);
    for m in [&mut alice, &mut bob, &mut carol] {
        deliver_with(&env, m, &commit, &store()).expect("the commit processes");
    }
    agree(&env, &[&alice, &bob, &carol, &dave]);
}

/// A GroupInfo its signer published without `external_pub`, correctly
/// signed, admits no external join: the joiner has no key to encapsulate
/// the init secret to (§12.4.3.2).
#[test]
fn a_group_info_without_external_pub_admits_no_external_join() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(602);
    let [alice, _bob, _carol] = three(&env, rng);
    let mut gi = group_info(&env, &alice, true);
    gi.extensions
        .0
        .retain(|e| e.extension_type != emls::messages::ExtensionType::EXTERNAL_PUB);
    gi.signature = ops()
        .sign(
            &alice.sig,
            &emls::welcome::group_info_signature_content(&gi).expect("encodes"),
        )
        .expect("signs");
    let keys = ops().signature_key_pair(rng).expect("key generation");
    assert_eq!(
        join(&env, rng, &gi, "dave", keys, None, Vec::new(), &NoPsks).err(),
        Some(Error::Check(Check::NoExternalPub))
    );
}

/// A store that holds the PSKs loaded into it and records the IDs it was
/// asked for and did not hold.
#[derive(Default)]
struct Recording {
    /// The PSKs loaded so far.
    loaded: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The external PSK IDs asked for and not held.
    missed: core::cell::RefCell<Vec<Vec<u8>>>,
}

impl PskStore for Recording {
    fn external(&self, psk_id: &[u8]) -> Option<&[u8]> {
        let found = self.loaded.get(psk_id);
        if found.is_none() {
            self.missed.borrow_mut().push(psk_id.to_vec());
        }
        found.map(Vec::as_slice)
    }
}

/// A member whose PSKs are loaded on demand learns which one a commit
/// needs from a store that records what it lacked: the commit is refused
/// with `PskUnknown` and the group kept, and once the recorded PSK is
/// loaded the same commit processes.
#[test]
fn a_recording_store_names_the_psk_a_commit_needs() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(601);
    let [alice, _bob, mut carol] = three(&env, rng);
    let gi = group_info(&env, &alice, true);
    let keys = ops().signature_key_pair(rng).expect("key generation");
    let (_dave, commit) = join(&env, rng, &gi, "dave", keys, None, vec![psk_id()], &store())
        .expect("Dave joins with the PSK");

    let mut recording = Recording::default();
    assert_eq!(
        carol.group.process(&env, &commit, &recording).unwrap_err(),
        Error::Check(Check::PskUnknown)
    );
    let missed = recording.missed.take();
    assert_eq!(missed, [b"shared".to_vec()]);
    for id in missed {
        let psk = store().remove(&id).expect("the application holds it");
        recording.loaded.insert(id, psk);
    }
    deliver_with(&env, &mut carol, &commit, &recording).expect("the commit processes");
}

/// Carol resynchronizes by external commit, removing her old leaf, with a
/// PSK: the Remove and the PreSharedKey proposal go in one commit.
#[test]
fn a_resync_injects_a_psk() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(601);
    let [mut alice, mut bob, carol] = three(&env, rng);
    let gi = group_info(&env, &alice, true);
    let public = carol
        .group
        .state()
        .tree()
        .leaf(LeafIndex(2))
        .expect("Carol's leaf")
        .signature_key
        .clone();
    let (carol, commit) = join(
        &env,
        rng,
        &gi,
        "carol",
        (carol.sig.clone(), public),
        Some(LeafIndex(2)),
        vec![psk_id()],
        &store(),
    )
    .expect("Carol rejoins with the PSK");
    for m in [&mut alice, &mut bob] {
        deliver_with(&env, m, &commit, &store()).expect("the commit processes");
    }
    agree(&env, &[&alice, &bob, &carol]);
}

/// RFC 9420 §8.4: "the Commit and GroupSecrets objects MUST indicate the
/// same set of PSKs, in the same order." Alice commits two external PSKs
/// with an Add of Dave; the PSK secret depends on their order, and Dave,
/// who learns them from the Welcome's GroupSecrets, joins the epoch that
/// Bob and Carol, who learn them from the commit, enter.
#[test]
fn a_welcome_lists_the_commits_psks_in_order() {
    let registry = Registry::new();
    let env = env(&registry);
    let rng = &mut TestRng::new(602);
    let [mut alice, mut bob, mut carol] = three(&env, rng);
    let store = BTreeMap::from([
        (b"shared".to_vec(), b"the shared secret".to_vec()),
        (b"second".to_vec(), b"another secret".to_vec()),
    ]);
    let second = PreSharedKeyId {
        psk: Psk::External {
            psk_id: b"second".to_vec(),
        },
        psk_nonce: vec![8; 32],
    };
    let ids = [psk_id(), second];
    assert_ne!(
        common::psk_secret(&ids, &store).as_bytes(),
        common::psk_secret(&[ids[1].clone(), ids[0].clone()], &store).as_bytes(),
        "the PSK secret depends on the order"
    );
    let (dave_kp, dave_sig) = key_package(&env, rng, "dave");
    let step = alice
        .group
        .commit(
            &env,
            rng,
            CommitOptions {
                proposals: vec![
                    Proposal::Psk(ids[0].clone()),
                    Proposal::Psk(ids[1].clone()),
                    Proposal::Add(Box::new(dave_kp.key_package.clone())),
                ],
                ..CommitOptions::default()
            },
            &store,
        )
        .expect("the commit starts with both PSKs at hand");
    let out = drive(
        step,
        &env,
        rng,
        &KeySigner {
            ops: ops(),
            key: &alice.sig,
        },
    )
    .expect("the commit completes");
    let (_, changes) = alice.group.merge(out.staged).expect("merges");
    alice.persist(&changes, env.registry);
    for m in [&mut bob, &mut carol] {
        deliver_with(&env, m, &out.message, &store).expect("the commit processes");
    }
    let MlsMessageBody::Welcome(welcome) = out.welcome.expect("an Add produces a Welcome").body
    else {
        panic!("expected a Welcome")
    };
    let joined = Group::join(
        &env,
        &welcome,
        JoinInput {
            key_package: &dave_kp.key_package,
            private: &dave_kp.private,
            ratchet_tree: None,
            policy: Policy::default(),
        },
        &store,
    )
    .expect("Dave joins with the PSKs in the commit's order");
    let mut dave = Member {
        group: joined.group,
        sig: dave_sig,
        store: BTreeMap::new(),
    };
    dave.persist(&joined.changes, env.registry);
    agree(&env, &[&alice, &bob, &carol, &dave]);
}
