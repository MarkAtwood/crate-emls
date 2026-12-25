//! The emls side of `docs/migrating-from-openmls.md`.
//!
//! Each section of the guide quotes the code between an `ANCHOR: name`
//! comment and its `ANCHOR_END: name`. `main` runs every section in
//! order, so the snippets are built by `cargo test` and checked by
//! `cargo run -p emls --example openmls_migration`.

extern crate alloc;

use alloc::collections::BTreeMap;
use core::error::Error;

use emls::group::{
    CommitOptions, CreateParams, ExternalJoinParams, Group, JoinInput, NoPsks, Received,
};
use emls::key_package::{KeyPackageParams, NewKeyPackage, create_key_package};
use emls::messages::{
    Capabilities, CipherSuite, Credential, Extensions, Lifetime, MlsMessage, MlsMessageBody,
    Proposal,
};
use emls::registry::Registry;
use emls::state::{Changes, PartKey, Policy};
use emls::step::{KeySigner, Resume as _, Step, drive};
use emls::tree::LeafIndex;
use emls::{Check, Env, Error as EmlsError};
use emls_codec::{Encode as _, decode_exact};
use emls_crypto::{RandomSource, SignaturePrivateKey, SuiteOps};
use emls_crypto_rustcrypto::{CryptoRngSource, RustCryptoProvider};

/// The result type of the sections.
type Res<T> = Result<T, Box<dyn Error>>;

/// RFC 9420's suite 1, which OpenMLS calls
/// `Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519`.
const SUITE: CipherSuite = CipherSuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519;

/// One member's key-value store: the parts of its group. OpenMLS's
/// `StorageProvider` has a method per internal entity; emls reports
/// keyed parts and leaves storage to the caller.
type Store = BTreeMap<PartKey, Vec<u8>>;

/// A client: its signature key and its store.
struct Client {
    /// The signature private key. The core never holds it.
    key: SignaturePrivateKey,
    /// The signature public key, which goes in the leaf.
    public: Vec<u8>,
    /// The client's name, its basic credential's identity.
    name: &'static [u8],
    /// The parts of the client's group.
    store: Store,
}

/// A leaf lifetime of 90 days from `now`, back-dated an hour for clock
/// skew: within what the default policy admits.
fn lifetime(now: u64) -> Lifetime {
    Lifetime {
        not_before: now.saturating_sub(3600),
        not_after: now + 90 * 24 * 3600,
    }
}

// ANCHOR: env
/// The environment every operation takes: what OpenMLS's
/// `OpenMlsProvider` bundles, minus storage and randomness. `now` is the
/// caller's clock in seconds since the Unix epoch.
fn env(registry: &Registry, now: u64) -> Env<'_> {
    Env {
        crypto: &RustCryptoProvider,
        registry,
        now,
    }
}
// ANCHOR_END: env

/// A new client named `name`, with a fresh signature key pair.
fn client(ops: &dyn SuiteOps, rng: &mut dyn RandomSource, name: &'static [u8]) -> Res<Client> {
    // ANCHOR: signer
    // OpenMLS: SignatureKeyPair::new(ciphersuite.signature_algorithm())
    let (key, public) = ops.signature_key_pair(rng)?;
    // Anything that implements `emls::step::Signer` can answer signature
    // requests through `drive`; `KeySigner` holds the key in memory.
    let _signer = KeySigner { ops, key: &key };
    // ANCHOR_END: signer
    Ok(Client {
        key,
        public,
        name,
        store: Store::new(),
    })
}

impl Client {
    /// The client's in-memory signer.
    fn signer<'a>(&'a self, ops: &'a dyn SuiteOps) -> KeySigner<'a> {
        KeySigner {
            ops,
            key: &self.key,
        }
    }

    /// The client's basic credential.
    fn credential(&self) -> Credential {
        // ANCHOR: credential
        // OpenMLS: CredentialWithKey { credential, signature_key }.
        // In emls the credential and the signature key are separate
        // parameters; X.509 is `Credential::X509`, with its rules in the
        // `emls-x509` crate.
        Credential::Basic {
            identity: self.name.to_vec(),
        }
        // ANCHOR_END: credential
    }

    /// Writes `changes` to the store.
    fn persist(&mut self, changes: &Changes) {
        changes.apply_to(&mut self.store);
    }
}

/// Creates a KeyPackage for `bob`.
fn key_package(env: &Env<'_>, rng: &mut dyn RandomSource, bob: &Client) -> Res<NewKeyPackage> {
    let ops = env.suite(SUITE)?;
    // ANCHOR: key_package
    // OpenMLS: KeyPackage::builder()
    //     .build(ciphersuite, &provider, &signer, credential_with_key)?
    let step = create_key_package(
        env,
        rng,
        KeyPackageParams {
            cipher_suite: SUITE,
            credential: bob.credential(),
            signature_key: bob.public.clone(),
            capabilities: Capabilities::default(),
            lifetime: lifetime(env.now),
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
        },
    )?;
    let new_kp = drive(step, env, rng, &bob.signer(ops))?;
    // `new_kp.key_package` is published. `new_kp.private` holds the init
    // and leaf private keys, which OpenMLS writes to its storage provider;
    // in emls the caller stores them, keyed by `new_kp.reference`.
    // ANCHOR_END: key_package
    Ok(new_kp)
}

/// Alice creates a group.
fn create_group(env: &Env<'_>, rng: &mut dyn RandomSource, alice: &mut Client) -> Res<Group> {
    let ops = env.suite(SUITE)?;
    // ANCHOR: create_group
    // OpenMLS: MlsGroup::new(&provider, &signer, &MlsGroupCreateConfig::default(),
    //                        credential_with_key)?
    let step = Group::create(
        env,
        rng,
        CreateParams {
            group_id: b"migration".to_vec(),
            cipher_suite: SUITE,
            credential: alice.credential(),
            signature_key: alice.public.clone(),
            capabilities: Capabilities::default(),
            lifetime: lifetime(env.now),
            leaf_extensions: Extensions::default(),
            extensions: Extensions::default(),
            policy: Policy::default(),
        },
    )?;
    let created = drive(step, env, rng, &alice.signer(ops))?;
    alice.persist(&created.changes);
    let group = created.group;
    // ANCHOR_END: create_group
    Ok(group)
}

/// Alice adds Bob; returns the Welcome.
fn add(
    env: &Env<'_>,
    rng: &mut dyn RandomSource,
    alice: &mut Client,
    group: &mut Group,
    bob_kp: &NewKeyPackage,
) -> Res<MlsMessage> {
    let ops = env.suite(SUITE)?;
    // ANCHOR: add
    // OpenMLS: let (commit, welcome, _group_info) =
    //              group.add_members(&provider, &signer, &[key_package])?;
    //          group.merge_pending_commit(&provider)?;
    let step = group.commit(
        env,
        rng,
        CommitOptions {
            proposals: vec![Proposal::Add(Box::new(bob_kp.key_package.clone()))],
            ..CommitOptions::default()
        },
        &NoPsks,
    )?;
    let out = drive(step, env, rng, &alice.signer(ops))?;
    // Making the commit changed nothing (RFC 9420 §14). Stage it, and
    // persist that before the commit leaves. An application also stores
    // out.welcome by then: after a crash the echo still completes the
    // commit, and nothing makes the Welcome again.
    let staged_changes = group.stage(&out.staged)?;
    alice.persist(&staged_changes);
    let _to_delivery_service = out.message.to_bytes()?;
    // ... the delivery service accepts the commit ...
    let (_received, changes) = group.merge(out.staged)?;
    alice.persist(&changes);
    // Only now is the Welcome sent.
    let welcome = out.welcome.ok_or("an Add produces a Welcome")?;
    // ANCHOR_END: add
    Ok(welcome)
}

/// Bob joins from the Welcome.
fn join(
    env: &Env<'_>,
    bob: &mut Client,
    welcome: &MlsMessage,
    bob_kp: &NewKeyPackage,
) -> Res<Group> {
    // ANCHOR: join
    // OpenMLS: let group = StagedWelcome::new_from_welcome(
    //              &provider, &MlsGroupJoinConfig::default(), welcome, None)?
    //          .into_group(&provider)?;
    let MlsMessageBody::Welcome(welcome) = &welcome.body else {
        return Err("expected a Welcome".into());
    };
    // Each entry's `new_member` is the reference of a KeyPackage the
    // Welcome is for; the caller looks up the private keys it stored.
    if !welcome
        .secrets
        .iter()
        .any(|s| s.new_member == bob_kp.reference)
    {
        return Err("the Welcome is not for this KeyPackage".into());
    }
    let joined = Group::join(
        env,
        welcome,
        JoinInput {
            key_package: &bob_kp.key_package,
            private: &bob_kp.private,
            ratchet_tree: None, // Some(tree) if the GroupInfo carries none
            policy: Policy::default(),
        },
        &NoPsks,
    )?;
    // RFC 9420 §12.4.3.1: refuse a group ID Bob already holds; writing the
    // join would replace that group. Bob's store holds one group.
    if !bob.store.is_empty() {
        return Err("Bob is already in a group with this ID".into());
    }
    bob.persist(&joined.changes);
    if let Some(_reference) = &joined.consumed {
        // Delete the KeyPackage's private keys now, not before: the join
        // succeeded. `None` means a last-resort KeyPackage, to keep.
    }
    let group = joined.group;
    // ANCHOR_END: join
    Ok(group)
}

/// Alice sends application data; Bob receives it.
fn send_receive(
    env: &Env<'_>,
    rng: &mut dyn RandomSource,
    alice: &mut Client,
    alice_group: &mut Group,
    bob: &mut Client,
    bob_group: &mut Group,
) -> Res<()> {
    let ops = env.suite(SUITE)?;
    // ANCHOR: send
    // OpenMLS: let message = group.create_message(&provider, &signer, b"hi")?;
    let unsigned = alice_group.frame_application(env, b"hi".to_vec(), Vec::new())?;
    let signature = ops.sign(&alice.key, &unsigned.request().content)?;
    let sent = alice_group.send(env, rng, unsigned, signature, 0)?;
    alice.persist(&sent.changes); // before the message leaves
    let bytes = sent.message.to_bytes()?;
    // ANCHOR_END: send

    // ANCHOR: receive
    // OpenMLS: let message = MlsMessageIn::tls_deserialize_exact(bytes)?;
    //          let processed = group.process_message(
    //              &provider, message.try_into_protocol_message()?)?;
    //          match processed.into_content() {
    //              ProcessedMessageContent::ApplicationMessage(m) => m.into_bytes(), ..
    let message: MlsMessage = decode_exact(&bytes)?;
    let (received, changes) = bob_group.process(env, &message, &NoPsks)?;
    bob.persist(&changes);
    match received {
        Received::Application { data, sender, .. } => {
            assert_eq!(
                (data.as_slice(), sender),
                (&b"hi"[..], alice_group.own_leaf())
            );
        }
        Received::Proposal { .. } => {} // cached; nothing else to do
        Received::Commit { .. } => {}   // applied: the group is in a new epoch
        Received::Removed { .. } => {}  // delete the group's parts
        _ => {}                         // `Received` is non_exhaustive
    }
    // ANCHOR_END: receive
    Ok(())
}

/// Bob commits; Alice receives the commit in two phases. Returns the
/// commit.
fn commit_and_follow(
    env: &Env<'_>,
    rng: &mut dyn RandomSource,
    alice: &mut Client,
    alice_group: &mut Group,
    bob: &mut Client,
    bob_group: &mut Group,
) -> Res<MlsMessage> {
    let ops = env.suite(SUITE)?;
    // ANCHOR: commit
    // OpenMLS: let (commit, _welcome, _group_info) =
    //              group.self_update(&provider, &signer, LeafNodeParameters::default())?
    //              .into_contents();
    //          group.merge_pending_commit(&provider)?;
    // The signing loop that `drive` runs, written out, as for an HSM or an
    // async signer:
    let mut step = bob_group.commit(env, rng, CommitOptions::default(), &NoPsks)?;
    let out = loop {
        match step {
            Step::Done(out) => break out,
            Step::NeedSignature(request, pending) => {
                let signature = ops.sign(&bob.key, &request.content)?; // or .await
                step = pending.resume(env, rng, signature)?;
            }
        }
    };
    bob.persist(&bob_group.stage(&out.staged)?);
    let commit = out.message;
    // ... the delivery service accepts the commit ...
    let (_received, changes) = bob_group.merge(out.staged)?;
    bob.persist(&changes);
    // If the delivery service rejects it, Bob drops `out.staged` and
    // processes the winning commit instead.
    // ANCHOR_END: commit

    // ANCHOR: merge
    // OpenMLS: let processed = group.process_message(&provider, commit)?;
    //          if let ProcessedMessageContent::StagedCommitMessage(staged) =
    //              processed.into_content() {
    //              // inspect staged.add_proposals(), ...
    //              group.merge_staged_commit(&provider, *staged)?;
    //          }
    // In emls, `process` checks and applies in one call. The two-phase form
    // lets the caller inspect the result and persist before the group
    // changes; dropping the transaction leaves the group as it was.
    let transaction = alice_group.prepare_process(env, &commit, &NoPsks)?;
    if let Received::Commit { added, removed, .. } = transaction.output() {
        let _ = (added, removed); // authorize, log, ...
    }
    alice.persist(transaction.changes()); // a fallible write; on error, return
    let _received = transaction.apply(); // infallible
    // ANCHOR_END: merge
    Ok(commit)
}

/// Carol joins by external commit. Returns her group and the commit, for
/// the other members.
fn external_join(
    env: &Env<'_>,
    rng: &mut dyn RandomSource,
    alice: &mut Client,
    alice_group: &mut Group,
    carol: &mut Client,
) -> Res<(Group, MlsMessage)> {
    let ops = env.suite(SUITE)?;
    // ANCHOR: external_join
    // OpenMLS: let group_info = group.export_group_info(provider.crypto(), &signer, true)?;
    //          let (group, bundle) = MlsGroup::external_commit_builder()
    //              .build_group(&provider, verifiable_group_info, credential_with_key)?
    //              .load_psks(provider.storage())?
    //              .build(provider.rand(), provider.crypto(), &signer, |_| true)?
    //              .finalize(&provider)?;
    //          group.merge_pending_commit(&provider)?;
    // A member publishes a GroupInfo, with the ratchet tree in it:
    let step = alice_group.frame_group_info(env, emls::group::RatchetTreeExtension::Included)?;
    let group_info = drive(step, env, rng, &alice.signer(ops))?;
    // The joiner builds the external commit; nothing is stored yet.
    let step = Group::join_external(
        env,
        rng,
        &group_info,
        None, // the tree, when the GroupInfo does not carry it
        ExternalJoinParams {
            credential: carol.credential(),
            signature_key: carol.public.clone(),
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: None, // or Some(old_leaf) to replace an old membership
            authenticated_data: Vec::new(),
            policy: Policy::default(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )?;
    let joined = drive(step, env, rng, &carol.signer(ops))?;
    // ... the delivery service accepts `joined.message` ...
    carol.persist(&joined.changes); // only now
    let carol_group = joined.group;
    // The members process the external commit like any other.
    let (_received, changes) = alice_group.process(env, &joined.message, &NoPsks)?;
    alice.persist(&changes);
    // ANCHOR_END: external_join
    Ok((carol_group, joined.message))
}

/// Exports a secret.
fn export(env: &Env<'_>, group: &Group) -> Res<Vec<u8>> {
    // ANCHOR: export
    // OpenMLS: group.export_secret(provider.crypto(), "label", b"context", 32)?
    let secret = group.export(env, b"label", b"context", 32)?;
    // `secret` zeroizes on drop; copy out what the application keeps.
    let bytes = secret.as_bytes().to_vec();
    // ANCHOR_END: export
    Ok(bytes)
}

/// Reloads a group from its store.
fn reload(registry: &Registry, client: &Client) -> Res<Group> {
    // ANCHOR: persistence
    // OpenMLS: let group = MlsGroup::load(provider.storage(), &group_id)?
    //              .ok_or("no such group")?;
    let parts = client.store.iter().map(|(k, v)| (k, v.as_slice()));
    let group = Group::from_parts(parts, registry)?;
    // A part key encodes to fixed-width bytes (`PartKey::to_bytes`), for a
    // database key, and `PartKey::from_bytes` reads it back. Each operation's
    // `Changes` is one batch, for one transaction: with `replace`, delete
    // the group's parts first; then write every `put` and delete every
    // `erase`.
    // ANCHOR_END: persistence
    Ok(group)
}

/// Shows how an error names the rule that failed; returns whether the
/// message was one to drop.
fn errors(env: &Env<'_>, group: &mut Group, stale: &MlsMessage) -> bool {
    // ANCHOR: errors
    match group.process(env, stale, &NoPsks) {
        Ok(_) => false,
        // A handshake from an epoch the group has left, or a repeat of
        // the commit that started this one: drop it.
        Err(EmlsError::Check(Check::PastEpoch | Check::DuplicateCommit)) => true,
        // A message that overtook its epoch's commit: hold it.
        Err(EmlsError::Check(Check::FutureEpoch)) => false,
        // Any other RFC 9420 rule the message broke.
        Err(EmlsError::Check(_rule)) => false,
        // Malformed input, a missing key, a crypto failure, ...
        Err(_other) => false,
    }
    // ANCHOR_END: errors
}

/// Returns the time in seconds since the Unix epoch. The core never reads
/// a clock; the application does.
#[expect(
    clippy::disallowed_methods,
    reason = "the application, not the core, reads the clock"
)]
fn unix_time() -> Res<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

/// Bob's application moves to emls: with fresh keys, it rejoins the group
/// by external commit and removes its old leaf. `old_leaf` is the leaf
/// Bob's previous client (OpenMLS, in a real migration) held. Returns the
/// new client, its group and the commit, for the other members.
fn rejoin(
    env: &Env<'_>,
    rng: &mut dyn RandomSource,
    alice: &mut Client,
    alice_group: &Group,
    old_leaf: LeafIndex,
) -> Res<(Client, Group, MlsMessage)> {
    let ops = env.suite(SUITE)?;
    // A GroupInfo for the current epoch, as the delivery service or any
    // member publishes it (OpenMLS: `export_group_info`).
    let group_info = drive(
        alice_group.frame_group_info(env, emls::group::RatchetTreeExtension::Included)?,
        env,
        rng,
        &alice.signer(ops),
    )?;
    // ANCHOR: rejoin
    // Fresh keys: nothing of the old client's state is carried over.
    let mut bob = client(ops, rng, b"bob")?;
    let step = Group::join_external(
        env,
        rng,
        &group_info,
        None,
        ExternalJoinParams {
            credential: bob.credential(), // identifiers the group accepts for Bob
            signature_key: bob.public.clone(),
            capabilities: Capabilities::default(),
            leaf_extensions: Extensions::default(),
            resync: Some(old_leaf), // the commit also removes Bob's old leaf
            authenticated_data: Vec::new(),
            policy: Policy::default(),
            pending: Vec::new(),
            psks: Vec::new(),
            encryption_key_seed: None,
            first_path_secret: None,
            external_init: None,
            proposals: Vec::new(),
        },
        &NoPsks,
    )?;
    let joined = drive(step, env, rng, &bob.signer(ops))?;
    // ... the delivery service accepts `joined.message` ...
    bob.persist(&joined.changes);
    // Every other member, on OpenMLS or emls, processes `joined.message`
    // as an ordinary commit.
    // ANCHOR_END: rejoin
    Ok((bob, joined.group, joined.message))
}

fn main() -> Res<()> {
    let registry = Registry::new();
    let env = env(&registry, unix_time()?);
    // OpenMLS draws randomness from its provider; emls takes a
    // `RandomSource` argument. This one is the operating system's.
    let rng = &mut CryptoRngSource(getrandom::SysRng);
    let ops = env.suite(SUITE)?;
    let mut alice = client(ops, rng, b"alice")?;
    let mut bob = client(ops, rng, b"bob")?;
    let mut carol = client(ops, rng, b"carol")?;

    let bob_kp = key_package(&env, rng, &bob)?;
    let mut alice_group = create_group(&env, rng, &mut alice)?;
    let welcome = add(&env, rng, &mut alice, &mut alice_group, &bob_kp)?;
    let mut bob_group = join(&env, &mut bob, &welcome, &bob_kp)?;
    send_receive(
        &env,
        rng,
        &mut alice,
        &mut alice_group,
        &mut bob,
        &mut bob_group,
    )?;
    let commit = commit_and_follow(
        &env,
        rng,
        &mut alice,
        &mut alice_group,
        &mut bob,
        &mut bob_group,
    )?;
    let (mut carol_group, external_commit) =
        external_join(&env, rng, &mut alice, &mut alice_group, &mut carol)?;
    let (_, changes) = bob_group.process(&env, &external_commit, &NoPsks)?;
    bob.persist(&changes);

    // Bob's application moves: it rejoins with fresh keys, removing the
    // leaf its old client held. Its old client sees itself removed.
    let (new_bob, mut new_bob_group, rejoin_commit) =
        rejoin(&env, rng, &mut alice, &alice_group, bob_group.own_leaf())?;
    let (_, changes) = alice_group.process(&env, &rejoin_commit, &NoPsks)?;
    alice.persist(&changes);
    let (_, changes) = carol_group.process(&env, &rejoin_commit, &NoPsks)?;
    carol.persist(&changes);
    let (received, _) = bob_group.process(&env, &rejoin_commit, &NoPsks)?;
    assert!(matches!(received, Received::Removed { .. }));
    let (bob, bob_group) = (new_bob, &mut new_bob_group);

    assert_eq!(export(&env, &alice_group)?, export(&env, bob_group)?);
    assert_eq!(export(&env, &alice_group)?, export(&env, &carol_group)?);
    assert_eq!(reload(&registry, &alice)?, alice_group);
    assert_eq!(&reload(&registry, &bob)?, bob_group);
    assert_eq!(reload(&registry, &carol)?, carol_group);
    // Bob's commit, delivered to Alice again two epochs later.
    assert!(errors(&env, &mut alice_group, &commit));
    Ok(())
}
