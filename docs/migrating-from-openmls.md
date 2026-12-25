# Migrating from OpenMLS

This guide is for Rust developers who use [OpenMLS](https://github.com/openmls/openmls)
and are considering emls. It maps OpenMLS’s concepts and calls to emls’s,
shows the same operations side by side, and lists where the two libraries
behave differently.

It compares **OpenMLS 0.9.2** (with `openmls_rust_crypto` 0.6.0,
`openmls_basic_credential` 0.6.0 and `openmls_memory_storage` 0.6.0), the
release emls’s interoperability tests and benchmarks run against, with
emls 0.2.0. OpenMLS 0.10 is in release candidates (0.10.0-rc.2 at the
time of writing) and fixes some of the behaviour differences below;
others may change. Check them against the release you use.

## Before you switch

OpenMLS is the more mature library. It has been developed in the open
since 2020, has published releases, production users, a book, and formal
proofs of parts of its code in review upstream. emls is pre-release, has
no production users yet, and **has not been audited**. The two
interoperate: emls is tested against OpenMLS 0.9.2 in every scenario
described in [`interop/README.md`](../interop/README.md), so a group can
hold members on both during a migration.

What emls offers instead is a different shape: a sans-IO core that never
writes to storage itself, persists small keyed deltas, reads no clock,
asks for signatures instead of calling a signer, runs on `no_std`, treats
a validating delivery service as a first-class role, and puts the drafts
in add-on crates instead of feature flags. The reasons are in
[`openmls-critique.md`](openmls-critique.md), and the measured costs in
[`bench/README.md`](../bench/README.md).

Every emls snippet below is quoted from
[`crates/emls/examples/openmls_migration.rs`](../crates/emls/examples/openmls_migration.rs),
which `cargo test` builds and
`cargo run -p emls --example openmls_migration` runs end to end. The
OpenMLS snippets were compiled and run against the 0.9.2 crates; they use
`?` where errors are propagated.

## In short

Dependencies:

```toml
# OpenMLS
openmls = "0.9"
openmls_rust_crypto = "0.6"
openmls_basic_credential = "0.6"
openmls_memory_storage = "0.6"

# emls
emls = "0.2"
emls-crypto-rustcrypto = "0.2"
emls-driver = "0.2" # optional: persistence through your own async store
```

What changes in your code:

- **No provider.** Each call takes an `Env` (the crypto provider, the
  registry of add-ons, and the time) and a `RandomSource`.
- **No storage provider.** Each operation returns `Changes`. Write them,
  in one transaction, before you send or act on the result. Or let
  `emls-driver` do it.
- **Signing is a step.** `drive` with a `KeySigner` signs with a key in
  memory. For an HSM or an async signer, answer `Step::NeedSignature`
  yourself.
- **Your own commit is a value.** `stage` it before sending it, `merge` it
  once the delivery service accepts it, and drop it if the delivery service
  refuses it. There is no pending-commit state to clear.
- **One error type.** Protocol failures are `Error::Check(Check::…)`,
  naming the RFC 9420 rule broken.
- **Drafts are crates, not feature flags.** Each add-on registers itself
  in the `Registry`.

## Moving existing groups

emls does not read OpenMLS’s stored state: a state import was assessed and
is not offered ([`design/openmls-import.md`](design/openmls-import.md)).
Existing groups move one member at a time instead.

- **The two interoperate on the wire.** emls and OpenMLS 0.9.2 join each
  other’s groups, commit, and exchange messages in the scenarios of
  [`interop/README.md`](../interop/README.md), so a group can hold
  members on both while a deployment switches.
- **Each member rejoins with fresh keys.** When a member’s application
  moves to emls, it creates new signature keys and joins each of its
  groups again by external commit, removing its own old leaf in the same
  commit: the resync of RFC 9420 §12.4.3.2. In emls that is
  `ExternalJoinParams::resync`. The new leaf must be a valid successor
  of the old one, as for an Update: by default a `basic` credential must
  present the same identity (`Check::IdentityChanged` otherwise), and a
  registered successor rule (`emls-x509`, `emls-didwebvh`, or the
  application’s own `validate_successor`) must accept the credential’s
  identifiers for that member, or the joiner refuses to build the
  commit and the other emls members refuse it. OpenMLS has no such
  default: an application that let members rename themselves on OpenMLS
  must call `Registry::allow_identity_changes` on emls, and then answers
  for resync evictions itself (see the threat model, §3.3).
- **Everyone else sees an ordinary commit.** The other members, on
  OpenMLS or emls, process it like any other commit: the member’s old
  leaf is removed and its new leaf is added. OpenMLS leaves the successor
  check of a resync to the application: it stages such a commit whatever
  identity the new leaf presents, so until every member is on emls, an
  OpenMLS application that has a successor rule must apply it to the
  staged commit (`remove_proposals`, `update_path_leaf_node`) before
  merging it.
- **The cost.** The rejoined member cannot read messages sent before the
  rejoin that its old client had not received. Its old client is removed,
  so whatever it had not processed is lost to that member.
- **Or re-form the groups.** An operator who controls the delivery service
  can instead create new groups and add the members to them.

The rejoin, from
[`examples/openmls_migration.rs`](../crates/emls/examples/openmls_migration.rs):

```rust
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
        proposals: Vec::new(),
        psks: Vec::new(),
        encryption_key_seed: None,
        first_path_secret: None,
        external_init: None,
    },
    &NoPsks,
)?;
let joined = drive(step, env, rng, &bob.signer(ops))?;
// ... the delivery service accepts `joined.message` ...
bob.persist(&joined.changes);
// Every other member, on OpenMLS or emls, processes `joined.message`
// as an ordinary commit.
```

The GroupInfo comes from the delivery service or any member; an OpenMLS
member exports one with `export_group_info`. The interop tests
(`interop/openmls/tests/interop.rs`, against OpenMLS 0.9.2 and
0.10.0-rc.2) run this migration: an OpenMLS member rejoins as emls from an
OpenMLS GroupInfo, its OpenMLS peers follow the commit, its old OpenMLS
client finds itself removed, and the group goes on with data and commits
both ways. They also run an emls member’s resync among OpenMLS members, an
OpenMLS member’s resync among emls members, and the refusal of a resync
that presents another identity. A rejoin with an X.509 credential is not
tested against OpenMLS.

## Concept map

| OpenMLS 0.9.2 | emls | Notes |
|---|---|---|
| `MlsGroup` | `emls::group::Group` | A plain owned value: `Eq`, no references or interior mutability; not `Clone`, since a copy that sends would reuse keys. Reading methods take `&self`. |
| `PublicGroup` | `emls::hub::HubGroup` | A non-member’s view: validates handshakes read-only (`validate`), then `apply`. Also sends external proposals. |
| `OpenMlsProvider` (crypto + rand + storage) | `emls::Env` (crypto + registry + time), a `&mut dyn RandomSource` argument, and the `Changes` each operation returns | Storage is not in the environment at all. |
| `OpenMlsCrypto` / `OpenMlsRustCrypto` | `emls_crypto::CryptoProvider` / `emls_crypto_rustcrypto::RustCryptoProvider` | The provider returns a `&dyn SuiteOps` per cipher suite; public APIs are not generic over it. |
| `OpenMlsRand` | `emls_crypto::RandomSource` | One method, `fill`. Every random byte comes from the caller’s source. |
| `StorageProvider<VERSION>` (72 methods) | `emls::state::Changes` of `PartKey` → bytes; optionally `emls_driver::Store` (3 methods) | The core never stores; the caller writes the `put`s and deletes the `erase`s. |
| `MlsGroup::load(storage, group_id)` | `Group::from_parts(parts, registry)` | |
| `Signer` trait, `SignatureKeyPair` | `SignRequest` inside `Step::NeedSignature`, resumed with `Resume::resume`; `step::drive` with a `step::Signer` such as `KeySigner` | The key never enters the core. Async signers: `emls_driver::AsyncSigner`. |
| `CredentialWithKey`, `BasicCredential` | `Credential::Basic` plus a separate `signature_key` parameter | |
| X.509 credentials | `Credential::X509`, with rules in `emls-x509` | Chain validation is the caller’s `ChainVerifier`. |
| Custom credentials | `Credential::Other` with a handler registered in the `Registry` | `emls-didwebvh` is one. |
| `KeyPackage::builder()`, `KeyPackageBundle` | `key_package::create_key_package`, `NewKeyPackage` | The private keys are returned to the caller, not stored. |
| `StagedWelcome` | `Group::join` | Checks everything before returning; reports `consumed` only on success. |
| `ProcessedMessage`, `ProcessedMessageContent` | `group::Received` | |
| `StagedCommit` from `process_message`, then `merge_staged_commit` | `Group::prepare_process` → `Transaction`, then `apply` | Or `Group::process`, which does both. |
| The group’s pending commit, `merge_pending_commit` | `CommitOutput::staged` (`StagedCommit`): `Group::stage`, then `Group::merge` | The pending commit is a value the caller holds, not group state. |
| `clear_pending_commit` | Drop the `StagedCommit` | |
| `MlsGroupCreateConfig`, `MlsGroupJoinConfig` | `state::Policy` (persisted with the group) and `CommitOptions` (per commit) | |
| `WireFormatPolicy` | `CommitOptions::wire_format` and the `wire_format` argument of `frame_proposal` | emls accepts both handshake wire formats on receipt. |
| Feature flags (`extensions-draft`, …) | Add-on crates that call `register(&mut Registry)` | |
| `ProcessMessageError<StorageError>` and the other per-operation errors | One `emls::Error`, with `Error::Check(Check)` naming the RFC 9420 rule | No storage error in the core; `emls_driver::DriverError` keeps store failures apart. |

## Side by side

### Setup: the environment, signer and credential

OpenMLS bundles crypto, randomness and storage in a provider, and stores
the signature key pair in it:

```rust
let provider = OpenMlsRustCrypto::default();
let signer = SignatureKeyPair::new(ciphersuite.signature_algorithm())?;
signer.store(provider.storage())?;
let credential_with_key = CredentialWithKey {
    credential: BasicCredential::new(b"alice".to_vec()).into(),
    signature_key: signer.to_public_vec().into(),
};
```

emls takes an `Env`, a randomness source and the time; the signature key
stays with the caller:

```rust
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
```

```rust
let (key, public) = ops.signature_key_pair(rng)?;
// Anything that implements `emls::step::Signer` can answer signature
// requests through `drive`; `KeySigner` holds the key in memory.
let _signer = KeySigner { ops, key: &key };
```

```rust
// In emls the credential and the signature key are separate
// parameters; X.509 is `Credential::X509`, with its rules in the
// `emls-x509` crate.
Credential::Basic {
    identity: self.name.to_vec(),
}
```

### KeyPackage creation

```rust
// OpenMLS
let bundle = KeyPackage::builder().build(ciphersuite, &provider, &signer, credential_with_key)?;
let key_package = bundle.key_package().clone();
```

```rust
// emls
let step = create_key_package(
    env,
    rng,
    KeyPackageParams {
        cipher_suite: SUITE,
        credential: bob.credential(),
        signature_key: bob.public.clone(),
        capabilities: Capabilities::default(),
        lifetime: MAX_LIFETIME,
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
    },
)?;
let new_kp = drive(step, env, rng, &bob.signer(ops))?;
// `new_kp.key_package` is published. `new_kp.private` holds the init
// and leaf private keys, which OpenMLS writes to its storage provider;
// in emls the caller stores them, keyed by `new_kp.reference`.
```

### Group creation

```rust
// OpenMLS
let config = MlsGroupCreateConfig::builder()
    .ciphersuite(ciphersuite)
    .use_ratchet_tree_extension(true)
    .build();
let mut group = MlsGroup::new(&provider, &signer, &config, credential_with_key)?;
```

```rust
// emls
let step = Group::create(
    env,
    rng,
    CreateParams {
        group_id: b"migration".to_vec(),
        cipher_suite: SUITE,
        credential: alice.credential(),
        signature_key: alice.public.clone(),
        capabilities: Capabilities::default(),
        lifetime: MAX_LIFETIME,
        leaf_extensions: Extensions::default(),
        extensions: Extensions::default(),
        policy: Policy::default(),
    },
)?;
let created = drive(step, env, rng, &alice.signer(ops))?;
alice.persist(&created.changes);
let group = created.group;
```

### Adding a member

OpenMLS makes the commit, stores it as the group’s pending commit, and
merges it on `merge_pending_commit`:

```rust
// OpenMLS
let (commit, welcome, _group_info) = group.add_members(&provider, &signer, &[key_package])?;
// ... send `commit`; the delivery service accepts it ...
group.merge_pending_commit(&provider)?;
```

In emls a commit is a value. Making it changes nothing; staging it
records what the member needs to follow it (and, for a PrivateMessage,
consumes the handshake key), and is persisted before the commit leaves;
merging moves the group into the new epoch once the delivery service has
accepted the commit. The Welcome is sent only after that, so new members
never join an epoch that lost a race (RFC 9420 §14, RFC 9750 §5.2.3):

```rust
// emls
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
```

### Joining from a Welcome

```rust
// OpenMLS
let MlsMessageBodyIn::Welcome(welcome) = MlsMessageIn::tls_deserialize_exact(bytes)?.extract() else {
    return Err(..);
};
let join_config = MlsGroupJoinConfig::builder().use_ratchet_tree_extension(true).build();
let group = StagedWelcome::new_from_welcome(&provider, &join_config, welcome, None)?
    .into_group(&provider)?;
```

```rust
// emls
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
```

### Sending and receiving application messages

```rust
// OpenMLS
let message = group.create_message(&provider, &signer, b"hi")?;
let bytes = message.tls_serialize_detached()?;

let message = MlsMessageIn::tls_deserialize_exact(bytes)?;
let processed = group.process_message(&provider, message.try_into_protocol_message()?)?;
match processed.into_content() {
    ProcessedMessageContent::ApplicationMessage(m) => { let data = m.into_bytes(); }
    ProcessedMessageContent::ProposalMessage(p) => group.store_pending_proposal(provider.storage(), *p)?,
    ProcessedMessageContent::StagedCommitMessage(staged) => group.merge_staged_commit(&provider, *staged)?,
    _ => {}
}
```

Sending in emls is frame, sign, send. The changes (the advanced ratchet)
must be persisted before the message leaves, so a key is never reused:

```rust
// emls
let unsigned = alice_group.frame_application(env, b"hi".to_vec(), Vec::new())?;
let signature = ops.sign(&alice.key, &unsigned.request().content)?;
let sent = alice_group.send(env, rng, unsigned, signature, 0)?;
alice.persist(&sent.changes); // before the message leaves
let bytes = sent.message.to_bytes()?;
```

Receiving caches a proposal and applies a commit itself; there is no
separate `store_pending_proposal`:

```rust
// emls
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
    Received::Removed { .. } => {}  // `changes` delete the group's parts
    _ => {}                         // `Received` is non_exhaustive
}
```

### Committing and merging

The member’s own commit, here with the signing loop written out as an HSM
or async signer would run it:

```rust
// OpenMLS
let (commit, _welcome, _group_info) = group
    .self_update(&provider, &signer, LeafNodeParameters::default())?
    .into_contents();
group.merge_pending_commit(&provider)?;
```

```rust
// emls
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
```

Someone else’s commit. OpenMLS stages it and lets the caller inspect it
before merging; emls does the same with a transaction, which also carries
the exact changes to persist:

```rust
// OpenMLS
let processed = group.process_message(&provider, commit.try_into_protocol_message()?)?;
if let ProcessedMessageContent::StagedCommitMessage(staged) = processed.into_content() {
    let _adds = staged.add_proposals().count();
    group.merge_staged_commit(&provider, *staged)?;
}
```

```rust
// emls
// In emls, `process` checks and applies in one call. The two-phase form
// lets the caller inspect the result and persist before the group
// changes; dropping the transaction leaves the group as it was.
let transaction = alice_group.prepare_process(env, &commit, &NoPsks)?;
if let Received::Commit { added, removed, .. } = transaction.output() {
    let _ = (added, removed); // authorize, log, ...
}
alice.persist(transaction.changes()); // a fallible write; on error, return
let _received = transaction.apply(); // infallible
```

If the delivery service echoes back a commit the member staged, `process`
recognizes it by the confirmation tag it recorded when staging (and, for
an encrypted commit, decrypts it with the handshake key it kept), and
moves the group into the commit’s epoch, also after a restart that lost
the `StagedCommit`.

### External join

```rust
// OpenMLS
let group_info = group.export_group_info(provider.crypto(), &signer, true)?;
// ... the joiner receives it as `verifiable` (a VerifiableGroupInfo) ...
let (mut new_group, bundle) = MlsGroup::external_commit_builder()
    .build_group(&provider, verifiable, credential_with_key)?
    .load_psks(provider.storage())?
    .build(provider.rand(), provider.crypto(), &signer, |_| true)?
    .finalize(&provider)?;
// ... send bundle.commit() ...
new_group.merge_pending_commit(&provider)?;
```

In emls the joiner’s group exists only in memory until the delivery
service accepts the external commit; its changes are written then:

```rust
// emls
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
        proposals: Vec::new(),
        psks: Vec::new(),
        encryption_key_seed: None,
        first_path_secret: None,
        external_init: None,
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
```

### Exporting a secret

```rust
// OpenMLS
let secret = group.export_secret(provider.crypto(), "label", b"context", 32)?;
```

```rust
// emls
let secret = group.export(env, b"label", b"context", 32)?;
// `secret` zeroizes on drop; copy out what the application keeps.
let bytes = secret.as_bytes().to_vec();
```

The label is bytes in emls, a `&str` in OpenMLS; both feed RFC 9420 §8.5’s
`MLS-Exporter` the same way, and the interop tests check that both
derive the same secret.

### Persistence

OpenMLS writes through its `StorageProvider` from inside each call and
reads a group back with `MlsGroup::load`:

```rust
// OpenMLS
let group = MlsGroup::load(provider.storage(), group.group_id())?.ok_or(..)?;
```

emls returns `Changes` and never writes. Apply them in one transaction
per operation, and rebuild with `Group::from_parts`:

```rust
// emls
let parts = client.store.iter().map(|(k, v)| (k, v.as_slice()));
let group = Group::from_parts(parts, registry)?;
// A part key encodes to fixed-width bytes (`PartKey::to_bytes`), for a
// database key, and `PartKey::from_bytes` reads it back. Each operation's
// `Changes` is one batch, for one transaction: with `replace`, delete
// the group's parts first; then write every `put` and delete every
// `erase`.
```

A real store keys the parts by group ID as well. `emls-driver` packages
this: its `Driver` loads, runs the operation, writes the changes as one
batch through an async `Store` you implement (load, write, delete), and
only then changes the group in memory or returns a message to send. Run
one task per group where you can; a store shared by several tasks refuses
a write whose `Changes::base_version` is not the stored version, so an
overlapping operation fails instead of reusing keys.

OpenMLS’s stored state cannot be read into emls parts; see
[Moving existing groups](#moving-existing-groups).

## Error mapping

OpenMLS has an error type per operation, generic over the storage error.
emls has one `emls::Error`. Most protocol failures are
`Error::Check(Check::…)`, which names the rule:

```rust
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
```

| OpenMLS 0.9.2 | emls |
|---|---|
| `ProcessMessageError::StorageError`, `…Error::StorageError` | None in the core: storage is the caller’s. With the driver, `DriverError::Store`. |
| `ValidationError::WrongGroupId` | `Check::GroupId` |
| `ValidationError::WrongEpoch` | `Check::FutureEpoch` (hold the message), `Check::PastEpoch` (drop it), `Check::DuplicateCommit`, `Check::ConflictingCommit` (a possible fork) |
| `ValidationError::UnableToDecrypt(MessageDecryptionError::SecretTreeError(SecretReuseError))` | `Error::SecretTree(SecretTreeError::GenerationConsumed)` |
| `SecretTreeError::TooDistantInThePast` / `TooDistantInTheFuture`, inside `UnableToDecrypt` | `SecretTreeError::GenerationTooOld` / `GenerationTooFar` |
| `ValidationError::InvalidSignature` | `Check::Signature` |
| `ValidationError::InvalidMembershipTag`, `MissingMembershipTag` | `Check::MembershipTag`, `Check::MembershipTagPresence` |
| `ValidationError::UnknownMember` | `Check::SenderLeaf` |
| `ValidationError::UnencryptedApplicationMessage` | `Check::ApplicationInPublic` |
| `ValidationError::CommitterIncludedOwnUpdate` | `Check::CommitterUpdate` |
| `ValidationError::UnauthorizedExternalSender`, `NotAnExternalAddProposal` | `Check::ProposalSender` |
| `StageCommitError::ConfirmationTagMismatch` | `Check::ConfirmationTag` |
| `StageCommitError::RequiredPathNotFound` | `Check::PathRequired` |
| `StageCommitError::OwnCommitMismatch` | No equivalent: own commits are matched by confirmation tag against every commit staged in the epoch |
| `StageCommitError::AttemptedSelfRemoval` | `Check::CommitterRemoved` |
| `WelcomeError::NoMatchingKeyPackage` | `Check::WelcomeNotForUs` |
| `WelcomeError::CiphersuiteMismatch` | `Check::WelcomeSuite` |
| `WelcomeError::MissingRatchetTree` | `Check::NoRatchetTree` |
| `WelcomeError::InvalidGroupInfoSignature` | `Check::GroupInfoSignature` |
| `WelcomeError::UnsupportedCiphersuite`, `NewGroupError::UnsupportedCiphersuite` | `Error::UnsupportedCipherSuite` |
| `WelcomeError::GroupAlreadyExists`, `NewGroupError::GroupAlreadyExists` | None in the core; `DriverError::AlreadyExists` with the driver |
| `KeyPackageVerifyError::InvalidSignature` | `Check::KeyPackageSignature` |
| `MlsGroupStateError::UseAfterEviction` | `Received::Removed` is returned once; the caller deletes the group |
| `MlsGroupStateError::PendingCommit` | No equivalent: a pending commit is a value and blocks nothing |
| `LibraryError` | Internal bugs panic; input never reaches a panic (fuzzed) |
| A `Signer` that returns a wrong signature: a commit receivers refuse | `Error::Signer`, and the group is unchanged |

## Behaviour differences

These are the places where one library accepts what the other refuses, or
acts at a different time, for OpenMLS 0.9.2. Each was reproduced with
tests against 0.9.2 (see [`audit/ordering-openmls.md`](audit/ordering-openmls.md)
and [`audit/openmls-issues.md`](audit/openmls-issues.md)) or found by the
interop tests. Where upstream `main` (0.10.0-rc.1) differs, the table says
so.

### State changes and storage

| Situation | OpenMLS 0.9.2 | emls | Spec |
|---|---|---|---|
| Building an external commit | `finalize` stores the new group before the delivery service has accepted the commit, and overwrites a group already stored under the ID | Nothing is stored until the caller writes `ExternalJoined::changes`, after acceptance | RFC 9420 §14: “The generation of Commit messages MUST NOT modify a client’s state” |
| A Welcome’s KeyPackage | Deleted from storage when the Welcome is staged, before it is validated (#2316) | `Joined::consumed` names it only after a successful join; the caller deletes it then | §12.4.3.1 |
| Merging a stale or duplicate staged commit | Merged without checking that its epoch is the current one | `Check::Epoch`; the group is unchanged | §14 |
| A crash or failed write during a merge | About eight separate writes; atomicity is the storage provider’s, and a half-merged state can remain (documented upstream, not fixed on `main`) | One `Changes` batch per operation, written before the group changes | §14 |
| Decrypting an application message | Rewrites the whole message-secrets store (grows with group size × kept epochs) | Writes one ratchet part | §9.2 |
| Ratchet keys of a message that fails its checks | Not consumed (OpenMLS also peeks first) | Not consumed | §9.2 |

### Messages one accepts and the other refuses

| Situation | OpenMLS 0.9.2 | emls | Spec |
|---|---|---|---|
| Handshake messages as PublicMessages | Refused by default (`PURE_CIPHERTEXT_WIRE_FORMAT_POLICY`); configurable | Accepted; emls sends commits as PublicMessages by default so a hub can validate them | §6; a local policy |
| Several Updates, or a Remove and a SelfRemove, for one leaf in a commit | Accepted | `Check::DuplicateLeafChange` | §12.2; draft-ietf-mls-extensions-11 §6.3 |
| A SelfRemove carried by value in a commit | Accepted, and attributed to the committer | `Check::ProposalByValue` | draft-ietf-mls-extensions-11 §6.3 |
| A committed ReInit | Neither checked nor applied: treated as an ordinary commit (fixed on `main`, #2231) | Validated and applied; `Received::Commit::reinit` reports it | §11.2, §12.1.5 |
| PreSharedKey proposals from external senders | Refused | Accepted | §12.1.8 |
| A proposal processed in one epoch and stored after the next commit is merged | `store_pending_proposal` keeps it into the new epoch (queued proposals carry no epoch), with a stale sender index | `process` caches a proposal as it accepts it, and the cache is cleared at every epoch change; a late proposal is `Check::PastEpoch` | §12.1 |
| Many proposals in one epoch | Stored without bound | Bounded by `Policy::max_cached_proposals` | |
| A PrivateMessage whose sender data names the member itself | Returned as `OwnPrivateMessage`, with its authenticated data, before any AEAD or signature check | Its key was consumed when it was sent, so it is refused (`SecretTreeError::GenerationConsumed`) | §6.3, §9.2 |
| A commit that removes the receiving member | Staged without its PSK check | Fully checked except the confirmation tag, which a removed member cannot compute | §12.4.2 |
| AppDataUpdate before GroupContextExtensions in a commit | Refused | Accepted | draft-ietf-mls-extensions-11 |
| A KeyPackage, Welcome or GroupInfo with a cipher suite value the library does not know | Fails to decode: `Ciphersuite` is a closed enum | Decodes; refused only where the suite is needed (`Error::UnsupportedCipherSuite`) | §13 |

### Retention and defaults

| Setting | OpenMLS 0.9.2 default | emls default |
|---|---|---|
| Past epochs kept for late application messages | 0 (`max_past_epochs`) | 2 (`Policy::past_epochs`) |
| Resumption PSKs kept | 0 | Those of the kept past epochs |
| Out-of-order tolerance / maximum forward distance | 5 / 1000 | 5 / 1000 |
| Past epochs deleted by age | `max_past_epochs` counts only | Off (`Policy::past_epoch_max_age`); `Group::expire_past_epochs` applies it between commits |
| Past epochs across an external rejoin | Dropped | Dropped, unless the new group adopts them (`Group::adopt_past_epochs`) |
| Leaf lifetimes | Checked against the system clock | Checked against `Env::now`; `LifetimePolicy::Skip` turns the check off |
| Maximum total leaf lifetime (RFC 9420 §7.2) | None | 366 days (`Policy::max_leaf_lifetime`), which admits OpenMLS’s 12 weeks and an hour |
| Proposals checked when framed and received | When committed | When framed, received and committed |

### Draft revisions

| Draft | OpenMLS 0.9.2 | emls |
|---|---|---|
| draft-ietf-mls-pq-ciphersuites | Provisional code points; ML-KEM and X-Wing key pairs derived from `SHAKE256(ikm)` (hpke-rs 0.7) | -08’s code points (0x0010–0x0017, 0x0020–0x0022) and draft-ietf-hpke-pq’s `LabeledDerive`; the two cannot share a PQ group as specified |
| draft-ietf-mls-extensions, Safe Application Interface | Base label `"Application"` (before -09) | `"MLS Component"` (-11); safe encryption and signatures differ |
| draft-ietf-mls-extensions, AppAck | `MessageRange.sender` is a `KeyPackageRef` | A leaf index inside AppEphemeral (-11) |
| draft-ietf-mls-targeted-messages | -01’s HPKE context (0.10 has -02’s) | -02, and reads -01; also messages of kept past epochs |
| SelfRemove code point | 0x000a | 0x000a (mls-rs uses 0xF003) |

## What emls does not do yet

Each of these is planned or tracked:

- grouped, all-or-nothing proposals;
- virtual clients (draft-ietf-mls-virtual-clients), once the draft
  settles;
- bindings beyond Kotlin: Swift, and JavaScript through WebAssembly;
- an external security audit.

Signature-key rotation (`LeafChange`), PreSharedKey proposals in
external commits (`ExternalJoinParams::psks`), a sent message’s
generation, the cached proposals a commit left out
(`Received::Commit`), time-based past-epoch deletion
(`Policy::past_epoch_max_age`, `Group::expire_past_epochs`) and the RFC
9420 conformance matrix (`docs/conformance.md`) are in place.
