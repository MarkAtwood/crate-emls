# Importing an OpenMLS group's stored state into emls

Can a deployment move an existing OpenMLS group to emls without
re-forming it, by converting OpenMLS's stored state into emls's stored
parts? Surveyed: `openmls` 0.9.2 and `openmls_traits` 0.6.0 (crates.io,
as `interop/openmls` uses them), `openmls` 0.10.0-rc.2 and
`openmls_traits` 0.7.0-rc.2 (tag `openmls-v0.10.0-rc.2`), and emls at
the commit that adds this file. Citations of the form `0.9.2 path:line`
are into the `openmls` crate's `src/` unless another crate is named.

## Summary

It is feasible for a member whose group is at rest. That means no
pending commit, and the import runs as a one-way cutover while the
member is offline. Everything a member needs to keep working in its
current epoch is in OpenMLS's storage. The secret tree, with every
sender's ratchet position and kept out-of-order keys, is stored too,
in a form that maps one to one onto emls's `Ratchet` and
`SecretTreeNode` parts. A probe against OpenMLS 0.9.2 read every needed
secret back (§3.3).

Three things do not carry over:

- **A pending commit.** OpenMLS stores the staged result, not the
  UpdatePath seed emls keeps. The commit must be merged or cleared in
  OpenMLS before the import.
- **Some secrets of past epochs.** OpenMLS keeps the exporter, epoch
  authenticator and external secrets for the current epoch only.
- **The exporter tree**, for groups that never had it.

The secrets cannot be read through OpenMLS's public API. They can be
read through the public `StorageProvider` trait, which is generic over
its entity types, using mirror types the importer defines. The importer
therefore does not depend on a storage provider's byte format or key
layout. It does depend on OpenMLS's serde data model for six private
types. That model is not a stable interface, but it is field-identical
between 0.9.2 and 0.10.0-rc.2.

emls needs one core addition: a public way to build a `GroupState` from
imported pieces. Today the only constructor is `from_parts`, and the
part bodies are encoded with crate-private types.

Estimate: 12 to 18 working days in all, including the core addition, an
`emls-openmls-import` crate for 0.9 and 0.10, and an interop test suite.

## 1. What OpenMLS stores

`MlsGroup` (0.9.2 `group/mls_group/mod.rs:245`, 0.10.0-rc.2 `:269`) is
loaded field by field from the storage provider by `MlsGroup::load`
(0.9.2 `mod.rs:500-534`, 0.10.0-rc.2 `mod.rs:552`). The
`StorageProvider<VERSION>` trait (`openmls_traits` 0.6.0
`src/storage.rs:29`, 0.7.0-rc.2 `:41`) has one read and one write
method per record. Every stored value is an
`Entity<VERSION>: Serialize + DeserializeOwned` (0.6.0
`storage.rs:809`, 0.7.0-rc.2 `:857`). `CURRENT_VERSION` is 1 in both
(0.6.0 `storage.rs:8`, 0.7.0-rc.2 `:13`). The provider chooses the
codec:

- `openmls_memory_storage` 0.6.0 keeps a public
  `values: RwLock<HashMap<Vec<u8>, Vec<u8>>>` (`src/lib.rs:17`). Its keys
  are `label ‖ serde_json(key) ‖ u16 version` (`lib.rs:1309-1325`) and
  its values are serde_json.
- `openmls_sqlite_storage` 0.3.0 uses a caller-chosen `Codec`
  (`src/codec.rs:3`), which can be JSON or a non-self-describing format.
  It keeps the group records in one table keyed by
  `(group_id, data_type)` (`migrations/V1__initial.sql`).
- An application may implement its own provider.

The records of one member's group, with the shape the probe saw (0.9.2,
memory provider, `extensions-draft` on):

| Record (memory label) | Type | Contents |
|---|---|---|
| `GroupContext` | `GroupContext` | the context, serde form |
| `Tree` | `TreeSync` | the public tree, serde form, and its tree hash |
| `InterimTranscriptHash` | `InterimTranscriptHash` (0.9.2 `group/public_group/mod.rs:90`) | bytes |
| `ConfirmationTag` | `ConfirmationTag` | the MAC |
| `OwnLeafNodeIndex` | `LeafNodeIndex` | u32 |
| `EpochSecrets` | `GroupEpochSecrets` (0.9.2 `schedule/mod.rs:1278`, 0.10.0-rc.2 `:1274`) | init, exporter, epoch authenticator, external and resumption secrets of the **current** epoch |
| `MessageSecrets` | `MessageSecretsStore` (0.9.2 `group/mls_group/past_secrets.rs:34`) | the current epoch's `MessageSecrets`, plus `past_epoch_trees`, a list of `EpochTree { epoch, message_secrets, leaves }` (`past_secrets.rs:23`) |
| `ResumptionPsk` | `ResumptionPskStore` (0.9.2 `schedule/psk.rs:647`, 0.10.0-rc.2 `:662`) | a rollover list of `(epoch, resumption_psk)` |
| `EpochKeyPairs`, keyed by group, epoch and own leaf | `Vec<EncryptionKeyPair>` (0.9.2 `treesync/node/encryption_keys.rs:183`) | the HPKE key pairs of the own leaf and the direct-path nodes the member knows, unindexed |
| `OwnLeafNodes` | `Vec<LeafNode>` | leaves of own Update proposals not yet committed |
| `EncryptionKeyPair`, keyed by public key | `EncryptionKeyPair` | the private key of each such leaf (written by `EncryptionKeyPair::write`, `encryption_keys.rs:194`) |
| `QueuedProposal`, `ProposalQueueRefs` | `QueuedProposal` (0.9.2 `group/mls_group/proposal_store.rs:100`) | cached proposals with sender and reference |
| `GroupState` | `MlsGroupState` (0.9.2 `group/mls_group/mod.rs:205`, 0.10.0-rc.2 `:229`) | `Operational`, `Inactive`, or `PendingCommit` with the whole staged result |
| `MlsGroupJoinConfig` | `MlsGroupJoinConfig` (0.9.2 `group/mls_group/config.rs:200`) | past-epoch policy, resumption PSK count, sender ratchet configuration, wire format policy, padding |
| `ApplicationExportTree` | `Pprf<Prefix16>` (0.9.2 `schedule/application_export_tree.rs:13`, `schedule/pprf/mod.rs:100`) | the current epoch's exporter tree: a map from (prefix, depth) to node secret, width 2^16. Only with `extensions-draft`; `None` for a group that predates it (`mod.rs:288-294`) |
| `SignatureKeyPair` | `openmls_basic_credential::SignatureKeyPair` | the application's signature key, stored by the application, not by the group |

`MessageSecrets` (0.9.2 `schedule/message_secrets.rs:14`) holds the
sender-data secret, the membership key, the confirmation key, the
TLS-serialized group context, the `SecretTree`, and an `added_at`
timestamp. `SecretTree` (0.9.2 `tree/secret_tree.rs:162`, 0.10.0-rc.2
`:183`) holds:

- `leaf_nodes` and `parent_nodes`, two `Vec<Option<Secret>>` indexed by
  leaf index and parent index, so that node `2i` and node `2p+1` are
  addressed by their position in each vector
  (`binary_tree/array_representation/treemath.rs:66,102`);
- one optional `SenderRatchet` per leaf and kind;
- `size`, a node count (`treemath.rs:213,231`).

A consumed node is `None`. `SenderRatchet` (0.9.2
`tree/sender_ratchet.rs:83`) is either:

- `EncryptionRatchet(RatchetSecret { secret, generation })`, the own
  leaf; or
- `DecryptionRatchet { past_secrets, ratchet_head }` (`:247`), a peer.
  Its `past_secrets` is a deque of `Option<(key, nonce)>`. Entry `i`
  is generation `head - 1 - i` (`past_secret_index`, `:398`), and `None`
  marks a generation already used or never kept.

Under `virtual-clients-draft` an own ratchet may be `DualUse`.

## 2. What an emls Group needs, item by item

emls's state is the parts of `crates/emls/src/state.rs` (`PartKey`,
`PART_FORMAT` 2), rebuilt by `GroupState::from_parts`. Legend:

- **direct**: stored by OpenMLS in a recoverable form that maps onto the
  emls field;
- **derivable**: computable from what is stored;
- **lost**: not stored anywhere.

| emls needs | Status | Where in OpenMLS |
|---|---|---|
| Group context (`Core.context`) | direct | `GroupContext` record, or `public_group().group_context()` (0.9.2 `group/public_group/mod.rs:458`), TLS-encoded for emls to decode. `MessageSecrets.serialized_context` holds the same bytes. |
| Interim transcript hash, confirmation tag (`Core`) | direct | `InterimTranscriptHash` and `ConfirmationTag` records; `MlsGroup::confirmation_tag()` (0.9.2 `mod.rs:369`). The interim hash is also derivable from the context's confirmed hash and the tag. |
| Own leaf index (`Core.own_leaf`) | direct | `OwnLeafNodeIndex`; `own_leaf_index()` (0.9.2 `mod.rs:392`) |
| Public tree (`TreeNode`) | direct | `export_ratchet_tree()` (0.9.2 `mod.rs:579`, 0.10.0-rc.2 `:646`) gives the RFC 9420 `ratchet_tree` encoding, which emls decodes node by node |
| Private path keys (`PrivatePath`) | derivable | `EpochKeyPairs` for (group, current epoch, own leaf), read by `read_epoch_keypairs` (0.9.2 `mod.rs:993`). The list is not indexed by node, so each public key is matched to a node of the tree; keys matching no node are dropped. |
| Own leaf private key | derivable | in the same list, matched to the own leaf's encryption key. The probe matched it. |
| Current epoch secrets (`Epoch(current)`) | direct | init, exporter, epoch authenticator, external and resumption from `EpochSecrets`; sender-data and membership from the current `MessageSecrets`. The encryption secret is not needed: the secret tree replaces it in both implementations. |
| Current secret tree (`SecretTreeNode`, `Ratchet`) | direct, remapped | see below |
| Current exporter tree (`ExportNode`) | direct, or lost | `ApplicationExportTree`: (prefix, depth) maps to emls `ExportNode { depth, prefix }`. Lost when the build lacked `extensions-draft` or the group predates it. |
| Retained past epochs (`Epoch(past)` with its trees) | partly lost | `past_epoch_trees` keep each epoch's sender-data secret, membership key, context and secret tree (direct), and its `leaves` with signature keys (derivable into `PastSignatureKeys`). The exporter, epoch authenticator and external secrets of a past epoch are **lost**. The resumption PSK is direct while `ResumptionPskStore` still holds it. The exporter tree is lost. |
| Policy (`Core.policy`) | partly direct | ratchet tolerance and forward distance from `sender_ratchet_configuration`; `past_epochs` from `PastEpochDeletionPolicy::MaxEpochs(n)` (0.9.2 `config.rs:57`; the default is 0, `:69`). `KeepAll` must be capped. Lifetime checking, `new_member_proposals` and `max_cached_proposals` are not stored by OpenMLS; the importer takes them as input. |
| Pending proposals (`Proposal(ref)`) | direct | `pending_proposals()` (0.9.2 `mod.rs:412`): each `QueuedProposal` has a TLS-encodable `Proposal`, its `Sender` and its `ProposalRef` |
| Own pending Updates (`PendingUpdate`) | direct | `OwnLeafNodes` gives the leaves; the `EncryptionKeyPair` record keyed by each leaf's encryption key gives the private key |
| Pending commit (`UnmergedCommit`) | lost | `MlsGroupState::PendingCommit` holds a `MemberStagedCommitState` (0.9.2 `staged_commit.rs:1103`, 0.10.0-rc.2 `:1260`): the next epoch's secrets, diff and derived key pairs. emls keeps the commit's confirmation tag, the UpdatePath seed and the echo key instead, and recomputes the rest when the commit returns. The seed is not stored. |
| Signature keys | direct, outside the group | the application's `SignatureKeyPair` record. `SignatureKeyPair::read` and `private()` are public (`openmls_basic_credential` 0.6.0 `src/lib.rs:226,267`). In emls the signer is the caller's too (`docs/design/core-api.md` §4). |
| PSK store | direct, outside the group | external PSKs are global `Psk` records written by `write_psk` (`openmls_traits` 0.6.0 `storage.rs:339`) and move to the caller's emls `PskStore`. Resumption PSKs of epochs emls does not retain can be served by `PskStore::resumption` (`crates/emls/src/group.rs:102-116`). The past entries come from `ResumptionPskStore` or `get_past_resumption_psk` (0.9.2 `exporting.rs:229`). |
| Hub GroupInfo (`GroupInfo`) | lost | `PublicGroup` (0.9.2 `group/public_group/mod.rs:79`) keeps no signed GroupInfo. A hub gets the next one with the next commit. |

The secret tree maps onto emls's parts as follows:

- leaf `i` maps to `SecretTreeNode(e, 2i)`;
- parent `p` maps to `SecretTreeNode(e, 2p+1)`;
- the secret tree size is `(nodes + 1) / 2` leaves;
- `EncryptionRatchet { secret, generation }` maps to `SenderRatchet`
  with `next_generation = generation`, the same secret, and no kept
  keys;
- `DecryptionRatchet` maps to `next_generation = ratchet_head.generation`,
  the head's secret, and `kept = { head - 1 - i: (key, nonce) }` for
  each `Some` entry `i`. The `None` entries are dropped, because emls
  keeps only usable keys (`crates/emls/src/secret_tree.rs:120-127`).

The two designs agree on the rest. Both erase a node once its children
are derived, and both store a sender's ratchets once its leaf secret is
consumed.

## 3. Gaps and their consequences

1. **A pending commit must be resolved first.** If the delivery service
   accepted the commit, call `merge_pending_commit`. Otherwise call
   `clear_pending_commit` (0.9.2 `mod.rs:445`, 0.10.0-rc.2 `:491`). If
   neither is known, wait. A pending external commit
   (`PendingCommitState::External`) must be merged. The importer
   refuses a group in `PendingCommit`.
2. **Messages from epochs before the import epoch.** emls's past-epoch
   `EpochKeys` require the exporter, epoch authenticator and external
   secrets (`state.rs:435-450`), and OpenMLS does not keep them past
   the epoch's end. Filling them with placeholders would make
   `Group::export_in` return wrong secrets silently, so the importer
   must not do it. The choices are:
   - drop the past epochs. Late messages from before the import then
     fail with `PastEpoch`. OpenMLS's default `MaxEpochs(0)` keeps none,
     so most deployments lose nothing.
   - add a part format in which a past epoch may lack those three
     secrets. Late messages then still open, and exporting from such an
     epoch fails explicitly.
3. **The exporter tree** is missing when the OpenMLS build lacked
   `extensions-draft` or the group predates it. Component exports
   (`ExportNode`) then fail in the import epoch and work again from the
   next commit. OpenMLS behaves the same way (`mod.rs:288-294`).
4. **Time-based retention.** `MessageSecrets.added_at` is dropped,
   because emls reads no clock and retains past epochs by count.
5. **Unsupported states are refused, not converted:**
   - an `Inactive` group (the member was removed);
   - a group with `virtual-clients-draft` state: `DualUse` ratchets
     (0.9.2 `tree/sender_ratchet.rs:88`) and emulation epochs;
   - an own pending Update whose key pair record is missing.
6. **Settings OpenMLS does not persist.** The lifetime policy (a
   join-time choice in OpenMLS) and emls's proposal-cache limits are
   inputs to the import. Wire format policy and padding are per-call
   choices in emls and stay with the application.
7. **The cutover must be one-way.** After the import, the OpenMLS state
   must never be used again for that group. Otherwise both
   implementations send from the same ratchet generation, which reuses
   AEAD key and nonce pairs (RFC 9420 §9.1). The import runs with the
   member offline for that group. The importer then calls
   `MlsGroup::delete` (0.9.2 `mod.rs:539`) and deletes the epoch key
   pairs, but only once the emls parts are durably written.

Outstanding KeyPackages are not group state. A Welcome that arrives
after the cutover for a KeyPackage OpenMLS issued needs that package's
private keys from OpenMLS storage. A later import step can move them as
well: the `KeyPackageBundle` record holds the init and encryption
private keys.

### 3.1 What forces a resync

These faults leave the member unable to follow the group:

- a wrong or missing private path key: the next commit's UpdatePath
  does not decrypt;
- a wrong secret-tree position: peers' messages fail, and a rewound own
  generation reuses nonces;
- a wrong epoch secret: confirmation or membership tags fail.

The importer detects each of them before writing anything, with these
checks:

- each private key's public key equals the tree node's key;
- the stored epoch authenticator and resumption PSK equal
  `epoch_authenticator()` and `resumption_psk_secret()`;
- the emls exporter equals OpenMLS's `export_secret` for a probe label;
- the tree hash of the imported tree equals the context's.

When an import is impossible, for example a group that is `Inactive`
or holds `virtual-clients-draft` state, the fallback that keeps the
group is for emls to rejoin by external commit. That replaces the
member's leaf, and every member processes one commit. It needs the
group's GroupInfo and a policy that allows external joins. It is a
resync of one member, not a re-formed group.

### 3.2 Format stability

OpenMLS's serde data model is not a stable interface:

- the secret-bearing types are `pub(crate)`;
- 0.8.0 changed the integer tags that non-self-describing codecs see,
  and 0.9.0 restored them (CHANGELOG, #2034);
- the `Proposal` enum's storage tags still depend on the
  `0-8-1-storage-format` feature (0.9.2 `messages/proposals.rs:77-105`);
- fields are added with `#[serde(default)]` (`added_at`,
  `application_export_tree`, `vc_emulation_epoch_id`).

OpenMLS's own cross-version migration also goes through serde. The
`migration-import` feature (CHANGELOG 0.9.0, #2128) deserializes a
`GroupMigrationBundle` of the whole `MlsGroup` (0.9.2
`group/mls_group/migration_import.rs:11`). The export side,
`export_for_migration`, exists only on the upstream
`openmls-v0.8.1-migration-helpers` branch. In 0.9.2 and 0.10.0-rc.2,
`MlsGroup` derives `Serialize` only under `migration-import` together
with `test-utils` (0.9.2 `mod.rs:239-243`). The serde form is therefore
the only route out for the secrets, and it is not a supported export
API.

Between 0.9.2 and 0.10.0-rc.2 the records the importer reads have the
same fields:

- `GroupEpochSecrets`, `MessageSecrets`, `MessageSecretsStore`,
  `SecretTree`, `SenderRatchet`, `RatchetSecret` and
  `DecryptionRatchet`;
- `EncryptionKeyPair`, `ResumptionPskStore`, `Secret` and `Pprf`;
- `QueuedProposal`, `PublicGroup` and `GroupContext`.

The only persisted change is that 0.10.0-rc.2 sorts `past_epoch_trees`
on load (`past_secrets.rs:58`). `MlsGroupJoinConfig` gained one
`#[serde(default)]` field under `virtual-clients-draft`. One set of
mirror types therefore serves both versions today. Each OpenMLS release
must be checked against the mirrors, and the importer pins exact
versions.

### 3.3 Reachability, checked by a probe

A throwaway probe was built against `openmls` 0.9.2 with
`extensions-draft` and the memory provider, and has since been deleted.
It used two members, a commit, a skipped generation, a cached Update
proposal and an own pending Update. Its findings:

- **Public API.** It returns the group context, the ratchet tree, the
  confirmation tag, the own leaf, pending proposals (TLS-encodable),
  the current resumption PSK, past resumption PSKs by epoch and the
  epoch authenticator. It returns no init, exporter (only derived
  exports), external, sender-data or membership secret, no secret tree
  and no private HPKE key. `export_group_context` and `tree_hash` exist
  only under `test-utils` (0.9.2 `mod.rs:1126-1134`).
- **Storage trait with mirror types.** Calling
  `storage.group_epoch_secrets::<GroupId, Mirror>(group_id)` with a
  mirror type implementing `openmls_traits::storage::traits::GroupEpochSecrets<1>`
  returns the secrets with no OpenMLS-internal type named. The mirror's
  epoch authenticator equals the public API's. The same works for
  `message_secrets` (two past epochs, each with its secret tree and
  context) and `encryption_epoch_key_pairs` (two pairs, one matching
  the own leaf's encryption key). The provider decodes its own bytes,
  so the mirrors depend only on the serde data model, not on the
  memory, sqlite or a custom provider's format.
- **Secret tree.** Bob's application ratchet as Alice stored it was
  `DecryptionRatchet { ratchet_head.generation: 3, past_secrets:
  [None, Some, None] }` after Alice read generations 0 and 2. That is
  generation 1 kept, as the mapping in §2 expects. Alice's own ratchet
  was `EncryptionRatchet { generation: 1 }` after one message sent.

## 4. Approach

A library crate, `emls-openmls-import`, outside the core workspace's
`no_std` crates. Like `interop/openmls`, it lives in a workspace of its
own, so the main build never compiles OpenMLS. A thin CLI is built on
it.

- **Inputs:** a `StorageProvider` (any: memory, sqlite with any codec,
  or the application's own), the group id, the import policy, and in
  0.10 the provider's sync or async mode (0.10 adds the `async`
  feature).
- **Public state through the public API.** Call `MlsGroup::load`, then
  TLS-encode the context, ratchet tree, confirmation tag and pending
  proposals and decode them with emls's codec. This part depends only
  on RFC 9420 encodings, and it lets OpenMLS's own deserializer handle
  feature-dependent tags such as `Proposal`'s.
- **Secrets through the storage trait with mirror types:**
  `GroupEpochSecrets`, `MessageSecretsStore` with its secret trees,
  `EncryptionKeyPair` lists, `ResumptionPskStore` and the exporter tree.
  This is the only part coupled to OpenMLS's serde model, and it is
  kept to about six types.
- **Cross-checks** (§3.1) before any output.
- **Output:** emls `Changes` with `replace: true`, written through
  `emls_driver::Store::write` or returned to the caller. External PSKs,
  retired resumption PSKs and the signature key are returned separately
  for the application's own stores.
- **Versions:** two Cargo features, `openmls-0-9` (`openmls = "=0.9.2"`)
  and `openmls-0-10` (`=0.10.x`). They are renamed dependencies, so one
  binary can carry both, and they share the mirror module. The
  deployment builds the importer with the OpenMLS features its own
  build used (`extensions-draft`, `0-8-1-storage-format`), since those
  change what is stored.
- **CLI:** `emls-openmls-import --sqlite <db> --codec json|… --group <id>`
  writes the parts to a file, or to a sqlite table in emls's layout.
  For the memory provider, the CLI reads the file its optional
  `persistence` feature writes, a JSON map of base64 keys to base64
  values (`openmls_memory_storage` 0.6.0 `src/persistence.rs`), into a
  `MemoryStorage`. Its binary `serialize` is `test-utils` only
  (`lib.rs:34`). A memory provider never saved that way is a
  library-only input.

**emls core change required.** `GroupState`'s fields, `Core`,
`EpochKeys`, `SecretTree::from_parts` and `SenderRatchet` are
crate-private (`state.rs:386,435,700`; `secret_tree.rs:120,387`). An
external importer would have to duplicate the part encodings, which
couples it to emls internals. The core should instead offer an import
constructor, behind a feature, that takes the pieces above and
validates every invariant `from_parts` assumes:

- the tree size;
- private keys against the tree;
- the own leaf;
- the tree hash against the context;
- ratchet generations within the configured window.

Gap 2's partial past epochs would need a new `PART_FORMAT`. Both are
follow-ups for the core's owners.

## 5. Test plan

The test goes in `interop/openmls` as `tests/import.rs`, against
OpenMLS 0.9.2. A copy, or a feature switch, covers 0.10.0-rc.2.

1. **Build the OpenMLS state.** OpenMLS Alice creates a group, and Bob
   and Carol join. Over a few epochs:
   - Bob commits, so Alice has a past epoch;
   - Bob sends generations 0 to 2 and Alice reads 0 and 2, so a key is
     kept;
   - Bob proposes an Update and Alice caches it;
   - Alice proposes an own Update, so she has a pending Update.

   Alice's group uses `max_past_epochs(2)`.
2. **Import.** Run the importer on Alice's provider, write the `Changes`
   to a map, and build an emls `Group` with `Group::from_parts`. Delete
   Alice's OpenMLS group.
3. **Agreement.** emls Alice and OpenMLS Bob and Carol agree on the
   epoch authenticator and on `export_secret` / `export` for several
   labels.
4. **Messages both ways:**
   - Bob to Alice: a new message, the kept generation 1, and, if past
     epochs are carried, a late message from the past epoch;
   - Alice to Bob and Carol. Bob must accept it, which checks that
     Alice's sending generation continued from OpenMLS's and was not
     rewound: a rewound generation is refused by Bob's ratchet as
     reused.
5. **Commits both ways:**
   - emls Alice commits Bob's cached Update proposal by reference, with
     a path. Bob and Carol merge it, which checks the cached proposal
     and the path keys.
   - OpenMLS Bob commits his own Update proposal. emls Alice processes
     it, which checks the private path keys and the init secret.
   - Bob commits Alice's pending Update. Alice takes the new leaf key,
     which checks `PendingUpdate`.

   After each commit, the members agree again.
6. **Restart.** Write every `Changes` to the map, drop the `Group`,
   rebuild it with `from_parts`, and repeat steps 4 and 5 once.
7. **Refusals:**
   - a group with a pending commit;
   - an `Inactive` group;
   - a provider record changed so that a private key no longer matches
     its tree node, or an epoch secret no longer matches the public API.

   Each fails before any output.
8. **Providers and suites.** Run the suite with the memory provider and
   with `openmls_sqlite_storage`, the latter under JSON and one
   non-self-describing codec, to check field order in the mirrors.
   Cover suites 1 and 2 (X25519 and P-256), which differ in their HPKE
   and signature private key encodings.

## 6. Effort and risks

| Work | Days |
|---|---|
| Core import constructor and its invariant checks, with tests | 2–3 |
| Optional: past epochs without exporter, authenticator and external secrets (new part format) | 2 |
| Mirrors, mapping, cross-checks and errors for 0.9.2 | 4–5 |
| 0.10 support: renamed dependency, async provider path | 1–2 |
| CLI over sqlite | 1–2 |
| Interop test suite (§5) | 3–4 |
| **Total** | **12–18** |

Risks:

- **Secret-tree state.** The ratchet mapping must be exact. A
  generation off by one either refuses peers' messages or, for the own
  ratchet, reuses a nonce. Step 4 of the test plan catches both. The
  cutover rule (gap 7) prevents the reuse that the tests cannot catch,
  which is OpenMLS sending again after the snapshot.
- **Unstable formats.** A new OpenMLS release may rename or reshape a
  mirrored field, or change an enum tag under a feature. Pinning exact
  versions, running the interop suite on every supported version, and
  the cross-checks against the public API turn a silent mismatch into
  a refused import.
- **Key encodings.** The HPKE and signature private key encodings for
  P-256 and the post-quantum suites may differ between OpenMLS's
  providers and emls. Each suite the importer accepts needs a test. The
  rest are refused.
- **Resync triggers** (§3.1): all of them are checked before writing.
  The external-commit rejoin remains the fallback when an import is
  impossible.
