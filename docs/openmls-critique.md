# What a greenfield MLS should do differently from OpenMLS

Status: written 2026-12-09. Sections 1–3 cover three themes: OpenMLS
does not work well as a server, it is not event-oriented, and it carries
too much `std`. The other sections come from what a downstream
application built on OpenMLS had to patch, fork, or work around.

Sources: OpenMLS `main` and an OpenMLS 0.9.2 fork branch, and that
application's MLS layer. Paths below are relative to the OpenMLS
repository.

## 1. It is a client library; servers are an afterthought

OpenMLS is built around `MlsGroup`, one member's view of one group. The
server side (`PublicGroup`) is a thin add-on.

- **The reference delivery service does not use `PublicGroup`.**
  `delivery-service/ds/src/main.rs` (843 lines in total) only relays
  bytes. Nothing in the tree shows a validating hub.
- **`PublicGroup::process_message` rejects every PrivateMessage**
  (`openmls/src/group/public_group/process.rs:170`). That is correct for
  a non-member, but there is no way to plug in another frame.
  SemiPrivateMessage, which MIMI needs so the hub can see handshake
  content, took a fork (#2351, #2352) that also had to make
  `CommitIn`, `FramedContentAuthData` and `Signature::as_slice` public.
- **External proposals are a fixed list.** The application's observer
  can accept only Add, Remove, GroupContextExtensions and (on our fork)
  AppDataUpdate from external senders.
  `ExternalProposal::new_app_data_update` and `new_remove_with_aad` exist
  only on the fork (#2292).
- **Hub state cannot be reloaded.** The leaf-lifetime policy is not
  persisted, so a hub observer cannot be rebuilt from storage after a
  restart. The application re-applies it in every constructor.
- **Group creation stores before validating.**
  `PublicGroup::from_external` writes the group to storage before the
  caller can check it. The application deletes it again if its own
  tree check fails. This is the same bug class as #2316/#2317,
  where a Welcome consumed the KeyPackage before the Welcome was
  validated.
- **It does not scale to many groups.** Every operation loads a whole
  group and needs `&mut self`. There is no shared or read-only path for a
  hub that holds thousands of groups and serves concurrent readers. A
  commit rewrites the whole tree (`write_tree`,
  `public_group/mod.rs:560`).

**Greenfield:** treat the server role as a peer of the member role, not
a subset of it. Validating a hub's view is its own state machine:
tree, context, proposal cache, and GroupInfo it can rebuild. Frames are
pluggable, so the hub reads SemiPrivateMessage, PublicMessage and
whatever comes next through one trait. Validation is a pure function of
`(state, message) -> verdict + new state`; nothing is stored until the
caller commits it.

## 2. It is not event-oriented (not sans-IO)

OpenMLS is called synchronously and writes to storage from deep inside
its processing paths.

- **Every MlsGroup method takes a `Provider`** that bundles crypto,
  randomness and storage (`traits/src/traits.rs:29`).
  `process_message`, `merge_staged_commit`, `create_message`,
  `add_members` and the rest write through `provider.storage()` as they
  go. `group/mls_group/processing.rs` alone calls `storage()` more than
  a dozen times.
- **Each received message rewrites the whole secret store.** After it
  decrypts one application message, `processing.rs:888` calls
  `write_message_secrets(group_id, &self.message_secrets_store)`. That
  store holds the current SecretTree plus up to `max_epochs` past
  SecretTrees, each with its sender ratchets (`past_secrets.rs:34`,
  `tree/secret_tree.rs:162`). So the write per message grows with
  group size × kept epochs.
- **There are no transactions.** The storage trait says that a
  transactional backend "should call this within a transaction"
  (`traits/src/storage.rs:247`, `:760`). Whether a failure partway
  through a merge leaves consistent state is up to the application.
- **The outputs are not events.** `ProcessedMessage` is a result, not a
  list of effects (store X, delete KeyPackage Y, send Z, schedule a
  deletion at T). The caller cannot see or reorder what the library is
  about to persist. This is how #2316 happened: the KeyPackage was
  deleted before the Welcome was known to be good.
- **Time is read inside the library.** `SystemTime::now()` is called in
  `past_secrets.rs:80`, `:105`, `:234` and `:254`, and in `config.rs`,
  with a `web-time` swap for JS. Tests and deterministic replay cannot
  inject time.
- **Signing is synchronous.** `Signer::sign(&self, &[u8]) -> Result<Vec<u8>, _>`
  (`traits/src/signatures.rs:11`). A remote or HSM signer must block the
  thread.

**Greenfield:** make the core sans-IO. The core takes
`(state, input, now, rng)` and returns `(new_state, effects)`. Effects
are typed and explicit: persist these deltas, consume this KeyPackage,
emit these messages, and set this deletion deadline. A thin driver
applies them inside a transaction the caller owns. Signing and HPKE
operations that may be remote are an effect or a request the core can
pause on, so async drivers fit without `spawn_blocking`. Secret-tree
updates are small deltas, such as a ratchet advance for leaf i, not
whole-store rewrites.

## 3. Too much `std`, and too many forced dependencies

- **There is no `no_std`.** Nothing in `openmls/src` declares it.
  `std::collections`, `std::io`, `std::time::SystemTime`,
  `std::sync::atomic` and even `std::fs` appear outside tests.
- **`rayon` is a hard dependency** (`openmls/Cargo.toml`), used for
  `par_iter` in `treesync/treekem.rs:75` and
  `treesync/node/parent_node.rs:73`, `:141`. A library should not bring
  in a global thread pool. This is wrong for servers with their own
  executor, for WASM, and for embedded targets.
- **`log` is forced with `features = ["std"]`.** There is no `tracing`
  and no structured fields.
- **Storage is `serde`.** `Key`/`Entity` require `Serialize`/`DeserializeOwned`
  (`traits/src/storage.rs:804`). The on-disk format is therefore the
  serde shape of internal structs. Changing a struct changes the format,
  which is why the crate has features like `0-8-1-storage-format`,
  `migration-import` and `storage_tag` attributes on enums.
- **Randomness and JS:** there are two `getrandom` versions
  (`getrandom` 0.4 and `getrandom_old` 0.2) plus `web-time`, all behind
  features.

**Greenfield:** `#![no_std]` + `alloc` in the core. Collections come
from `alloc`. Time, randomness and parallelism are passed in. Persisted
state uses an explicit, versioned, TLS-style encoding of our own design,
not serde of internal structs. Use `tracing` behind a feature. Each
backend (RustCrypto, aws-lc, libcrux) is a separate crate, and the core
has no defaults it forces on you.

## 4. Closed extension points: every draft means a fork

These are the patches the application carries. Each is a place where the spec
allows something OpenMLS did not let us express without editing the
library:

| What we needed | How OpenMLS blocked it |
|---|---|
| A new wire format (SemiPrivateMessage, #2352) | `WireFormat` is a closed enum with `#[cfg(feature)]` variants (`framing/mod.rs:140`) |
| A ciphersuite OpenMLS does not implement, carried through | The ciphersuite is parsed as a closed enum, so the whole KeyPackage, Welcome or GroupInfo is rejected |
| The 0x000A code point after the draft reused it (#2318) | Extension and component types are compiled into the library |
| AppDataUpdate ordering and the GCE dictionary rule (#2309/#2310, #2319) | Proposal validation rules are hard-coded in the core |
| GREASE classification, leaf lifetime policy, optional lifetime check | Policy is fixed in code or not persisted |
| Drafts in general | Feature flags: `extensions-draft`, `virtual-clients-draft`, `targeted-messages-draft`, `semiprivate-message-draft`, `draft-ietf-mls-pq-ciphersuites`. Each runs through the traits, storage and crypto crates, with `XXX` comments about cargo issue 10801 (`openmls/Cargo.toml`) |

`ProposalType::Custom(u16)` and `ExtensionType::Unknown(u16)` exist, but
a custom proposal cannot take part in validation or commit semantics
without patching the core. ts-mls had the same problem (#875, #877,
#878).

**Greenfield:** RFC 9420 core plus registries. Wire formats, proposal
types, extension and component types, and credential types each
register a handler. The handler declares parsing, validation,
path-required behaviour, ordering constraints and its effect on
GroupContext. RFC 9750 extensions and the drafts are crates that
register handlers, not `cfg` branches in the core. Unknown code points
survive a round trip, and things the library does not know are passed
to the application instead of being rejected.

## 5. Bytes are not preserved

The application had to write its own wire layer so that every type
keeps the exact bytes it was decoded from, and signatures and hashes are
computed over the bytes as received.
OpenMLS decodes into structs and re-encodes. For a hub that verifies and
forwards, and for interop with peers that order extensions differently
(compare draft-ietf-mls-ratchet-tree-options-02 §4), the
received bytes are what count.

**Greenfield:** keep the decoded bytes alongside the parsed values for
every signed or hashed structure. Re-encoding is used only for
structures we build ourselves.

## 6. The storage trait is huge and leaks internals

`StorageProvider<const VERSION: u16>` has 72 methods in 869 lines
(`traits/src/storage.rs`). There is one getter and setter per internal
entity, plus `cfg(feature)` methods for every draft. To write a backend,
you have to know OpenMLS's internal layout. Adding a draft adds methods
to every backend.

**Greenfield:** a small key-value or blob interface (get, put and delete
by namespaced key, applied in a batch), or no storage trait at all: the
sans-IO core gives the caller state deltas to persist however they
like.

## 7. Errors and generics

Errors are deep nested enums that are generic over the storage error
(`ProcessMessageError<Provider::StorageError>`). Almost every public
method is generic over `Provider`. This makes the API noisy, slows
compilation, and makes errors hard to match on.

**Greenfield:** a pure core has no storage error to carry. Use flat,
`#[non_exhaustive]` error kinds that name the RFC check that failed
(the ValSem-style numbering is fine, but expose it as data).

## 8. Governance and the fork question

The changes above live on a fork because the extension points they need
do not exist upstream, and several of the PRs offering them (#2292,
#2310, #2317, #2351, #2352) are unmerged. A deployment that needs a
draft OpenMLS does not support carries a fork until they land. This is
not a design flaw, but it is one reason a second implementation is
useful.

**emls:** Apache-2.0, with a DCO-like certification stated in
`CONTRIBUTING.md` (no per-commit sign-off).

## What OpenMLS gets right (keep these)

- The typestate-ish split between `*In` (unverified) and verified types.
- `ValSem` numbering ties checks to RFC text, and the KAT and interop
  client coverage is strong.
- The crypto provider trait already separates crypto from the core;
  libcrux and RustCrypto both plug in.
- `ProcessedMessage` makes the caller merge a staged commit explicitly
  instead of applying it automatically.

## Design principles for emls, in short

1. A sans-IO core: `(state, input, now, rng) -> (state', effects)`.
2. Server (hub/DS) and member are first-class roles that share the
   validation code.
3. `no_std` + `alloc`. No forced thread pool, clock, RNG or logger.
4. Registries for wire formats, proposals, extensions, components and
   credentials. Drafts are add-on crates.
5. Received bytes are kept for everything that is signed or hashed.
6. Explicit persisted encoding with small deltas. Nothing is persisted
   before validation succeeds, and the caller owns the transaction.
7. Async-capable signer and HPKE through effects, not blocking traits.
8. Interop vectors from mls-rs, OpenMLS and ts-mls in CI from day one.
