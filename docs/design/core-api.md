# emls core API design

Status: decided 2026-12-09. Mark delegated these
decisions; this document records them so later work follows one shape.
The OpenMLS problems they answer are in `docs/openmls-critique.md`.
The tenets these decisions serve:

1. An event-oriented, sans-IO core: (state, input, now, rng) to (new
   state, effects). The core never performs I/O.
2. The caller brings the interfaces to the rest of the system: crypto
   provider, randomness, current time, signer, storage. The library never
   reaches for a global.
3. No implicit std: core crates are `#![no_std]` + alloc; std only in
   the driver, interop and test crates.
4. No spinlocks and no sleeps anywhere, tests included. The core has no
   locks: state is an owned value and concurrency belongs to the caller.
5. Never write when it is not needed: effects carry minimal deltas,
   nothing is persisted before validation succeeds, and read-only
   operations emit no persistence effects. (Forward secrecy still needs
   ratchet advances and key deletions persisted, as small deltas.)
6. Well-known, unsurprising crates.
7. Open registries instead of closed enums for wire formats, proposal,
   extension, component and credential types and ciphersuites. Unknown
   code points round-trip.
8. Keep the received bytes of every signed or hashed structure.

## 1. Crates

| Crate | std? | Role |
|---|---|---|
| `emls-codec` | no_std | TLS presentation codec (RFC 9420 §2.1), retained bytes |
| `emls-crypto` | no_std | Traits the caller supplies: ciphersuite operations, randomness |
| `emls-crypto-rustcrypto` | no_std | Backend for suites 0x0001–0x0007 and the post-quantum suites, on RustCrypto and `hpke` |
| `emls` | no_std | Protocol core: types, trees, key schedule, engine, member and hub roles |
| `emls-driver` | no_std | Optional: applies changes through a caller-supplied store, one write per operation |
| `emls-test-vectors` | std, dev | Loaders for the mls-implementations vectors, which `scripts/fetch-test-vectors.sh` fetches (that repository has no license, so they are not vendored) |
| `emls-interop` | std | mls-implementations gRPC interop client |
| `emls-extensions`, `emls-semiprivate`, `emls-targeted`, `emls-x509`, … | no_std | Add-ons: mls-extensions, SemiPrivateMessage, targeted messages, X.509 credentials, … |

Test oracles: OpenMLS and mls-rs as dev-dependencies of test crates
only. They never enter a non-test dependency graph.

## 2. The codec is our own

We do not build on `tls_codec`. The codec is small (a reader, a writer,
the §2.1.2 variable-length integer, `#[derive(Encode, Decode)]` for
structs and a `code_point!` macro), and owning it gives us three things
that would otherwise be wrappers around wrappers:

- **Retained bytes.** `Retained<T>` keeps the exact bytes a value was
  decoded from. Signatures, MACs and hashes over received structures are
  computed over those bytes (critique §5).
- **Minimal-length varints.** §2.1.2 requires rejecting a length that
  uses more bytes than necessary. The decoder enforces this.
- **Bounded allocation by construction.** Every MLS type encodes to at
  least one byte, and a vector's byte length is checked against the
  remaining input before decoding its elements. So nothing allocates more
  than the input size. The caller bounds the input size.

Decoding is `Decode::decode(&mut Reader) -> Result<T, DecodeError>`,
encoding is `Encode::encode(&self, &mut Writer)`, and a top-level
`decode_exact` rejects trailing bytes.

The optional `tls-codec` feature of `emls-codec` is a boundary for the
one caller shape this API does not otherwise serve: a tls_codec 0.5
`Read` structure that embeds an MLS value with fields after it. It does
not make the core codec depend on tls_codec, and it never uses
`DeserializeBytes`, whose tls_codec 0.5.0 implementation trips a
`debug_assert!` on truncated input. `read::decode_from_read` runs the
ordinary strict slice decoder over an exact prefix of the stream, reading
only the bytes the decoder asks for; `tls_codec::TlsValue<T, N>` exposes
the same boundary as a `tls_codec::Deserialize` field, bounded to `N`
bytes at compile time, and re-encodes to the exact bytes received. Both
check the re-encoding, so a decoder that would normalise a value fails
instead. The `std` feature exposes the Read side without tls_codec; the
`tls-codec` feature adds the Write traits. See
`crates/emls-codec/src/read.rs` for the boundary's limits.

The derive lives in its own proc-macro crate, `emls-codec-derive`,
re-exported by `emls-codec`. It replaced a `macro_rules!` helper that
took only named structs with their fields listed again by hand, so
tuple, unit and generic structs needed hand-written impls and a
misspelled field failed inside the expansion. A struct derives its
fields in declaration order, as the TLS presentation language does; an
enum is refused, since the protocol chooses each enum's tag encoding.
Its `syn`, `quote` and `proc-macro2` build the host side only, and
`thiserror` brings them into the tree already.

## 3. The caller brings the interfaces

The core reaches for nothing. Everything it needs from outside comes in
as an argument:

```rust
pub struct Env<'a> {
    pub crypto: &'a dyn CryptoProvider,   // looks up a CipherSuite's operations
    pub registry: &'a Registry,           // wire formats, proposals, extensions, credentials
    pub now: Timestamp,                   // seconds since the Unix epoch, supplied by the caller
}
// randomness: `&mut dyn RandomSource`, passed separately because it is mutable
```

- `CryptoProvider::suite(CipherSuite) -> Option<&dyn SuiteOps>`. The
  suite operations are dyn-dispatched, so public APIs are not generic over
  a provider type (critique §7). They are: hash, MAC, KDF extract and
  expand, AEAD seal and open, HPKE seal and open (base mode), KEM key
  derivation and generation from caller-supplied randomness, and
  signature verification. The core never signs through it: see §4.
  `SuiteOps` also offers `sign` and `signature_key_pair`, for the
  in-memory `KeySigner` and for tests; their default bodies report
  `CryptoError::Unsupported`, so a backend whose keys live in an HSM
  implements neither.
- `RandomSource` is our own one-method trait
  (`fill(&mut self, &mut [u8]) -> Result<(), RandomError>`), which keeps
  the core independent of the `rand_core` release cycle. The RustCrypto
  backend's `CryptoRngSource` adapts a `rand_core` cryptographic
  generator, and its bound refuses one that is not.
- **Time is a value.** Lifetime checks and retention deadlines use
  `env.now`. The core never reads a clock.
- **No globals, no logging.** The core returns everything it knows in
  results and errors. Logging is the caller's choice.

## 4. Signing is a step, not a callback

Signing keys may live in an HSM, in a remote service, or behind an async
API. The core never calls out to sign. Any operation that produces a
signature by the member's leaf key is a resumable step machine:

```rust
pub enum Step<P, T> { NeedSignature(SignRequest, P), Done(T) }
// SignRequest { content: Bytes /* SignWithLabel input */, public_key: Bytes /* the key that must sign */ }
// P::resume(self, signature: Bytes, env, rng) -> Result<Step<P, T>, Error>
```

A Commit with a Welcome needs two signatures: the FramedContent, then the
GroupInfo. That is two `NeedSignature` steps. A convenience
`drive(step, &dyn Signer)` runs the loop for callers with an in-process
key, answering each request through `Signer::sign_request`. Async callers
write the same loop with `.await`. No `spawn_blocking`, no async in the
core.

Each request names the public key whose private key must sign it: the
key receivers will verify with. A member has one key at a time except
while it rotates it (`LeafChange::signature_key`, in an Update or in its
own commit's path, RFC 9420 §7.3, §12.1.2): the new leaf, and a rotating
commit's Welcome GroupInfo, are signed by the new key, and the proposal
or commit that carries the leaf by the old one, the sender's key in the
epoch it is framed in (§6.1). The caller's signer picks by
`SignRequest::public_key`; `step::Keyring` pairs public keys with
signers and does so. A single-key signer keeps working unchanged: its
`sign_request` signs whatever is asked, and a request for a key it does
not hold fails the signature check as `Error::Signer`. After the commit
that installs the new key, the member's leaf holds it, so every later
request names it; past epochs keep the old key for late messages.

Signature *verification* uses public keys only, so it goes through
`SuiteOps` directly.

Every signature the caller returns is verified before it takes effect,
with the check receivers make and the key they use (the member's leaf
key; for a new leaf or KeyPackage, the key it carries; for a hub's
proposal, the key `external_senders` lists). A mismatch is
`Error::Signer`, distinct from the `Check` errors about peers' data, and
leaves the group unchanged. There is no opt-out: a signer with the wrong
key would otherwise yield a commit every receiver refuses, and fork a
committer that merges it.

Application messages are the one place the check is lighter. If the
signer reports its public key (`SignResponse::public_key`), `send`
compares that key with the member's leaf key and does not verify the
signature itself. That catches the failures seen in practice, a wrong
key in an HSM or a rotation race, at no cost. A signer that reports the
right key but returns a bad signature is not caught at send time; every
receiver refuses that message, and since an application message changes
no group state, nothing forks. A signer that reports no key is verified
in full, as everything else always is. Members' verifying keys are
prepared once per epoch (`SuiteOps::prepare_verifying_key`) and kept in
memory only, never stored.

## 5. State, changes, and what gets written

### 5.1 State is an owned value

`Group` (member) and `HubGroup` (hub) are plain owned values with no
references, locks or interior mutability. The caller holds them, and
concurrency is the caller's business. Operations that only read take
`&self`.

### 5.2 Operations are transactional on the value

Every operation works on a staged copy or diff. On error, the value is
unchanged and nothing is reported as changed. So a rejected message
causes no write (critique §1: no "store, then validate, then delete").

The operations that respond to or send a message (`process`, `send`,
`stage`, `merge`, the hub's `apply`) also come in a two-phase form,
`prepare_*`, returning a `Transaction` that mutably borrows the group: its
`changes()` are persisted first, then `apply()` changes the group,
infallibly; dropping it leaves the group as it was. A store that can fail
thus needs no copy of the group to roll back to. Within an epoch the
transaction holds only the few parts that change (a ratchet update, a
cached proposal), so an application message copies nothing that grows
with the group; a commit's transaction holds the next epoch's tree and
secrets, and the past epochs the group keeps move into the new state when
it is applied, uncopied.

### 5.3 Changes are reported as keyed parts

The state is divided into parts with stable keys:

| Part key | Contents | Changes when |
|---|---|---|
| `Core` | GroupContext, own leaf index, policies, interim transcript hash, confirmation tag, whether the member has forgotten | each epoch |
| `TreeNode(node)` | one public ratchet-tree node | a commit touches it |
| `PrivatePath(node)` | private HPKE key for a node on the own direct path | the own path changes |
| `Epoch(epoch)` | init secret and retained epoch secrets (sender data, membership, exporter, resumption), and a past epoch's context, signature keys and credentials | each epoch; erased when retention ends |
| `SecretTreeNode(epoch, node)` | an underived secret-tree node | first use below it |
| `Ratchet(epoch, leaf, kind)` | one sender ratchet and its kept out-of-order keys | each message from that sender |
| `Proposal(ref)` | a cached proposal | received, or consumed by a commit |
| `ExportNode(epoch, depth, prefix)` | an underived node of the exporter tree (mls-extensions §4.4) | a component's secret is exported |
| `GroupInfo` | the latest signed GroupInfo, as a hub keeps it | each commit a hub applies |
| `UnmergedCommit` | the secrets of the member's own staged, unmerged commits | a commit is staged; erased with the epoch |
| `PendingUpdate` | the leaf keys of the member's own Update proposals | an Update is sent; erased with the epoch |
| `Version` | the number of writes since the parts were last written whole | every write; `Changes::base_version` names the one it was made over |

Every mutating operation returns a `Changes` value:
`put: Vec<(PartKey, Bytes)>`, `erase: Vec<PartKey>`, `replace`, set
on a whole state (create, join) to delete every part already stored for
the group in the same transaction, and `base_version`, the stored
version the changes were made over, which a store written by more than
one task checks so that a write from a stale copy is refused. Erases are
**mandatory** for forward secrecy: the caller must actually delete them.
`Group::forget_later_epochs` is the one operation whose only purpose is
erasure of live material: a member whose removal is agreed but not yet
committed drops the current epoch's init and external secrets and every
`PrivatePath` and `PendingUpdate` part, keeping what still reads the
epoch and processes the commit that removes it. The `Core` part records
it, so the absence of private keys is a forgotten member rather than a
store that lost them.
Decrypting one application message changes one `Ratchet` part (plus at
most the secret-tree nodes on that leaf's path, the first time), not the
whole secret store (critique §2). A read-only operation returns no
`Changes` at all.

The caller can apply `Changes` to a key-value store, or ignore them and
snapshot the whole value. `Group::from_parts` rebuilds the value from the
parts. Part encodings are our own versioned TLS-style encodings, never
serde of internal structs (critique §3, §6).

### 5.4 Key material outside the group

KeyPackage private keys belong to the caller's store, not to a group.
A Welcome's `secrets[..].new_member` are the KeyPackage references
the caller looks up candidates by. Joining
takes the KeyPackage private bundle as an input. Only a successful join
returns `consumed: Option<Bytes>`, the KeyPackage reference (none for
last-resort packages), and the caller deletes the KeyPackage then (critique §1,
OpenMLS #2316).

## 6. Roles share one engine

Proposal and commit validation (RFC 9420 §12) is one engine, used by
both:

- **Member** (`Group`): holds private keys, decrypts, and creates
  messages.
- **Hub** (`HubGroup`): no private keys. It validates PublicMessage
  handshakes (and, through the frame registry, SemiPrivateMessage),
  tracks tree, context and proposals, and can be an external sender.
  `HubGroup::validate(&self, env, msg, group_info) -> Result<Staged, Error>`
  is read-only. `apply(staged) -> Result<Changes, Error>` commits it.
  Staged proposals from the same epoch are independent and apply in any
  order; a staged commit is refused once the epoch has moved. A GroupInfo
  sent with a commit is checked against it and kept as a part. Policies
  such as the leaf-lifetime check are part of the persisted state
  (critique §1). A hub cannot check membership or confirmation tags,
  which need epoch secrets, and cannot follow a group whose commits are
  PrivateMessages.

## 7. Open registries

Wire formats, proposal types, extension types, credential types and
ciphersuites are `u16` newtypes with named constants, never closed enums.
Unknown extensions, and unknown values of every code point, decode and
re-encode byte for byte. A proposal, credential or wire format type's
body has no length prefix, so it decodes only with its parser
registered: until then a message, ratchet tree or Welcome holding one is
refused with `DecodeErrorKind::Unsupported`, naming the type. Behaviour
is attached by registering handlers in a `Registry`:

- **Proposal handler:** path required?, ordering constraints, validation
  against the group and the sender, and application to the staged
  GroupContext and tree.
- **Extension and credential handlers:** validation hooks.
  `ExtensionHandler` checks every leaf (`validate_leaf`, given a
  `LeafCheck`: the caller's `Env::now` and the leaf's `LeafOrigin`, an
  Add, an Update, a commit path, a joined tree and so on), the context and
  tree wherever a group is checked (`validate_group`), a
  GroupContextExtensions change (`validate_change`), and each settled
  epoch once (`validate_epoch`): on creation, join and observation, and
  after a commit's proposals and UpdatePath, with the previous epoch's
  extensions and the commit itself (`EpochSource::Commit`: committer,
  proposals, old tree) for rules about how a group may change, at the caller's
  `Env::now` (`EpochCheck::now`). It also checks each replaced
  leaf against its successor (`validate_successor`, RFC 9420 §5.3.1; on
  top of the registry's default identity rule, which keeps a `basic`
  identity and a credential's type unless a handler vouches for the
  change or the application calls `Registry::allow_identity_changes`), the
  `authenticated_data` of every message a member frames or a member or
  hub accepts (`validate_authenticated_data`), which is how
  `emls-extensions` enforces SafeAAD. Credential types register the same
  handlers by credential type (`register_credential_handler`). A credential handler
  verifies identity through caller-supplied resolvers; the core does no
  I/O. `emls-didwebvh` is the first to use `validate_epoch`, with its log
  verifier supplied by the caller.
- **Frame handler (`FrameHandler`):** protecting signed content for a
  sending member, unprotecting it for a receiving member, and optionally
  for a hub holding wire-format key material (`HubGroup::validate_as`).
  The core keeps signing, signature checks, proposal and commit
  processing and transcript hashes; `emls-semiprivate` is the first
  handler.
- **Commit policy (`CommitPolicy`):** the application's own rules, one
  per registry, checking each proposal with its sender and each commit's
  whole proposal list with its senders and the committer, when a member
  or hub frames, commits or receives. It can refuse, never rewrite: a
  filter that changed a commit's list would make agreement depend on
  every member running the same application code. `CommitPolicies`
  composes several into the one a registry holds: all must accept, and
  the first that refuses gives the reason. Policies and epoch checks get
  the group's suite operations (`ops`), so one that checks a hash or a
  signature uses the group's algorithms and needs no provider of its own.

RFC 9420's own types are built into the core, and `Registry::new()` holds
no add-ons. Add-on crates provide `register(&mut Registry)`.

### Committing proposals all together or not at all

Some proposals only make sense together: an Add of a user's new client
and the AppDataUpdate that puts the user on the group's user list, say.
No proposal type groups them, so a committer could commit one without
the other.

- **The pattern.** The application's `CommitPolicy` refuses any commit
  that carries part of such a set: an Add whose user the commit does not
  also list, or a listing whose client it does not also add.
  `emls-extensions`' test
  `a_commit_policy_keeps_related_proposals_together` shows it.
- **Why it holds.** When every member runs the same application policy,
  they all refuse a partial commit alike, so it never takes effect. The
  committer runs the same check before it commits, so its own partial
  commit is never sent.
- **The limit.** It holds only among members whose policies agree.
  Members with different policies split: those whose policy accepts the
  commit move to the new epoch, the rest stay behind, as with any
  policy.
- **Status.** No draft defines a grouped-proposal type yet (OpenMLS
  issue #1978). When one appears, it can replace the pattern with a
  wire format every member enforces.

## 8. Errors

Errors are made with `thiserror`. Those whose cases a caller acts on
are `#[non_exhaustive]` enums; an error with one cause and some detail
is a struct. Each layer wraps the one below as a variant, so a caller
matches on one type per crate and reaches the rest through it:

- `emls-codec`: `DecodeError`, a struct with the byte offset and a
  `DecodeErrorKind`, and `EncodeError`.
- `emls-crypto`: `CryptoError` for a failed operation (including
  `SignerUnavailable`, a signer that may succeed later) and
  `RandomError` for a failed randomness source.
- `emls::Error`: `Decode`, `Encode`, `Crypto`, `SecretTree`, `Tree`,
  `CorruptState`, `UnsupportedCipherSuite(suite)`, `Signer`,
  `KeyMaterial` and a few more, and `Check(Check)` for a failed
  protocol rule. `Check` names the rule (for example
  `Check::ParentHash`, `Check::DuplicateAdd`), and gives out-of-order
  messages their own variants: `Epoch` (a prepared operation went
  stale), `FutureEpoch`, `PastEpoch`, `DuplicateCommit`,
  `ConflictingCommit`. `TreeError` names the tree rule and the leaf
  (`LeafIndex`) or node (`NodeIndex`) that broke it; `SecretTreeError`
  and `KeyMaterialError` cover the secret tree and caller-supplied keys.
- `emls-driver`: `DriverError<E, G>`, generic over the store's error
  `E` and the signer's `G`; its `MemoryStore` refuses with `StaleWrite`
  a write whose group changed in the store after it was loaded.
- Add-on crates have their own: `emls-x509`'s `X509Error`,
  `emls-didwebvh-verify`'s `LogError` (a struct naming an `ErrorKind`
  and the log line).

Add-ons and the commit policy refuse with a `Refusal`, carried by
`Check::AddOnRule`, `Check::CommitPolicy` or `TreeError::Rejected`
(for a leaf). A refusal holds a fixed reason or the add-on's own error,
which the application takes back with `Refusal::downcast_ref` to act
on (re-fetch a DID log, ask about an expired certificate) without
parsing a message; `Error::refusal` finds it behind any `Error`. A
refusal is transparent over what it carries, and two refusals are
equal when their messages are, so `Error` stays `PartialEq`.

Panics are for internal bugs only. External input never panics
(fuzzing enforces this).

## 9. What the core deliberately does not do

- It holds no locks, never sleeps, spins or blocks, and spawns no
  threads.
- It reads no clock and no environment, and has no global RNG.
- It does no logging and no I/O, and depends on no async runtime.
- It never persists anything itself.
