# Port brief: an MLS implementation in the emls design

This brief is the whole specification for an independent implementation
of MLS (RFC 9420) in another language, built on the design of emls, the
Rust implementation it comes from. Every port receives the same brief, so
that the differences between ports come from the language and the
implementer, not from what they were told. You do not need to read any
Rust to follow it.

The normative protocol text is RFC 9420. This brief says how to shape an
implementation of it: what the core may and may not do, what its API
looks like, how its state is stored, what it reports, and how it is
tested. Where this brief and RFC 9420 disagree about the protocol, RFC
9420 wins. Report the disagreement.

## 1. Tenets

These are requirements, not preferences.

1. **Sans-IO and event-oriented.** The core is a function of
   `(state, input, now, randomness)` that returns
   `(new state, effects)`. It never performs I/O: no network, files,
   clock, environment, or logging.
2. **The caller brings every interface.** Crypto, randomness, the
   current time, the signer and storage are all arguments. The library
   never reaches for a global, a singleton, or a default provider.
3. **No hidden runtime.** No threads, thread pools, async runtime, locks,
   sleeps or spin loops in the core. This applies to tests as well: a
   test never sleeps or waits on a clock. State is an owned value, and
   concurrency belongs to the caller. A language whose idiom is async may
   offer an async driver outside the core, but the core is synchronous
   and non-blocking. Operations on one group are serialized by the
   caller: two started from the same stored state would each write over
   the other's ratchet updates and reuse keys (§9.1). Each write names
   the stored version it was made over, so a store shared by several
   tasks can refuse the second write instead.
4. **Write only when needed.** Every mutating operation returns minimal
   deltas of persisted state (section 5). Nothing is reported for
   persistence before validation succeeds, and a rejected input changes
   nothing. Read-only operations report no changes. Forward secrecy still
   requires persisting ratchet advances and key deletions, which are
   small deltas.
5. **Open registries.** Wire formats, proposal types, extension types,
   credential types, components and cipher suites are 16-bit code points,
   never closed enums. An unknown code point decodes and re-encodes byte
   for byte. Behaviour for non-RFC-9420 types is attached through a
   registry (section 7).
6. **Keep received bytes.** Every signature, MAC and hash over a received
   structure is computed over the bytes as received, never over a
   re-encoding.
7. **External input never crashes the core.** Malformed input, hostile
   input and unsupported values produce errors. A crash, panic, uncaught
   exception or abort is a bug in the implementation. Fuzz the decoders
   and message processing to show this.
8. **Minimal dependencies.** Use well-known, conventional libraries for
   cryptography and for test-vector JSON. The core needs no JSON or
   serialization framework: the TLS presentation-language codec is your
   own (section 3).
9. **No effort on zeroization or constant-time code** beyond what your
   crypto libraries provide for free.

## 2. Roles and layers

Build these layers. The names are emls's; use your language's
conventions.

| Layer | Role |
|---|---|
| codec | The TLS presentation language of RFC 9420 §2.1, with minimal-length varints and retained bytes |
| crypto interface | What the caller supplies: per-suite operations and a randomness source |
| crypto backend | One implementation of the interface over conventional libraries, kept separate from the core |
| core | Protocol types, ratchet tree, key schedule, secret tree, message protection, the proposal and commit engine, and the member and hub roles |
| driver (optional) | Applies the core's changes to a caller-supplied store, one write per operation |
| add-ons (optional) | Drafts registered into the core: mls-extensions, SemiPrivateMessage, targeted messages, and others |

There are two roles, and they share the proposal and commit engine:

- **Member:** holds private keys. It creates groups, joins (by Welcome
  or external commit), processes messages, frames and sends application
  data and proposals, commits, merges and exports secrets.
- **Hub (observer or delivery service):** holds no private keys. It
  validates PublicMessage proposals and commits against the public tree
  and context, tracks the tree, context and proposal cache, keeps the
  latest GroupInfo, and can act as an external sender. Validation is
  read-only and returns a staged result; applying it is a separate step
  that returns the changes. A hub cannot check membership tags or
  confirmation tags, which need epoch secrets, and cannot follow a group
  whose commits are PrivateMessages. A commit with a wrong confirmation
  tag can move the hub to an epoch the members refuse; a delivery
  service that sees that rebuilds the hub from a member's GroupInfo
  (RFC 9750 §5.3).

## 3. The codec

- Implement RFC 9420 §2.1 yourself: a reader and a writer over bytes,
  fixed-width integers, `opaque<V>`, vectors, `optional<T>`, and the
  §2.1.2 variable-length integer.
- Reject a varint that uses more bytes than its value needs (§2.1.2), and
  the reserved `0b11` prefix.
- **Bound allocation by construction.** Check a vector's byte length
  against the remaining input before decoding any element, and reject a
  vector element that consumes no bytes. Then nothing allocates more than
  the input size.
- A top-level decode rejects trailing bytes.
- **Retained bytes.** A decoded structure that is later signed, MACed or
  hashed keeps the exact bytes it came from (KeyPackage, LeafNode,
  GroupInfo, FramedContent and the rest). Verification uses those bytes.
- An unknown code point in a `select` (a proposal, extension, credential
  or wire format) decodes through the registry's body parser when one is
  registered. When none is, the decode fails with "unsupported" and the
  code, since the body has no length prefix of its own.

## 4. The caller's interfaces

Everything comes in as arguments. emls groups the read-only ones into an
environment value:

```text
Env {
  crypto:   CryptoProvider   // suite(CipherSuite) -> SuiteOps or none
  registry: Registry         // add-on handlers (section 7)
  now:      u64              // seconds since the Unix epoch, from the caller
}
randomness: RandomSource     // passed separately, because it is mutable
```

- `SuiteOps` for one cipher suite: hash, MAC, KDF extract and expand,
  AEAD seal and open, HPKE seal and open (base mode; PSK mode optional,
  for add-ons), HPKE export, KEM DeriveKeyPair and public-key
  computation, signature verification, and signature key generation from
  caller randomness. A backend may also offer signing with an in-memory
  key, as a ready signer for callers, but the core never calls it
  (section 4.1).
- `RandomSource` has one operation, fill a buffer, which can fail. The
  core never generates randomness itself.
- **Time is a value.** KeyPackage lifetime checks use `now`. The core
  never reads a clock. A policy can turn lifetime checks off, for peers
  whose lifetimes follow a clock you do not share.

### 4.1 Signing is a step

The member's signing key may live in an HSM, a remote service or behind
an async API, so the core never calls out to sign. Every operation that
needs a signature from the member's leaf key is a resumable step
machine:

```text
Step<Pending, Output> = NeedSignature(SignRequest, Pending) | Done(Output)
SignRequest { content: bytes }            // the encoded SignContent, label included (§5.1.2)
Pending.resume(signature, env, randomness) -> Step<Pending, Output> or error
```

A commit with an UpdatePath and a Welcome needs three signatures, in
this order: the new leaf node, the FramedContent, then the GroupInfo.
Each is one `NeedSignature`. Group creation, KeyPackage creation,
external joins and hub-framed proposals are steps too. Provide a
convenience `drive(step, signer)` loop for callers with an in-process
key; async callers write the same loop with `await`. Signature
verification needs only public keys and goes through `SuiteOps`.

## 5. State and changes

### 5.1 State is an owned value

A member's group and a hub's group are plain values: no references to
shared state, no locks, no interior mutability. Operations that only
read do not mutate. Every mutating operation works on a staged copy, so
on error the value is unchanged and no changes are reported.

### 5.2 Changes are keyed parts

The state is divided into parts with stable keys. Every mutating
operation returns `Changes { put: [(PartKey, bytes)], erase: [PartKey], replace }`.
**Erases are mandatory** for forward secrecy: the caller must delete
them. A whole state (create, join, external join) sets `replace`: the
store deletes every part it holds for the group in the same
transaction, so a rejoin over an old store leaves no old secrets. A
member that a commit removed gets `replace` with nothing put and a base
version: the group is deleted unless a rejoin has been stored since. Decrypting one application message changes one `Ratchet` part,
plus the secret-tree nodes on that sender's path the first time. It does
not rewrite the whole secret store. A rebuild operation, `from_parts`,
reconstructs the group from its parts, and a test should check after
every operation that the parts rebuild a group equal to the live one.

| Part | Contents | Changes when |
|---|---|---|
| `Core` | GroupContext, own leaf index, policies, interim transcript hash, confirmation tag | each epoch |
| `TreeNode(node)` | one non-blank node of the public ratchet tree | a commit touches it |
| `PrivatePath(node)` | the member's private HPKE key for its leaf or a node on its direct path | its path changes |
| `Epoch(epoch)` | an epoch's retained secrets: init secret, sender data, membership, exporter, resumption; once past, its group context and the signature keys by leaf that differ from the next epoch's (a key, or none for a leaf then blank), to verify late messages (§6.1) | each epoch; erased when retention ends |
| `SecretTreeNode(epoch, node)` | an underived node secret of an epoch's secret tree | first use below it |
| `Ratchet(epoch, leaf, kind)` | one sender ratchet and its kept out-of-order keys | each message from that sender |
| `Proposal(ref)` | a cached proposal, keyed by its ProposalRef | received, or consumed by a commit |
| `GroupInfo` | the latest signed GroupInfo, as a hub keeps it | each commit the hub applies |
| `UnmergedCommit` | the commits the member staged in the epoch and has not merged (confirmation tag, path seed, and for a commit sent encrypted the handshake key and nonce that protected it, which staging consumed, to decrypt the echo), so it can follow its own commit after a restart | staged; erased on merge or epoch change |
| `ExportNode(epoch, depth, prefix)` | an underived node of the epoch's exporter tree (draft-ietf-mls-extensions §4.4) | a component's secret is exported; erased with the epoch |
| `PendingUpdate` | the leaf key pairs (public encryption key, private key) of the Update proposals the member sent in the epoch | an Update is sent; erased on epoch change |

### 5.3 Part-key encoding

Use this encoding exactly, so that ports can share stores and tests. A
key is a tag byte followed by its fields as fixed-width big-endian
integers. A proposal reference's raw bytes come last. Byte order then
matches key order, and every part of one epoch's secret tree shares the
prefix `tag || epoch`, so a store can delete an epoch's parts by range.

| Part | Tag | Fields after the tag |
|---|---|---|
| `Core` | 0x01 | none |
| `TreeNode` | 0x02 | node index: u32 |
| `PrivatePath` | 0x03 | node index: u32 |
| `Epoch` | 0x04 | epoch: u64 |
| `SecretTreeNode` | 0x05 | epoch: u64, node index: u32 |
| `Ratchet` | 0x06 | epoch: u64, leaf index: u32, kind: u8 (0 handshake, 1 application) |
| `Proposal` | 0x07 | the ProposalRef bytes, no length prefix |
| `GroupInfo` | 0x08 | none |
| `UnmergedCommit` | 0x09 | none |
| `ExportNode` | 0x0A | epoch: u64, depth: u8, prefix: u16 (the top `depth` bits of the component IDs below the node) |
| `PendingUpdate` | 0x0B | none |

Part **values** are your own TLS-style encodings, never a serialization
framework's dump of internal structures. Begin every value with a
format byte (emls uses 0x02; 0x01 stored a staged commit's whole
message), so the format can change later. Decoding a
value with an unknown format byte is an error, not a guess.

### 5.4 Key material outside the group

KeyPackage private keys belong to the caller's store, not to a group.
A Welcome exposes the KeyPackageRefs it is for, so the caller can look up
candidates. Joining takes the KeyPackage private bundle as an input.
Only a successful join reports the KeyPackage as consumed (and not one
marked last-resort), and the caller deletes it then.

## 6. The member API

The shape, not the exact names:

- `create(env, rng, params) -> Step<..., {group, changes}>`: params are
  the group ID, cipher suite, credential, signature public key,
  capabilities, lifetime, leaf extensions, group context extensions and
  policy.
- `create_key_package(env, rng, params) -> Step<..., {key_package, private}>`.
- `join(env, welcome, {key_package, private, ratchet_tree?, policy}, psks) -> {group, changes, consumed}`.
- `join_external(env, rng, group_info, params, psks) -> Step<...>`, and
  `frame_group_info(env, include_tree) -> Step<..., GroupInfo>` for
  publishing a GroupInfo.
- `process(env, message, psks) -> (Received, Changes)`. `Received` is
  application data (with sender and authenticated data), a cached
  proposal, a commit (with what it changed, and whether this member was
  removed), or an own message.
- `frame_application(env, data, aad)` and `frame_proposal(proposal)` return
  unsigned content with its SignRequest. `send(env, rng, unsigned,
  signature, padding)` returns the protected message and its changes.
- GREASE (§13.5) is opt-in so outputs stay reproducible: helpers add
  random reserved values to capabilities, a leaf extension (also listed
  in the capabilities) and KeyPackage extensions, which the caller
  applies to what it passes in. Never in proposal types, credential
  types or GroupContext extensions.
- `frame_update(env, rng, leaf_change, wire_format, aad) -> Step<...,
  unsigned>`: an Update proposal (§12.1.2) with a fresh leaf encryption
  key and the same optional leaf changes as a commit. The step asks for
  the new LeafNode's signature, checks the leaf as receivers will (§7.3,
  and the successor rule), and returns unsigned content to sign and
  `send`. Sending keeps the leaf's private key in the `PendingUpdate`
  part. A received commit whose resulting tree gives the member's leaf
  one of those encryption keys installs the matching private key before
  decrypting the path; any epoch change erases the rest. A member never
  commits its own Update (§12.2): its default commit leaves it out.
- `commit(env, rng, options, psks) -> Step<..., {message, welcome?, group_info?, staged}>`.
  `options` may change the committer's own leaf (credential with the same
  signature key, capabilities, leaf extensions), carried by the path.
  The options are proposals by value, whether to include cached
  proposals (when the whole cache makes an invalid list, as concurrent
  proposals can, the commit keeps each cached one, Removes first, that
  leaves the cached list valid, and reports the rest as `skipped`; a
  cached proposal that conflicts only with the caller's own proposals is
  refused instead, for the caller to resolve; RFC 9420 §12.2, §12.4), whether to force a path, the wire format, whether to put the
  ratchet tree in the Welcome, authenticated data and padding.
  `stage(&mut staged)`, before sending, consumes the handshake key of a
  PrivateMessage commit (otherwise the next handshake message reuses its
  key and nonce) and records the secrets so the member can follow its own
  commit after a restart; every commit staged in the epoch is kept, so a
  retried commit does not strand the member when the first was accepted.
  The echo of a staged PrivateMessage commit is recognized by its bytes,
  since its key is gone. `merge(staged)` applies it.
- `export(env, label, context, length)`, `epoch_authenticator()`,
  `own_leaf()`, `state()` for read-only inspection, and
  `from_parts(parts, registry)`. `export_in(env, epoch, ...)` and
  `signature_key_in(epoch, leaf)` read a past epoch the group still keeps,
  so add-on wire formats can process messages sent just before an epoch
  change; the signature key is the one the leaf held in that epoch.

Hub: `from_group_info`, `from_parts`, `validate(env, message,
group_info?) -> Staged` (read-only), `apply(staged) -> Changes`, and
proposal framing as an external sender.

Policy, persisted with the group: the lifetime check (enforce or skip),
the ratchet tolerances (out-of-order tolerance, maximum forward
distance), how many past epochs to keep for late messages, whether to
accept a would-be member's own Add proposals (`new_member_proposal`
sender, off by default: they are signed only by their own KeyPackage's
key, so anyone who knows the group ID and epoch can send one, §12.1.8),
and the most proposals cached in one epoch (256 by default; a duplicate
of a cached one is still accepted). A member changes its policy with
`set_policy`, which returns changes to persist. A hub checks the cache
bound again in `apply`, since proposals validated concurrently against
one state could together exceed it.

## 7. Registries

The registry maps code points to behaviour. A new registry holds no
add-ons; RFC 9420's own types are built in. Add-ons provide a
`register(registry, ...)` function. Handlers are long-lived values, so a
registry is cheap to copy.

- **Body parsers** for proposal, extension, credential and wire-format
  bodies, so unknown types round-trip.
- **Proposal handlers:** whether a path is required, whether external
  senders and external commits may carry it, whether it removes its
  sender (removed with the Removes, before any Add, under §12.2's
  removal rules), whether a commit may carry it only by reference (then
  an external commit may name it by reference, if external commits may
  carry it), whether it must be a PublicMessage, validation against the
  group and sender, and application to the staged context and tree, one
  at a time or as a list. SelfRemove (draft-ietf-mls-extensions §6.3) is
  the reference user of the removal and by-reference hooks.
- **Extension handlers**, all of which run on every check whether or not
  their extension is present:
  - `validate_leaf`: every leaf wherever RFC 9420 §7.3 validates one;
  - `validate_group`: the context and tree, wherever a group is checked;
  - `validate_change`: a GroupContextExtensions change, old to new;
  - `validate_epoch`: each settled epoch, once. It runs on creation,
    join and observation, and after a commit's proposals and UpdatePath,
    for the receiver and for the committer. It gets the cipher suite, the
    previous epoch's extensions (absent on creation and join), and the
    new extensions and tree, and the caller's time.
  - `validate_successor`: a leaf replaced by an Update proposal, by a
    commit's UpdatePath, or by the path of an external commit that
    removes it, old and new (RFC 9420 §5.3.1, §12.4.3.2). Members, hubs
    and joiners run it on every replacement they commit or accept. After
    the handlers, the registry applies its default identity rule: a
    `basic` identity may not change, nor a credential's type unless some
    handler's `accepts_credential_type_change` vouches for it
    (`Check::IdentityChanged`); `Registry::allow_identity_changes` lifts
    the rule.
  - `validate_authenticated_data`: a message's `authenticated_data`,
    with the context extensions of the epoch it is framed in. Members run
    it when framing an application message, proposal or commit, and when
    an external joiner frames its commit; members, hubs and external
    joiners run it on every message they accept, after the signature
    verifies and before anything of it is kept.
- **Credential handlers**: extension handlers registered by credential
  type rather than extension type; they run with the extension handlers.
- **Frame handlers** for add-on wire formats: protect signed content for
  a sender, unprotect for a member, and optionally for a hub holding the
  wire format's key material. The core keeps signing, signature checks,
  proposal and commit processing, and transcript hashes.

Handlers that verify identity do so through resolvers the caller
supplies. The core does no I/O on their behalf.

## 8. Errors

Report errors as values your callers can match on. Use the categories
below with the same names, so that test logs can be compared across
ports. Each check names the RFC 9420 rule it enforces.

- **Decode** (with byte offset): `UnexpectedEnd`, `InvalidVarintPrefix`,
  `NonMinimalVarint`, `TrailingBytes`, `EmptyElement`,
  `Unsupported{what, code}` (no registered body parser),
  `InvalidValue` (for example an `optional` tag other than 0 or 1).
- **Encode**: a value too long for its length prefix.
- **Crypto**: `InvalidKey`, `InvalidSignature`, `AeadOpen`, `HpkeOpen`,
  `InvalidLength`, `Randomness`, `Unsupported`, `Signing`.
- **SecretTree**: `LeafOutOfRange`, `GenerationConsumed` (already used:
  a replay or an own echo), `GenerationTooOld` (below the out-of-order
  window, judged with the current tolerance), `GenerationTooFar`,
  `Exhausted`.
- **Tree**: `Empty`, `TrailingBlank`, `TooLarge`, `WrongNodeType`,
  `BlankLeaf`, `OutOfRange`, `Full`, `ParentHash`, `UnmergedLeaf`,
  `Rejected{leaf, reason}` (an add-on refused a leaf),
  `LeafSignature{leaf}`, `DuplicateEncryptionKey`,
  `DuplicateSignatureKey`, `UnusableEncryptionKey`, `DuplicateExtension`, `UnlistedExtension`,
  `CredentialType`, `Capability`, `Lifetime`.
- **UnsupportedCipherSuite**, **Unsupported(what)**, and
  **CorruptState(what)** (stored parts that do not fit together).
- **Check**, a failed protocol rule:

| Check | Rule |
|---|---|
| `GroupId` | the message's group ID is not this group's (§6) |
| `Epoch` | the group left the epoch a local operation was prepared in (a framed message, a commit, a validated message); prepare it again |
| `FutureEpoch` | the message is for an epoch not reached yet; hold it until the commit that starts that epoch is processed (§6) |
| `PastEpoch` | the message is for an epoch left behind and cannot be processed (a handshake message, or application data from an epoch no longer kept); drop it (§6, §15.2) |
| `LastEpoch` | the group is at epoch 2^64 - 1, so no commit can start the next one |
| `DuplicateCommit` | the commit that started the current epoch, again (same confirmation tag); ignore it |
| `ConflictingCommit` | another commit for the epoch just left, verified with that epoch's membership key and its sender's key then: members may have forked. A hub, holding no membership key, reports only `DuplicateCommit` and `PastEpoch` |
| `SenderLeaf` | the sender is not a member, or its leaf is blank (§6) |
| `Signature` | the signature over FramedContentTBS does not verify (§6.1) |
| `MembershipTag` | the membership tag does not verify (§6.2) |
| `MembershipTagPresence` | a member's PublicMessage lacks a membership tag, or another sender's has one (§6.2) |
| `ApplicationInPublic` | application data sent as a PublicMessage (§6.2) |
| `ContentType` | a PrivateMessage's content type does not match its plaintext (§6.3) |
| `ConfirmationTag` | the confirmation tag does not verify (§6.1, §8.2) |
| `PrivateSender` | a PrivateMessage's sender is not a member sender (§6.3) |
| `KeyPackageSignature` | a KeyPackage's signature does not verify (§10.1) |
| `KeyPackageSuite` | a KeyPackage's version or suite is not the group's (§10.1) |
| `LeafSource` | a leaf node's source is wrong for where it appears (§7.3) |
| `DuplicateExtension` | a KeyPackage lists an extension type twice (§13) |
| `InitKeyReused` | a KeyPackage's init key equals its leaf's encryption key (§10.1) |
| `UnusableKey` | a KeyPackage's init key or an UpdatePath's parent key cannot be encrypted to (RFC 9180 §7.1.4) |
| `GroupInfoSignature` | a GroupInfo's signature does not verify (§12.4.3) |
| `WelcomeSuite` | a Welcome's suite is not the KeyPackage's (§12.4.3.1) |
| `WelcomeNotForUs` | a Welcome has no entry for the KeyPackage (§12.4.3.1) |
| `UnknownProposal` | a commit names a proposal reference not in the cache (§12.4); `missing_proposals(message)` names them without changing state, for a delivery service that can supply them (RFC 9750 §5.2.2) |
| `ProposalSender` | a proposal came from a sender not allowed to send it (§12.1) |
| `UpdateKeyUnchanged` | an Update keeps the replaced leaf's encryption key (§7.3) |
| `RemoveBlank` | a Remove names a blank leaf (§12.1.3) |
| `PskUsage` | a resumption PSK used where its context does not allow (§11.2, §11.3, §12.1.4, §12.4.3.1) |
| `ResumptionMismatch` | a reinitialized or branched group does not match its parent (§11.2, §11.3, §12.4.3.1) |
| `ResumptionMembers` | a reinitialized group lacks old members, or a branch has new ones (§12.4.3.1) |
| `Reinitialized` | the group was reinitialized and accepts nothing more (§11.2) |
| `PskNonce` | a PSK nonce is not Nh bytes (§12.1.4) |
| `ReInitVersion` | a ReInit lowers the protocol version (§12.1.5) |
| `UnsupportedProposal` | a proposal type has no handler, or a remaining member does not support it (§12.2) |
| `ExternalCommitProposals` | an external commit carries disallowed proposals (§12.2), or one by reference (§12.4.3.2) |
| `ExternalInitInRegularCommit` | a regular commit carries an ExternalInit (§12.2) |
| `CommitterUpdate` | a commit covers the committer's own Update (§12.2) |
| `ProposalByValue` | a commit carries by value a proposal its type allows only by reference |
| `ProposalWireFormat` | a proposal whose type must be a PublicMessage came, or was framed, in another wire format |
| `CommitterRemoved` | a commit removes its committer (§12.2) |
| `DuplicateLeafChange` | several Updates or Removes for one leaf (§12.2) |
| `DuplicateAdd` | the same client added twice (§12.2) |
| `AddExistingMember` | adding a client already in the group and not removed (§12.2) |
| `DuplicateProposalRef` | one proposal reference listed twice in a commit (§12.4) |
| `DuplicatePsk` | two PSK proposals with one ID (§12.2) |
| `MultipleGroupContextExtensions` | more than one GroupContextExtensions proposal (§12.2) |
| `ReInitNotAlone` | a ReInit with other proposals (§12.2) |
| `ExtensionNotSupported` | a context extension some member does not support (§12.1.7, §13.4) |
| `PathRequired` | a commit lacks the UpdatePath its proposals require (§12.4) |
| `PathKeyReused` | an UpdatePath reuses a public key already in the tree (§12.4.2) |
| `PskUnknown` | a PSK named by a proposal or Welcome is not known (§8.4) |
| `NoRatchetTree` | no ratchet tree in the GroupInfo and none supplied (§12.4.3.1) |
| `TreeHash` | a tree's hash differs from the context's (§12.4.3.1) |
| `NoExternalPub` | a GroupInfo lacks the external_pub an external commit needs (§12.4.3.2) |
| `GroupInfoMismatch` | a GroupInfo sent with a commit does not describe its epoch, or is not signed by its committer |
| `Version` | a message's protocol version is not the group's, or not MLS 1.0 |
| `UnsupportedWireFormat` | a wire format neither built in nor registered, or one the operation cannot use |
| `FrameMismatch` | a frame handler returned content for another wire format, group or epoch |
| `WrongMessageType` | a message of a type the operation does not accept |
| `OwnCommit` | a member received its own commit, which it merges from its pending commit instead |
| `AddOnRule(reason)` | an add-on handler refused, for the reason given |
| `UpdatePathShape` | an UpdatePath has the wrong number of nodes or ciphertexts (§7.6) |
| `ParentHash` | an UpdatePath leaf's parent hash does not match the path (§7.9) |
| `PathKeyMismatch` | a path public key does not match the decrypted path secret (§7.5) |
| `NoPathKey` | no private key for any node an UpdatePath encrypts to this member (§7.6) |

## 9. Cipher suites

Implement 0x0001 (mandatory), 0x0002, 0x0003 and 0x0007. emls itself
implements all seven, but a port need not implement 0x0004, 0x0005 or
0x0006 (X448, Ed448, P-521) unless its crypto library makes them free. A vector test that meets a case for an
unimplemented suite asserts that the suite is one of these three, then
skips the case. Any other unimplemented suite in a vector file is a test
failure. The post-quantum suites of draft-ietf-mls-pq-ciphersuites are
optional: the suite code points are open, so adding them needs no core
change.

## 10. Test vectors

The MLS WG vectors are in `mlswg/mls-implementations`, pinned at commit
`2034fe72e0c805a683ba76165660c834f2a8142a`. The repository has no
licence file, so fetch the vectors rather than vendoring them. This
script fetches them, using only git:

```sh
#!/usr/bin/env bash
set -euo pipefail
PIN=2034fe72e0c805a683ba76165660c834f2a8142a
SRC=${1:-https://github.com/mlswg/mls-implementations.git}
DEST=testdata/mls-implementations
if [ -d "$DEST/.git" ] && [ "$(git -C "$DEST" rev-parse HEAD)" = "$PIN" ]; then exit 0; fi
rm -rf "$DEST"
git clone --quiet --no-checkout "$SRC" "$DEST"
git -C "$DEST" checkout --quiet "$PIN"
```

Every file under `test-vectors/` must pass:

| File | Exercises |
|---|---|
| `tree-math.json` | node and leaf index arithmetic |
| `crypto-basics.json` | RefHash, ExpandWithLabel, DeriveSecret, DeriveTreeSecret, SignWithLabel, EncryptWithLabel |
| `secret-tree.json` | sender data keys and the per-sender ratchets |
| `message-protection.json` | PublicMessage and PrivateMessage protection, both ways |
| `key-schedule.json` | the epoch secrets, exporter output |
| `psk_secret.json` | the PSK secret from PSK IDs |
| `transcript-hashes.json` | confirmed and interim transcript hashes, confirmation tag |
| `welcome.json` | decrypting a Welcome and verifying its GroupInfo |
| `tree-operations.json` | applying proposals to a tree, tree hashes |
| `tree-validation.json` | tree hashes, resolutions, parent-hash validity |
| `treekem.json` | UpdatePath encryption and decryption, path secrets |
| `messages.json` | encode and decode every message type, byte for byte |
| `deserialization.json` | variable-length integer headers |
| `passive-client-welcome.json` | a passive client joining by Welcome and following epochs |
| `passive-client-handling-commit.json` | a passive client processing commits |
| `passive-client-random.json` | a passive client through a random sequence of operations |

A port implementing the post-quantum suites also runs NIST's ACVP
vectors for ML-KEM and ML-DSA, from `usnistgov/ACVP-Server` at commit
`c719d09ba78c58c8a2083f0967c23fafb2e088bc`, files
`gen-val/json-files/<set>/{prompt,expectedResults}.json` for the sets
`ML-DSA-keyGen-FIPS204`, `ML-DSA-sigGen-FIPS204`,
`ML-DSA-sigVer-FIPS204`, `ML-KEM-keyGen-FIPS203` and
`ML-KEM-encapDecap-FIPS203` (emls's `scripts/fetch-test-vectors.sh`
fetches them with curl). Check them through the suite's operations
where the suite's conventions matter: the ML-DSA private key is the
KeyGen seed, the ML-KEM private key the seed `d || z`, and an HPKE
encapsulation to an ML-KEM key draws `m` from the random source, so
`enc` must equal the vector's `c`. The KEM key derivation itself is
draft-ietf-hpke-pq's, with its own vectors; OpenMLS 0.9.2 derives
differently (see `interop/README.md`).

Beyond the vectors, a port should have:

- **member round trips**: create, add, join, application data both
  ways, update, remove, external join, with every member agreeing on the
  epoch authenticator and an exporter value after every step;
- **minimal writes**: each operation's `Changes` are exactly the parts
  it touched, and a read-only operation reports none;
- **restart**: rebuilding from parts after every step gives the same
  group;
- **property tests** over the codec (encode then decode is the
  identity), and corruption tests: every corrupted message is refused
  with an error, never a crash;
- **fuzz targets** for every decoder, member message processing, hub
  validation and Welcome processing;
- **interop** with at least two other implementations (OpenMLS, mls-rs,
  emls and other ports), exchanging only encoded MLSMessages.

Do not treat any implementation as correct, emls included. When
implementations disagree, decide against RFC 9420's text and record the
finding.

## 11. Licence

Apache License 2.0. Include a `CONTRIBUTING.md` that makes submitting a
contribution a certification, in the style of the Developer Certificate
of Origin but **not** the DCO itself. It requires no per-commit
`Signed-off-by:` line. emls uses this text:

> By submitting a contribution (a patch, pull request, issue text or
> anything else) to this project, you certify that:
>
> 1. the contribution was created in whole or in part by you, and you
>    have the right to submit it under the Apache License, Version 2.0;
>    or
> 2. it is based on earlier work that, to the best of your knowledge, is
>    covered by a compatible open source license, and you have the right
>    to submit it, with your modifications, under the Apache License,
>    Version 2.0; and
> 3. you understand that the contribution and this certification are
>    public and may be kept indefinitely.
>
> Your contribution is licensed under the Apache License, Version 2.0,
> as Section 5 of that license ("Submission of Contributions")
> describes. No `Signed-off-by:` line or other per-commit sign-off is
> required; submitting the contribution is the certification.

## 12. Why this design

These are the problems in OpenMLS that the design answers, in brief, so
that a port does not reintroduce them:

- **A weak server role.** A delivery service needs to validate handshakes
  without private keys. Hence the hub role, sharing the member's engine.
- **Storage writes inside processing.** Writing state while a message is
  still being validated means a rejected message leaves debris, or has to
  be undone. Hence staged operations and returned `Changes`.
- **Whole-store rewrites.** Rewriting all secrets per message is slow and
  defeats key deletion. Hence keyed parts and mandatory erases.
- **Implicit runtime and platform.** A forced thread pool, clock or RNG
  makes a library unusable on embedded targets and hard to test. Hence
  the caller brings everything.
- **Closed enums for code points.** Every new draft then needs a fork.
  Hence open registries and add-ons.
- **Re-encoding received structures.** Re-encoding before verifying a
  signature breaks on any encoding difference. Hence retained bytes.
- **Storage formats tied to internal structures.** Serializing internal
  structs makes every refactor a storage migration. Hence explicit,
  versioned part encodings.
