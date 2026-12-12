# emls UniFFI bindings

Bindings for the emls client role (a group member) through
[UniFFI](https://mozilla.github.io/uniffi-rs/) 0.33.0, the latest stable
release when written, using the proc-macro approach (no UDL). Kotlin is the
first target and is tested on the JVM through JNA; the same library serves
Android.

This is phase 1 of the bindings work. It is a cargo workspace of its own,
like `bench/` and `interop/*`, so the main workspace's `no_std` build and
cargo-deny check never see UniFFI.

## What is bound

The Kotlin package is `uniffi.emls_uniffi`. Byte strings are `ByteArray`;
messages, KeyPackages, Welcomes and GroupInfos are encoded `MLSMessage`s.
`now` is the time in seconds since the Unix epoch: emls reads no clock, so
every operation that checks a lifetime takes it.

```kotlin
// Top level
fun supportedCipherSuites(): List<UShort>
fun defaultPolicy(): GroupPolicy
fun createKeyPackage(now: ULong, params: LeafParams, signer: Signer): NewKeyPackage
fun createGroup(now: ULong, groupId: ByteArray, params: LeafParams, policy: GroupPolicy,
                signer: Signer, writer: ChangeWriter): Group
fun welcomeKeyPackageRefs(welcome: ByteArray): List<ByteArray>
fun joinGroup(now: ULong, welcome: ByteArray, keyPackage: ByteArray, private: KeyPackagePrivate,
              ratchetTree: ByteArray?, policy: GroupPolicy, writer: ChangeWriter): Joined
fun joinGroupExternal(now: ULong, groupInfo: ByteArray, ratchetTree: ByteArray?,
                      params: ExternalJoinParams, signer: Signer): ExternalJoin
fun loadGroup(parts: List<Part>): Group

class Group {
    fun groupId(): ByteArray; fun epoch(): ULong; fun cipherSuite(): UShort; fun ownLeaf(): UInt
    fun members(): List<Member>; fun policy(): GroupPolicy
    fun epochAuthenticator(): ByteArray; fun nextApplicationGeneration(): UInt
    fun exportSecret(label: ByteArray, context: ByteArray, length: UInt): ByteArray
    fun parts(): List<Part>                        // a full snapshot, for backups
    fun groupInfo(includeTree: Boolean, signer: Signer): ByteArray
    fun process(now: ULong, message: ByteArray, writer: ChangeWriter): Received
    fun sendApplication(now: ULong, data: ByteArray, authenticatedData: ByteArray, padding: Padding?,
                        signer: Signer, writer: ChangeWriter): ByteArray
    fun proposeAdd(now: ULong, keyPackage: ByteArray, wireFormat: WireFormat, signer, writer): SentProposal
    fun proposeRemove(now: ULong, leaf: UInt, wireFormat: WireFormat, signer, writer): SentProposal
    fun proposeUpdate(now: ULong, wireFormat: WireFormat, signer, writer): SentProposal
    fun proposeSelfRemove(now: ULong, signer, writer): SentProposal
    fun commit(now: ULong, options: CommitOptions, signer: Signer, writer: ChangeWriter): CommitResult
    fun merge(staged: StagedCommit, writer: ChangeWriter): Received
}
class StagedCommit { fun discard() }
class ExternalJoin { fun commit(): ByteArray; fun accept(writer: ChangeWriter): Group }

interface Signer { fun sign(content: ByteArray): ByteArray            // implement in Kotlin, or:
                   fun publicKey(): ByteArray? }                       // null: verify in full
class KeySigner : Signer {                                             // built in, key in memory
    companion object { fun generate(cipherSuite: UShort): KeySigner
                       fun fromKeyPair(cipherSuite: UShort, privateKey: ByteArray, publicKey: ByteArray): KeySigner }
    fun signatureKey(): ByteArray; fun privateKey(): ByteArray      // publicKey() reports signatureKey()
}
interface ChangeWriter { fun write(changes: ChangeSet, event: GroupEvent) }

sealed class Received { Application(epoch, sender, data, authenticatedData), Proposal(reference, sender),
                        Commit(epoch, committer, external, authenticatedData, proposals,
                               added, removed, reinit, uncommitted),
                        Removed(remover, committer, authenticatedData) }
sealed class GroupEvent { GroupCreated, GroupJoined(consumedKeyPackage), ExternalJoinAccepted,
                          MessageProcessed(received), MessageSent(message),
                          CommitStaged(commit, welcome, joinerWelcomes), CommitMerged(received) }
sealed class EmlsException { Check(check, detail), FutureEpoch, PastEpoch, EpochChanged,
                             SignerFailed(reason), SignerUnavailable(reason), AlreadyExists,
                             StoreFailed(reason), Decode(reason), Crypto(reason),
                             UnsupportedCipherSuite(cipherSuite), InvalidArgument(reason),
                             InvalidState(reason), Protocol(reason) }
sealed class CallbackException { Failed(reason), Unavailable(reason), AlreadyExists }
                                                                     // thrown by Signer and ChangeWriter
```

Records: `LeafParams` (suite, credential, signature key, capabilities,
lifetime), `Credential` (`Basic`, `X509`), `Capabilities`, `Lifetime`,
`GroupPolicy`, `CommitOptions` (adds by KeyPackage, removes by leaf, and
defaults for everything but `wireFormat`; `welcomePerJoiner` makes one
Welcome per added member), `CommitResult` (with `JoinerWelcome`s for
those), `NewKeyPackage`
(the KeyPackage, its reference, and `KeyPackagePrivate`: the private keys,
returned to the caller to store), `Joined`, `ExternalJoinParams`,
`SentProposal`, `Member`, `Part`, `PartChange`, `ChangeSet`. `Padding`
(`Bytes(count)`, `StepFunction`, `Padme`) chooses the zero padding of a
PrivateMessage, in `sendApplication` and `CommitOptions.padding`; `null`
pads nothing.

Crypto is `emls-crypto-rustcrypto` (all its suites, including the
post-quantum ones unless the `pq` feature is off); randomness is the
operating system's, through `getrandom`. The registry carries
`emls-extensions` with no application components, for SelfRemove: every
member must list proposal type `0x000a` in `Capabilities.proposals` before
anyone can send one.

## Signature checks

Every signature a `Signer` returns is verified with the member's key
before anything is sent or written, so a signer holding the wrong key
fails the operation with `EmlsException.SignerFailed` and leaves the group
unchanged. Application messages are the one exception: if
`Signer.publicKey()` returns a key, `sendApplication` compares it with the
member's leaf key and does not verify the signature, which saves a
verification per message (see `docs/design/core-api.md` §4).

The trade-off: a signer that reports the right key but returns a bad
signature is not caught at send time. The message is sent and every
receiver refuses it; an application message changes no group state, so
the message is lost but nothing forks. Proposals, commits, KeyPackages and
GroupInfos are verified in full whatever the signer reports.

UniFFI 0.33 gives foreign traits no default methods, so a Kotlin `Signer`
must implement `publicKey()`: return the public key of the key `sign`
used (emls asks right after each signature, so a rotated key reports the
key of the last signature), or `null` to keep full verification. If it
throws `CallbackException`, the operation fails with `SignerFailed`. A
signer that cannot sign for now but may later (a locked Keystore, a
remote signer that timed out) throws `CallbackException.Unavailable`
instead: the operation fails with `SignerUnavailable`, nothing is
written, and the caller can retry it.
`KeySigner` reports its key; its non-null accessor is `signatureKey()`
(formerly `publicKey()`), because UniFFI cannot export an object method
and a trait method of the same name with different types.

`EmlsException.Check.check` is the name of emls's `Check` variant, such as
`Signature` or `DuplicateCommit`, so new checks in emls need no binding
change. The epoch errors are separate: `FutureEpoch` (hold the message and
retry after the next commit), `PastEpoch` (drop it), `EpochChanged` (the
group moved on between preparing and finishing an operation, as when another
member's commit won: prepare it again).

## Persistence contract

emls never writes; it reports which stored parts change. Each operation that
changes a group calls `ChangeWriter.write(changes, event)` **exactly once,
after every check has passed and before the change takes effect in
memory**:

- If `write` returns, the change takes effect and the operation returns.
- If `write` throws, the group in memory is unchanged, the operation throws
  `EmlsException.StoreFailed`, and any message it made is discarded and must
  not be sent. The caller may retry the operation.

So memory never runs ahead of the store, and nothing is sent before the
state it used (a ratchet key, a staged commit) is durable.

A `ChangeSet` is applied in one transaction, in this order: if `create`,
throw `CallbackException.AlreadyExists` and store nothing when any part is
stored under `groupId`; if `replace`, delete every part stored under
`groupId`; then apply `changes` in list order, writing `value` under
`key`, or deleting `key` when `value` is null. Deletions are mandatory:
they erase secrets that forward secrecy requires gone. Keys are opaque
bytes whose byte order matches emls's key order.

`create` marks a new group's whole state: creating, joining from a
Welcome, or joining by external commit. The check is mandatory: anyone
holding one of the member's KeyPackages can send a Welcome to a group of
their own that reuses the ID of a group the member is in, and without it
the store would replace that group. The operation then fails with
`EmlsException.AlreadyExists`. A rejoin by external commit (`resyncLeaf`
set) replaces the member's own group instead, with `replace`. A change
set with `replace` and no changes deletes the group: it is what a member
removed from the group gets, with a `baseVersion`, so that a stale copy
of a group the member has since rejoined deletes nothing.

A `ChangeSet` with a `baseVersion` was made over that version of the group,
stored as 8 big-endian bytes under key `[12]`; the change set writes the
next one. A whole state starts from a value taken from its tree hash, so
two memberships under one group ID do not share versions. A store that more than one process writes for a group throws
from `write`, in the same transaction, when the stored version differs (a
group with parts but no version, stored before versions existed, is at
version 0):
the operation then fails as above, nothing is sent, and the caller loads
the group again. Without the check, two operations made from the same
stored state would both be written and the group would reuse a key and
nonce. A store written by one process with one `Group` object per group
can skip it.

`event` says what the write is for, so the application can store it in the
same transaction: a received message's plaintext (`MessageProcessed`), or a
message to send placed in an outbox (`MessageSent`, `CommitStaged`). Without
that, a crash between the write and the application's own write would lose
a message whose key is already erased.

`loadGroup(parts)` rebuilds a group from everything stored under its ID.
`Group.parts()` returns the same set from memory, for backups or migrations.

Commits are staged, not applied: `commit` writes the record that lets the
group follow its own commit when the delivery service echoes it back (even
after a restart), and returns the commit to send. Once the delivery service
accepts it, call `merge(staged)`, or process the echo; then send the Welcome.
If another commit wins, `merge` throws `EpochChanged`; `discard()` drops the
staged commit's secrets, and the group's record of it is erased with the
epoch. A `StagedCommit` lives only in memory. An external join is the same
shape: send `ExternalJoin.commit()`, and `accept(writer)` writes and returns
the group once the commit was accepted.

A KeyPackage's private keys are the caller's to store. `joinGroup` reports
the KeyPackage consumed (`Joined.consumedKeyPackage`, also in the
`GroupJoined` event); delete its keys once the join's write is durable.

### Why a writer callback, not a pending handle

emls's two-phase API (`prepare_process`, `prepare_send`, `prepare_stage`,
`prepare_merge`) returns a `Transaction` that mutably borrows the group: its
changes are persisted, then `apply()` takes effect, or dropping it leaves the
group as it was. A handle that crosses the FFI boundary cannot hold a
borrow. It would need a self-referential type (and `unsafe` or a crate such
as `ouroboros`) holding the group checked out until Kotlin applied or closed
the handle, and a forgotten handle would wedge the group until the garbage
collector ran. Applying at once and returning the changes instead would let
memory run ahead of the store whenever a write fails, which is how a ratchet
key gets reused after a restart.

The writer callback keeps the borrow on the Rust stack for exactly the
duration of the write, so it is the core's two-phase contract with no copy
of the group, no `unsafe`, and nothing to forget. The cost is that the write
is synchronous: it runs on the calling thread, which on Android should be a
background thread (Room's `runInTransaction`, SQLite, or a file write).

## Threading model

- `Group`, `StagedCommit` and `ExternalJoin` hold their state behind a
  `std::sync::Mutex`, because UniFFI objects are shared (`Arc`) and must be
  `Sync`. The core's rule of no locks (`docs/design/core-api.md`, tenet
  4) stands: the core holds none;
  the lock is the binding's, and it serializes the operations on one group,
  which the core requires anyway (see `emls-driver`'s "one task per group").
  Different groups run in parallel.
- Every call is synchronous and blocking. The `Signer` and `ChangeWriter`
  are called on the calling thread **while the group is locked**: they must
  not call back into the same group, or the thread deadlocks.
- Nothing is async, nothing spawns threads, sleeps, spins or reads a clock.
- Objects are freed by `close()` (they are `AutoCloseable`), or by the
  JVM's cleaner after garbage collection.
- The release library aborts on a Rust panic (`panic = "abort"`); a panic is
  a bug, and external input never causes one.

## Running

```sh
cargo test                      # the Rust test of the binding API (tests/api.rs)
cargo fmt --check
cargo clippy --all-targets --all-features -- -D warnings
./run-kotlin-test.sh            # the Kotlin test on the JVM (tests/kotlin/EmlsTest.kt)
cargo clean                     # the build output is large
```

`run-kotlin-test.sh` builds the release library, generates the Kotlin
sources with this crate's `uniffi-bindgen` binary (they are not committed),
compiles them with the test using `kotlinc`, and runs it with JNA. It needs
a JDK 17 or later, `curl`, `unzip` and `sha256sum`, and downloads, checking
pinned SHA-256 sums:

| Tool | Version | SHA-256 |
|---|---|---|
| Kotlin compiler | 2.5.0 | `eed3e0c994d7588d27f74e80c5623a97118006d78ed2c5bb756af97903815a27` |
| JNA | 5.19.1 | `4fb141dd8ef6b0585ffceea4bc49602fbc6312fa977e2c488794ea3e6aafecae` |

They are kept in `$EMLS_UNIFFI_TOOLS` (default `target/uniffi-tools`, which
`cargo clean` removes) and reused on later runs. No Gradle or Android SDK is
needed.

The stripped release library has no UniFFI metadata, so the bindings are
generated from the debug build of the same code; when the generated code
loads the release library it checks that the API checksums agree.

## Sizes

The release profile here: `opt-level = "s"`, fat LTO, one codegen unit,
`panic = "abort"`, stripped. Measured on x86_64 Linux (glibc), Rust 1.100:

| Build | `libemls_uniffi.so` | gzip -9 |
|---|---:|---:|
| default (all suites, post-quantum included) | 1.83 MB (1,834,336 B) | 0.76 MB |
| `--no-default-features` (no ML-KEM, ML-DSA) | 1.57 MB (1,568,072 B) | |

Of the default build, `.text` is 1.25 MB and `.eh_frame` 0.22 MB: the
prebuilt standard library keeps its unwind tables even with
`panic = "abort"`; rebuilding it (`-Z build-std`, nightly) would remove
most of them.

Estimates per Android ABI, without the NDK: the LTO object of a static
build for aarch64 has 15% less code and read-only data than x86_64's
(1.06 MB against 1.24 MB, aarch64-apple-darwin against x86_64-linux-gnu),
and 32-bit code is usually 10 to 25% smaller again.

| ABI | Estimated `.so` (default build) |
|---|---:|
| arm64-v8a | 1.55 to 1.7 MB |
| x86_64 | about 1.8 MB (as measured) |
| armeabi-v7a | 1.3 to 1.6 MB |
| x86 | 1.6 to 1.8 MB |

An APK stores native libraries compressed or page-aligned uncompressed;
compressed, each is about 40% of its size. The Kotlin bindings add about
6,700 lines of source and JNA (about 2 MB of jar with its native stubs).

## Phase 2

- Swift bindings and an XCFramework (`uniffi-bindgen-swift`), with the
  same tests on macOS.
- Android packaging: `cargo-ndk` builds for the four ABIs, an AAR with the
  generated Kotlin and JNA's `@aar`, measured sizes per ABI, and a test on
  an emulator.
- The hub role (`HubGroup`: follow, validate, apply), with the same
  writer contract.
- The `emls-didwebvh` and `emls-x509` credential verifiers, with their
  resolvers as foreign callbacks.
- PSKs (external, resumption, application) through a foreign `PskStore`;
  phase 1 passes none.
- Leaf changes (`LeafChange`: credential, capabilities, extensions) in
  updates and commits, group context extensions, GroupContextExtensions
  proposals, `safe_export`, `missing_proposals`, policy changes, and
  last-resort KeyPackages once emls settles how they are marked.
- An `async` signer for remote signing (UniFFI supports async foreign
  traits with coroutines).
- JS/WASM.
