# emls-webmls: a WebMLS polyfill

Firefox ships an experimental WebMLS API (`window.MLS`, behind the `MLS`
origin trial; the interface is Firefox's `dom/webidl/MLS.webidl`). This
package implements the same interface on emls compiled to wasm32, so a
page can use MLS where the browser has no `window.MLS`, and talk to
Firefox's native implementation on the wire.

```js
import { install } from "emls-webmls";
install(); // defines MLS and MLSGroupView unless the browser has them

const mls = new MLS();
const alice = await mls.generateIdentity();
const group = await mls.groupCreate(alice, await mls.generateCredential("alice"));
const { commit, welcome } = await group.add(bobKeyPackage);
await group.receive(commit); // the delivery service echoes the commit back
```

It is its own cargo workspace, so the main workspace's no_std build and
cargo-deny never see wasm-bindgen.

## Layout

| Path | What |
|---|---|
| `src/polyfill.rs` | `Polyfill`, the wasm class: one method per WebIDL operation, on bytes |
| `src/store.rs` | the in-memory mirror of the origin's records, and the writes to persist |
| `src/random.rs` | emls's `RandomSource` over `crypto.getRandomValues` |
| `src/tests.rs` | tests of the operations, run natively and in Node |
| `js/mls.js` | `MLS` and `MLSGroupView`: Firefox's argument handling, dictionaries and promises; the backends |
| `js/mls.d.ts` | TypeScript types |
| `test/mls.test.js` | tests of the JavaScript surface, in Node |
| `pkg/` | wasm-bindgen output (`npm run build`, not committed) |

## Building and testing

Needs the `wasm32-unknown-unknown` target, Node 19 or later (for
`globalThis.crypto`) and `wasm-bindgen-cli` at exactly the version of the
`wasm-bindgen` dependency in `Cargo.toml`, which can live outside the
system:

```sh
cargo install --locked --root "$HOME/.local/wasm-bindgen-0.2.130" wasm-bindgen-cli --version 0.2.130
export PATH="$HOME/.local/wasm-bindgen-0.2.130/bin:$PATH"
```

Then, in this directory:

```sh
cargo test                                         # the operations, natively
cargo test --target wasm32-unknown-unknown         # the same tests in Node (wasm-bindgen-test-runner)
npm run build                                      # release wasm and glue into pkg/
npm test                                           # the JavaScript surface, in Node
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo clippy --all-targets --target wasm32-unknown-unknown -- -D warnings
```

`npm run build` finds cargo's build directory by asking cargo, so it
honours `CARGO_TARGET_DIR` and the rest; `npm test` builds first, so it
never tests a stale `pkg/`. Nothing needs `npm install`:
the package has no JavaScript dependencies.

In a page, serve `js/` and `pkg/` together and import `js/mls.js`; it
fetches `pkg/emls_webmls_bg.wasm` itself. `configure({ backend, wasm })`,
called before the first operation, picks another backend or wasm source.

## How it works

Each `MLS` operation runs, one at a time per page, on one `Polyfill`
holding the origin's state, as Firefox keeps one state per origin
shared by every `MLS` object. The `Polyfill` keeps a mirror of every
stored record in memory: identities, unused KeyPackages with their
private keys, each group's emls state parts (emls's `Changes`, keyed by
client and group, since two clients of one origin may share a group),
and each client's pending commit. A group operation rebuilds the group
from the mirror, as Firefox loads it from its database on each call,
and writes the changes back. The wrapper then hands the writes to the
backend as one transaction, and resolves the promise only after they
are stored, so a message never reaches the page before the ratchet
state it used is stored. A failed operation leaves the mirror as it was;
a failed store drops the mirror, and the next operation reloads it from
the backend.

Every tab of an origin shares the backend, so each operation holds the
origin's Web Lock (`navigator.locks`, named `emls-webmls`) and first
compares the backend's version with the one its mirror was loaded at,
reloading the mirror if another tab wrote since. Two tabs never derive
the same ratchet key and nonce for different messages, or stage
competing commits from one epoch. Without Web Locks (outside a secure
context) the polyfill refuses, with `NotSupportedError`, any backend
other tabs can see; the memory backend, which is the page's own, needs
no lock.

The mirror wipes a record's value when it drops it (replaced, erased
for forward secrecy, or rolled back), and the wrapper wipes the copies
it passes to and reads from the backend. The backend's own copies are
another matter: deleting a record from IndexedDB is not secure erasure,
and the browser may keep its bytes on disk.

The backends are IndexedDB (`indexedDBBackend`, the default where
`indexedDB` exists) and memory (`memoryBackend`, for tests); any object
with `load()` and `apply(writes)` will do, and one with `version()` is
reloaded only when another tab wrote (see `js/mls.d.ts`). The IndexedDB
backend writes with `durability: "strict"`, so a write is on disk before
its operation's result is shown; a backend of your own must not resolve
`apply` sooner, or a crash can roll the state back to keys already used.

The crate does not use emls-driver: its `Store` is asynchronous and
per group, and over a synchronous mirror it would add a no-op executor
and nothing else. The core's own operations return the same `Changes`.

## What matches Firefox

Read from Firefox's `dom/mls` and its `mls-platform-api` crate (on
mls-rs) as of December 2026, and checked once by hand against Firefox
148's native `window.MLS` (see below).

- Cipher suite `MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519` (0x0001)
  only; basic credentials. `generateCredential` returns an encoded
  `Credential`.
- The client identifier is the SHA-256 hash of the Ed25519 signature
  public key; `remove` and `details` find members by it.
- `groupCreate` makes a random 32-byte group ID (Firefox does not let the
  page choose one either).
- Epochs (`groupEpoch`, `getGroupEpochFromMessage`) are eight bytes,
  little-endian; a group the client was removed from reports
  `ffffffffffffffff`, and its state is deleted.
- Commits and proposals are PublicMessages, application messages
  PrivateMessages; a Welcome carries the ratchet tree, so `groupJoin`
  needs no tree.
- A commit (`add`, `remove`, `close`) stays pending: the committer moves
  to the new epoch when it receives the commit back, or calls
  `applyPendingCommit`. `hasPendingCommit` and `clearPendingCommit`
  handle it.
- Receiving a proposal caches it and commits every cached proposal at
  once: `receive` resolves with `type: "commit-output"` and the pending
  commit in `commitOutput`, as Firefox does.
- `close` commits removing every other member; the closer's own state
  stays until `deleteState`.
- `hasPendingProposals`, `clearPendingProposals`, `hasPendingCommit` and
  `clearPendingCommit` resolve with booleans, as Firefox's implementation
  does, though the IDL says `MLSReceived`.
- `groupGet` rejects when the client holds no such group, as Firefox
  does, though the IDL allows `null`.
- Argument handling: an `MLSBytes` must carry the expected `type`
  (any type where Firefox accepts unknown types, as for messages);
  strings are UTF-8 encoded; the arguments Firefox requires non-empty
  are; violations reject with a `TypeError`. `send` accepts empty data,
  `exportSecret` an empty context but not an empty label nor length 0.
- `MLSGroupView` cannot be constructed by the page, and returns the same
  `groupId` and `clientId` arrays on every read.
- KeyPackage and leaf lifetimes last a year (mls-rs's default), starting
  an hour back to allow for clock skew.

## Where it differs

- **Private keys and the page.** In Firefox, keys live in the parent
  process and page script never sees them. The polyfill's API never
  returns a private key, and its wasm instance is private to
  `js/mls.js`, but the keys are in the page's wasm memory and in the
  origin's IndexedDB, which any same-origin script can read. Running the
  module in a Worker would keep them out of the page's heap, not out of
  IndexedDB; encrypting the records under a non-extractable WebCrypto key
  would keep raw keys out of a dump of IndexedDB, not out of reach of
  same-origin script that can use that key. Neither is done yet.
- **Rejections.** Firefox rejects failed operations with
  `NS_ERROR_FAILURE` or an `UnknownError`; the polyfill rejects with a
  `DOMException` named `OperationError` whose message says why.
- **`exportSecret`'s `context`.** Firefox returns the label in the
  `context` field (`mls-platform-api`'s `mls_derive_exporter` copies the
  label; confirmed against Firefox 148). The polyfill returns the
  context. The secret itself is the same.
- **`receive` checks the group.** Firefox processes a message in
  whichever group it names, even through another group's view, and
  reports the view's group ID. The polyfill refuses a message for
  another group.
- **`clearPendingCommit`.** mls-rs forgets the pending commit, so a late
  echo of it fails. emls keeps a staged commit's secrets until the epoch
  ends, so an echo is still followed; only `applyPendingCommit` stops
  applying it.
- **`clearPendingProposals`** forgets the cached proposals by deleting
  their stored parts: emls has no operation for it.
- **`getGroupIdFromMessage` and `getGroupEpochFromMessage`** reject a
  message that names no group (a Welcome, a KeyPackage); Firefox's
  epoch lookup panics there.
- **Several tabs.** Firefox serializes an origin's operations in one
  process; the polyfill serializes them with a Web Lock and reloads its
  mirror when another tab wrote, so it needs Web Locks for IndexedDB.
- **Insecure contexts and private browsing.** Firefox exposes `MLS` only
  in secure contexts and refuses private browsing; `install()` checks
  neither.
- Not implemented, since Firefox's IDL does not expose them: choosing the
  group ID or suite, updates, external commits, PSKs.

## Interoperating with Firefox

Firefox 148 exposes `window.MLS` with the pref
`dom.origin-trials.mls.state` set to 1, also headless. A one-off check
(not committed) drove `firefox --headless --remote-debugging-port=0`
over WebDriver BiDi from Node (Node's built-in `WebSocket`: `session.new`,
`browsingContext.navigate` to a page served from `localhost`, then
`script.evaluate` with `awaitPromise`), with the native API and the
polyfill in one page. Both ways, each created a group, added the other's
KeyPackage and was joined from its Welcome; messages decrypted both
ways, each side processed the other's commits, and the exporter agreed.
The same check exercised `indexedDBBackend` across two loads of the
module. A committed harness built that way is the next milestone.

## Performance

The RustCrypto backend has no AES-NI or SHA extensions under wasm, and
each operation decodes the whole group state from the mirror. A cache
of decoded groups would remove the decode, and a WebCrypto backend would
speed up the crypto, if large groups need it.
The whole origin's state is loaded into memory on the first operation.
