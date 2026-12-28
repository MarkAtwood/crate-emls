# What people ask of OpenMLS, and where emls stands

Surveyed 2026-12-09 from github.com/openmls/openmls, read-only with
`gh`. Scope: all 167 open issues, all 43 open PRs, the 46 issues closed
since 2025-12-09, and all 18 discussions: 274 items. Each was read,
classified, and checked against the emls code and tests.

Code citations are to `HEAD` (`a836ef8`). Another change to
`crates/emls` was in progress during the survey (`group.rs`,
`group/send.rs`, `state.rs`, `registry.rs`), so lines in those files may
have moved. Test paths without a crate prefix are under `crates/emls/`.

## Counts

| Type | Items | SAME BUG | LACKS | HAS IT | N/A |
|---|---:|---:|---:|---:|---:|
| bug | 31 | 4 | 0 | 21 | 6 |
| spec compliance | 26 | 3 | 0 | 23 | 0 |
| feature request | 13 | 0 | 0 | 10 | 3 |
| API ergonomics | 26 | 0 | 0 | 18 | 8 |
| performance / memory / storage | 7 | 0 | 0 | 7 | 0 |
| persistence / atomicity | 18 | 0 | 0 | 10 | 8 |
| platform (no_std, wasm, async, mobile) | 9 | 0 | 3 | 6 | 0 |
| extensions / drafts | 22 | 0 | 2 | 18 | 2 |
| crypto backends / suites | 21 | 0 | 0 | 14 | 7 |
| **classified** | **173** | **7** | **5** | **127** | **34** |

Recounted by script from the verdicts in "All classified items" as they
stand, after the requests emls has since met moved from LACKS to HAS IT.
SAME BUG keeps the verdict at survey time; the next section says which
are fixed.
The update tables (2026-12-10 on) are not counted here.

Skipped, but counted (101): OpenMLS-internal tests and refactors 67, CI 9,
releases and announcements 9, dependency bumps and yanked crates 7, docs 5,
support questions 3, duplicate 1. They are listed at the end.

Many N/A items are bugs in OpenMLS's storage providers (memory, sqlite,
sqlx) or its PoC CLI; emls has no counterpart.

## Bugs emls shares

Four had failing tests in `crates/emls/tests/openmls_survey.rs` when
the survey was made. All four have since been fixed, and their tests
moved next to the code's other tests: `tests/own_signatures.rs` (1),
`tests/extension_placement.rs` (2), `tests/key_package.rs` (3) and
`tests/last_resort.rs` (4). The descriptions below are as surveyed.

1. **Caller signatures on a commit are not checked** (#1981, PR #2213).
   `Group::commit` takes the FramedContent and GroupInfo signatures from
   the caller's signer and never verifies them
   (`group/send.rs`). A signer holding the wrong key yields
   a commit that every other member refuses; if the committer merges it,
   it forks. KeyPackages (`key_package.rs`) and the committer's own
   new leaf (`group/send.rs`) are verified, so this is an
   inconsistency. `send` does not verify proposal or application
   signatures either (`group/send.rs`). Test:
   `commit_signed_by_the_wrong_key_is_refused`.
2. **GroupContextExtensions can add extensions not allowed in a
   GroupContext** (#1830, closed upstream; #1138). RFC 9420 §17.3 limits
   `application_id` to LeafNodes and `ratchet_tree` and `external_pub` to
   GroupInfo. `engine.rs` checks only duplicates and add-on
   handlers; `Group::create` does not check either. Test:
   `group_context_refuses_leaf_and_group_info_extensions`.
3. **KeyPackage extensions are not checked against capabilities**
   (#2280). RFC 9420 §10: extensions in `KeyPackage.extensions` MUST be
   listed in `leaf_node.capabilities`. `check_key_package`
   (`key_package.rs`) checks only the leaf's own extensions, so
   `create_key_package` signs and returns a KeyPackage that breaks the
   rule. Test: `key_package_extensions_must_be_in_capabilities`.
4. **Any 0x000a extension marks a KeyPackage last-resort** (variant of
   #2318). `Group::join` reports a KeyPackage consumed unless it has an
   extension of type 0x000a, whatever its body (`group.rs`).
   0x000a is unregistered, and ratchet-tree-options-02 proposes it for
   `ratchet_tree_source_domains`. A one-time KeyPackage that carries one
   is never reported consumed, so its init key is never deleted. Test:
   `a_non_empty_0x000a_extension_is_not_a_last_resort_mark`.
5. **Welcome secrets are not zeroized** (PR #2337). `GroupSecrets`
   holds `joiner_secret` and `path_secret` as plain `Vec<u8>`
   (`messages/group_info.rs`), copied in `group/send.rs`;
   `Secret` and the private-key types are zeroized
   (`emls-crypto/src/secret.rs`). No test: zeroization cannot be
   observed without `unsafe`.

## Features others want that emls lacks

Ranked by demand (comments, reactions, linked PRs and forks), then fit.
Effort: S under a day or two, M a week, L more.

| Rank | Feature | Demand | Fit | Effort |
|---:|---|---|---|---|
| 1 | JS/WASM bindings, FFI (#487, #1175, #153) | 9 comments on #487, discussion #1175, a Dart wrapper (#2116) | Good: the core is `no_std`; a bindings crate stays outside it | M-L |
| 2 | Signature-key rotation, in an Update or a commit (#2008, #2009) | 8 comments, merged upstream | Done: `LeafChange::signature_key`; each `SignRequest` names its key (`public_key`), and a `Keyring` answers each with its signer | S-M |
| 3 | Tree-health helpers: whom to ask for an update (#1956, PR #1967; #1939 had 7 comments) | 7 comments, open PR | Good: add-on crate over the public tree API | S |
| 4 | Remaining RFC suites 0x0004-0x0006 (#1259) | 5 comments, 1 reaction | Done: all seven RFC 9420 suites | S-M |
| 5 | Grouped (all-or-nothing) proposals (#1978) | 2 comments, prototype branch | Fair: a registry handler cannot carry nested built-in proposals today | M |
| 6 | Virtual clients draft (#2102, and #2192, #2321 upstream) | drafts in progress; PR churn | Fair: add-on crate, but needs the member's own leaf to move | L |
| 7 | Keep past-epoch secrets across a rejoin (#2180, PR #2195) | 1 comment, open PR | Done: `Group::adopt_past_epochs` | S |
| 8 | Time-based past-epoch retention (#1966, closed as done upstream) | implemented upstream | Done: `Policy::past_epoch_max_age` | S |
| 9 | Early validation of proposals when framed (#812, #1550) | 2 issues | Done: framing and receipt check each proposal's own rules | S |
| 10 | Report the sender-ratchet generation of a sent message, and the proposals a commit left uncovered (#2236, #578) | 1 each | Done: `Sent::generation`, `Received::Commit::uncommitted` | S |

Requests with less demand that emls has since met: a maximum total
leaf lifetime (#1379), now `Policy::max_leaf_lifetime`; a "commit need
not be sent" flag (#1897), now `CommitOutput::has_receivers`; and HPKE
keys tagged with their suite (#1514), which need no tag in emls, whose
keys are stored per group. Upstream also has formal proofs of treemath
and the codec in review (#2135, #2181, #2353); emls has none (L, outside
the core's design).

## Where emls already answers a common complaint

- **Async and transactions** (#1812, #1960, #1977, #1890, #1207, #1968,
  #1689). The sans-IO core plus `emls-driver`'s async `Store` and
  `AsyncSigner` (`emls-driver/src/lib.rs`): one atomic write
  per operation. OpenMLS chose async guards over sans-IO (#1890).
- **No clock, no OS randomness** (#1983, #2232, #1856, #2305, #1485,
  #1999). Time is `Env.now`, randomness is the caller's `RandomSource`,
  and the lifetime policy is persisted (`key_package.rs`,
  `engine.rs`).
- **KeyPackage consumed only after a valid join** (#2316, PR #2317).
  `Joined.consumed` (`group.rs`), tested by
  `tests/passive_client.rs`.
- **Storage format and size** (#1989, #2263, #2264, #2076, #2080,
  #2240, #1568, #2040). Fixed-width, ordered part keys (`state.rs`),
  a versioned encoding without serde (`state.rs`), one ratchet part
  per message (`tests/minimal_writes.rs`), and past epochs that keep
  only signature keys (`state.rs`).
- **Server role** (#1971, #1946, #2272, #1756, #1757, #2290).
  `HubGroup` validates read-only, reloads from parts without
  re-verifying (`hub.rs`), and sends any external proposal RFC 9420
  allows (`group.rs`, `hub.rs`).
- **Join cost** (#2224, PR #2225). Credential types in use are computed
  once per tree (`tree/validate.rs`, `engine.rs`).
- **Tree and commit validation bugs fixed upstream only recently**:
  UpdatePath keys checked against parent keys (#2273, `engine.rs`),
  the joiner's leaf placed after an external commit's Remove (#2308,
  `group/external.rs`), deterministic proposal order and no duplicate
  cache entries (#2246, #2335, `state.rs`), retention kept by epoch
  number (#2196, #2227, `group.rs`), PSKs resolved after the list
  is validated (#2296, `group/send.rs`), keys of lapsed Updates erased
  with the epoch, whether or not another member's commit left them out
  (#2357, `state.rs` `pending_updates`, `tests/update_proposals.rs`).
- **Drafts as add-ons that already follow mls-extensions-11** (#2283,
  #2291, #2309, #2319, #2270, #2276, #2320, #1860): `emls-extensions`,
  plus `emls-semiprivate` (PR #2352) and `emls-targeted` (PRs #2313,
  #2314).
- **Open code points and PQ suites** (#1915, #1940, #2104, #2169,
  #2348, #2282). `CipherSuite` is an open `u16`
  (`emls-crypto/src/suite.rs`); the RustCrypto backend has the eleven
  draft-08 suites at their requested code points.
- **Public wire types and inspection** (#2079, #2120, #2351, #1939,
  #2360, #1215): `emls::messages`, `Registry::decode`, the `PublicTree`
  API, `Group::signature_key_in`, `Received::Commit.added`.

## Unsure

- #1830 and #2280: RFC 9420 states the placement rule as registry data
  (§17.3) and says unknown KeyPackage extensions MUST be ignored (§10).
  The tests assume a sender must not produce such values; whether a
  receiver should refuse them is open. OpenMLS refuses both.
- #2318: 0x000a as last-resort is a deliberate legacy choice in emls. The
  `emls-extensions` mark (`mark_last_resort`, an `app_data_dictionary`
  component) is not seen by the core, so `Group::join` reports such a
  KeyPackage consumed, and a caller that deletes it loses its last-resort
  package unless it calls `is_last_resort` itself.
- #1981: callers may be expected to verify their own signer. The
  KeyPackage path verifies, so the tests assume commits should too.

Resolved since: every signature from the caller's signer is verified
(`Error::Signer`); group context placement is refused on sending and
receiving for known types only; KeyPackage extensions must all be listed
by their creator, and a receiver refuses only known types; the core
recognizes only mls-extensions-11's `last_resort_key_package` component
with empty data, the mark `emls-extensions` writes, and not 0x000a.
- #2224: the credential-type check is linear, but
  `verify_parent_hashes` computes a resolution per parent and an original
  tree hash per parent with unmerged leaves; join time on large trees
  with many blanks was not measured.
- #2273 and #2268 are handled in code but have no direct test.
- #2239 (open PR, "V0.9.0 message key export") has no description; not
  judged.

## Updates

### 2026-12-10: OpenMLS 0.10.0-rc.2 and items since the survey

Read-only with `gh`: issues and PRs updated since 2026-12-01
(`--search "updated:>=2026-12-01"`), 5 issues and 30 PRs. No issue was
opened after the survey. 23 of the 35 were already classified; their
verdicts stand. The 12 new ones are all closed or merged PRs, which the
survey did not cover (it read open PRs only):

| # | title | type | emls verdict | evidence | notes |
|---|---|---|---|---|---|
| 2266 (closed PR) | Reject small-order Ed25519 inputs in the libcrux provider | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/primitives.rs` (`ed25519_verify`) | Was SAME BUG: emls verified with ed25519-dalek's `verify`, which accepts R = identity, s = 0 under the identity key (RFC 8032 permits it). Fixed: both verification paths use `verify_strict`; test `ed25519_strict.rs` |
| 2219 (closed PR) | fix: derive implicit capabilities from crypto provider | spec | HAS IT |  | = #2218 |
| 2229 (merged PR) | Fix ResumptionPskStore evicting wrong entry on first overflow | bug | HAS IT |  | = #2227; on main, not in 0.10.0-rc.2 |
| 2349 (merged PR) | feat: make the rust crypto provider support ciphersuite 0x0007 | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/lib.rs` | P-384 suite; in 0.10.0-rc.2 |
| 2354 (merged PR) | chore: use draft-08 code points for PQ ciphersuites | crypto | HAS IT |  | = #2348 |
| 2359 (closed PR) | Support MLS_256_DHKEMP384_AES256GCM_SHA384_P384 in openmls_rust_crypto | crypto | HAS IT | `crates/emls-crypto-rustcrypto/tests/crypto_basics.rs` | = #2349; the broken `sign_with_label` vector it found was in OpenMLS's copy of crypto-basics; emls reads the WG's, for every suite it supports |
| 2238 (closed PR) | feat(memory_storage): zeroize obsolete serialized entries | persist | N/A |  | = #2237 |
| 2328 (merged PR) | Merge randomness provider into crypto provider | crypto | N/A |  | = #2327; on main, not in 0.10.0-rc.2 |

Skipped: CI #2223; dependencies #2350; docs #2355 (LLM use in
CONTRIBUTING.md); release #2361 (0.10.0-rc.2).

One new SAME BUG, #2266, in emls's RustCrypto backend rather than the
core; since fixed (strict Ed25519 verification). Discussions were not re-read.

**OpenMLS 0.10.** 0.10.0-rc.2 (2026-12-08) is 0.10.0-rc.1 plus #2354 and
#2349 from a release branch; #2229 and #2328 are on `main` only. Its
changelog closes or addresses these rows, now noted in the table below:
#2291 (#2293), #2284, #2196 (#2197), #2246 (#2247), #2244 (#2242), #2283
(#2286), #2348 (#2354), #2104 and #2282 (PQ key derivation, #2170,
#2261), #1095 (branching, #1913), #1685 and #151 (ReInit, #2231), #1757
(external PSK and ReInit, #2127, #2231), #1204, #1231, #2218 and #2269
(capabilities, #2205), #1856 and #2232 (`VerifyAt`, #2257), #1977 (async
storage, #1923); #2318 only in part (#2133). The upstream issues still
open among them were not closed. Of `ordering-openmls.md`, 0.10 fixes
#6 (#2207), #7's ReInit (#2231) and #10 (#2197), not #11's ring (#2229).

`interop/openmls010` runs `interop/openmls`'s tests against 0.10.0-rc.2:
all pass, including the PQ suites with emls's own code points and key
derivation, and SafeEncryptWithLabel, which 0.9.2 fails (#2291). The
only test change 0.10 needed was naming the suite and credential type in
OpenMLS's `Capabilities` (#2205). See `interop/README.md`.

### 2026-12-10, later: one new item

Issues and PRs updated since 2026-12-09: 28 items, and only one, #2364,
was not already classified or skipped.

| # | title | type | emls verdict | evidence | notes |
|---|---|---|---|---|---|
| 2364 (open PR) | Reject `commit_builder` while a commit is pending | api | N/A | CHANGELOG "Commits follow RFC 9420 §14" | OpenMLS now refuses a second commit while one is pending, for consistency with its other commit APIs. emls deliberately keeps every commit staged in an epoch and follows whichever one the delivery service accepts, so a retried commit does not strand the member; no change |

### 2026-12-11: still 0.10.0-rc.2; key cleanup

crates.io still has 0.10.0-rc.2 as the latest release; 0.10.0 is not out,
so `interop/openmls` stays on 0.9.2 alongside `interop/openmls010`.
Issues and PRs updated since 2026-12-10: #2357 closed by #2358 (merged),
#2364 merged, #2365 merged, #2366 opened, and comments on #1978 and
#1279 (already classified or skipped; verdicts stand). Dependency bump
#2363 skipped.

| # | title | type | emls verdict | evidence | notes |
|---|---|---|---|---|---|
| 2365 (merged PR) | delete more left over encryption key pairs | bug | HAS IT | `crates/emls/tests/update_proposals.rs` | follow-up to #2358 (= #2357) |
| 2366 (open PR) | fix: delete a replaced group's stored state and all its epoch key pairs | bug | HAS IT | `Changes::replace`; `crates/emls/tests/member_round_trip.rs` (`a_rejoin_replaces_the_stored_group`), `crates/emls-driver/tests/external_join.rs` | OpenMLS left old epochs' key pairs when a group's stored state was replaced, such as by a resync, and adds a storage trait method to fix it. Every emls join, rejoin and resync writes changes marked `replace`, which the store applies by deleting every part of the group first; both tests check that only the new membership's parts remain |

### 2026-12-28: OpenMLS 0.10.0 released; the PQ break is gone

0.10.0 went to crates.io on 2026-12-22, with `openmls_rust_crypto`,
`openmls_basic_credential` and `openmls_traits` 0.7.0.
`interop/openmls010` now pins the release instead of 0.10.0-rc.2; its 17
tests pass, the three PQ ones among them.

The derivation split that `docs/migrating-from-openmls.md` records for
0.9.2 is closed in the release. `openmls_rust_crypto` 0.7.0 depends on
hpke-rs 0.8 (resolved 0.8.2), which derives an ML-KEM or X-Wing key pair
with draft-ietf-hpke-pq's `LabeledDerive`, as emls does. The PQ interop
runs with no stand-in derivation on the emls side: `Legacy` in
`interop/openmls/tests/pq.rs` is compiled out under the `openmls-0-10`
feature, and the provider is `RustCryptoProvider`. emls and OpenMLS now
share a PQ group in all eight shared suites as specified.

#2282 asked for the opposite resolution: keep the unlabeled derivation
on the shipped code points and put the labelled one behind new ones.
`openmls_rust_crypto` 0.7.0 ships no `legacy-pq-key-derivation` feature
or equivalent, so the labelled form is what the published code points
compute. The issue is still open. Groups created with 0.9.x on those
points are stranded, which is the harm the issue reported.

All 11 of emls's PQ cipher suites still match
draft-ietf-mls-pq-ciphersuites-09, published 2026-12-23, by code point
and by name. -09 keeps the assignments -08 made and changes no
derivation rule.

## All classified items

| # | title | type | emls verdict | evidence | notes |
|---|---|---|---|---|---|
| 1138 (issue) | Enhancement: Contextualize extensions. | spec | SAME BUG | `crates/emls/tests/extension_placement.rs (group_context_refuses_leaf_and_group_info_extensions)` | extension placement (§17.3) not enforced; see #1830 |
| 1830 (closed) | GroupContextExtensions proposal with invalid extension types can be... | spec | SAME BUG | `crates/emls/tests/extension_placement.rs (group_context_refuses_leaf_and_group_info_extensions)` | GCE may add application_id, ratchet_tree, external_pub |
| 1981 (issue) | Validation of Signer's SignatureScheme in MlsGroup APIs | bug | SAME BUG | `crates/emls/tests/own_signatures.rs (commit_signed_by_the_wrong_key_is_refused)` | commit and GroupInfo signatures from caller not checked |
| 2213 (PR) | fix: validate the signer's signature scheme in commit and proposal ... | bug | SAME BUG |  | = #1981 |
| 2280 (issue) | KeyPackageBuilder doesn't check KeyPackage extensions against expli... | spec | SAME BUG | `crates/emls/tests/key_package.rs (key_package_extensions_must_be_in_capabilities)` | KeyPackage.extensions not checked against capabilities |
| 2318 (issue) | [Bug] Extension type 0x000a is parsed as the old LastResort extension | bug | SAME BUG | `crates/emls/tests/last_resort.rs (a_non_empty_0x000a_extension_is_not_a_last_resort_mark)` | variant: any 0x000a marks last resort; OpenMLS 0.10 marks last resort with the component (#2133) but still parses 0x000a as LastResort |
| 2337 (PR) | fix: zeroize Welcome secrets | bug | SAME BUG | `crates/emls/src/messages/group_info.rs; crates/emls/src/group/send.rs` | GroupSecrets joiner/path secrets are plain Vec, not zeroized; no test |
| 153 (issue) | Add FFI | platform | LACKS |  | FFI; M; fits as a separate crate |
| 487 (issue) | [Feature request] JavaScript API | platform | LACKS |  | JS/WASM API; M-L; core is no_std, a wasm-bindgen crate fits |
| 578 (issue) | [Feature request] Extend StageCommit with uncovered proposals | api | HAS IT | `crates/emls/tests/uncommitted_proposals.rs` | `Received::Commit::uncommitted` lists the cached proposals a commit did not cover, with their senders, on receipt and on merge |
| 812 (issue) | Better checks/error types when adding/removing members | api | HAS IT | `crates/emls/src/engine/tests.rs (invalid_proposals_are_refused_on_framing_and_receipt)` | `frame_proposal`, the hub's, and receipt by a member or hub check each proposal's own §12.1 rules (an Add's KeyPackage, a Remove's leaf, an Update's leaf, PSK, ReInit, GroupContextExtensions, add-on handler) and refuse with the `Check`; list-level rules stay at commit |
| 1175 (disc.) | WASM bindings | platform | LACKS |  | = #487 |
| 1259 (issue) | Add support for all ciphersuites | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/lib.rs` | all seven RFC 9420 suites; 0x0004 and 0x0006 (X448, Ed448) on RustCrypto prerelease crates, to move to stable releases when published |
| 1379 (issue) | Maximum lifetime | spec | HAS IT | `crates/emls/tests/leaf_lifetime.rs; crates/emls/tests/key_package.rs (total_lifetime_is_bounded)` | `Policy::max_leaf_lifetime` (§7.2), default 366 days, which admits OpenMLS's 12 weeks and an hour; off under `LifetimePolicy::Skip` |
| 1514 (issue) | Tag HPKE keys with their ciphersuite/HPKE scheme | crypto | HAS IT | `crates/emls/tests/welcome.rs (private_keys_of_another_keypackage_are_refused)` | Keys are stored per group, whose `Core` part names its suite, which never changes (a ReInit makes a new group); no tag needed, decision in `state.rs`'s module doc. A KeyPackage's keys travel with the KeyPackage; a join with another KeyPackage's keys is refused |
| 1550 (issue) | Validate proposals upon creation | api | HAS IT | `crates/emls/tests/hub.rs (the_hub_checks_each_proposal_on_its_own)` | = #812 |
| 1897 (issue) | Indicate useless commits | api | HAS IT | `crates/emls/tests/member_round_trip.rs (a_commit_without_receivers_is_flagged)` | `CommitOutput::has_receivers` is false when the committer was the only member, as in a new group's first commit; every commit emls makes changes the group (RFC 9420 §12.4), so no other kind is useless |
| 1956 (issue) | Tree Maintenance Helpers | feature | HAS IT | `crates/emls-tree-health` | resolution sizes, path costs, exact update gain, leaf key ages |
| 1966 (closed) | Remove past epoch secrets not just based on number of epochs, but a... | feature | HAS IT | `crates/emls/tests/epoch_age.rs` | `Policy::past_epoch_max_age` by `Env.now`, off by default; past epochs record when they ended (part format 3); `Group::expire_past_epochs` between commits |
| 1967 (PR) | add tree maintainence helpers | feature | HAS IT | `crates/emls-tree-health` | = #1956 |
| 1978 (issue) | Grouped proposals | ext | LACKS | `crates/emls/src/registry.rs` | grouped proposals; M; needs nested proposals in a handler |
| 2008 (closed) | [Bug] Not possible to propose self update with new signer | feature | HAS IT | `crates/emls/tests/key_rotation.rs` | `LeafChange::signature_key` in `frame_update` and `CommitOptions::leaf`: the new leaf is signed by the new key, the proposal or commit by the old; `SignRequest::public_key` names the key each signature needs and `step::Keyring` dispatches on it; OpenMLS, mls-rs and MLSpp accept emls's rotations (interop `signature_keys_rotate_both_ways`, `emls_rotates_its_signature_key`) |
| 2102 (issue) | virtual clients: missing support for private commits & private prop... | ext | LACKS |  | virtual clients; L; add-on, needs own-leaf moves |
| 2180 (closed) | [Feature request] A supported way to carry a rejoining member's own... | feature | HAS IT | `crates/emls/tests/rejoin.rs` | `Group::adopt_past_epochs` takes the former `Group` after `join_external`; same group, earlier epochs, old leaf gone |
| 2195 (PR) | feat: carry a rejoining member's past epoch secrets across an exter... | feature | HAS IT | `crates/emls/tests/rejoin.rs` | = #2180 |
| 2236 (issue) | Expose the sender-ratchet generation of an application message crea... | feature | HAS IT | `crates/emls/tests/generations.rs` | `Sent::generation` and `Outgoing::generation`; `Received::Application::generation` on the receiver's side |
| 78 (issue) | Ensure upper bounds are checked | spec | HAS IT | `docs/design/core-api.md §2; crates/emls-codec/src/reader.rs` | vector lengths checked against remaining input before decoding |
| 134 (issue) | implement X509 capabilities for credentials | crypto | HAS IT | `crates/emls-x509/src/lib.rs; crates/emls-x509/tests/rules.rs` | X.509 credential handler crate |
| 151 (issue) | Allow ReInit proposals from preconfigured senders (#430) | spec | HAS IT | `crates/emls/src/group.rs` | external senders may send ReInit; OpenMLS 0.10 adds external ReInit (#2231) |
| 789 (issue) | Refactor secret tree to improve performance and update interface to... | perf | HAS IT | `crates/emls/src/state.rs; crates/emls/tests/minimal_writes.rs` | secret tree stored per node and per ratchet |
| 824 (issue) | Make proposal filtering/validation consistent | api | HAS IT | `crates/emls/src/group/send.rs` | invalid cached proposals are skipped and reported in CommitOutput.skipped |
| 1095 (issue) | [Feature] Subgroup branching | spec | HAS IT | `crates/emls/tests/resumption.rs` | subgroup branching; OpenMLS 0.10 adds it (#1913) |
| 1135 (issue) | Truncate tree for efficiency | perf | HAS IT | `crates/emls/src/tree/ratchet.rs` | tree truncated on Remove |
| 1204 (issue) | Handle default credentials. | spec | HAS IT | `crates/emls/src/tree/validate.rs` | no implicit default credential; OpenMLS 0.10 drops the Basic default (#2205) |
| 1205 (issue) | Extend RequiredCapabilities::check_support to handle credentials. | spec | HAS IT | `crates/emls/src/tree/validate.rs` | required_capabilities credentials checked |
| 1207 (issue) | Keystore access is relatively deep inside CoreGroup | persist | HAS IT | `docs/design/core-api.md §9` | core never touches storage |
| 1214 (issue) | Maybe it would be worth to also return the GroupInfo when creating ... | api | HAS IT | `crates/emls/src/group/external.rs` | frame_group_info any time |
| 1215 (issue) | [Feature request] Return indices of added members when merging a co... | api | HAS IT | `crates/emls/src/group.rs` | Received::Commit.added |
| 1231 (issue) | Do not include CredentialType::Basic in default_credential. | spec | HAS IT | `crates/emls/src/tree/validate.rs` | see #1204; OpenMLS 0.10 drops the Basic default (#2205) |
| 1341 (issue) |  [MLS Spec change] Implement GREASE support (2/2, Sending). | spec | HAS IT | `crates/emls/tests/grease.rs` | GREASE helpers |
| 1357 (issue) | Allow to pass max_number_of_secrets to ResumptionPskStore. | persist | HAS IT | `crates/emls/src/state.rs` | Policy.past_epochs applies to every way of entering a group |
| 1412 (issue) | External commit returns MlsGroup with pending commit | api | HAS IT | `crates/emls/src/group/external.rs` | ExternalJoined returns the group |
| 1427 (disc.) | Does MLS support out-of-order message delivery decryption | spec | HAS IT | `crates/emls/tests/late_messages.rs; crates/emls/tests/secret_tree.rs` |  |
| 1485 (issue) | Revisit dependency on getrandom and fluvio-wasm-timer | platform | HAS IT | `crates/emls-crypto/src/lib.rs` | no getrandom or timer: caller RandomSource and Env.now |
| 1523 (issue) | Introduce a global error type | api | HAS IT | `crates/emls/src/error.rs` | one Error per crate, Check names the rule |
| 1568 (issue) | Implement KV-backed Storage Provider | persist | HAS IT | `crates/emls/src/state.rs; crates/emls-driver/src/lib.rs` | parts are key-value |
| 1677 (disc.) | About StorageProvider VERSION | persist | HAS IT | `crates/emls/src/state.rs` |  |
| 1685 (issue) | Fully Support ReInit | spec | HAS IT | `crates/emls/tests/resumption.rs` | ReInit validated and applied; OpenMLS 0.10 implements ReInit (#2231) |
| 1689 (issue) | Make Storage Provider Interface (more) Misuse Resistant | persist | HAS IT | `crates/emls/src/state.rs; crates/emls-driver/src/lib.rs` | owned value + Transaction; each write names its base version so a shared store refuses a stale one |
| 1749 (issue) | Implement validation check valn0113 for group creation | spec | HAS IT | `crates/emls/src/group/send.rs` | creator leaf validated |
| 1756 (issue) | External proposals creation improvements | api | HAS IT | `crates/emls/src/hub.rs` | HubGroup::frame_proposal |
| 1757 (issue) | Full support for External Proposals | spec | HAS IT | `crates/emls/src/group.rs` | Add, Remove, PSK, ReInit, GCE from external senders; OpenMLS 0.10 accepts external PSK (#2127) and ReInit (#2231) proposals |
| 1799 (issue) | Resync is based on signature key instead of client identity | spec | HAS IT | `crates/emls/src/group/external.rs; crates/emls/tests/member_round_trip.rs` | caller names the leaf to remove |
| 1812 (issue) | tokio async runtime support for sqlite storage | platform | HAS IT | `crates/emls-driver/src/lib.rs` | async Store; no sqlite crate |
| 1821 (closed) | Attaching Application Data to MLS Messages (Section 4.6) | ext | HAS IT | `crates/emls-extensions/src/lib.rs` |  |
| 1833 (issue) | Add support for GroupContextExtensions proposals to the propose API | api | HAS IT | `crates/emls/src/group/send.rs` | frame_proposal takes any proposal |
| 1837 (issue) | Include more information about where error occurred in LeafNodeVali... | api | HAS IT | `crates/emls/src/tree/error.rs` | TreeError variants carry the leaf |
| 1843 (closed) | Updating Application Data in the GroupContext (Section 4.7) | ext | HAS IT | `crates/emls-extensions/tests/extensions.rs` |  |
| 1856 (issue) | Possible issue with skipping lifetime validation not being respected | spec | HAS IT | `crates/emls/src/key_package.rs; crates/emls/src/engine.rs` | LifetimePolicy persisted, time is Env.now; OpenMLS 0.10 adds `LeafNodeLifetimePolicy::VerifyAt` (#2257) |
| 1860 (issue) | Implement SafeEncrypt/Decrypt | ext | HAS IT | `crates/emls-extensions/src/safe.rs; crates/emls-extensions/tests/safe.rs` | SafeEncrypt/SafeDecrypt; safe_export |
| 1890 (closed) | [meta] sans-io | platform | HAS IT | `crates/emls/src/lib.rs` | sans-IO core |
| 1915 (issue) | Add support for custom (user-provided) ciphersuites | crypto | HAS IT | `crates/emls-crypto/src/suite.rs` | CipherSuite is an open u16; provider supplies SuiteOps |
| 1932 (issue) | Don't deduplicate Proposals | ext | HAS IT | `crates/emls/src/state.rs` | proposals cached by reference only; identical bytes share a reference |
| 1939 (closed) | Tree inspection unavailable | api | HAS IT | `crates/emls/src/tree/ratchet.rs` | leaves, parents, resolution, unmerged leaves public |
| 1940 (issue) | Add support for RustCrypto X-Wing and ML-KEM | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/lib.rs; crates/emls/tests/suites.rs` | X-Wing, ML-KEM, ML-DSA on RustCrypto |
| 1946 (disc.) | What is a checklist of requirements for a Delivery Service implemen... | feature | HAS IT | `crates/emls/src/hub.rs` | DS duties listed |
| 1960 (issue) | sqlx support is not usable inside tokio async contexts | platform | HAS IT | `crates/emls-driver/src/lib.rs` | async Store |
| 1968 (disc.) | How to use this library with DB transactions? | persist | HAS IT | `crates/emls-driver/src/lib.rs` | one batch per operation |
| 1969 (closed) | feat: implement Zeroize/ZeroizeOnDrop for SignatureKeyPair in basic... | crypto | HAS IT | `crates/emls-crypto/src/secret.rs` | SignaturePrivateKey zeroized on drop |
| 1971 (disc.) | Is OpenMLS intended for client-side usage only? | feature | HAS IT | `crates/emls/src/hub.rs` | hub role |
| 1977 (issue) | [Meta] Async | platform | HAS IT | `crates/emls-driver/src/lib.rs` | async signer and store; core is sans-IO; OpenMLS 0.10 adds an async storage mode (#1923) |
| 1983 (issue) | [Bug] Using an external_commit_builder to join a group not working ... | platform | HAS IT | `crates/emls/src/lib.rs` | no clock; no_std |
| 1989 (closed) | [Bug] serde untagged and flatten break bincode | persist | HAS IT | `crates/emls/src/state.rs` | own encoding, no serde |
| 1998 (closed) | [Bug] debug_assert!(false) in error handling paths contradicts Resu... | bug | HAS IT |  | no debug_assert!(false) on error paths; fuzzed |
| 1999 (closed) | openmls_rust_crypto: unnecessary rand dep — only rand_core traits a... | crypto | HAS IT | `crates/emls-crypto/src/lib.rs` | own RandomSource trait |
| 2040 (disc.) | How to implement a normalized StorageProvider? | persist | HAS IT | `crates/emls/src/state.rs` | normalized parts |
| 2076 (PR) | [Draft] Storage migration helpers | persist | HAS IT | `crates/emls/src/state.rs` | versioned part format |
| 2077 (closed) | [Bug] RFC incompliance: Self-generated commits should be possible t... | spec | HAS IT | `crates/emls/tests/restart.rs` | echo of a staged own commit is processed |
| 2079 (issue) | Move In types (and Franken* in testing) into an all-pub crate for w... | api | HAS IT | `crates/emls/src/messages/mod.rs` | wire types public |
| 2080 (issue) | Improve footprint of message secret store | perf | HAS IT | `crates/emls/tests/minimal_writes.rs` | one ratchet part per message |
| 2104 (closed) | PQ ciphersuites draft: Ciphersuites use SHA256 instead of SHAKE256 | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/lib.rs` | HKDF per pq-ciphersuites-09; OpenMLS 0.10 derives KEM keys per draft-ietf-hpke-pq (#2170, #2261); `interop/openmls010` `pq.rs` |
| 2120 (issue) | [Feature request] API to decode messages extensively without a grou... | api | HAS IT | `crates/emls/src/registry.rs` | decode any message without a group |
| 2156 (closed) | [Bug] GREASE extensions are rejected even when listed in the leaf n... | bug | HAS IT | `crates/emls/tests/grease.rs` |  |
| 2169 (closed) | libcrux provider: wire ML-DSA signatures (draft-ietf-mls-pq-ciphers... | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/lib.rs` | ML-DSA |
| 2196 (closed) | [Bug] Shrinking the past-epoch retention keeps the wrong epochs | bug | HAS IT | `crates/emls/src/group.rs` | epochs kept in a map by number; fixed in OpenMLS 0.10 (#2197) |
| 2212 (issue) | [Bug] Misleading error message: Malformed Plaintext on storage error | bug | HAS IT | `crates/emls-driver/src/lib.rs` | core has no storage errors; driver keeps them apart |
| 2218 (closed) | Derive implicit capabilities from the configured crypto provider | spec | HAS IT | `crates/emls/src/key_package.rs` | group suite added; caller lists the rest; OpenMLS 0.10 drops the capability defaults instead (#2205) |
| 2224 (issue) | Joining a large group is quadratic in credential-capability validation | perf | HAS IT | `crates/emls/src/tree/validate.rs` | credential types in use computed once |
| 2225 (PR) | perf: compute credential compatibility once per validation batch | perf | HAS IT |  | = #2224 |
| 2227 (closed) | ResumptionPskStore evicts the second-oldest entry on first overflow | bug | HAS IT | `crates/emls/src/group.rs` | resumption PSKs are kept epochs; fixed on main (#2229), not in 0.10.0-rc.2 |
| 2232 (closed) | Caller-supplied time (or lifetime policy) for leaf lifetime validat... | feature | HAS IT | `crates/emls/src/env.rs` | Env.now; OpenMLS 0.10: `VerifyAt` (#2257) |
| 2235 (PR) | fix: surface real storage errors instead of misleading 'Malformed p... | bug | HAS IT |  | = #2212 |
| 2240 (issue) | [Feature request] Store past-epoch members without their HPKE encry... | perf | HAS IT | `crates/emls/src/state.rs` | past epochs keep signature keys only |
| 2244 (closed) | Check Group IDs when loading resumption PSKs | bug | HAS IT | `crates/emls/src/group.rs` | resumption PSK looked up by group ID; fixed in OpenMLS 0.10 (#2242) |
| 2246 (closed) | [Bug] Order of Update/Remove/SelfRemove proposals in a commit is no... | bug | HAS IT | `crates/emls/src/state.rs` | cache is a BTreeMap; fixed in OpenMLS 0.10 (#2247) |
| 2263 (PR) | Encode persisted usize values as portable u64 | persist | HAS IT | `crates/emls/src/state.rs` | no usize persisted |
| 2264 (issue) | [Bug] openmls_memory_storage: epoch key pair keys can collide | bug | HAS IT | `crates/emls/src/state.rs` | fixed-width part keys |
| 2265 (PR) | Preserve HPKE derivation for existing MLS PQ draft suites | crypto | HAS IT |  | = #2282 |
| 2268 (issue) | KeyPackageIn::validate doesn't check that leaf node extensions are ... | spec | HAS IT | `crates/emls/src/key_package.rs; crates/emls/src/tree/validate.rs` | untested |
| 2269 (issue) | [Bug] KeyPackageBuilder and self-updates produce leaf nodes with ex... | spec | HAS IT | `crates/emls/src/key_package.rs; crates/emls/src/group/send.rs,1309` | own leaves validated after signing; OpenMLS 0.10 validates built leaves against their capabilities (#2205) |
| 2270 (issue) | [Bug] Leaf nodes can advertise app_data_dictionary support without ... | ext | HAS IT | `crates/emls-extensions/src/lib.rs` | follows -11 (implied) |
| 2271 (PR) | Require app_components when advertising app_data_dictionary support | ext | HAS IT |  | = #2270 |
| 2272 (issue) | Load a PublicGroup from already-verified state without re-verifying... | perf | HAS IT | `crates/emls/src/hub.rs` | HubGroup::from_parts trusts stored parts |
| 2273 (issue) | [Bug] Commit staging accepts an UpdatePath key that duplicates an u... | bug | HAS IT | `crates/emls/src/engine.rs` | parent keys included; untested |
| 2276 (issue) | Fix how Safe AAD works | ext | HAS IT | `crates/emls-extensions/tests/extensions.rs` | whole authenticated_data is SafeAAD |
| 2278 (PR) | fix(memory_storage): make epoch key pair keys collision-free | bug | HAS IT |  | = #2264 |
| 2279 (issue) | Add builder-style API for messages | api | HAS IT | `crates/emls/src/group/send.rs` | AAD passed per message |
| 2282 (issue) | [Feature request] Keep PQ ciphersuites' key derivation stable acros... | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/pq_vectors.rs` | PQ derivation pinned by vectors; OpenMLS 0.10 changed it to draft-ietf-hpke-pq's (#2170, #2261), as emls has |
| 2283 (closed) | [Bug] AppDataUpdate §4.7 checks skipped when commit has no GroupCon... | ext | HAS IT | `crates/emls-extensions/tests/extensions.rs` | fixed in OpenMLS 0.10 (#2286) |
| 2290 (issue) | Support external AppDataUpdate proposals | ext | HAS IT | `crates/emls-extensions/src/lib.rs` |  |
| 2291 (closed) | Component operation base_label is "Application", draft-10 says "MLS... | ext | HAS IT | `crates/emls-extensions/src/safe.rs` | "MLS Component"; fixed in OpenMLS 0.10 (#2293); `interop/openmls010` `safe_encryption_agrees` |
| 2292 (PR) | feat: external AppDataUpdate proposals | ext | HAS IT |  | = #2290 |
| 2296 (issue) | [Bug] Commit Builder: PSKs loaded before proposal validation | bug | HAS IT | `crates/emls/src/group/send.rs` | PSKs resolved after list validation |
| 2304 (PR) | fix: check leaf node extensions against capabilities in KeyPackageI... | spec | HAS IT |  | = #2268 |
| 2305 (issue) | [Feature request] libcrux provider: caller-supplied entropy source ... | crypto | HAS IT | `docs/design/core-api.md §3` | all randomness from caller RandomSource |
| 2306 (PR) | feat(libcrux): draw all provider randomness from the configured DRBG | crypto | HAS IT |  | = #2305 |
| 2308 (issue) | ExternalCommitBuilder: staged Remove after build_group leaves own_l... | bug | HAS IT | `crates/emls/src/group/external.rs` | joiner leaf placed after proposals applied |
| 2309 (issue) | AppDataUpdate before GroupContextExtensions rejected; draft no long... | ext | HAS IT | `crates/emls-extensions/src/lib.rs` | no ordering rule |
| 2310 (PR) | fix: allow AppDataUpdate before GroupContextExtensions proposals | ext | HAS IT |  | = #2309 |
| 2313 (PR) | tests: add valid/failure fields to targeted message KATs | ext | HAS IT | `crates/emls-targeted/tests/vectors.rs` | negative targeted-message tests |
| 2314 (PR) | tests: add negative and short-ciphertext targeted message KATs | ext | HAS IT | `crates/emls-targeted/tests/vectors.rs` |  |
| 2316 (issue) | [Bug] Welcome processing deletes the KeyPackage before validation | bug | HAS IT | `crates/emls/tests/passive_client.rs` | Joined.consumed only on success |
| 2317 (PR) | fix: consume KeyPackage only on Welcome join | bug | HAS IT |  | = #2316 |
| 2319 (issue) | [MLS Spec change] GroupContextExtensions may never change app_data_... | ext | HAS IT | `crates/emls-extensions/src/lib.rs; crates/emls-extensions/tests/extensions.rs` |  |
| 2320 (PR) | feat: Safe AAD items in external commits | ext | HAS IT | `crates/emls/src/group/external.rs` | external commit AAD validated by add-ons |
| 2321 (PR) | feat: remove a given leaf with an external commit | spec | HAS IT |  | = #1799 |
| 2335 (issue) | [Bug] openmls: a proposal stored twice survives remove_pending_prop... | bug | HAS IT | `crates/emls/src/state.rs` | cache keyed by reference |
| 2336 (PR) | fix: remove every copy of a pending proposal in remove_pending_prop... | bug | HAS IT |  | = #2335 |
| 2341 (issue) | KAT gaps: messages.json ReInit/ExternalInit/GCE never checked (all ... | spec | HAS IT | `crates/emls/tests/messages.rs` | ReInit KATs round-trip |
| 2342 (PR) | fix: check leaf node extensions in KeyPackageIn::validate | spec | HAS IT |  | = #2268 |
| 2344 (PR) | fix: preserve extension deserialization errors and validate passive... | spec | HAS IT |  | = #2341 |
| 2345 (PR) | fix: recompute external commit leaf index after add_proposals | bug | HAS IT |  | = #2308 |
| 2346 (PR) | fix: validate parent encryption key uniqueness in commits | bug | HAS IT |  | = #2273 |
| 2348 (closed) | PQ ciphersuites: adopt the code points requested in draft-ietf-mls-... | crypto | HAS IT | `crates/emls-crypto-rustcrypto/src/lib.rs` | 0x0010-0x0017, 0x0020-0x0022; in OpenMLS 0.10.0-rc.2 (#2354); `interop/openmls010` `pq_code_points_agree` |
| 2351 (PR) | Export CommitIn and FramedContentAuthData | api | HAS IT |  | public types |
| 2352 (PR) | feat: the SemiPrivateMessage wire format | ext | HAS IT | `crates/emls-semiprivate/tests/semiprivate.rs` | SemiPrivateMessage add-on |
| 2357 (closed) | [Bug] Keypairs of unapplied update proposals are never deleted | bug | HAS IT | `crates/emls/tests/update_proposals.rs` (`an_uncommitted_update_lapses`, `an_update_left_out_of_another_members_commit_lapses`) | every new epoch starts with no pending Update keys, so the part is erased whichever commit ends the epoch |
| 2358 (PR) | fix: delete all leafnodes' update keypairs when merging a commit | bug | HAS IT |  | = #2357 |
| 2360 (PR) | feat: expose the sender's signature key on ProcessedMessage | api | HAS IT | `crates/emls/src/group.rs` | signature_key_in(epoch, leaf) |
| 303 (issue) | SOCKS5 support | feature | N/A |  | OpenMLS PoC CLI |
| 307 (issue) | Add a notion of clients to the managed group API | api | N/A |  | OpenMLS managed-group API |
| 1212 (issue) | Use Backtraces in Errors | api | N/A |  |  |
| 1232 (issue) | tracking: Let caller decide where to copy and place data. | api | N/A |  |  |
| 1425 (issue) | [Feature request] Add quit command / CTLR+C | feature | N/A |  | PoC CLI |
| 1446 (issue) | Create new group with LeafNode instead of a KeyPackage | api | N/A |  |  |
| 1457 (issue) | Using concurrent hashmap for memory key store [Feature request] | persist | N/A |  | OpenMLS memory store |
| 1480 (issue) | Restrict "unknown" extensions to GREASE and proprietary (0xF000-0xF... | ext | N/A | `docs/design/core-api.md §7` | emls keeps registries open by design |
| 1517 (issue) | Review whether providers should implement Default, since it may panic | crypto | N/A |  |  |
| 1607 (issue) | Better group creation flow for External Commits | api | N/A |  |  |
| 1621 (disc.) | Change basic_credential crate to use crypto provider instead of rei... | crypto | N/A |  |  |
| 1623 (issue) | [PoC] CLI says "unknown command" after every command, known or not. | bug | N/A |  | PoC CLI |
| 1732 (issue) | Unused crypto provider functions | crypto | N/A |  |  |
| 1755 (issue) | Make a libcrux-backed basic credential | crypto | N/A |  |  |
| 1818 (issue) | Allow external commits with pure ciphertext | api | N/A |  | external commits are PublicMessages (RFC 9420 §12.4.3.2); no wire-format policy |
| 1895 (closed) | Add EcDSA P256 ciphersuite to libcrux provider | crypto | N/A |  | libcrux provider; emls has P-256 via RustCrypto |
| 1931 (issue) | Extend StorageProvider trait with function to check for existence o... | persist | N/A |  |  |
| 2009 (closed) | [Bug] Old signer used for group info when producing welcome message... | bug | N/A | `crates/emls/tests/key_rotation.rs (a_commit_rotates_the_signature_key)` | does not arise: a rotating commit's Welcome GroupInfo request names the new key, the signer's in the new epoch (§12.4.3.1), and its signature is verified with it before the Welcome is built |
| 2058 (issue) | MlsMessageOut should impl SerializeBytes | api | N/A |  |  |
| 2078 (closed) | [Bug] It should be possible to extract non-encrypted data from own ... | api | N/A |  |  |
| 2103 (disc.) | Can we add SHAKE variants (or others) to the post-quantum options? | crypto | N/A |  | SHAKE variants; draft chose HKDF |
| 2188 (closed) | openmls_memory_storage: clear_proposal_queue removes a key nothing ... | bug | N/A |  | OpenMLS MemoryStorage |
| 2192 (closed) | [Bug] virtual clients: after a sibling-resync external commit, pre-... | bug | N/A |  | virtual clients |
| 2216 (issue) | Use SQLx's supported custom migration-table API | persist | N/A |  | sqlx provider |
| 2217 (PR) | refactor(sqlx): use supported migration table configuration | persist | N/A |  | sqlx |
| 2221 (PR) | test: restore migration and storage compatibility coverage | persist | N/A |  | OpenMLS storage tests |
| 2237 (issue) | Enhancement: best-effort zeroization of obsolete serialized MemoryS... | persist | N/A |  | OpenMLS MemoryStorage |
| 2239 (PR) | V0.9.0 message key export | feature | N/A |  | no description |
| 2284 (closed) | [Bug] ComponentType classifies 0x8A8A-0xEAEA as GREASE; mls-extensi... | ext | N/A |  | no component GREASE classification; fixed in OpenMLS 0.10 |
| 2322 (issue) | [Bug] openmls_sqlite_storage: a crash during run_migrations can lea... | persist | N/A |  | sqlite provider |
| 2323 (PR) | fix(sqlite_storage): run the migrations in one transaction | persist | N/A |  | sqlite |
| 2327 (closed) | Merge randomness provider into crypto provider | crypto | N/A |  |  |
| 2330 (issue) | [Bug] openmls_memory_storage: readers panic instead of returning an... | bug | N/A | `crates/emls/tests/corruption.rs` | OpenMLS MemoryStorage; emls refuses corrupt parts with an error |
| 2331 (PR) | fix(memory_storage): return an error instead of panicking on damage... | bug | N/A |  | = #2330 |

## Skipped items

- OpenMLS-internal tests and refactors (67): #42, #143, #228, #310, #313,
  #430, #574, #624, #625, #708, #715, #731, #736, #737, #739, #740, #767,
  #804, #1075, #1124, #1130, #1148, #1176, #1185, #1187, #1217, #1221,
  #1265, #1279, #1286, #1322, #1334, #1335, #1352, #1354, #1356, #1366,
  #1378, #1484, #1486, #1493, #1512, #1543, #1567, #1574, #1616, #1617,
  #1618, #1622, #1650, #1663, #1718, #1741, #1742, #1743, #1779, #1780,
  #1827, #2100, #2135, #2181, #2220, #2226, #2241, #2288, #2294, #2353.
- CI (9): #531, #532, #1635, #1695, #1711, #1819, #1896, #2081, #2222.
- Releases and announcements (9): #252, #866, #1656, #1768, #1808, #1951,
  #2116, #2154, #2315.
- Dependencies (7): #1904, #1942, #1947, #2126, #2254, #2356, #2362.
- Docs (5): #1080, #1257, #1604, #1746, #2019.
- Support questions (3): #1423, #1937, #2041.
- Duplicate (1): #2193.

The raw JSON (`issues.json`, `prs.json`, `discussions.json`) was saved
outside the repository, in the survey's scratch directory.
