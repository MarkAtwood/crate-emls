# emls under reordering, duplication, retries and crashes

This audit was done on 2026-12-09, through the lens of
[`ordering-spec.md`](ordering-spec.md). Five scenarios were reproduced
in scratch tests; the rest come from reading the code. Each entry gives
the finding and its status.

| # | Finding | Status |
|---|---|---|
| 1 | A PrivateMessage commit consumed its handshake generation only on merge. The next private handshake message, or a retried commit, reused the key and nonce (RFC 9420 §9.1). A receiver seeing both could follow only one, so the group forked. | Fixed: `stage(&mut staged)` consumes the key, and the echo is recognized by its bytes. Regression test in `tests/restart.rs`. |
| 2 | Only the latest staged commit was kept. A member that retried a commit was stranded when the DS had accepted the first. | Fixed: every commit staged in the epoch is kept, matched by confirmation tag. |
| 3 | A full-state `Changes` (join, external join) written over an old store left old epoch secrets behind for good. | Fixed: whole-state `Changes` set `replace`, and stores clear the group in the same transaction. |
| 4 | `include_cached` is all-or-nothing. Concurrent conflicting proposals (two `Remove(Bob)`) block the default commit (§12.2, §12.4). | Fixed: the committer keeps the valid subset, Removes first, and reports the rest as `skipped`. Tests in `tests/concurrent_proposals.rs`. |
| 5 | Outsiders' `NewMemberProposal` Adds are self-signed, cached without bound, and committed by default (§12.1.8). | Fixed: refused unless `Policy::new_member_proposals`; the cache is bounded by `Policy::max_cached_proposals`. Tests in `tests/proposal_admission.rs` and `tests/hub.rs`. |
| 6 | The driver's `Store` has no compare-and-swap. Concurrent handlers on one group lose ratchet updates, resurrect consumed keys, or carry proposals into the next epoch. | Fixed: each write names the version it was made over (`Changes::base_version`) and writes the next (`PartKey::Version`); a store shared by several tasks refuses a stale write, and `MemoryStore` does. The driver still recommends one task per group, so the check is a safety net rather than a retry loop; the core stays free of locks. |
| 7 | Late messages were verified with the current tree's key. A reused leaf index could impersonate a departed sender (§6.1). | Fixed: past epochs keep their members' signature keys. Test in `tests/late_messages.rs`. |
| 8 | `Check::Epoch` covers future epochs, late handshakes and duplicate commits alike; a fork looks like a duplicate. `UnknownProposal` does not name the missing reference. The default out-of-order tolerance is 5. | Fixed: `FutureEpoch`, `PastEpoch`, `DuplicateCommit` and `ConflictingCommit` (authenticated with the past epoch's keys) replace `Epoch` for received messages; `GenerationTooOld` is split from `GenerationConsumed`; `Group::missing_proposals` names missing references. The default tolerance stays 5 (each kept key is persisted), documented with when to raise it. Tests in `tests/epoch_order.rs`. |
| 9 | Hub limits: PrivateMessage commits are opaque, private proposals are not cached, and confirmation tags are not checked. | Documented in the `hub` module: follow only groups that send handshakes as PublicMessages, and rebuild the hub from a member's GroupInfo when members refuse a commit it accepted. |
| 10 | Nothing told callers to hold the Welcome until the commit is accepted. | Documented on `CommitOutput::welcome` and in the driver. |
| 11 | Blank-padded wire trees amplify memory. | Fixed: `Node`'s variants are boxed, so a blank slot is two words (was 272 bytes) and a tree costs memory proportional to its message; `TreeSize::MAX_LEAVES` still caps the width. No ratio cap: a group that has shrunk legitimately keeps a wide, sparse tree. |

## What emls already does well

- **Refused messages change nothing.** Ratchet updates are applied only
  after AEAD, padding, signature and AAD checks pass, and a refused
  message writes nothing.
- **The proposal cache is cleared every epoch.** A duplicate
  PublicMessage proposal is an idempotent no-op.
- **Ratchets are bounded** by the forward distance and the kept-key
  limit, using checked arithmetic.
- **Late handshake messages are refused,** and past-epoch retention is
  bounded.
- **The hub** keeps the first applied commit and refuses a stale one.
- **An external commit changes nothing until it is accepted.**
- **The driver writes before it releases a message.**
- **Wire input cannot reach a panic.**
