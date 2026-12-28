# OpenMLS 0.9.2 under reordering, duplication and crashes

This audit read an OpenMLS 0.9.2 fork branch at HEAD `983ba32c7`. That checkout already includes the 2026-10-22 upstream
fix that consumes sender ratchets only after processing. Nothing was built
or run; every finding comes from reading the code, 2026-12-09. Paths are
relative to `openmls/src/`. The lens is
[`ordering-spec.md`](ordering-spec.md).

## Verification

Every finding was later reproduced with tests, 2026-12-09:
- against crates.io 0.9.2, whose receive paths match the audited fork;
- against upstream `main` at `d8dbd564` (after 0.10.0-rc.1).

0.10.0-rc.2 (2026-12-08) is 0.10.0-rc.1 plus the PQ code points (#2354)
and suite 0x0007 in RustCrypto (#2349), cut from a release branch, so the
`main` column holds for it except where it says otherwise: of the fixes
below, #2207, #2231 and #2197 are in it and #2229 is not.

Fault-injecting storage covered #1–#4. For #7, a committer patched only on
the sending side built commits that unpatched receivers judged. The verdicts
below supersede the findings' text where they differ. Nothing is filed
upstream. emls was checked against every finding: #9b and the driver's
part of #15 were also emls bugs, and both are now fixed and tested.

| # | Verdict | On `main` |
|---|---|---|
| 1 | Confirmed. A crash after write 4 gives `WrongEpoch` on a half-merged epoch, not `OwnCommitMismatch`. A retried merge after a failed write returns `Ok` and merges nothing | Documented (callers must use transactions), not fixed |
| 2 | Confirmed: mixed-epoch state; epoch−1 HPKE keys can stay stored for good | Documented, not fixed |
| 3 | Confirmed for commits sent as PrivateMessage (the default): a crash between process and merge strands the member. Consuming application-message keys is required by §9.2, so not a bug | Unfixed |
| 4 | Confirmed; it also overwrites a stored group without a `GroupAlreadyExists` check | Unfixed |
| 5 | Stale: confirmed, a silent fork. Duplicate: debug assert, or a `LibraryError` after the in-memory state has changed | Unfixed |
| 6 | Confirmed on 0.9.2 | Fixed (#2207) |
| 7 | All five confirmed. ReInit: 0.9.2 accepts and ignores it | ReInit fixed (#2231); the other four unfixed |
| 8 | Epoch binding confirmed. The store fills only when the application calls `store_pending_proposal`, and never deduplicates | Unfixed (dedup: #2335) |
| 9 | Late messages are dropped (allowed by §12.4.2). The removed member skips the PSK check: confirmed. "No confirmation-tag check" is wrong: the removed member cannot compute it | Unfixed |
| 10 | Confirmed on 0.9.2 | Fixed (#2197) |
| 11 | Ring: confirmed on 0.9.2. Storage errors reported as `KeyNotFound`: confirmed by reading. Also: the creator and external joiners ignore the configured capacity | Ring fixed (#2229, not in 0.10.0-rc.2); errors unfixed; capacity tracked as #1357 |
| 12 | Defaults accurate, but design choices. The u32::MAX bullet is wrong: skipping the check there allows nothing | n/a |
| 13 | Confirmed: an attacker without keys can rewrite the AAD of the member's echo | Unfixed |
| 14 | Confirmed: a deferred sibling commit can never be applied | Unfixed |
| 15 | Confirmed: a second `into_group` overwrites or rewinds | Unfixed; deleting the KeyPackage at staging is #2316 |

## Bugs and spec deviations, most severe first

1. **A failed merge loses the member's own pending commit.**
   `merge_pending_commit` (`group/mls_group/processing.rs:566-581`)
   replaces the pending commit with the `Operational` state and writes it
   before merging. If the process crashes or a write fails after that, the
   path secrets are gone. When the commit is echoed back, the result is
   `OwnCommitMismatch`, and the member is forked for good.
2. **`merge_commit` is not atomic, in memory or in storage.**
   `group/mls_group/staged_commit.rs:677-820` changes epoch secrets,
   message secrets and the tree diff in memory first. It then fails
   partway through about 8 separate writes, leaving half-advanced state.
   Atomicity is left to the storage provider; the in-memory provider
   writes each call at once.
3. **Ratchet consumption is persisted, but the result of processing is
   not.** `processing.rs:844-892` writes the whole `MessageSecretsStore`
   after a message is processed. If the process crashes before the
   application stores the result, the redelivered message fails with
   `SecretReuseError`. For a PrivateMessage commit, the member is then
   stuck in its epoch. The store is also rewritten in full on every
   message.
4. **External commits are merged and stored before the DS accepts them.**
   `group/mls_group/commit_builder/external_commits.rs:372-424`. This
   breaks RFC 9420 §14: "The generation of Commit messages MUST NOT
   modify a client's state". It also overwrites any existing state for
   the group without a `GroupAlreadyExists` check. A stale GroupInfo
   strands the joiner in an epoch nobody else entered.
5. **A stale or duplicate `StagedCommit` merges silently.**
   `merge_staged_commit` never checks that the staged epoch is the current
   epoch + 1. Merging the loser of two concurrent commits after the
   winner produces a hybrid tree.
6. **A debug-build panic that depends on arrival order.**
   `messages/proposals.rs:371-386` hits `debug_assert!(false)` for
   (SelfRemove, Remove) and (SelfRemove, Update) on the same leaf, when
   the SelfRemove is stored first.
7. **The receiver misses RFC 9420 §12.2 rules, so mixed groups fork.**
   - Multiple Updates for one leaf are accepted
     (`group/public_group/validation.rs:464-500`).
   - ReInit is neither checked nor applied (`TODO #751`): a committed
     ReInit is treated as an ordinary commit.
   - Duplicate proposal references are silently deduplicated instead of
     rejected.
   - An inline SelfRemove is accepted, and is then attributed to the
     committer.
   - A Remove pending alongside a SelfRemove for the same leaf is not
     treated as invalid.
8. **Proposals are not bound to their epoch.** `QueuedProposal` has no
   epoch field. A proposal stored after the next commit is merged sits in
   the new epoch with a stale sender index. The proposal store is
   unbounded, including proposals from non-members.
9. **A removed member drops its late past-epoch messages.** After the
   removing commit, `Inactive` rejects everything (`processing.rs:309`).
   A commit that removes us is staged without checking its confirmation
   tag or PSKs, so one bad commit evicts us for good.
10. **`MessageSecretsStore::resize` keeps the oldest epochs**
    (`group/mls_group/past_secrets.rs:85-97`). It rotates by
    `old_size - new_size` instead of `len - new_size`.
11. **The resumption-PSK ring is off by one** (`schedule/psk.rs:664-677`).
    It evicts the second-oldest entry first. Storage errors also surface
    as `KeyNotFound`.
12. **Defaults are hostile to CDN reordering.**
    - The out-of-order window is 5 messages per sender.
    - `MaxEpochs(0)` keeps no past epochs, so any application message
      arriving after the next commit is lost.
    - There is no buffering for future-epoch messages or for proposals
      that arrive late. RFC 9750 §7 allows this.
    - The forward-distance check is skipped near `u32::MAX`.
13. **An unauthenticated "own message" short-circuit.**
    `framing/validation.rs:174-180` returns `OwnPrivateMessage`, carrying
    attacker-chosen AAD, before any AEAD or signature check. emls reports
    an own copy too (`Received::OwnMessage`), but only after the key
    lookup has failed, only for application data, and with nothing from
    the message but its epoch and the generation its sender data claims:
    the caller is handed no content or AAD it could mistake for its own.
14. **Virtual-clients feature only:** the operation-secret tree is
    advanced and persisted before the commit is validated, which burns a
    generation whenever the commit is then rejected.
15. **Welcome races.** `GroupAlreadyExists` is checked when the Welcome is
    staged, not in `into_group`, so two staged Welcomes overwrite each
    other.

## What OpenMLS does well

- **Ratchet keys are peeked, then consumed after full processing,** with
  the head re-checked. Forged or invalid messages cannot burn keys.
- **Staging is read-only.** A missing proposal, epoch mismatch or missing
  PSK changes no state.
- **Own commits are recognised by confirmation tag** when they come back.
- **Past-epoch messages are verified against that epoch's member list.**
- **The Welcome keeps the KeyPackage until the group is stored,** and
  keeps last-resort KeyPackages. Only in the fork: 0.9.2 and `main`
  delete it at staging.
