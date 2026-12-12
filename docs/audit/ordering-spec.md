# MLS under reordering, duplication, delay and concurrency: what the specs say

Deployments put MLS behind CDNs, load balancers and REST-like delivery
services. Messages sent "at the same time" by different clients reach
members in different orders, retried requests duplicate them, and
late ones arrive after the group has moved on. This note catalogues
what RFC 9420, RFC 9750 (architecture), draft-ietf-mls-extensions-11
(EXT) and draft-ietf-mls-targeted-messages-02 require, permit and leave
open in each such case. It was written from the spec texts, 2026-12-09.
Readings that are not spec text are marked *[inference]*. The findings
for emls's own code are in [`ordering-emls.md`](ordering-emls.md), and
those for OpenMLS in [`ordering-openmls.md`](ordering-openmls.md).

## Ground rules

- **Handshake messages are valid only in the current epoch.**
  - §12.1, for Proposals: a client "MUST verify ... that the epoch field
    of the enclosing FramedContent is equal to the epoch field of the
    current GroupContext".
  - §12.4.2, for Commits: the first step is "Verify that the epoch field
    ... is equal to the epoch field of the current GroupContext".
  - So no past-epoch or future-epoch Proposal or Commit is ever valid.
- **Only handshake ordering matters.** RFC 9750 §5.2: "For the most part,
  MLS does not require the DS to deliver messages in any particular order
  ... There are two exceptions". Proposals should arrive before the
  Commit that references them, and the group must agree on one Commit
  per epoch.
- **Interop parameters are left to the application.** RFC 9750 §7 lists
  them: how long to keep unused keys, how many, the maximum number of
  ratchet steps, and "Whether to buffer messages that aren't yet able to
  be understood ... how many and for how long". These must be
  configuration.
- **What this means for emls.** The core reads no clock, so every window
  is counted in epochs or messages, or left to the caller.

## 1. Concurrent Commits in one epoch

The spec text:

- §14: "Applications MUST have an established way to resolve conflicting
  Commit messages for the same epoch ... The approach chosen MUST minimize
  the amount of time that forked or previous group states are kept in
  memory".
- §14: "The generation of Commit messages MUST NOT modify a client's
  state". Starvation is acknowledged: a member "may never be able to send
  a Commit message because they always lose".
- RFC 9750 §5.2.1 (strongly consistent DS): clients "apply the first
  valid Commit for an epoch and ignore subsequent Commits".
- RFC 9750 §5.2.2 (eventually consistent DS): clients either use a
  deterministic tie-break, or apply a Commit and revert if a later one
  wins. Forked state "must be deleted within a reasonable amount of
  time".
- §3.2: a committer "doesn't necessarily have to wait to receive its own
  Commit back".

What is left open: the tie-break rule, what happens when members see
different winners, and how a committer learns it lost.

Done naively, members that apply different Commits fork silently. Their
epoch numbers match, but every later message fails to decrypt, so the
group looks stuck rather than forked.

## 2. Proposals: late, missing, stale

The spec text:

- §12.1: proposals are cached and retrieved by reference.
- §12.4: receivers "SHOULD NOT enforce that all valid proposals sent
  within the current epoch are referenced by the next Commit". A sender
  "MAY resend" a proposal for the new epoch.
- RFC 9750 §5.2.2: for unknown references, members "may need to solicit
  the DS or other group members".

What follows:

- A proposal that arrives after its Commit is invalid, because its epoch
  has passed.
- A Commit that references a proposal the member never saw cannot be
  processed until the member gets that proposal.
- Proposals from a future epoch are rejected when processed; buffering
  them is the caller's choice.

Done naively, a lost proposal strands a member forever. Unless the cache
is bounded and cleared at each epoch change, it grows without limit.

## 3. Epoch skew

- **Future-epoch messages.** The spec says only "buffer or not"
  (RFC 9750 §7). A sans-IO core should report the condition without
  consuming anything, and leave a bounded buffer to the caller.
- **Past-epoch application messages.** Keeping old keys is permitted
  (§9.2: "MAY keep unconsumed values around for some reasonable amount
  of time"). §14 and §16.6 require deleting old private keys and forked
  state promptly.
  - *[inference]* Decrypting a past-epoch message needs:
    - that epoch's `sender_data_secret`;
    - that epoch's GroupContext, because signatures cover it (§6.1);
    - the sender's leaf as it was then, because the sender may since have
      been removed.
- **Duplicate Commits.** A second copy fails the epoch check. A receiver
  that cannot tell an exact duplicate from a conflicting Commit for the
  same past epoch turns retries into fatal errors and hides forks.

## 4. Application messages within an epoch

- §15.3: applications "SHOULD define a policy" for how long to keep, and
  how many, unused keys, and the maximum ratchet distance. A generation
  near 2^32 otherwise forces billions of derivations.
- §9.2: consumed keys "MUST" be deleted immediately. An exact duplicate
  therefore fails to decrypt.
- RFC 9750 §8.6: "MLS does not protect against one group member replaying
  a PrivateMessage" within an epoch, and PublicMessage has no replay
  protection at all. Deduplication is the application's job, for
  example with a unique ID in the AAD.
- `reuse_guard` (§6.3.1) protects only against a sender reusing a nonce
  after losing state.

## 5. Welcomes and KeyPackages

- §14: a Welcome "MUST NOT be delivered to a new joiner until it's clear
  that the Commit has been accepted". This is the DS's duty, since the
  joiner never sees the Commit.
- *[inference]* Two committers adding the same KeyPackage concurrently
  produce two Welcomes. If the joiner processes the losing one and
  deletes its init key, the winning one cannot be decrypted, and the
  join is stuck.
- A Welcome for an epoch the group has since left is valid. The joiner
  then needs every later Commit, or must rejoin externally.
- Last-resort KeyPackages (§16.8, EXT §6.4) are reused by design, so
  their private keys must not be deleted on first use.

## 6. External Commits

- §12.4.3.2: "each GroupInfo object can be used for one external join".
  External Commits carry no proposals by reference.
- An external Commit racing internal Commits is the fork case of §1. A
  stale GroupInfo yields a Commit every member rejects, and the joiner
  gets no signal unless the DS sends one (MIMI's `wrongEpoch`).
- Every external Commit drops the pending proposals. EXT §6.3 has joiners
  fetch pending SelfRemoves together with the GroupInfo.

## 7. Removes, Updates, SelfRemove

- §12.2: a list is invalid if it removes the committer, or touches one
  leaf with more than one Update or Remove. If both are pending, the
  committer "SHOULD prefer any Remove received".
- *[inference]* A member with a pending Remove against it can still
  commit without that Remove. If its Commit wins, the Remove dies with
  the epoch. This is a liveness gap only policy can close.
- *[inference]* An Update's proposer must keep the new leaf's private key
  until a Commit includes the Update or the epoch ends.
- EXT §6.3: a SelfRemove is a PublicMessage, is committed only by
  reference, and is sent at most once per epoch. Any racing Commit loses
  it, so the leaver must resend.

## 8. ReInit and PSKs

- §12.4.2: after a ReInit the client "MUST wait for a Welcome message from
  the committer". §11.2 lets other members create the new group, which
  contradicts "from the committer". RFC 9750 §5.2.3 warns that competing
  Welcomes need agreement. The spec sets no timeout, so the core must
  never wait; the caller decides.
- A missing PSK (§12.4.2, and for Welcomes) makes a Commit unprocessable
  until the caller supplies it. §8.6: limit how many epochs of
  resumption PSKs are kept.

## 9. Duplicate delivery, per message type

| Message | A duplicate | Should be classified as |
|---|---|---|
| PrivateMessage | key already consumed | a duplicate or too late, not fatal |
| PublicMessage proposal | verifies again | an idempotent cache insert by ProposalRef |
| Commit already applied | epoch mismatch | a duplicate if identical, a fork signal if different |
| Welcome | group already joined, or init key deleted | already a member |
| TargetedMessage | "does not change any group state" (§8.7) | deduplication is left to the application |

## 10. The DS's role

The DS either totally orders handshake messages (RFC 9750 §5.2.1), or
clients reconcile (§5.2.2). Without one of these, members apply
different first Commits, proposals arrive after their Commits, and
Welcomes for losing Commits get processed.

A DS that advances on a Commit its members reject leaves the group
stuck (RFC 9750 §5.3). A malformed UpdatePath that only some members
detect splits the group (§16.12). MIMI's hub is the single orderer,
with `wrongEpoch` and `epochTooOld` responses and stapled proposals.

## 11. Ways to hang or grow without bound

1. Skipped-key storage. The spec has only SHOULD-level limits.
2. Forward-ratchet distance. Enforce it before deriving anything.
3. The proposal cache. Clear it on every epoch change and cap it.
4. Future-epoch buffers. Keep them outside the core, bounded.
5. Past-epoch and forked state. Bound them in epochs.
6. The ReInit wait. There is no timeout, so it must be a state the
   caller can leave.
7. Commit starvation. This is application policy.
8. A missing proposal or PSK. Report it; never retry internally.
9. Automatic rejoin loops. Never trigger them from the core.
10. Lost AppEphemeral or AppAck proposals (EXT §8.2), which strand a
    member like any missing proposal.
11. KeyPackage private keys held while waiting for the right Welcome.

## Design rule for a sans-IO core

Every inbound call returns one of three things:

- **applied**, with events;
- **deferred**, with a typed reason and no state change: a future epoch,
  missing proposals, a missing PSK, a ReInit pending;
- **rejected**, with a classification: a duplicate, an epoch too old, a
  conflicting Commit for a past epoch, a generation too far ahead, or
  invalid.

Windows and buffers are counted in epochs or messages and set by the
caller, never by time.
