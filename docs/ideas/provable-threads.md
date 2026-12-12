# Provable threads: sub-groups that prove their parent

Status: idea. Code points are from the table in [README.md](README.md).

## Problem

A room spawns threads, side conversations and breakout groups. Each is
best run as its own MLS group, so that it can have a subset of the
room's members and its own keys. But then a member invited to "a thread
of room R" has to take that on trust: the invite could come from a group
that has nothing to do with R, or include people who were never in R.

RFC 9420 has the mechanism to make this checkable: a sub-group can be
created with a **resumption PSK** from the parent, with usage `branch`.
The sub-group's key schedule then depends on a secret only members of
the parent at that epoch know, and joiners check that the sub-group's
members were members of the parent.

## What RFC 9420 says

- **Resumption PSK (§8.6).** Each epoch derives a `resumption_psk`
  from the epoch secret. It can be injected into a later key schedule
  as a PSK with `psktype = resumption`, naming `psk_group_id` and
  `psk_epoch`, with a `usage`: `application` (into an ongoing group),
  `reinit`, or `branch`.
- **Branching (§11.3).** A member creates a new group with a new group
  ID, the same protocol version and cipher suite, members fetched by
  KeyPackage, and a PreSharedKey of usage `branch` naming the parent's
  group ID and an epoch, in the Welcome. Each joiner checks that the
  version and suite match the parent's, that the new group's epoch is 1,
  and that each leaf of the new group matches some leaf of the parent,
  where "matches" means the credentials' identities are equivalent by
  the application's definition.
- **What the PSK proves.** A joiner can derive the new group's epoch
  secrets only if it holds the same resumption secret the creator used.
  A successful join therefore shows the creator knew the parent's
  `resumption_psk` for `psk_epoch`: the creator was a member of the
  parent in that epoch (or got the secret from one). It also shows the
  joiner held the same secret, so the joiner was in that epoch of the
  parent too.

What it does **not** prove:

- That the creator is honest about the member list beyond the identity
  check; the identity check is done by each joiner, against its own view
  of the parent, and only for joiners who hold the parent.
- Anything to someone outside the parent. The PSK is a shared secret,
  not a signature: a third party who was never in the parent learns
  nothing from it.
- Anything after epoch 1. Members added to the thread later by an
  ordinary Add get no PSK and no check.

## What emls does

- `Group::resumption_psk_id(env, rng, ResumptionPskUsage::Branch)`
  makes the PSK ID for the current epoch with a fresh nonce.
- A `Group` implements `PskStore`, serving its own retained epochs'
  resumption PSKs (`PskStore::resumption`) and its state
  (`PskStore::group`), so the parent group itself can be passed as the
  PSK store when creating or joining the thread.
- `check_resumption` (`crates/emls/src/group.rs`) runs at the creator's
  first commit and at join by Welcome. For `branch` it requires: one
  linking PSK only, the new group at epoch 1, the parent's version and
  suite, and every credential in the new tree present, identical, in the
  parent's tree at `psk_epoch`. Identical credentials are the strictest reading of the
  RFC's "equivalent identities".
- If the joiner does not hold the parent (`PskStore::group` returns
  `None`), the join fails with `Check::PskUnknown`. If the parent no
  longer keeps `psk_epoch` (`Policy::past_epochs`), the resumption PSK
  is unknown and the join fails too.
- The membership check uses the parent's members at `psk_epoch`, which
  each retained past epoch keeps as the credentials that differ from the
  next epoch's. A member removed since the branch passes the check, and
  a member added since fails it. A past epoch stored before part format 6
  kept no credentials, and a branch from it fails with
  `Check::PskUnknown`.

A caveat from the source:

- Matching by identical credential fails for a member who has since
  rotated to a new credential with the same identity (an X.509 renewal).
  The RFC leaves matching to the application; emls chose identity of
  the whole credential.

## Design

### Creating a thread

1. In the parent at epoch E, the creator takes
   `parent.resumption_psk_id(env, rng, Branch)`.
2. It creates the thread group (`Group::create`) and commits Adds of
   the chosen members' KeyPackages plus a PreSharedKey proposal with
   that ID, passing the parent as `PskStore`.
3. It sets the `thread_link` component (0x8005) in the thread's
   GroupContext, so the link is visible after epoch 1 and to members who
   join later:

```
struct {
    opaque parent_group_id<V>;
    uint64 parent_epoch;
    opaque parent_binding<V>;     /* MLS-Exporter of the parent, below */
    opaque title<V>;              /* optional, display */
} ThreadLink;

parent_binding = MLS-Exporter_parent(epoch E)("emls thread link",
                                              thread_group_id, Nh)
```

4. It announces the thread in the parent with an application message
   naming the thread's group ID, so parent members who were not invited
   know it exists (or not, if the thread is private; that is a product
   choice).

### Checking a thread

- **Joiners at epoch 1** get the full RFC 9420 check from emls, provided
  they hold the parent and the parent still keeps epoch E.
- **Later joiners who are parent members** can check `parent_binding`
  with `parent.export_in(env, E, ...)` if their parent group still keeps
  epoch E. This proves the binding was made by someone who held parent
  epoch E's exporter secret and that it names this thread's group ID.
- **Later joiners who are not parent members** can check nothing. The
  thread is, to them, a group that says it is a thread.

### Keeping the thread inside the parent

If a thread must stay a subset of the parent (members removed from the
room lose the thread), there are two options:

- **Application rule.** A `CommitPolicy` refuses Adds to the thread of
  identities not in the parent, reading the parent's tree. This makes
  the thread's commit validity depend on each member's view of the
  parent, which differs between members who have and have not processed
  the parent's latest commit: a fork risk. Safer as an
  application-level action ("propose removal of members no longer in the
  room") than as a commit rule.
- **Re-anchoring with application-usage PSKs.** Inject the parent's
  current `resumption_psk` (usage `application`) into a thread commit.
  Then only members who hold the parent's current epoch can process
  that commit, which cryptographically pushes out thread members who
  left the parent. emls's PSK lookup accepts a resumption PSK of another
  group through `PskStore::resumption`; I have not confirmed that RFC
  9420 intends `application` usage across groups, and a member who has
  not yet processed the parent's latest commit cannot process the
  thread's, so the two groups' commits become ordered against each
  other. Treat as an open question.

## Hooks used

- `Group::resumption_psk_id`, `ResumptionPskUsage::Branch`,
  `Psk::Resumption`, `PreSharedKeyId`.
- `PskStore` (`resumption`, `group`), with the parent `Group` as the
  store.
- `Group::export_in` for `parent_binding`; `Policy::past_epochs` on the
  parent to keep epoch E.
- `emls_extensions::register` with a `Component` for 0x8005 (checks that
  `ThreadLink` decodes and, by its `update`, that it is set once and
  never changed).

**needs:**

- No hook lets a `Component` verify `parent_binding` at commit time,
  since that needs the parent group and an exporter. It is checked at
  the application level by members who can.

## What every member must enforce, and disagreement

The epoch-1 check is RFC 9420's and every conforming client runs it.
The `thread_link` component's rules (decodes; set once) are pure
functions of the commit. Verifying `parent_binding` is advisory, done by
those who can, and never refuses a commit, because not every member can
check it.

## Threat model

- **A parent member creating a bogus thread.** Can create a thread
  linked to the parent with any subset of the parent's members. That is
  what branching allows. Cannot include non-members if joiners check.
- **A non-member.** Cannot create a group that passes the epoch-1 check,
  lacking the resumption secret. Can create a group whose `thread_link`
  claims a parent; members who can check `parent_binding` see that it
  fails; others cannot tell.
- **Delivery service.** Sees the thread's group ID; the PSK ID is in
  the encrypted `GroupSecrets` of the Welcome, so it does not learn the
  link from the Welcome. It may infer it from timing and membership.
- **Retention.** Keeping the parent's epoch E for later checks keeps its
  secrets on disk longer, at the cost of forward secrecy for the parent.

## Interop

Branching is core RFC 9420, so any conforming client can join a branched
group if it holds the parent. `thread_link` is a component; clients that
do not support it ignore it unless it is required. Requiring it buys
nothing, since its rules are advisory; leave it optional.

## Open questions

- Whether to match members by credential identity rather than whole
  credential, for credential renewals.
- Whether the parent should record its threads (an AppDataUpdate in the
  parent), so that parent members can enumerate them. That leaks the
  thread list to every parent member.
- Cross-group `application` resumption PSKs, as above.

## References

- RFC 9420, §8.4 (PSKs), §8.6 (resumption PSK), §11.2 (reinit), §11.3
  (sub-group branching), §12.4.3.1 (joining).
- `crates/emls/src/group.rs` (`PskStore`, `check_resumption`),
  `crates/emls/src/group/send.rs` (`resumption_psk_id`),
  `crates/emls/src/messages/proposal.rs` (`Psk`, `ResumptionPskUsage`).
