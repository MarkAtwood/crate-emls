# k-of-n governance for Removes and admin changes

Status: idea. Code points are from the table in [README.md](README.md).

## Problem

In plain MLS any member may commit a Remove of any other member, and any
member may commit a GroupContextExtensions proposal. Applications that
want "only admins may remove" add a local rule, and a single admin's
compromised device can still evict everyone or change the room's
settings. Some groups want a quorum instead: a Remove, or a change to who
the admins are, takes effect only if k of a named set of n voters
approve it.

MLS helps in three specific ways. Every member sees the same commit with
the same proposals and the same senders, so every member can count the
same votes. Proposals are bound to the epoch they are framed in and
signed by their sender, so votes need no extra replay protection if they
travel as proposals. And the voter set and threshold can live in the
GroupContext, which every member agrees on through the key schedule, so
nobody can be shown a different threshold.

## Design

### State in the GroupContext

The `governance` component (0x8002) holds the configuration in the
`app_data_dictionary`, changed only by AppDataUpdate:

```
struct {
    uint8 version;                  /* 1; an incompatible change takes a new component ID */
    opaque voter_identities<V><V>;  /* credential identities of the n voters */
    uint16 threshold;               /* k, 1 <= k <= n */
    GovernedAction governed<V>;     /* what needs votes */
} GovernanceConfig;

enum {
    remove_other(1),         /* a Remove of someone other than the sender */
    context_extensions(2),   /* any GroupContextExtensions */
    governance_update(3),    /* an AppDataUpdate of component 0x8002 itself */
    room_policy_update(4),   /* an AppDataUpdate of component 0x8001 */
    add(5),
    (255)
} GovernedAction;
```

Voters are named by credential identity, not leaf index. Leaf indices
are reused after a Remove, so a leaf index in group state can come to
mean someone else. emls's default identity rule
(`Registry::validate_successor`) keeps a member's basic identity fixed
across Updates, which is what makes identity a stable key. With X.509 or
other credentials the identity is whatever the credential handler says
it is.

`governance_update` should always be governed; otherwise one member can
lower k to 1 and then act alone.

### Votes as proposals

A vote is an AppEphemeral proposal for component 0x8002:

```
struct {
    uint8 kind;                  /* 1 = approve; there is no reject, see below */
    VoteTarget target;
} Vote;

struct {
    uint8 form;                  /* 1 = exact, 2 = digest */
    select (VoteTarget.form) {
        case exact:  opaque proposal<V>;   /* the governed Proposal, encoded */
        case digest: opaque digest<V>;     /* Hash of the encoded Proposal */
    };
} VoteTarget;
```

The voter frames the vote itself (`Group::frame_proposal`) and the
committer includes it **by reference**. Then the core reports its sender
in `CommittedProposal::sender` as `Sender::Member(voter_leaf)`, from the
proposal's own MLS signature, and the policy needs no signature check of
its own. A vote carried by value is attributed to the committer, so it
counts only as the committer's vote.

The binding the request asked for comes from MLS:

- **Epoch and group.** A proposal is framed for one epoch of one group;
  the proposal cache is emptied when the epoch ends (RFC 9420 §12.4), so
  a vote cannot be replayed into a later epoch or another group.
- **Proposal.** The vote names the governed proposal by its content.
  Within one epoch, `Remove(leaf 7)` means one member, so content is
  enough. Naming it by `ProposalRef` is tighter: a policy reads the
  reference of each proposal committed by reference from
  `CommittedProposal::reference`.
- **Uniqueness.** The policy counts distinct voter identities, so a
  voter who sends two votes counts once.

There is no reject vote. A committer chooses which cached proposals to
include and could drop rejections, so a veto would be censorable by the
committer. Only approvals count, and leaving one out only hurts the
committer's own change.

### The rule every member runs

`CommitPolicy::check_commit(&CommitCheck)`:

1. Read `GovernanceConfig` from `CommitCheck::context.extensions` (the
   epoch the commit ends). No config: accept.
2. For each proposal in `CommitCheck::proposals` that is a governed
   action, collect the AppEphemeral 0x8002 proposals in the same list
   whose `target` matches it and whose sender is a member whose
   credential identity (read from `CommitCheck::tree`) is in
   `voter_identities`. A proposal by value from the committer counts as
   the committer's vote if the committer is a voter.
3. Refuse with a fixed reason if fewer than `threshold` distinct
   identities approve.

`CommitPolicy::check_proposal` refuses a 0x8002 AppEphemeral from a
non-voter at once, so a non-voter's vote never enters the cache. The
`Component::ephemeral` for 0x8002 checks that the vote decodes.

The governance component's `Component::update` checks that a new
`GovernanceConfig` decodes, has `1 <= threshold <= n` and keeps
`governance_update` in `governed`. That it was approved is the policy's
job, since `Component::update` sees neither the tree nor the other
proposals.

Optionally a governed commit also carries an AppDataUpdate that appends
`(epoch, action digest, voter identities)` to a bounded ballot log in
the component, so members who join later can see what was decided. The
policy checks the log entry matches what it counted.

## Hooks used

- `Registry::set_commit_policy` with a `CommitPolicy` implementing
  `check_commit` and `check_proposal`.
- `emls_extensions::register` with a `Component` for 0x8002
  (`update`, `ephemeral`).
- `Group::frame_proposal` for the votes; `CommitOptions::include_cached`
  for the committer.
- `HubGroup` runs the same `CommitPolicy`, so a delivery service that
  follows the group as a hub refuses to fan out an ungoverned Remove,
  if commits and votes are PublicMessages.

**needs:**

- Met: the `digest` form needs a hash, which the policy takes from
  `CommitCheck::ops`, the group's suite operations.

## What every member must enforce, and disagreement

Every member must run the same `check_commit` rule over the same
inputs. It reads only the old context, the old tree and the commit's
proposals with their senders, so members that run it agree.

What breaks agreement:

- **A member without the policy.** It accepts an ungoverned Remove that
  the others refuse; the group splits. To keep such clients out, put
  0x8002 in the group's required `app_components`. Under the extensions
  draft (§5) a client must not join a group requiring a component it
  does not support. "Supports 0x8002" must be defined to mean "enforces
  this rule"; nothing cryptographic checks that.
- **Two versions of the rule.** A change of semantics takes a new
  component ID, and the group switches only once every leaf lists the
  new ID. A client that sees a `version` it does not know refuses the
  group (`ExtensionHandler::validate_group`), at join time, rather than
  half-applying it.
- **Hidden inputs.** The rule must not depend on time, local settings or
  messages outside the commit. Votes sent as application messages and
  gathered by the committer would be such an input; that is why they
  travel as proposals.

## Threat model

- **Malicious member, not a voter.** Can propose a Remove; cannot get it
  committed without k approvals. Can spam votes; `check_proposal`
  refuses them, and `Policy::max_cached_proposals` bounds the cache.
- **Malicious voter.** Is one of the k. A group whose k-1 other voters
  are compromised is lost; that is what k means.
- **Malicious committer.** Can refuse to commit an approved action (it
  is only liveness; another member can commit it). Can leave out
  approvals. Cannot count a vote that was not sent by its voter, since
  by-reference senders come from the proposal's signature. Can commit an
  ungoverned action anyway, and every member running the policy refuses
  it; the committer is then alone in its fork.
- **Delivery service.** Can drop votes or the commit (liveness only). If
  votes and commits are PrivateMessages it learns nothing of the vote;
  if PublicMessages (needed for hub enforcement) it sees who voted for
  what.
- **Stale votes.** Any commit, for any reason, ends the epoch and voids
  pending votes. An attacker who can commit can therefore keep a vote
  from completing by committing first. That is a liveness attack, and
  the group sees it.

## Interop

A client without the extension cannot follow a governed group safely,
so it must be kept out: list component 0x8002 in the group's
`app_components` and the AppEphemeral and AppDataUpdate proposal types
and the `app_data_dictionary` extension in `required_capabilities`
(RFC 9420 §11.1). A client that ignored them would accept commits the
others refuse. GREASE does not apply to the governance component's own
fields; GREASE component IDs in leaves are ignored as the draft (§5.2)
requires.

## Open questions

- Votes die at every epoch change. A window of several epochs would need
  votes to name targets by identity, not leaf index, and an
  executed-actions log in group state to stop replay after a reversal.
  Is the liveness gain worth the state?
- Should the threshold count voters present in the tree or all named
  voters? A removed voter lowers the achievable count; with "all named"
  the group can lock itself.
- External senders (`Sender::External`) proposing Removes: governed the
  same way, or exempt as the delivery service's own power?
- Weighted votes, quorum by role from room-policy instead of a fixed
  list.

## References

- RFC 9420, The Messaging Layer Security Protocol, §11.1, §12.1, §12.4,
  §13.5, §17.
- draft-ietf-mls-extensions-11, §4.6-§4.8 (app_data_dictionary,
  AppDataUpdate, AppEphemeral), §5, §7.5.
- `crates/emls/src/registry.rs` (`CommitPolicy`, `CommitCheck`),
  `crates/emls/src/engine.rs` (`CommittedProposal`),
  `crates/emls-extensions/src/lib.rs` (`Component`).
