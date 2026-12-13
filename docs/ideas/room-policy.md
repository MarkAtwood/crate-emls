# Room policy as agreed group state

Status: idea. Code points are from the table in [README.md](README.md).

## Problem

Chat rooms have rules: who is an admin, who may add people, who may
post, how long messages are kept. When the rules live on a server, the
server can enforce them differently for different members, or tell
different members different things about them ("this room keeps nothing"
to one, "this room is logged" to another). When each client keeps its
own copy, copies drift.

MLS gives a place for rules that every member provably shares: the
GroupContext. Its encoding is an input to the key schedule (RFC 9420
§8: `epoch_secret` is derived with the GroupContext as context), and the
confirmation tag covers the transcript, so two members who hold
different GroupContexts for the same epoch derive different keys and
cannot read each other's messages. A server cannot show different
members different policies without splitting them into groups that
cannot talk. Changes to the GroupContext happen only by commit, which
every member validates.

## Design

### State

The `room_policy` component (0x8001) in the `app_data_dictionary`:

```
struct {
    uint8 version;               /* 1 */
    Role roles<V>;               /* role 0 is the default for unlisted members */
    RoleAssignment members<V>;
    Retention retention;
} RoomPolicy;

struct {
    uint8 role_id;
    opaque name<V>;              /* display only */
    uint32 permissions;          /* bit set, below */
} Role;

/* permission bits */
/* 0x0001 post            send application messages that others display  */
/* 0x0002 add             propose or commit Add                          */
/* 0x0004 remove_other    propose or commit Remove of another member     */
/* 0x0008 edit_policy     AppDataUpdate of 0x8001, GroupContextExtensions */
/* 0x0010 commit          commit at all                                  */
/* 0x0020 react           send reactions/receipts (application-defined)  */

struct {
    opaque identity<V>;          /* credential identity, not leaf index */
    uint8 role_id;
} RoleAssignment;

struct {
    uint32 max_age_seconds;      /* 0 = keep forever */
    uint8 history_on_join;       /* 0 none, 1 since-join only; advisory */
} Retention;
```

Members are named by credential identity because leaf indices are reused
after a Remove; see [governance-k-of-n.md](governance-k-of-n.md).

### Who checks what

Rules that decide whether a commit is valid (must be identical
everywhere):

- `CommitPolicy::check_proposal`: an Add from a member whose role lacks
  `add` is refused; a Remove of another member without `remove_other`;
  a GroupContextExtensions or AppDataUpdate of 0x8001 without
  `edit_policy`. SelfRemove is always allowed.
- `CommitPolicy::check_commit`: the committer needs `commit`, and for
  every proposal by value the committer needs the permission that
  proposal needs; for proposals by reference, the original sender does
  (`CommittedProposal::sender`). Roles are read from the policy in
  `CommitCheck::context`, the epoch before the commit.
- The component's `Component::update` checks that the new `RoomPolicy`
  decodes, role IDs are unique, every assignment names an existing role,
  and at least one member keeps `edit_policy` (so the room cannot lock
  itself).
- The component's `Component::validate_epoch` (with its state,
  `EpochCheck::tree` and `EpochSource::Commit`) checks invariants of the
  new epoch: for example that some current leaf holds `edit_policy`.

Rules applied after the fact, at the application level (never refuse a
commit):

- `post`: when `Received::Application { sender, .. }` comes from a member
  whose role lacks `post`, the client does not display it, or shows it
  as refused. A member cannot be stopped from sending ciphertext; it can
  only be ignored, by every honest client in the same way.
- Retention: each client deletes message content older than
  `max_age_seconds` by its own clock. This is advisory. A malicious or
  modified client keeps whatever it wants, and screenshots exist.
  Retention policy in group state tells honest clients what to do and
  tells users what was promised; it is not enforcement.

### Admin changes

An admin change is an AppDataUpdate of 0x8001. With the governance note,
`room_policy_update` can be made a governed action, so a role change
needs k approvals rather than one admin.

## Relation to MIMI room policy

draft-ietf-mimi-room-policy (I read -04, July 2026, at overview level
only) defines role-based access control for MIMI rooms in the same
place: its role data is a component in the `app_data_dictionary`, its
updates are AppDataUpdate proposals, roles carry capability lists from an
IANA registry, and participants each hold one role. It is much more
complete than this note: preauthorization for joins, banning, role
transitions a role may make, and so on. A deployment that wants MIMI
interop should implement that draft rather than this sketch. This note
is the minimal private version, for groups that are not MIMI rooms, and
the emls hooks it names are the ones a MIMI implementation would use. I
have not checked the draft's structures in detail, and nothing here
claims to be compatible with it.

## Hooks used

- `emls_extensions::register` with a `Component` for 0x8001.
- `Registry::set_commit_policy`: `check_proposal`, `check_commit`.
- `Component::validate_epoch` (refuse unknown `version`, check the
  new epoch's invariants).
- `Received::Application::sender`, `Group::state().tree()` to map a
  sender's leaf to its identity at the application level.

**needs:**

- Met: `CommitCheck` sees the old context, not the staged extensions,
  but `validate_epoch` now gets the commit too (`EpochSource::Commit`:
  old context and tree, committer, proposals). So "an Add in the same
  commit as the AppDataUpdate that gives the new member a role", and a
  rule such as "a committer may not grant a role higher than its own",
  are checked in one place, `validate_epoch`, with the old roles read
  from `commit.context` and the new from `extensions`.
- Met: the `room_policy` component checks the epoch itself
  (`Component::validate_epoch`), with its own state, the members, and
  the commit that produced the epoch.

## What every member must enforce, and disagreement

The commit-time rules depend only on the old context, the old tree and
the commit, so members that run them agree. A member that does not run
them, or runs another version, forks off when it accepts a commit the
others refuse. Keep such clients out with component 0x8001 in the
group's required `app_components`, and bump the component ID for an
incompatible change.

The application-level rules (`post`, retention) cannot fork anything:
they decide only what a client displays or keeps.

## Threat model

- **Delivery service.** Cannot show members different policies; can
  read the policy if commits or GroupInfos are PublicMessages or
  published to it, which leaks the member list and roles. Can drop
  commits that change the policy (liveness).
- **Malicious member without permissions.** Its proposals and commits
  are refused by everyone. Its posts are hidden by honest clients. It
  still reads everything: permissions do not limit reading, since every
  member holds the epoch secrets.
- **Malicious admin.** Has every power `edit_policy` gives, including
  granting itself more. Governance limits this.
- **Malicious client software.** Ignores retention, ignores `post`
  refusals when displaying. Cannot make others accept its unauthorized
  commits.

## Interop

Clients that do not support 0x8001 must be kept out (required
`app_components`, and `app_data_dictionary` and AppDataUpdate in
`required_capabilities`), or they will accept commits the rest refuse.
A client that only displays messages and never commits is less
dangerous, but it will still show posts from members without `post`.

## Open questions

- Should `post` be enforced at commit time for proposals that carry
  content (AppEphemeral)? Probably yes, via `check_proposal`.
- Retention as a key-schedule matter: could clients delete past epochs
  (`Policy::past_epoch_max_age`) in line with `max_age_seconds`? That
  enforces nothing against a malicious client either, but it makes
  honest clients unable to decrypt late messages past the limit.
- How MIMI's capability registry maps onto these bits, if a deployment
  wants both.

## References

- RFC 9420, §8 (key schedule, GroupContext as context), §8.1, §12.
- draft-ietf-mls-extensions-11, §4.6-§4.7, §5.
- draft-ietf-mimi-room-policy-04 (overview only).
- `crates/emls/src/registry.rs`, `crates/emls-extensions/src/lib.rs`.
