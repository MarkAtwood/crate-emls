# Exporter-derived keys for side channels

Status: idea. Code points are from the table in [README.md](README.md).

## Problem

Groups carry more than chat messages: calls (media frames too many and
too latency-sensitive for MLS application messages), attachments,
encrypted backups, and links to shared resources. Each needs keys that
all current members have and nobody else does, that change when
membership changes. The MLS exporter gives exactly that: a secret per
epoch, known to the epoch's members, derived from the key schedule.

## What emls offers

- `Group::export(env, label, context, len)`: RFC 9420 §8.5
  `MLS-Exporter(Label, Context, Length) =
  ExpandWithLabel(DeriveSecret(exporter_secret, Label), "exported",
  Hash(Context), Length)` for the current epoch. Any number of calls, any
  labels, no state change.
- `Group::export_in(env, epoch, ...)`: the same for a past epoch the
  group still keeps (`Policy::past_epochs`, `Policy::past_epoch_max_age`).
- `Group::safe_export(env, component_id) -> (Secret, Changes)`: the
  extensions draft's `SafeExportSecret(ComponentID)` (§4.4), a leaf of
  the exporter tree rooted at the epoch's `application_export_secret`.
  It can be had **once per component per epoch**: the returned `Changes`
  erase the tree nodes it came from, and must be persisted before the
  secret is used. A second call returns `Check::SafeExportConsumed`.
- `Group::safe_export_in(env, epoch, component_id)`: the same for a past
  epoch the group still keeps, once per component per epoch whichever of
  the two takes it, so a member offline during an epoch can still take
  that epoch's component secret later.
- `Group::epoch_authenticator()`: not a key; a value members can compare
  out of band.

The two exporters differ in what they promise. The plain exporter is
forward-secure only as far as the epoch's `exporter_secret` is: while
the group keeps an epoch, anyone who takes the device state can export
anything from it. The safe exporter erases each component's secret as
soon as it is taken, so a later compromise of the device does not yield
an already-exported component secret, even while the epoch's other
secrets are kept. The price is that the application must store what it
derived, and that store is now what carries the forward secrecy.

Private uses should take the safe exporter with private component IDs
(0x8010-0x801F), which separates them from each other and from every
other component by construction. Uses defined by someone else, such as
SFrame, follow their own specification.

## Designs

### Calls: SFrame

RFC 9605 §5.2 defines how to key SFrame from MLS: a per-epoch base
secret from the MLS exporter with its own label, per-sender keys
derived from it by leaf index, and a key ID that carries low bits of the
epoch so receivers pick the right keys during a switch. A deployment
that wants interop with other SFrame-over-MLS implementations uses
`Group::export` with that label, not the safe exporter. (I am quoting
the structure from memory; implement from the RFC's text.)

Rekeying: when a commit arrives, senders move to the new epoch's keys
once they have processed it; receivers keep the previous epoch's SFrame
keys for a short grace period for frames in flight. That grace period
is the application's, by its clock, and should be seconds, not the
group's `past_epochs` retention, which exists for late MLS messages.

A media server (SFU) never gets these keys. It forwards SFrame
ciphertext.

### Attachments and blob storage

The obvious design, "encrypt the blob under an exporter-derived key",
is usually the wrong one. A blob outlives the epoch it was uploaded in;
a member who joins later, or a member who reads it next week, needs the
key, and the epoch is gone. Keeping epochs alive for that defeats
forward secrecy for everything else in the epoch.

Better: a fresh random key per blob, sent inside the application
message that references the blob. The key then lives exactly as long as
the message history does, and a member's history deletion deletes it.
This is what most messengers do and needs no exporter.

The exporter is useful for blobs without a message, such as a group
avatar or a shared folder index, which should change when membership
changes:

```
blob_key = KDF.Expand(SafeExportSecret(0x8011), "blob" || resource_id, Nk)
```

uploaded anew each epoch by whichever member commits, or lazily by the
first member who needs it.

### Encrypted backups

A backup of a member's own state should be encrypted under a key the
member (or its devices) holds, not one exported from the group: the
point of a backup is to recover when the group state is lost, and the
exporter needs the group state. An exporter-derived key fits only a
*group-shared* archive (a log of the room for members to fetch later),
and then the archive key changes each epoch; old archive segments stay
readable only to those who kept old keys. That is the honest consequence
of using an epoch key, and the application must decide whether old
segments are re-encrypted forward (a member's trust choice) or left.

### Capability URLs

A link to a server-held resource that only current members can use:

```
token = KDF.Expand(SafeExportSecret(0x8012), "cap" || resource_id, 32)
url   = https://host/r/<resource_id>/<base64url(Hash(token))>
```

A member registers `Hash(token)` with the server each epoch (and the
server drops the previous one after a grace period). When a member is
removed, the next epoch's token is one it cannot compute, so its link
stops working once the server rotates. The server learns which resource
is accessed and when, and that the epoch changed; it does not learn the
key. A removed member keeps whatever it already downloaded.

## Hooks used

- `Group::export`, `Group::export_in`, `Group::safe_export`,
  `Group::safe_export_in`.
- `Policy::past_epochs`, `Policy::past_epoch_max_age`,
  `Group::expire_past_epochs`.
- `Received::Commit` to learn of a new epoch and rekey.

**needs:**

- The hub role has no exporter (it holds no epoch secrets), which is
  correct; a server that needs keys is a member.

## Forward secrecy and post-compromise security

- **FS.** An exported key is as forward-secure as the place it is
  stored. Plain-exporter keys can be recomputed for as long as the epoch
  is retained, so `past_epochs` and `past_epoch_max_age` bound exposure.
  Safe-exporter secrets cannot be recomputed after they are taken, so
  only the application's copy matters.
- **PCS.** A device compromised in epoch N exposes every key exported in
  epochs it can read. The group heals only when the compromised member's
  leaf is replaced (its own Update or commit with a path) or the member
  is removed, and a commit with a path follows. Keys exported before
  that remain exposed for whatever they protected, including media an
  attacker recorded.
- **Long-lived derived keys undo rekeying.** A blob key derived in epoch
  N and used for a year is a year-long key, whatever the group does.

## What every member must enforce, and disagreement

Nothing here touches commit validity, so nothing can fork the group.
Members derive the same keys because they are in the same epoch; a
member that is behind derives the previous epoch's keys and fails to
decrypt until it catches up, which is a visible, recoverable failure.

## Threat model

- **Delivery service or SFU.** Sees ciphertext and sizes, timing, and
  (for SFrame) key IDs that reveal epoch changes.
- **Removed member.** Keeps keys of epochs it was in. Loses access at
  the next epoch for anything that rekeys; keeps access to anything that
  does not (blob keys it saw, old capability tokens until rotated).
- **Malicious member.** Can leak any exported key; exporters do not
  change the fact that members are trusted with content.
- **Committer.** Chooses the epoch's path secret and so influences the
  exporter output; irrelevant for keys, relevant for randomness (see
  [shared-random-coin.md](shared-random-coin.md)).

## Interop

Exporter use is invisible on the wire, so clients that do not support a
use simply do not use it. If a use matters to every member (all must be
able to join the call), advertise it as a component in `app_components`;
otherwise nothing is needed. The safe exporter itself requires the
extensions draft's key schedule change; clients without it derive no
`application_export_secret`, so a deployment that mixes
implementations should check that every member lists the extension.

## Open questions

- Should emls expose a way to derive several sub-keys from one
  `safe_export` call, so applications do not each write their own KDF
  step?
- SFrame grace periods versus MLS `past_epochs`: should the application
  read old SFrame keys through `export_in`, or derive and cache at epoch
  start? Caching is simpler and keeps `past_epochs` small.

## References

- RFC 9420, §8 (key schedule), §8.5 (exporters), §16.6 (forward and
  post-compromise security).
- RFC 9605, Secure Frame (SFrame), §5.2 (keying from MLS).
- draft-ietf-mls-extensions-11, §4.4 (exporter tree, SafeExportSecret).
- `crates/emls/src/group.rs` (`export`, `export_in`, `safe_export`),
  `crates/emls/src/export_tree.rs`.
