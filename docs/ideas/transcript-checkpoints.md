# Transcript checkpoints for application messages

Status: idea. Code points are from the table in [README.md](README.md).

## Problem

MLS gives members agreement on handshake messages: the transcript hash
covers every commit, and the confirmation tag proves that everyone who
moves to an epoch saw the same commits. It gives nothing comparable for
application messages. A delivery service can drop a message for some
recipients and deliver it to others, withhold one member's messages
entirely, or delay messages until after an epoch change, and RFC 9420
§16.9 leaves detecting this to the application.

There is also a less obvious problem. Every member can derive every
other member's ratchet keys from the secret tree, so the AEAD key alone
does not authenticate a sender; the signature inside the PrivateMessage
does. A malicious *sender* can encrypt two different signed messages
under the same generation and send one to Alice and the other to Bob.
Each recipient sees a valid message. Nobody sees a gap. (The emls source
cites IACR ePrint 2025/554 on forgery by other group members as the
reason it exposes the next generation; I have not read that paper in
detail, so this note does not lean on its specifics.)

What emls already gives: `Received::Application::generation` and
`Sent::generation`. Within an epoch, each sender's generations count up
from 0, one per message, so a gap in what a receiver has seen from one
sender is a lost or withheld message. The extensions draft's AppAck
(§6.1, `emls_extensions::content::AppAck`, component 0x0005) already
lets a member publish the generation ranges it received.

Checkpoints extend AppAck with a hash over the content, so members can
compare not only "did you get generation 5" but "did you get the same
generation 5".

## Design

### Per-sender hash chains

Each member keeps, per epoch and per sender, a running hash over the
messages received from that sender in generation order:

```
h[0]   = Hash("emls checkpoint v1" || group_id || epoch || sender_leaf)
h[g+1] = Hash(h[g] || uint32(g) || Hash(authenticated_data) || Hash(data))
```

`Hash` is the group's cipher suite hash. `data` and
`authenticated_data` are as `Received::Application` reports them; the
sender computes the same chain over what it sent, with `Sent::generation`.
A gap stops the chain at the gap; later messages are buffered until the
missing one arrives or the member gives up on it.

### The checkpoint

```
struct {
    uint32 sender;              /* leaf index in the checkpointed epoch */
    uint32 next_generation;     /* count of contiguous messages hashed */
    opaque chain_hash<V>;       /* h[next_generation] */
    MessageRange missing<V>;    /* ranges seen after a gap (AppAck's type) */
} SenderCheckpoint;

struct {
    uint64 epoch;
    SenderCheckpoint senders<V>;   /* sorted by sender, own leaf included */
} Checkpoint;
```

A member's own entry is what it *sent*: its claim of how many messages
it sent in the epoch. That fills the gap the emls docs point out: the
generation of the last message of an epoch is not known to receivers, so
loss at the end of an epoch is invisible without the sender's own count.

### Where it travels

Two choices, both usable:

1. **AppEphemeral in the commit that ends the epoch** (component 0x8003).
   The checkpoint is then in the transcript of the next epoch: totally
   ordered, authenticated by its sender (by reference) and agreed by
   every member who reaches the next epoch. The member sends it as a
   proposal when it learns a commit is coming, or commits it itself. The
   committer may leave it out (it is a cached proposal like any other),
   so absence of a checkpoint is not proof of anything.
2. **Application message in the next epoch** (framed under a private
   media type with `emls_extensions::content::frame`), summarizing the
   previous epoch. Cheaper, needs no commit, and works for members that
   cannot commit. Not in the transcript, so it can be dropped like any
   other application message; it is signed, though, so it cannot be
   forged.

Members can also publish mid-epoch checkpoints at a fixed message count
(every 100 messages) to detect problems before the epoch ends.

### Comparing

On receiving a checkpoint from member M, a client compares, per sender
S, its own chain against M's at the shorter of the two lengths:

- Same length, same hash: agreement.
- M has more than me: I am missing messages; ask (application-level
  resend request) or report.
- Same generation, different hash: S equivocated, or someone has a
  corrupted store. Both messages were signed by S, so this is evidence
  against S, if the signed contents are kept (see "needs").
- S's own count larger than what anyone received: the delivery service
  dropped S's last messages.

All of this is after-the-fact, application-level checking. It never
refuses a commit, so it cannot fork the group.

## Hooks used

- `Received::Application { epoch, sender, generation, data,
  authenticated_data }`, `Sent::generation`, `Outgoing::generation`.
- `Group::next_application_generation`, so a sender can put its own
  generation in `authenticated_data` before sending.
- `emls_extensions::content::AppAck` and `MessageRange` (reused type),
  `emls_extensions::register` with a `Component` for 0x8003 whose
  `ephemeral` checks that a checkpoint decodes and that `epoch` is the
  epoch the proposal is framed in.
- `Received::Commit::proposals` to read checkpoints carried in a commit.
- `Group::signature_key_in(epoch, leaf)` to attribute a past epoch's
  messages.
- `Group::application_evidence` and `protect::verify_application_evidence`,
  so a member can hand a third party both signed messages S sent under
  one generation as proof.

**needs:**

- Cross-sender order. MLS gives no order between application messages
  from different senders, and neither does this design; it checks
  per-sender completeness. Causal order (vector clocks in
  `authenticated_data`, as some systems do) is a separate design.

## What every member must enforce, and disagreement

Nothing is enforced at commit time beyond "a checkpoint proposal
decodes and names the right epoch", which all members judge alike. The
comparison is advisory. Two honest members can disagree for honest
reasons (one went offline), so the result is a warning to the user or a
resend request, not an action on the group.

## Threat model

- **Delivery service drops messages for some recipients.** Detected
  once a checkpoint from someone who got them reaches someone who did
  not. The delivery service can drop checkpoints too; the defence is
  that their absence is noticeable (one expected per epoch per member),
  and in option 1 they are in the transcript once committed.
- **Full partition.** If the delivery service isolates a member
  entirely, nothing inside MLS can tell it. A timer at the application
  level ("no message from anyone for an hour") is the only signal, and
  emls reads no clock, so it is the application's.
- **Sender equivocation.** Detected when two members compare hashes for
  the same generation.
- **Malicious member lies in its checkpoint.** It can claim it did not
  receive messages. That is indistinguishable from real loss and harms
  only the accuracy of the report; it cannot make others accept
  anything.
- **Privacy.** A checkpoint reveals per-sender message counts to whoever
  can read it. As a PublicMessage proposal, that is the delivery service
  too.

## Interop

Clients without support ignore checkpoint application messages (unknown
media type) and cannot process AppEphemeral 0x8003 if it is committed,
so either list 0x8003 in required `app_components` or never put
checkpoints in commits (option 2 only).

## Open questions

- How long to keep chains for past epochs, given that emls drops past
  epochs by `Policy::past_epochs` and `past_epoch_max_age`.
- Whether to hash the encrypted PrivateMessage instead of the
  plaintext; that would let a hub compare too, but ciphertexts differ by
  padding and reuse guard choices, so the plaintext is the better anchor.
- Whether AppAck itself should grow a hash field in the extensions
  draft.

## References

- RFC 9420, §9.1 (secret tree, generations), §8.2 (transcript hashes),
  §16.9.
- draft-ietf-mls-extensions-11, §6.1 (AppAck), §4.8 (AppEphemeral).
- IACR ePrint 2025/554 (cited by the emls source; not reviewed here).
- `crates/emls/src/group.rs` (`Received::Application`),
  `crates/emls/src/group/send.rs` (`Sent`, `Outgoing`),
  `crates/emls-extensions/src/content.rs` (`AppAck`).
