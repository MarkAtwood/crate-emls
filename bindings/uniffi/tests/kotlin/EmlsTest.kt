// The emls Kotlin bindings, exercised on the JVM through JNA.
//
// Alice creates a group and adds Bob through a KeyPackage; Bob joins from
// the Welcome. They exchange application messages both ways. Bob restarts,
// reloading his group from the parts his store holds, then commits an
// update, which Alice processes. Every change set is written to an
// in-memory store. The test checks that both members agree on the epoch
// authenticator, that each store holds what its group holds, and that a
// failing store, or a signer reporting another key, leaves the group
// unchanged.
//
// Alice signs with the built-in KeySigner; Bob signs in Kotlin through the
// JDK's Ed25519, a foreign implementation of the Signer interface that
// reports its public key, so his application messages are checked by
// comparing keys rather than by verifying the signature.
//
// The groups here check no credentials (CredentialRules.unverified());
// main ends with the credential tests of CredentialsTest.kt.
//
// run-kotlin-test.sh builds, generates the bindings, compiles and runs
// this file with CredentialsTest.kt; it exits non-zero on the first
// failed check.

import java.security.KeyPairGenerator
import java.security.PrivateKey
import java.security.Signature
import java.util.TreeMap
import uniffi.emls_uniffi.*

/** The time every operation runs at, in seconds since the Unix epoch. */
val NOW: ULong = 1_800_000_000UL

/** The mandatory-to-implement suite, with Ed25519 signatures. */
val SUITE: UShort = 0x0001u

fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }

fun unhex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(2 * it, 2 * it + 2).toInt(16).toByte() }

/**
 * Fails the test with `message` unless `condition` holds. Named apart
 * from `kotlin.check`, which throws IllegalStateException and prints
 * nothing.
 */
fun ok(condition: Boolean, message: String) {
    if (!condition) throw AssertionError(message)
    println("ok: $message")
}

/**
 * Fails the test with `message` unless `operation` throws an `E`, and
 * returns it, for its content to be checked too.
 */
inline fun <reified E : Throwable> throws(message: String, operation: () -> Unit): E {
    try {
        operation()
    } catch (e: Throwable) {
        if (e is E) {
            println("ok: $message")
            return e
        }
        throw AssertionError("$message: got $e", e)
    }
    throw AssertionError("$message: nothing was thrown")
}

/**
 * A store that applies every change set the way a database transaction
 * would, keeping each group's parts in a sorted map, and that can be made
 * to fail.
 */
class MemoryStore : ChangeWriter {
    private val groups = HashMap<String, TreeMap<String, ByteArray>>()
    val events = ArrayList<GroupEvent>()
    var failing = false

    override fun write(changes: ChangeSet, event: GroupEvent) {
        if (failing) throw CallbackException.Failed("disk full")
        if (changes.create && groups.containsKey(hex(changes.groupId))) {
            throw CallbackException.AlreadyExists()
        }
        val parts = groups.getOrPut(hex(changes.groupId)) { TreeMap() }
        if (changes.replace) parts.clear()
        for (change in changes.changes) {
            val value = change.value
            if (value == null) parts.remove(hex(change.key)) else parts[hex(change.key)] = value
        }
        events.add(event)
    }

    fun parts(groupId: ByteArray): List<Part> =
        groups[hex(groupId)]?.map { (k, v) -> Part(unhex(k), v) } ?: emptyList()

    /** Whether the store holds exactly the parts of `group`. */
    fun holds(group: Group): Boolean {
        val stored = parts(group.groupId()).associate { hex(it.key) to hex(it.value) }
        val live = group.parts().associate { hex(it.key) to hex(it.value) }
        return stored == live
    }
}

/**
 * A Signer implemented in Kotlin with the JDK's Ed25519. It reports
 * `reported` as its public key: its own key's, another (to test the
 * check), or null to have every signature verified in full.
 */
class JdkEd25519Signer(private val key: PrivateKey, private val reported: ByteArray?) : Signer {
    override fun sign(content: ByteArray): ByteArray {
        val s = Signature.getInstance("Ed25519")
        s.initSign(key)
        s.update(content)
        return s.sign()
    }

    override fun publicKey(): ByteArray? = reported
}

fun leaf(name: String, signatureKey: ByteArray) = LeafParams(
    cipherSuite = SUITE,
    credential = Credential.Basic(name.toByteArray()),
    signatureKey = signatureKey,
    lifetime = Lifetime(NOW - 3_600UL, NOW + 30UL * 86_400UL),
)

fun applicationData(received: Received): String {
    ok(received is Received.Application, "the message is application data")
    return String((received as Received.Application).data)
}

fun main() {
    val groupId = "kotlin-group".toByteArray()
    val aliceStore = MemoryStore()
    val bobStore = MemoryStore()
    val unverified = CredentialRules.unverified()

    val alice = KeySigner.generate(SUITE)
    val bobKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    // The X.509 SubjectPublicKeyInfo of an Ed25519 key ends with the raw
    // 32-byte key, which is what MLS carries.
    val bobPublic = bobKeys.public.encoded.takeLast(32).toByteArray()
    val bob = JdkEd25519Signer(bobKeys.private, bobPublic)

    // Alice creates the group and adds Bob through his KeyPackage.
    val aliceGroup = createGroup(NOW, groupId, leaf("alice", alice.signatureKey()), defaultPolicy(), unverified, alice, aliceStore)
    ok(aliceStore.events.last() == GroupEvent.GroupCreated, "creating the group wrote it")
    val kp = createKeyPackage(NOW, leaf("bob", bobPublic), unverified, bob)
    val add = aliceGroup.commit(NOW, CommitOptions(add = listOf(kp.keyPackage), wireFormat = WireFormat.PUBLIC_MESSAGE, welcomePerJoiner = true), alice, aliceStore)
    ok(aliceStore.events.last() is GroupEvent.CommitStaged, "the commit was staged before it was returned")
    aliceGroup.merge(add.staged, aliceStore)
    ok(add.welcome == null, "a Welcome per joiner replaces the combined one")
    val bobWelcome = add.joinerWelcomes.single()
    ok(bobWelcome.leaf == 1u && bobWelcome.keyPackageRef.contentEquals(kp.reference), "Bob's Welcome is listed for his leaf and KeyPackage")
    val welcome = bobWelcome.welcome
    ok(welcomeKeyPackageRefs(welcome).single().contentEquals(kp.reference), "the Welcome names Bob's KeyPackage")

    // Bob joins from the Welcome.
    val joined = joinGroup(NOW, welcome, kp.keyPackage, kp.`private`, null, defaultPolicy(), unverified, bobStore)
    var bobGroup = joined.group
    ok(joined.consumedKeyPackage!!.contentEquals(kp.reference), "joining consumed Bob's KeyPackage")
    ok(bobGroup.epoch() == 1UL && aliceGroup.epoch() == 1UL, "both are in epoch 1")
    ok(bobGroup.members().size == 2, "the group has two members")

    // Application messages, both ways.
    ok(aliceGroup.nextApplicationGeneration() == 0u, "Alice's next message will have generation 0")
    val hello = aliceGroup.sendApplication(NOW, "hello bob".toByteArray(), ByteArray(0), null, alice, aliceStore)
    ok(hello.generation == 0u, "Alice's first message has generation 0")
    ok(aliceGroup.nextApplicationGeneration() == 1u, "Alice's next message will have generation 1")
    val helloReceived = bobGroup.process(NOW, hello.message, bobStore)
    ok(applicationData(helloReceived) == "hello bob", "Bob reads Alice's message")
    ok((helloReceived as Received.Application).generation == 0u, "Bob sees the generation Alice sent")
    val reply = bobGroup.sendApplication(NOW, "hello alice".toByteArray(), ByteArray(0), Padding.StepFunction, bob, bobStore).message
    ok(reply.size >= hello.message.size + 16, "the step function pads Bob's reply")
    ok(applicationData(aliceGroup.process(NOW, reply, aliceStore)) == "hello alice", "Alice reads Bob's message")
    ok(alice.publicKey()!!.contentEquals(alice.signatureKey()), "the KeySigner reports its public key")

    // A signer that reports no key is verified in full, and still sends.
    val silent = JdkEd25519Signer(bobKeys.private, null)
    val quiet = bobGroup.sendApplication(NOW, "verified".toByteArray(), ByteArray(0), null, silent, bobStore).message
    ok(applicationData(aliceGroup.process(NOW, quiet, aliceStore)) == "verified", "Alice reads a fully verified message")

    // A signer that reports another key than Bob's leaf is refused before
    // anything is written, though its signature is Bob's.
    val unchanged = bobGroup.parts().map { hex(it.key) + hex(it.value) }
    val writes = bobStore.events.size
    val lying = JdkEd25519Signer(bobKeys.private, alice.signatureKey())
    throws<EmlsException.SignerFailed>("a signer reporting another key is reported as SignerFailed") {
        bobGroup.sendApplication(NOW, "refused".toByteArray(), ByteArray(0), null, lying, bobStore)
    }
    ok(
        bobGroup.parts().map { hex(it.key) + hex(it.value) } == unchanged && bobStore.events.size == writes,
        "the refused send left Bob's group and store unchanged",
    )

    // A failed write leaves the group as it was, and nothing to send.
    val before = bobGroup.parts().map { hex(it.key) + hex(it.value) }
    bobStore.failing = true
    try {
        bobGroup.sendApplication(NOW, "lost".toByteArray(), ByteArray(0), null, bob, bobStore)
        throw AssertionError("a failed write must fail the send")
    } catch (e: EmlsException.StoreFailed) {
        ok(e.reason == "disk full", "a failed write is reported as StoreFailed")
    }
    bobStore.failing = false
    ok(bobGroup.parts().map { hex(it.key) + hex(it.value) } == before, "a failed write left Bob's group unchanged")
    ok(aliceStore.holds(aliceGroup) && bobStore.holds(bobGroup), "each store holds its group")

    // Bob restarts: his group comes back from his store.
    bobGroup.close()
    bobGroup = loadGroup(bobStore.parts(groupId), unverified)
    ok(bobGroup.epoch() == 1UL, "Bob's reloaded group is in epoch 1")

    // Bob commits an update; Alice processes it.
    val update = bobGroup.commit(NOW, CommitOptions(wireFormat = WireFormat.PUBLIC_MESSAGE), bob, bobStore)
    val merged = bobGroup.merge(update.staged, bobStore)
    ok(merged is Received.Commit && merged.epoch == 2UL, "Bob merged his update into epoch 2")
    ok((merged as Received.Commit).uncommitted.isEmpty(), "no cached proposal was left out")
    val processed = aliceGroup.process(NOW, update.commit, aliceStore)
    ok(processed is Received.Commit && processed.epoch == 2UL, "Alice processed Bob's update into epoch 2")
    ok(aliceGroup.epochAuthenticator().contentEquals(bobGroup.epochAuthenticator()), "the epoch authenticators match")
    val label = "exporter".toByteArray()
    ok(
        aliceGroup.exportSecret(label, ByteArray(0), 32u).contentEquals(bobGroup.exportSecret(label, ByteArray(0), 32u)),
        "the exported secrets match",
    )

    // Messages flow in the new epoch, and a repeated commit is refused.
    val after = bobGroup.sendApplication(NOW, "after the update".toByteArray(), ByteArray(0), null, bob, bobStore).message
    ok(applicationData(aliceGroup.process(NOW, after, aliceStore)) == "after the update", "Alice reads Bob's message from epoch 2")
    try {
        aliceGroup.process(NOW, update.commit, aliceStore)
        throw AssertionError("a commit processed twice must fail")
    } catch (e: EmlsException.Check) {
        ok(e.check == "DuplicateCommit", "a repeated commit is a DuplicateCommit check")
    }
    ok(aliceStore.holds(aliceGroup) && bobStore.holds(bobGroup), "each store still holds its group")

    // Bob rotates his signature key in an Update, signed by his old key,
    // with the new leaf signed by a new JDK key; Alice commits it.
    val bobNextKeys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()
    val bobNext = JdkEd25519Signer(bobNextKeys.private, bobNextKeys.public.encoded.takeLast(32).toByteArray())
    val rotation = bobGroup.proposeUpdateWithNewKey(NOW, WireFormat.PRIVATE_MESSAGE, bob, bobNext, bobStore)
    ok(aliceGroup.process(NOW, rotation.message, aliceStore) is Received.Proposal, "Alice caches Bob's new key")
    val rotated = aliceGroup.commit(NOW, CommitOptions(wireFormat = WireFormat.PUBLIC_MESSAGE), alice, aliceStore)
    aliceGroup.merge(rotated.staged, aliceStore)
    bobGroup.process(NOW, rotated.commit, bobStore)
    val newKey = bobGroup.sendApplication(NOW, "new key".toByteArray(), ByteArray(0), null, bobNext, bobStore).message
    ok(applicationData(aliceGroup.process(NOW, newKey, aliceStore)) == "new key", "Alice reads Bob's message signed by his new key")
    throws<EmlsException.SignerFailed>("Bob's old key is refused as SignerFailed") {
        bobGroup.sendApplication(NOW, "old key".toByteArray(), ByteArray(0), null, bob, bobStore)
    }

    // Alice rotates her key in her own commit.
    val aliceNext = KeySigner.generate(SUITE)
    val aliceRotation = aliceGroup.commitWithNewKey(NOW, CommitOptions(wireFormat = WireFormat.PUBLIC_MESSAGE), alice, aliceNext, aliceStore)
    aliceGroup.merge(aliceRotation.staged, aliceStore)
    bobGroup.process(NOW, aliceRotation.commit, bobStore)
    val aliceNew = aliceGroup.sendApplication(NOW, "rotated".toByteArray(), ByteArray(0), null, aliceNext, aliceStore).message
    ok(applicationData(bobGroup.process(NOW, aliceNew, bobStore)) == "rotated", "Bob reads Alice's message signed by her new key")

    // Under the default policy no past epoch expires by age.
    val writesBefore = aliceStore.events.size
    aliceGroup.expirePastEpochs(NOW + 365UL * 86_400UL, aliceStore)
    ok(aliceStore.events.size == writesBefore, "nothing expires without an age bound")
    ok(aliceStore.holds(aliceGroup) && bobStore.holds(bobGroup), "each store holds its rotated group")
    aliceNext.close()

    aliceGroup.close()
    bobGroup.close()
    alice.close()
    credentialTests()
    println("PASS: ${aliceStore.events.size + bobStore.events.size} change sets written")
}
