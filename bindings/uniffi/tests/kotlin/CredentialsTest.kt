// Credential verification from Kotlin: the built-in X.509 rules over a
// trust anchor, and a CredentialVerifier implemented in Kotlin with the
// JDK's PKIX validator.
//
// Certificates come from the JDK's keytool, run in a temporary directory:
// an Ed25519 CA issues Ed25519 end-entity certificates for the members'
// MLS signature keys, valid from mid-2026 to mid-2027, around NOW (one
// joiner's from mid-2027, after the others have expired). Each
// member signs with the private key keytool generated, through
// JdkEd25519Signer. A second CA plays a stranger the group must refuse.
//
// EmlsTest.kt's main calls credentialTests(); it shares that file's
// helpers (NOW, SUITE, check, MemoryStore, JdkEd25519Signer).

import java.io.File
import java.nio.file.Files
import java.security.KeyStore
import java.security.PrivateKey
import java.security.cert.CertPathValidator
import java.security.cert.CertificateFactory
import java.security.cert.PKIXParameters
import java.security.cert.TrustAnchor
import java.security.cert.X509Certificate
import java.util.Date
import uniffi.emls_uniffi.*

/** keytool's store password; the stores are temporary. */
const val STORE_PASSWORD = "changeit"

/** A member's X.509 identity: its certificate chain and private key. */
class X509Member(val certificate: ByteArray, privateKey: PrivateKey) {
    /** The raw Ed25519 public key, which ends the SubjectPublicKeyInfo. */
    val publicKey: ByteArray = (
        CertificateFactory.getInstance("X.509").generateCertificate(certificate.inputStream()) as X509Certificate
        ).publicKey.encoded.takeLast(32).toByteArray()
    val signer = JdkEd25519Signer(privateKey, publicKey)

    /** The leaf parameters, with a lifetime around `at`. */
    fun leaf(at: ULong = NOW) = LeafParams(
        cipherSuite = SUITE,
        credential = Credential.X509(listOf(certificate)),
        signatureKey = publicKey,
        lifetime = Lifetime(at - 3_600UL, at + 30UL * 86_400UL),
    )
}

/**
 * A CA made with keytool: a self-signed Ed25519 certificate named
 * `caName`, kept with the members' keys in a PKCS#12 store in a temporary
 * directory that `close` deletes.
 */
class KeytoolCa(private val caName: String) : AutoCloseable {
    private val dir: File = Files.createTempDirectory("emls-pki").toFile()
    private val store = File(dir, "pki.p12")
    private val keytool = File(File(System.getProperty("java.home"), "bin"), "keytool").path

    init {
        keytool("-genkeypair", "-alias", "ca", "-keyalg", "Ed25519", "-dname", caName,
            "-ext", "bc:c", "-startdate", "2026/01/01 00:00:00", "-validity", "3650")
    }

    /** The CA's certificate, DER-encoded: the trust anchor. */
    val certificate: ByteArray = keytool("-exportcert", "-alias", "ca")

    /**
     * Issues an end-entity certificate for a new key named `name`, valid
     * for a year from `start` (keytool's yyyy/MM/dd HH:mm:ss).
     */
    fun issue(name: String, start: String = "2026/06/01 00:00:00"): X509Member {
        keytool("-genkeypair", "-alias", name, "-keyalg", "Ed25519", "-dname", "CN=$name")
        val request = keytool("-certreq", "-alias", name)
        val certificate = keytool("-gencert", "-alias", "ca", "-startdate", start,
            "-validity", "365", "-ext", "ku:c=digitalSignature", "-ext", "san=uri:mls:$name", input = request)
        val keys = KeyStore.getInstance("PKCS12")
        store.inputStream().use { keys.load(it, STORE_PASSWORD.toCharArray()) }
        return X509Member(certificate, keys.getKey(name, STORE_PASSWORD.toCharArray()) as PrivateKey)
    }

    /** Runs keytool on the store with `args`, and returns its output. */
    private fun keytool(vararg args: String, input: ByteArray? = null): ByteArray {
        val command = listOf(keytool) + args + listOf("-keystore", store.path, "-storetype", "PKCS12",
            "-storepass", STORE_PASSWORD, "-noprompt")
        val process = ProcessBuilder(command).redirectError(ProcessBuilder.Redirect.INHERIT).start()
        process.outputStream.use { if (input != null) it.write(input) }
        val output = process.inputStream.readBytes()
        if (process.waitFor() != 0) throw AssertionError("keytool ${args.first()} failed")
        return output
    }

    override fun close() {
        dir.deleteRecursively()
    }
}

/**
 * A CredentialVerifier in Kotlin: the JDK's PKIX validator, trusting
 * `anchor`, without revocation checks. Any exception it throws, such as a
 * CertPathValidatorException, refuses the credential. It records the
 * origin of every check.
 *
 * Applications copy this, so it handles time as every verifier must, or
 * the group forks or cannot be joined:
 * - the leaves of a tree a client joins (TREE), and external senders,
 *   whose checks look the same at a join, entered the group earlier and
 *   may have expired since, so their validity is not checked again: the
 *   chain is validated at a time all its certificates were valid;
 * - other credentials must be valid at the time emls passes, give or take
 *   `graceSecs`, since members process one commit at different times.
 */
class PkixVerifier(anchor: ByteArray, private val graceSecs: Long = 300) : CredentialVerifier {
    private val factory = CertificateFactory.getInstance("X.509")
    private val anchors = setOf(TrustAnchor(factory.generateCertificate(anchor.inputStream()) as X509Certificate, null))
    val origins = ArrayList<LeafOrigin>()

    private fun certificates(credential: Credential): List<X509Certificate> {
        val chain = (credential as? Credential.X509)?.certificates
            ?: throw CallbackException.Failed("only X.509 credentials are accepted")
        return chain.map { factory.generateCertificate(it.inputStream()) as X509Certificate }
    }

    override fun verify(credential: Credential, signatureKey: ByteArray, check: LeafCheck) {
        origins.add(check.origin)
        val chain = certificates(credential)
        // The period in which every certificate of the chain is valid.
        val from = chain.maxOf { it.notBefore.time }
        val until = chain.minOf { it.notAfter.time }
        if (from > until) throw CallbackException.Failed("a chain whose certificates are never valid together")
        val at = when (check.origin) {
            LeafOrigin.TREE, LeafOrigin.RECEIVED_EXTERNAL_SENDER -> from
            else -> {
                val now = check.now.toLong() * 1000
                val grace = graceSecs * 1000
                if (now < from - grace || now > until + grace) {
                    throw CallbackException.Failed("a certificate outside its validity period")
                }
                now.coerceIn(from, until)
            }
        }
        val parameters = PKIXParameters(anchors).apply {
            isRevocationEnabled = false
            date = Date(at)
        }
        CertPathValidator.getInstance("PKIX").validate(factory.generateCertPath(chain), parameters)
    }

    override fun successor(old: Credential, new: Credential, check: LeafCheck) {
        if (certificates(old).first().subjectX500Principal != certificates(new).first().subjectX500Principal) {
            throw CallbackException.Failed("a certificate for another subject")
        }
    }
}

/** Runs `operation` and returns the AddOnRule refusal it fails with. */
fun refusal(operation: () -> Unit): String {
    try {
        operation()
    } catch (e: EmlsException.Check) {
        if (e.check == "AddOnRule") return e.detail
        throw AssertionError("expected an AddOnRule refusal, got ${e.check}")
    }
    throw AssertionError("expected an AddOnRule refusal")
}

/**
 * Alice creates a group under `rules` and adds Bob, who joins under the
 * same rules; they exchange a message. Returns Alice's group and store.
 */
fun x509Group(rules: CredentialRules, alice: X509Member, bob: X509Member): Pair<Group, MemoryStore> {
    val aliceStore = MemoryStore()
    val bobStore = MemoryStore()
    val group = createGroup(NOW, "x509-group".toByteArray(), alice.leaf(), defaultPolicy(), rules, alice.signer, aliceStore)
    val kp = createKeyPackage(NOW, bob.leaf(), rules, bob.signer)
    val add = group.commit(NOW, CommitOptions(add = listOf(kp.keyPackage), wireFormat = WireFormat.PUBLIC_MESSAGE), alice.signer, aliceStore)
    group.merge(add.staged, aliceStore)
    val bobGroup = joinGroup(NOW, add.welcome!!, kp.keyPackage, kp.`private`, null, defaultPolicy(), rules, bobStore).group
    val hello = group.sendApplication(NOW, "hello".toByteArray(), ByteArray(0), null, alice.signer, aliceStore)
    ok(applicationData(bobGroup.process(NOW, hello.message, bobStore)) == "hello", "Bob reads Alice in an X.509 group")
    bobGroup.close()
    return Pair(group, aliceStore)
}

fun credentialTests() {
    KeytoolCa("CN=Kotlin Test CA").use { ca ->
        KeytoolCa("CN=Kotlin Test CA").use { stranger ->
            val alice = ca.issue("alice")
            val bob = ca.issue("bob")
            val eve = stranger.issue("eve")

            // The built-in X.509 rules, trusting the CA.
            val builtIn = CredentialRules.x509(listOf(ca.certificate), 300UL)
            val (group, _) = x509Group(builtIn, alice, bob)
            ok(group.members().size == 2, "the built-in X.509 rules admit members certified by the anchor")
            group.close()
            ok(
                refusal { createKeyPackage(NOW, eve.leaf(), builtIn, eve.signer) }.contains("trust anchor"),
                "the built-in rules refuse a certificate from another CA of the same name",
            )
            val basic = KeySigner.generate(SUITE)
            ok(
                refusal { createKeyPackage(NOW, leaf("mallory", basic.signatureKey()), builtIn, basic) }.contains("not x509"),
                "the built-in rules refuse a basic credential",
            )
            ok(
                refusal { createKeyPackage(NOW + 365UL * 86_400UL, alice.leaf(NOW + 365UL * 86_400UL), builtIn, alice.signer) }.contains("validity"),
                "the built-in rules refuse an expired certificate",
            )
            val malformed = throws<EmlsException.InvalidArgument>("a malformed trust anchor is an invalid argument") {
                CredentialRules.x509(listOf(ByteArray(3)), 0UL)
            }
            ok(malformed.reason.contains("trust anchor 0 is malformed"), "the invalid argument names the anchor")

            // A verifier in Kotlin, with the JDK's PKIX validator.
            val pkix = PkixVerifier(ca.certificate)
            val kotlinRules = CredentialRules.withVerifier(pkix)
            val (pkixGroup, aliceStore) = x509Group(kotlinRules, alice, bob)
            for (origin in listOf(LeafOrigin.NEW_GROUP, LeafOrigin.KEY_PACKAGE, LeafOrigin.ADD, LeafOrigin.TREE)) {
                ok(origin in pkix.origins, "the Kotlin verifier was asked about a credential of origin $origin")
            }

            // Eve's KeyPackage, made without checks, is refused when Alice
            // commits it: the PKIX exception becomes the refusal, and the
            // group and store are unchanged.
            val eveKp = createKeyPackage(NOW, eve.leaf(), CredentialRules.unverified(), eve.signer)
            val epoch = pkixGroup.epoch()
            val writes = aliceStore.events.size
            val reason = refusal {
                pkixGroup.commit(NOW, CommitOptions(add = listOf(eveKp.keyPackage), wireFormat = WireFormat.PUBLIC_MESSAGE), alice.signer, aliceStore)
            }
            ok(reason.contains("CertPathValidatorException"), "the exception the Kotlin verifier threw is the refusal's detail")
            ok(pkixGroup.epoch() == epoch && aliceStore.events.size == writes, "the refused commit left the group and store unchanged")

            // The Kotlin verifier's grace period: Alice's certificate is
            // accepted a little after it expires, and refused later.
            val aliceUntil = (CertificateFactory.getInstance("X.509")
                .generateCertificate(alice.certificate.inputStream()) as X509Certificate).notAfter.time.toULong() / 1000UL
            // A refusal here throws, failing the test.
            createKeyPackage(aliceUntil + 100UL, alice.leaf(aliceUntil + 100UL), kotlinRules, alice.signer)
            println("ok: the Kotlin verifier accepts a certificate within its grace period")
            ok(
                refusal { createKeyPackage(aliceUntil + 1_000UL, alice.leaf(aliceUntil + 1_000UL), kotlinRules, alice.signer) }
                    .contains("validity period"),
                "the Kotlin verifier refuses a certificate past its grace period",
            )

            // Carol, certified later, joins once Alice's and Bob's
            // certificates have expired: the Kotlin verifier does not check
            // the validity of the leaves already in the tree.
            val later = aliceUntil + 60UL * 86_400UL
            val carol = ca.issue("carol", "2027/06/01 00:00:00")
            val carolKp = createKeyPackage(later, carol.leaf(later), kotlinRules, carol.signer)
            val addCarol = pkixGroup.commit(
                later,
                CommitOptions(add = listOf(carolKp.keyPackage), forcePath = false, wireFormat = WireFormat.PUBLIC_MESSAGE),
                alice.signer,
                aliceStore,
            )
            val carolGroup = joinGroup(later, addCarol.welcome!!, carolKp.keyPackage, carolKp.`private`, null, defaultPolicy(), kotlinRules, MemoryStore()).group
            ok(carolGroup.members().size == 3, "the Kotlin verifier lets Carol join a tree of expired certificates")
            carolGroup.close()
            pkixGroup.close()
        }
    }
}
