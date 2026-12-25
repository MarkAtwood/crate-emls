// A line-oriented driver for vitorpamplona/mls-kmp (Kotlin Multiplatform,
// driven here through its JVM jar), so that Rust tests can use it as an
// interoperability oracle. It speaks the same protocol as the bcmls, ts-mls,
// MLSpp and tmc/mls drivers, with the same commands.
//
// Each request is one line: a command and its arguments, binary values in
// hex ("-" for none). Each reply is one line: "ok" and words, or "err" and a
// message. Clients are named; each holds its latest KeyPackage with its
// private keys and its group. A commit the client sends is staged in the
// group (MlsGroup.stageCommit) until "merge".
//
// The driver itself reads no clock and draws no randomness beyond asking
// mls-kmp for keys. mls-kmp reads the system clock in two places: the
// default of each group's lifetime clock (MlsGroup.clock, which the driver
// replaces with a constant as soon as it holds the group), and the lifetime
// it stamps on a KeyPackage-sourced leaf when given none, which
// MlsGroup.create cannot be given: a group creator's leaf is valid for 84
// days from the clock until its first commit replaces it. The driver gives
// every KeyPackage a lifetime from 0 to 2^64 - 1, as emls's leaves have.

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;

import com.vitorpamplona.mls.codec.TlsReader;
import com.vitorpamplona.mls.crypto.MlsCryptoProvider;
import com.vitorpamplona.mls.framing.MlsMessage;
import com.vitorpamplona.mls.framing.WireFormat;
import com.vitorpamplona.mls.group.MlsGroup;
import com.vitorpamplona.mls.group.MlsGroupPolicy;
import com.vitorpamplona.mls.group.ProcessedMessage;
import com.vitorpamplona.mls.group.WireFormatPolicy;
import com.vitorpamplona.mls.messages.CommitResult;
import com.vitorpamplona.mls.messages.ExternalJoinResult;
import com.vitorpamplona.mls.messages.KeyPackageBundle;
import com.vitorpamplona.mls.messages.Proposal;
import com.vitorpamplona.mls.tree.Capabilities;
import com.vitorpamplona.mls.tree.Credential;
import com.vitorpamplona.mls.tree.Lifetime;

public final class Driver
{
    /** The only cipher suite mls-kmp implements: MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519. */
    private static final int SUITE = 1;

    /**
     * A lifetime from 0 to 2^64 - 1: mls-kmp compares lifetimes as unsigned
     * (GroupValidation.lifetimeCovers), so -1 is the largest uint64.
     */
    private static final Lifetime FOREVER = new Lifetime(0L, -1L);

    /**
     * The time every group's lifetime clock reports, in Unix seconds. Every
     * leaf the tests add is valid at every time, so its value decides
     * nothing; emls's tests use the same.
     */
    private static final long NOW = 1L;

    /**
     * The policy a client runs under unless asked otherwise: RFC 9420's
     * rules and nothing more, sending handshake messages as PublicMessages
     * and accepting both wire formats.
     */
    private static final MlsGroupPolicy POLICY = MlsGroupPolicy.Companion.getPermissive();

    /**
     * The policy of a client created with the "ciphertext" flag: POLICY,
     * but sending every handshake message as a PrivateMessage (mls-kmp's
     * MIXED_CIPHERTEXT, which still accepts both wire formats).
     */
    private static final MlsGroupPolicy CIPHERTEXT_POLICY = new MlsGroupPolicy()
    {
        @Override
        public WireFormatPolicy getWireFormatPolicy()
        {
            return WireFormatPolicy.Companion.getMIXED_CIPHERTEXT();
        }
    };

    /** The SelfRemove proposal type, draft-ietf-mls-extensions §6.3. */
    private static final int SELF_REMOVE = 0x000A;

    /** A malformed request or an impossible state, reported as "err". */
    private static final class Refused extends Exception
    {
        /** The serialization version; the driver never serializes one. */
        private static final long serialVersionUID = 1L;

        /** Refuses with `message`. */
        Refused(String message)
        {
            super(message);
        }
    }

    /** One named client. */
    private static final class Client
    {
        /** The name, the basic credential's identity. */
        final String name;

        /** The latest KeyPackage with its private keys, once generated. */
        KeyPackageBundle keyPackage;

        /** The group, once created or joined; null again once removed. */
        MlsGroup group;

        /** The policy its groups run under. */
        final MlsGroupPolicy policy;

        /** The capabilities of its leaves. */
        final Capabilities capabilities;

        /**
         * A client named `name`, in no group yet, with `policy` and leaf
         * `capabilities`.
         */
        Client(String name, MlsGroupPolicy policy, Capabilities capabilities)
        {
            this.name = name;
            this.policy = policy;
            this.capabilities = capabilities;
        }

        /** The basic credential's identity. */
        byte[] identity()
        {
            return name.getBytes(StandardCharsets.UTF_8);
        }

        /** The client's group, or a refusal if it is in none. */
        MlsGroup inGroup() throws Refused
        {
            if (group == null)
            {
                throw new Refused("the client is in no group");
            }
            return group;
        }

        /**
         * Enters `g`, replacing its lifetime clock with the constant NOW so
         * that mls-kmp reads no clock from here on.
         */
        void enter(MlsGroup g)
        {
            // WORKAROUND: mls-kmp offers no supported way to give a group a
            // time; MlsGroup.clock is marked @InternalMlsApi, for its own
            // tests. Java does not see Kotlin's opt-in marker, so the driver
            // sets it like any property. Remove this if mls-kmp ever takes
            // the time as a parameter.
            g.setClock(() -> NOW);
            group = g;
        }

        /**
         * Generates a KeyPackage, kept with its private keys as the client's
         * latest: a fresh signature key, the client's capabilities (by
         * default mls-kmp's: MLS 1.0, suite 1, the basic credential, plus one
         * random GREASE value per list, RFC 9420 Section 13.5) and a lifetime
         * from 0 to 2^64 - 1.
         */
        KeyPackageBundle newKeyPackage()
        {
            keyPackage = MlsGroup.Companion.createKeyPackage(identity(), policy, null,
                Collections.emptyList(), capabilities, Collections.emptyList(), FOREVER);
            return keyPackage;
        }
    }

    /** The named clients. */
    private static final Map<String, Client> clients = new HashMap<>();

    /** Encodes hex, "-" for nothing. */
    private static String hex(byte[] b)
    {
        return b == null || b.length == 0 ? "-" : HexFormat.of().formatHex(b);
    }

    /** Decodes hex, "-" for nothing. */
    private static byte[] unhex(String s)
    {
        return s.equals("-") ? new byte[0] : HexFormat.of().parseHex(s);
    }

    /** The i-th word of a request, or a refusal if it has fewer. */
    private static String word(String[] w, int i) throws Refused
    {
        if (i >= w.length)
        {
            throw new Refused("malformed request: missing argument " + i);
        }
        return w[i];
    }

    /** The i-th word of a request, or `fallback` if there is none. */
    private static String wordOr(String[] w, int i, String fallback)
    {
        return i < w.length ? w[i] : fallback;
    }

    /** Parses a wire-format word, "public" or "private". */
    private static WireFormat wire(String word) throws Refused
    {
        switch (word)
        {
        case "public":
            return WireFormat.PUBLIC_MESSAGE;
        case "private":
            return WireFormat.PRIVATE_MESSAGE;
        default:
            throw new Refused("malformed request: unknown wire format " + word);
        }
    }

    /** Decodes an MLSMessage from hex and returns its payload, checking its wire format. */
    private static byte[] payload(String s, WireFormat want) throws Refused
    {
        byte[] b = unhex(s);
        MlsMessage m = MlsMessage.Companion.decodeTls(new TlsReader(b, 0, b.length));
        if (m.getWireFormat() != want)
        {
            throw new Refused("unexpected wire format " + m.getWireFormat());
        }
        return m.getPayload();
    }

    /** Wraps a KeyPackage in an MLSMessage. */
    private static byte[] keyPackageMessage(KeyPackageBundle kp)
    {
        return new MlsMessage(MlsMessage.MLS_VERSION_10, WireFormat.KEY_PACKAGE, kp.getKeyPackage().toTlsBytes())
            .toTlsBytes();
    }

    /** The client named `name`. */
    private static Client lookup(String name) throws Refused
    {
        Client c = clients.get(name);
        if (c == null)
        {
            throw new Refused("no client " + name);
        }
        return c;
    }

    /**
     * Commits everything the client's pending pool holds, staging the commit
     * until "merge": the client's own proposals by value and everyone
     * else's by reference (mls-kmp's rule), with a path whenever the commit
     * holds anything but a SelfRemove. Returns the commit and the Welcome
     * ("-" if it adds no one); the Welcome's GroupInfo carries the ratchet
     * tree.
     */
    private static List<String> commit(MlsGroup g, String wireWord) throws Refused
    {
        CommitResult r = g.stageCommit(new byte[0], wire(wireWord), true, 0);
        return List.of(hex(r.getFramedCommitBytes()), hex(r.getWelcomeBytes()));
    }

    /**
     * Sends `p`, already in the client's pending pool, as the wire-format
     * word asks; mls-kmp keeps the proposal with the AuthenticatedContent it
     * was sent in, so a commit naming it resolves without an echo.
     */
    private static List<String> propose(MlsGroup g, Proposal p, String wireWord) throws Refused
    {
        return List.of(hex(g.proposalMessage(p, wire(wireWord), new byte[0], 0)));
    }

    /**
     * Processes a framed message in the client's group and returns the
     * words of the reply: "application" and the data, "proposal", "commit"
     * and the new epoch, or "removed". mls-kmp applies a commit atomically:
     * one it refuses leaves the group as it was.
     */
    private static List<String> handle(Client c, String s) throws Refused
    {
        MlsGroup g = c.inGroup();
        long before = g.getEpoch();
        ProcessedMessage m = g.processMessage(unhex(s));
        if (m instanceof ProcessedMessage.Application a)
        {
            return List.of("application", hex(a.getMessage().getContent()));
        }
        if (m instanceof ProcessedMessage.StagedProposal)
        {
            if (g.getEpoch() != before)
            {
                throw new Refused("mls-kmp moved to a new epoch on a proposal");
            }
            return List.of("proposal");
        }
        if (m instanceof ProcessedMessage.AppliedCommit commit)
        {
            if (commit.getRemovedSelf())
            {
                c.group = null;
                return List.of("removed");
            }
            if (g.getEpoch() != before + 1)
            {
                throw new Refused("mls-kmp did not move to the next epoch on a commit");
            }
            return List.of("commit", Long.toString(g.getEpoch()));
        }
        throw new Refused("unexpected processing result " + m);
    }

    /** Runs one request and returns the words of the reply after "ok". */
    private static List<String> run(String[] w) throws Exception
    {
        String command = word(w, 0);
        String name = word(w, 1);
        if (command.equals("verify-label"))
        {
            // VerifyWithLabel (RFC 9420 section 5.1.2) with no client and
            // no group, so that a signature implementations may judge
            // differently can be put to each in isolation. mls-kmp
            // prepends "MLS 1.0 " itself, so the label arrives without it.
            int suite = Integer.parseInt(word(w, 1));
            if (suite != SUITE)
            {
                throw new Refused("mls-kmp implements cipher suite 1 only, not " + suite);
            }
            boolean ok = MlsCryptoProvider.INSTANCE.verifyWithLabel(unhex(word(w, 2)), word(w, 3),
                unhex(word(w, 4)), unhex(word(w, 5)));
            return List.of(Boolean.toString(ok));
        }
        if (command.equals("client"))
        {
            int suite = Integer.parseInt(word(w, 2));
            if (suite != SUITE)
            {
                throw new Refused("mls-kmp implements cipher suite 1 only, not " + suite);
            }
            // Flags: "selfremove" lists the SelfRemove proposal type in the
            // client's leaves; "ciphertext" sends handshake messages as
            // PrivateMessages.
            MlsGroupPolicy policy = POLICY;
            List<Integer> proposals = List.of();
            for (int i = 3; i < w.length; i++)
            {
                switch (w[i])
                {
                case "selfremove":
                    proposals = List.of(SELF_REMOVE);
                    break;
                case "ciphertext":
                    policy = CIPHERTEXT_POLICY;
                    break;
                default:
                    throw new Refused("malformed request: unknown client flag " + w[i]);
                }
            }
            Capabilities capabilities = new Capabilities(List.of(1), List.of(SUITE), List.of(), proposals,
                List.of(Credential.CREDENTIAL_TYPE_BASIC));
            clients.put(name, new Client(name, policy, capabilities));
            return List.of();
        }
        Client c = lookup(name);
        switch (command)
        {
        case "keypackage":
            return List.of(hex(keyPackageMessage(c.newKeyPackage())));
        case "create":
            c.enter(MlsGroup.Companion.create(c.identity(), null, Collections.emptyList(),
                Collections.emptyList(), c.policy, c.capabilities, null, unhex(word(w, 2))));
            return List.of();
        case "join":
        {
            if (c.keyPackage == null)
            {
                throw new Refused("the client has no KeyPackage");
            }
            byte[] welcome = unhex(word(w, 2));
            payload(word(w, 2), WireFormat.WELCOME);
            c.enter(MlsGroup.Companion.processWelcome(welcome, c.keyPackage, c.policy, null, id -> null));
            return List.of(Long.toString(c.group.getEpoch()));
        }
        case "add":
        {
            MlsGroup g = c.inGroup();
            g.proposeAdd(payload(word(w, 2), WireFormat.KEY_PACKAGE));
            return commit(g, wordOr(w, 3, "private"));
        }
        case "remove":
        {
            MlsGroup g = c.inGroup();
            g.proposeRemove(Integer.parseInt(word(w, 2)));
            return commit(g, wordOr(w, 3, "private"));
        }
        case "commit":
            return commit(c.inGroup(), wordOr(w, 2, "private"));
        case "merge":
        {
            MlsGroup g = c.inGroup();
            if (!g.getHasPendingCommit())
            {
                throw new Refused("the client has no commit to merge");
            }
            g.mergePendingCommit();
            return List.of(Long.toString(g.getEpoch()));
        }
        case "handle":
            return handle(c, word(w, 2));
        case "send":
            return List.of(hex(c.inGroup().encrypt(unhex(word(w, 2)), new byte[0], 0)));
        case "update":
        {
            // mls-kmp's one Update is a fresh leaf with a new encryption key
            // and a new signature key; the client keeps both until a commit
            // settles the proposal.
            MlsGroup g = c.inGroup();
            return propose(g, g.proposeSigningKeyRotation(), wordOr(w, 2, "public"));
        }
        case "propose-remove":
        {
            MlsGroup g = c.inGroup();
            return propose(g, g.proposeRemove(Integer.parseInt(word(w, 2))), wordOr(w, 3, "public"));
        }
        case "self-remove":
            // A SelfRemove, in the wire format the client's policy sends
            // (draft-ietf-mls-extensions §6.3), kept in its own pool.
            return List.of(hex(c.inGroup().buildSelfRemoveProposalMessage().getFirst()));
        case "state":
        {
            MlsGroup g = c.inGroup();
            byte[] exported = g.exporterSecret("interop", "ctx".getBytes(StandardCharsets.UTF_8), 32);
            return List.of(Long.toString(g.getEpoch()), hex(g.getEpochAuthenticator()), hex(exported));
        }
        case "group-info":
            return List.of(hex(c.inGroup().groupInfoMessage(true)));
        case "external-join":
        {
            byte[] groupInfo = unhex(word(w, 2));
            payload(word(w, 2), WireFormat.GROUP_INFO);
            ExternalJoinResult r = MlsGroup.Companion.externalJoin(groupInfo, c.identity(), null, c.policy,
                c.capabilities, Collections.emptyList(), null, null, Collections.emptyList(), new byte[0]);
            c.enter(r.getGroup());
            return List.of(hex(r.getFramedCommitBytes()));
        }
        default:
            throw new Refused("malformed request: unknown command " + command);
        }
    }

    /** Answers requests from standard input, one line each, until it ends. */
    public static void main(String[] args) throws Exception
    {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = new PrintStream(System.out, false, StandardCharsets.UTF_8);
        String line;
        while ((line = in.readLine()) != null)
        {
            String reply;
            try
            {
                List<String> words = run(line.trim().split("\\s+"));
                StringBuilder b = new StringBuilder("ok");
                for (String word : words)
                {
                    b.append(' ').append(word);
                }
                reply = b.toString();
            }
            catch (Refused e)
            {
                reply = "err " + e.getMessage();
            }
            catch (RuntimeException e)
            {
                // mls-kmp refuses with Kotlin's require and check, which
                // throw IllegalArgumentException and IllegalStateException.
                reply = "err " + e.getClass().getSimpleName() + ": " + e.getMessage();
            }
            out.println(reply.replace('\n', ' '));
            out.flush();
        }
    }
}
