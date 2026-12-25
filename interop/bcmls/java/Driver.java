// A line-oriented driver for Bouncy Castle's MLS client (bcmls), so that
// Rust tests can use it as an interoperability oracle.
//
// Each request is one line: a command and its arguments, binary values in
// hex. Each reply is one line: "ok" and hex values, or "err" and a message.
// Clients are named; each holds a signature key, its latest KeyPackage's
// private keys, its group, the next group of a commit it sent until
// that commit is merged or echoed back, and the Tombstone of a ReInit
// commit it has followed.

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.bouncycastle.crypto.AsymmetricCipherKeyPair;
import org.bouncycastle.mls.TreeKEM.LeafIndex;
import org.bouncycastle.mls.TreeKEM.LeafNode;
import org.bouncycastle.mls.TreeKEM.LifeTime;
import org.bouncycastle.mls.codec.Capabilities;
import org.bouncycastle.mls.codec.ContentType;
import org.bouncycastle.mls.codec.Credential;
import org.bouncycastle.mls.codec.Extension;
import org.bouncycastle.mls.codec.KeyPackage;
import org.bouncycastle.mls.codec.MLSInputStream;
import org.bouncycastle.mls.codec.MLSMessage;
import org.bouncycastle.mls.codec.MLSOutputStream;
import org.bouncycastle.mls.codec.Proposal;
import org.bouncycastle.mls.codec.WireFormat;
import org.bouncycastle.mls.crypto.MlsCipherSuite;
import org.bouncycastle.mls.crypto.Secret;
import org.bouncycastle.mls.protocol.Group;
import org.bouncycastle.util.encoders.Hex;

public final class Driver
{
    /** One named client. */
    private static final class Client
    {
        final String name;
        final MlsCipherSuite suite;
        final AsymmetricCipherKeyPair sig;
        final byte[] sigSk;
        final byte[] sigPk;
        KeyPackage keyPackage;
        AsymmetricCipherKeyPair init;
        byte[] initSk;
        AsymmetricCipherKeyPair leafSk;
        Group group;
        Group pending;
        /** The Tombstone of the ReInit commit followed last, until the client joins the new group. */
        Group.Tombstone tombstone;

        Client(String name, short suiteId) throws Exception
        {
            this.name = name;
            this.suite = MlsCipherSuite.getSuite(suiteId);
            this.sig = suite.generateSignatureKeyPair();
            this.sigSk = suite.serializeSignaturePrivateKey(sig.getPrivate());
            this.sigPk = suite.serializeSignaturePublicKey(sig.getPublic());
        }

        Credential credential()
        {
            return Credential.forBasic(name.getBytes(StandardCharsets.UTF_8));
        }

        /** A fresh leaf node with a new encryption key, kept in leafSk. */
        LeafNode leaf() throws Exception
        {
            leafSk = suite.getHPKE().generatePrivateKey();
            return new LeafNode(suite, suite.getHPKE().serializePublicKey(leafSk.getPublic()), sigPk,
                credential(), capabilities(), new LifeTime(), new ArrayList<Extension>(), sigSk);
        }

        /**
         * The leaf's capabilities: bcmls's defaults (MLS 1.0, the RFC 9420 suites, basic
         * credentials), plus the client's suite if it is not among them.
         * <p>
         * WORKAROUND: bcmls 1.87's default Capabilities lists only the RFC 9420 suites, and its
         * docs say a client offering a post-quantum suite adds it explicitly, but the class has no
         * public way to: its lists are package-private and its only public constructor makes the
         * defaults. The driver therefore encodes the capabilities and decodes them with
         * {@code MLSInputStream.decode}, which reaches the package-private decoding constructor.
         */
        Capabilities capabilities() throws Exception
        {
            List<Short> suites = new ArrayList<Short>();
            for (short s : MlsCipherSuite.ALL_SUPPORTED_SUITES)
            {
                suites.add(s);
            }
            if (!suites.contains(suite.getSuiteID()))
            {
                suites.add(suite.getSuiteID());
            }
            java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
            b.write(new byte[]{2, 0, 1});
            b.write(suites.size() * 2);
            for (short s : suites)
            {
                b.write((s >> 8) & 0xff);
                b.write(s & 0xff);
            }
            b.write(new byte[]{0, 0, 2, 0, 1});
            return (Capabilities)MLSInputStream.decode(b.toByteArray(), Capabilities.class);
        }

        /** A fresh KeyPackage, whose private keys are kept. */
        KeyPackage newKeyPackage() throws Exception
        {
            init = suite.getHPKE().generatePrivateKey();
            LeafNode leaf = leaf();
            keyPackage = new KeyPackage(suite, suite.getHPKE().serializePublicKey(init.getPublic()), leaf,
                new ArrayList<Extension>(), sigSk);
            initSk = suite.getHPKE().serializePrivateKey(init.getPrivate());
            return keyPackage;
        }
    }

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Map<String, Client> CLIENTS = new HashMap<String, Client>();

    private Driver()
    {
    }

    public static void main(String[] args) throws Exception
    {
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
        PrintStream out = new PrintStream(System.out, true, "UTF-8");
        String line;
        while ((line = in.readLine()) != null)
        {
            String[] words = line.trim().split(" ");
            try
            {
                out.println("ok" + run(words));
            }
            catch (Throwable e)
            {
                String message = String.valueOf(e.getMessage()).replace('\n', ' ');
                out.println("err " + e.getClass().getSimpleName() + ": " + message);
            }
        }
    }

    private static byte[] hex(String s)
    {
        return s.equals("-") ? new byte[0] : Hex.decode(s);
    }

    private static String hex(byte[] b)
    {
        return b.length == 0 ? "-" : Hex.toHexString(b);
    }

    private static Client client(String name)
    {
        Client c = CLIENTS.get(name);
        if (c == null)
        {
            throw new IllegalArgumentException("no client " + name);
        }
        return c;
    }

    private static MLSMessage message(String s) throws Exception
    {
        return (MLSMessage)MLSInputStream.decode(hex(s), MLSMessage.class);
    }

    private static Secret leafSecret(Client c)
    {
        byte[] s = new byte[c.suite.getKDF().getHashLength()];
        RANDOM.nextBytes(s);
        return new Secret(s);
    }

    /** Commits `proposals` (and every cached proposal) with a path. */
    private static String commit(Client c, List<Proposal> proposals, boolean encrypt) throws Exception
    {
        Group.CommitOptions options = new Group.CommitOptions(proposals, true, true, null);
        Group.GroupWithMessage gwm = c.group.commit(leafSecret(c), options,
            new Group.MessageOptions(encrypt, new byte[0], 0), new Group.CommitParameters(Group.NORMAL_COMMIT_PARAMS));
        c.pending = gwm.group;
        String welcome = "-";
        if (gwm.message.welcome != null)
        {
            MLSMessage w = new MLSMessage(WireFormat.mls_welcome);
            w.welcome = gwm.message.welcome;
            welcome = hex(MLSOutputStream.encode(w));
            gwm.message.welcome = null;
        }
        return " " + hex(MLSOutputStream.encode(gwm.message)) + " " + welcome;
    }

    /**
     * Returns a proposal the client sent, after handling it as the delivery
     * service's echo: bcmls caches its own proposals only from the echo.
     */
    private static String echoed(Client c, MLSMessage proposal) throws Exception
    {
        byte[] bytes = MLSOutputStream.encode(proposal);
        c.group.handle(bytes, null);
        return " " + hex(bytes);
    }

    private static Group.MessageOptions plain()
    {
        return new Group.MessageOptions(false, new byte[0], 0);
    }

    private static String run(String[] w) throws Exception
    {
        switch (w[0])
        {
        case "client":
            CLIENTS.put(w[1], new Client(w[1], Short.parseShort(w[2])));
            return "";
        case "keypackage":
            return " " + hex(MLSOutputStream.encode(MLSMessage.keyPackage(client(w[1]).newKeyPackage())));
        case "create":
        {
            Client c = client(w[1]);
            LeafNode leaf = c.leaf();
            c.group = new Group(hex(w[2]), c.suite, c.leafSk, c.sigSk, leaf, new ArrayList<Extension>());
            return "";
        }
        case "join":
        {
            Client c = client(w[1]);
            MLSMessage welcome = message(w[2]);
            c.group = new Group(c.initSk, c.leafSk, c.sigSk, c.keyPackage, welcome.welcome, null,
                Collections.<Secret, byte[]>emptyMap(), Collections.<Group.EpochRef, byte[]>emptyMap());
            return " " + c.group.getEpoch();
        }
        case "join-branch":
        {
            // Joins a subgroup branched from the client's group (RFC 9420 Section 11.3) from its
            // Welcome, with the latest KeyPackage; the branch replaces the group.
            Client c = client(w[1]);
            c.group = c.group.handleBranch(c.init, c.leafSk, c.sig, c.keyPackage, message(w[2]), null);
            c.pending = null;
            return " " + c.group.getEpoch();
        }
        case "handle-reinit":
        {
            // Follows a commit covering a ReInit proposal, keeping its Tombstone; the client's
            // group stays in its epoch.
            Client c = client(w[1]);
            c.tombstone = c.group.handleReinitCommit(message(w[2]));
            return "";
        }
        case "join-reinit":
        {
            // Joins the group reinitialized from the client's Tombstone (RFC 9420 Section 11.2)
            // from its Welcome, with the latest KeyPackage; the new group replaces the old.
            Client c = client(w[1]);
            if (c.tombstone == null)
            {
                throw new IllegalStateException("the client has no Tombstone");
            }
            c.group = c.tombstone.handleWelcome(c.init, c.leafSk, c.sig, c.keyPackage, message(w[2]), null);
            c.pending = null;
            c.tombstone = null;
            return " " + c.group.getEpoch();
        }
        case "add":
        {
            List<Proposal> proposals = new ArrayList<Proposal>();
            proposals.add(Proposal.add(message(w[2]).keyPackage));
            return commit(client(w[1]), proposals, false);
        }
        case "remove":
        {
            List<Proposal> proposals = new ArrayList<Proposal>();
            proposals.add(Proposal.remove(new LeafIndex(Integer.parseInt(w[2]))));
            return commit(client(w[1]), proposals, w.length > 3 && w[3].equals("private"));
        }
        case "commit":
            return commit(client(w[1]), new ArrayList<Proposal>(), w.length > 2 && w[2].equals("private"));
        case "merge":
        {
            Client c = client(w[1]);
            c.group = c.pending;
            c.pending = null;
            return " " + c.group.getEpoch();
        }
        case "handle":
        {
            Client c = client(w[1]);
            MLSMessage m = message(w[2]);
            if (m.getContentType() == ContentType.APPLICATION)
            {
                byte[][] aadAndData = c.group.unprotect(m);
                return " application " + hex(aadAndData[1]);
            }
            Group next = c.group.handle(hex(w[2]), c.pending);
            if (next == null)
            {
                return " proposal";
            }
            c.group = next;
            c.pending = null;
            return " commit " + c.group.getEpoch();
        }
        case "send":
            return " " + hex(MLSOutputStream.encode(client(w[1]).group.protect(new byte[0], hex(w[2]), 0)));
        case "update":
        {
            Client c = client(w[1]);
            AsymmetricCipherKeyPair leafSk = c.suite.getHPKE().generatePrivateKey();
            Proposal update = c.group.updateProposal(leafSk, new Group.LeafNodeOptions());
            return echoed(c, c.group.update(update, plain()));
        }
        case "propose-remove":
        {
            Client c = client(w[1]);
            return echoed(c, c.group.remove(new LeafIndex(Integer.parseInt(w[2])), plain()));
        }
        case "state":
        {
            Group g = client(w[1]).group;
            return " " + g.getEpoch() + " " + hex(g.getEpochAuthenticator()) + " "
                + hex(g.getKeySchedule().MLSExporter("interop", "ctx".getBytes(StandardCharsets.UTF_8), 32));
        }
        case "group-info":
            return " " + hex(MLSOutputStream.encode(client(w[1]).group.getGroupInfo(true)));
        case "verify-label":
        {
            // VerifyWithLabel (RFC 9420 section 5.1.2) with no client and no
            // group, so that a signature emls and bcmls may judge differently
            // can be put to each in isolation. bcmls prepends "MLS 1.0 ".
            MlsCipherSuite suite = MlsCipherSuite.getSuite(Short.parseShort(w[1]));
            boolean ok = suite.verifyWithLabel(hex(w[2]), w[3], hex(w[4]), hex(w[5]));
            return " " + (ok ? "true" : "false");
        }
        case "external-join":
        {
            Client c = client(w[1]);
            MLSMessage groupInfo = message(w[2]);
            Group.GroupWithMessage gwm = Group.externalJoin(leafSecret(c), c.sig, c.newKeyPackage(),
                groupInfo.groupInfo, null, plain(), null, Collections.<Secret, byte[]>emptyMap());
            c.group = gwm.group;
            return " " + hex(MLSOutputStream.encode(gwm.message));
        }
        default:
            throw new IllegalArgumentException("unknown command " + w[0]);
        }
    }
}
