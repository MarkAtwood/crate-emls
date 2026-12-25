// A line-oriented driver for ts-mls, so that Rust tests can use it as an
// interoperability oracle.
//
// Each request is one line: a command and its arguments, binary values in
// hex ("-" for none). Each reply is one line: "ok" and words, or "err" and
// a message. Clients are named; each holds a signature key pair, its latest
// KeyPackage and private keys, its group state, the next state of a commit
// it sent until that commit is merged, and the new leaf key of an Update it
// proposed until a commit settles it.
//
// The driver itself reads no clock and draws no randomness: ts-mls does
// both internally (its own lifetime check and key generation), so leaves
// carry a lifetime that every clock reading satisfies.

import { createInterface } from "node:readline";

import {
  ciphersuites,
  createApplicationMessage,
  createCommit,
  createGroup,
  createGroupInfoWithExternalPubAndRatchetTree,
  createProposal,
  createUpdateProposal,
  decode,
  defaultCredentialTypes,
  defaultKeyPackageEqualityConfig,
  defaultKeyRetentionConfig,
  defaultPaddingConfig,
  defaultProposalTypes,
  encode,
  generateKeyPackageWithKey,
  generateSignatureKeyPair,
  getCiphersuiteImpl,
  getOwnLeafNode,
  greaseCapabilities,
  greaseExtensions,
  joinGroup,
  joinGroupExternal,
  mlsExporter,
  mlsMessageDecoder,
  mlsMessageEncoder,
  processMessage,
  protocolVersions,
  unsafeTestingAuthenticationService,
  updateLeafKey,
  wireformats,
} from "ts-mls";

// VerifyWithLabel is not re-exported by ts-mls's index, and its
// package exports map refuses the subpath, so this reaches the module
// by path. That is pinned to the ts-mls laid out in node_modules; an
// upgrade that moves the file fails the verify-label test loudly.
import { verifyWithLabel } from "./node_modules/ts-mls/dist/src/crypto/signature.js";

/** The largest uint64, the end of a lifetime that never expires. */
const U64_MAX = 2n ** 64n - 1n;

/**
 * A lifetime valid at every time, so that no check depends on a clock
 * (emls's tests run at time 1; ts-mls checks its own leaves against its
 * clock).
 */
const FOREVER = { notBefore: 0n, notAfter: U64_MAX };

/**
 * GREASE in every list ts-mls greases (RFC 9420 Section 13.5), always
 * rather than at random, so that every run sends the same kinds of values.
 */
const GREASE = { probabilityPerGreaseValue: 1 };

/**
 * ts-mls's client configuration with no maximum leaf lifetime: RFC 9420
 * Section 7.2 leaves the maximum to the application, and the tests use
 * leaves that never expire.
 */
const CLIENT_CONFIG = {
  keyRetentionConfig: defaultKeyRetentionConfig,
  lifetimeConfig: { maximumTotalLifetime: U64_MAX, validateLifetimeOnReceive: false },
  keyPackageEqualityConfig: defaultKeyPackageEqualityConfig,
  paddingConfig: defaultPaddingConfig,
};

/** The named clients. */
const clients = new Map();

/** Decodes hex, "-" for nothing. */
function unhex(s) {
  if (s === "-") return new Uint8Array();
  if (s === undefined || s.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(s)) {
    throw new Error(`not hex: ${s}`);
  }
  return new Uint8Array(Buffer.from(s, "hex"));
}

/** Encodes hex, "-" for nothing. */
function hex(b) {
  return b.length === 0 ? "-" : Buffer.from(b).toString("hex");
}

/** Decodes an MLSMessage from hex. */
function message(s) {
  const m = decode(mlsMessageDecoder, unhex(s));
  if (m === undefined) throw new Error("ts-mls cannot decode the MLSMessage");
  return m;
}

/** Decodes an MLSMessage from hex and checks its wire format. */
function messageOf(s, wireformat) {
  const m = message(s);
  if (m.wireformat !== wireformat) {
    throw new Error(`expected wire format ${wireformat}, got ${m.wireformat}`);
  }
  return m;
}

/** Encodes an MLSMessage as hex. */
function encodeMessage(m) {
  return hex(encode(mlsMessageEncoder, m));
}

/** Returns the client named `name`. */
function client(name) {
  const c = clients.get(name);
  if (c === undefined) throw new Error(`no client ${name}`);
  return c;
}

/** Returns the client's group state. */
function group(c) {
  if (c.state === undefined) throw new Error(`${c.name} is in no group`);
  return c.state;
}

/** Creates a client with a new signature key for the suite numbered `id`. */
async function newClient(name, id) {
  const suiteName = Object.keys(ciphersuites).find((k) => ciphersuites[k] === id);
  if (suiteName === undefined) throw new Error(`unknown cipher suite ${id}`);
  const cipherSuite = await getCiphersuiteImpl(suiteName);
  return {
    name,
    context: { cipherSuite, authService: unsafeTestingAuthenticationService, clientConfig: CLIENT_CONFIG },
    signatureKeyPair: await generateSignatureKeyPair(cipherSuite),
    keyPackage: undefined,
    state: undefined,
    pending: undefined,
    pendingUpdate: undefined,
  };
}

/** Generates a KeyPackage, kept with its private keys as the client's latest. */
async function newKeyPackage(c) {
  c.keyPackage = await generateKeyPackageWithKey({
    credential: { credentialType: defaultCredentialTypes.basic, identity: new TextEncoder().encode(c.name) },
    capabilities: greaseCapabilities(GREASE, {
      versions: [protocolVersions.mls10],
      ciphersuites: [c.context.cipherSuite.id],
      extensions: [],
      proposals: [],
      credentials: [defaultCredentialTypes.basic],
    }),
    lifetime: FOREVER,
    extensions: greaseExtensions(GREASE),
    signatureKeyPair: c.signatureKeyPair,
    cipherSuite: c.context.cipherSuite,
  });
  return c.keyPackage;
}

/** Returns the client's latest KeyPackage. */
function keyPackage(c) {
  if (c.keyPackage === undefined) throw new Error(`${c.name} has no KeyPackage`);
  return c.keyPackage;
}

/**
 * Creates a commit of `proposals` and every cached proposal, held until
 * "merge"; returns the commit and Welcome. `path` forces an UpdatePath
 * where ts-mls would otherwise omit it.
 */
async function commit(c, proposals, { wire, path }) {
  const result = await createCommit({
    context: c.context,
    state: group(c),
    extraProposals: proposals,
    wireAsPublicMessage: wire === "public",
    ratchetTreeExtension: true,
    leafNodePatch: path ? {} : undefined,
  });
  c.pending = result.newState;
  return [encodeMessage(result.commit), result.welcome === undefined ? "-" : encodeMessage(result.welcome)];
}

/**
 * Processes a framed message in the client's group. If the client has an
 * Update proposal outstanding, the commit is processed first with the
 * proposed leaf key installed (a commit that includes the Update encrypts
 * path secrets to it), and that result is kept only if the new tree
 * carries the proposed key; otherwise the commit is processed with the
 * old key.
 */
async function processFramed(c, m) {
  const state = group(c);
  const update = c.pendingUpdate;
  if (update !== undefined && m.wireformat !== wireformats.mls_welcome) {
    const withKey = { ...state, privatePath: updateLeafKey(state.privatePath, update.hpkePrivateKey) };
    const result = await processMessage({ context: c.context, state: withKey, message: m }).catch(() => undefined);
    if (result !== undefined && result.kind === "newState" && result.newState.groupContext.epoch > state.groupContext.epoch) {
      if (Buffer.compare(getOwnLeafNode(result.newState).hpkePublicKey, update.hpkePublicKey) === 0) {
        return result;
      }
    }
  }
  return processMessage({ context: c.context, state, message: m });
}

/** Runs one request and returns the words of the reply after "ok". */
async function run(w) {
  switch (w[0]) {
    case "verify-label": {
      // VerifyWithLabel (RFC 9420 section 5.1.2) with no client and no
      // group, so that a signature implementations may judge
      // differently can be put to each in isolation. ts-mls prepends
      // "MLS 1.0 " itself, so the label arrives without it.
      const id = Number(w[1]);
      const suiteName = Object.keys(ciphersuites).find((k) => ciphersuites[k] === id);
      if (suiteName === undefined) throw new Error(`unknown cipher suite ${id}`);
      const suite = await getCiphersuiteImpl(suiteName);
      const ok = await verifyWithLabel(unhex(w[2]), w[3], unhex(w[4]), unhex(w[5]), suite.signature);
      return [String(ok)];
    }
    case "client":
      clients.set(w[1], await newClient(w[1], Number(w[2])));
      return [];
    case "keypackage": {
      const kp = await newKeyPackage(client(w[1]));
      return [
        encodeMessage({
          version: protocolVersions.mls10,
          wireformat: wireformats.mls_key_package,
          keyPackage: kp.publicPackage,
        }),
      ];
    }
    case "create": {
      const c = client(w[1]);
      const kp = await newKeyPackage(c);
      c.state = await createGroup({
        context: c.context,
        groupId: unhex(w[2]),
        keyPackage: kp.publicPackage,
        privateKeyPackage: kp.privatePackage,
      });
      return [];
    }
    case "join": {
      const c = client(w[1]);
      const kp = keyPackage(c);
      c.state = await joinGroup({
        context: c.context,
        welcome: messageOf(w[2], wireformats.mls_welcome).welcome,
        keyPackage: kp.publicPackage,
        privateKeys: kp.privatePackage,
      });
      return [String(c.state.groupContext.epoch)];
    }
    case "add": {
      const kp = messageOf(w[2], wireformats.mls_key_package).keyPackage;
      const add = { proposalType: defaultProposalTypes.add, add: { keyPackage: kp } };
      return commit(client(w[1]), [add], { wire: w[3] ?? "private", path: false });
    }
    case "remove": {
      const remove = { proposalType: defaultProposalTypes.remove, remove: { removed: Number(w[2]) } };
      return commit(client(w[1]), [remove], { wire: w[3] ?? "private", path: true });
    }
    case "commit":
      return commit(client(w[1]), [], { wire: w[2] ?? "private", path: true });
    case "merge": {
      const c = client(w[1]);
      if (c.pending === undefined) throw new Error(`${c.name} has no commit to merge`);
      c.state = c.pending;
      c.pending = undefined;
      c.pendingUpdate = undefined;
      return [String(c.state.groupContext.epoch)];
    }
    case "handle": {
      const c = client(w[1]);
      const m = message(w[2]);
      if (m.wireformat !== wireformats.mls_public_message && m.wireformat !== wireformats.mls_private_message) {
        throw new Error(`cannot handle wire format ${m.wireformat}`);
      }
      const before = group(c).groupContext.epoch;
      const result = await processFramed(c, m);
      c.state = result.newState;
      if (result.kind === "applicationMessage") return ["application", hex(result.message)];
      if (result.newState.groupContext.epoch === before) {
        if (result.newState.groupActiveState.kind === "removedFromGroup") {
          c.pendingUpdate = undefined;
          return ["removed"];
        }
        return ["proposal"];
      }
      c.pending = undefined;
      c.pendingUpdate = undefined;
      return ["commit", String(result.newState.groupContext.epoch)];
    }
    case "send": {
      const c = client(w[1]);
      const result = await createApplicationMessage({ context: c.context, state: group(c), message: unhex(w[2]) });
      c.state = result.newState;
      return [encodeMessage(result.message)];
    }
    case "update": {
      const c = client(w[1]);
      const result = await createUpdateProposal({
        context: c.context,
        state: group(c),
        wireAsPublicMessage: (w[2] ?? "public") === "public",
      });
      c.state = result.newState;
      c.pendingUpdate = result.newLeafKeypair;
      return [encodeMessage(result.message)];
    }
    case "propose-remove": {
      const c = client(w[1]);
      const result = await createProposal({
        context: c.context,
        state: group(c),
        wireAsPublicMessage: (w[3] ?? "public") === "public",
        proposal: { proposalType: defaultProposalTypes.remove, remove: { removed: Number(w[2]) } },
      });
      c.state = result.newState;
      return [encodeMessage(result.message)];
    }
    case "state": {
      const c = client(w[1]);
      const s = group(c);
      const exported = await mlsExporter(
        s.keySchedule.exporterSecret,
        "interop",
        new TextEncoder().encode("ctx"),
        32,
        c.context.cipherSuite,
      );
      return [String(s.groupContext.epoch), hex(s.keySchedule.epochAuthenticator), hex(exported)];
    }
    case "group-info": {
      const c = client(w[1]);
      const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(group(c), [], c.context.cipherSuite);
      return [encodeMessage({ version: protocolVersions.mls10, wireformat: wireformats.mls_group_info, groupInfo })];
    }
    case "external-join": {
      const c = client(w[1]);
      const kp = await newKeyPackage(c);
      const result = await joinGroupExternal({
        context: c.context,
        groupInfo: messageOf(w[2], wireformats.mls_group_info).groupInfo,
        keyPackage: kp.publicPackage,
        privateKeys: kp.privatePackage,
        resync: false,
      });
      c.state = result.newState;
      return [encodeMessage(result.commit)];
    }
    default:
      throw new Error(`unknown command ${w[0]}`);
  }
}

const lines = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of lines) {
  let reply;
  try {
    reply = ["ok", ...(await run(line.trim().split(" ")))].join(" ");
  } catch (e) {
    const name = e?.constructor?.name ?? "Error";
    reply = `err ${name}: ${String(e?.message ?? e).replace(/\n/g, " ")}`;
  }
  process.stdout.write(`${reply}\n`);
}
