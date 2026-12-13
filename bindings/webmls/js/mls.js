// A polyfill of Firefox's experimental WebMLS API (dom/webidl/MLS.webidl)
// on emls compiled to wasm. `MLS` and `MLSGroupView` take and return what
// Firefox's do; the wasm module (../pkg, built by `npm run build`) does the
// MLS work, and a backend (IndexedDB by default) keeps the origin's state.
// README.md lists where the polyfill differs from Firefox.

import init, { Polyfill } from "../pkg/emls_webmls.js";

/** Options set by configure() before the first operation. */
const options = { backend: undefined, wasm: undefined };

/** The backend, chosen when the first operation runs. */
let backend;

/**
 * The loaded state, a promise of { mls, version }: the Polyfill holding
 * the backend's records, and the backend's version when they were read.
 */
let opened;

/**
 * The Web Lock every page of the origin takes around each operation, so
 * that two tabs never run one at the same time: each would otherwise
 * derive the same ratchet key and nonce for different messages, or stage
 * competing commits from one epoch.
 */
const LOCK = "emls-webmls";

/** The tail of the operation queue: operations run one at a time. */
let queue = Promise.resolve();

/**
 * Chooses the backend that stores the origin's state and where the wasm
 * module comes from. Call it before the first operation, or not at all:
 * by default the state goes to IndexedDB (memory where there is none) and
 * the module is fetched from next to the generated glue.
 */
export function configure({ backend: chosen, wasm } = {}) {
  if (backend !== undefined) {
    throw new Error("configure() must be called before the first MLS operation");
  }
  if (chosen !== undefined) options.backend = chosen;
  if (wasm !== undefined) options.wasm = wasm;
}

/**
 * Installs MLS and MLSGroupView on the global object where the browser
 * has no native WebMLS. Returns whether it installed them.
 */
export function install() {
  if ("MLS" in globalThis) return false;
  globalThis.MLS = MLS;
  globalThis.MLSGroupView = MLSGroupView;
  return true;
}

/** Loads the wasm module and the backend's records into a new Polyfill. */
async function open() {
  await init(options.wasm === undefined ? undefined : { module_or_path: options.wasm });
  const version = await backend.version?.();
  const mls = new Polyfill();
  for (const [key, value] of await backend.load()) {
    mls.restore(key, value);
    value.fill(0);
  }
  return { mls, version };
}

/**
 * Returns the loaded state, reloading it if another page wrote since it
 * was read, or if the backend keeps no version to tell. A failed load is
 * not kept: the next operation tries again.
 */
async function current() {
  try {
    if (opened !== undefined) {
      const state = await opened;
      const version = await backend.version?.();
      if (version !== undefined && version === state.version) return state;
      state.mls.free();
      opened = undefined;
    }
    opened = open();
    return await opened;
  } catch (e) {
    opened = undefined;
    throw new DOMException(`loading the MLS state failed: ${e?.message ?? e}`, "OperationError");
  }
}

/**
 * Runs `fn` holding the origin's Web Lock. Without Web Locks (outside a
 * secure context, or in Node), only a backend that no other page sees
 * (`local`) is safe to use; any other is refused.
 */
function locked(fn) {
  const locks = globalThis.navigator?.locks;
  if (locks) return locks.request(LOCK, fn);
  if (backend.local) return fn();
  return Promise.reject(
    new DOMException(
      "the WebMLS polyfill needs the Web Locks API (a secure context) to share its state between tabs",
      "NotSupportedError",
    ),
  );
}

/**
 * Runs `op` on the Polyfill after every earlier operation, holding the
 * origin's Web Lock and on state no older than the backend's, stores the
 * writes it made, and only then resolves with what `op` returned: a
 * message is never handed to the page before the state it used is
 * stored. A failed store drops the in-memory state, which the next
 * operation reloads from the backend; so does a trap in the wasm module
 * (a Rust panic), whose partial writes are never stored.
 */
function run(op) {
  backend ??= options.backend ?? (globalThis.indexedDB ? indexedDBBackend() : memoryBackend());
  const result = queue.then(() => locked(async () => {
    const state = await current();
    let out;
    try {
      out = op(state.mls);
    } catch (e) {
      if (e instanceof WebAssembly.RuntimeError) {
        // A trap stops the operation midway and leaves the Polyfill
        // borrowed, so every later call on it would fail. ponytail: the
        // Polyfill is dropped without free(), which a held borrow may
        // refuse, so a trap leaks one mirror; a trap is a bug.
        opened = undefined;
      }
      throw e instanceof TypeError ? e : new DOMException(String(e?.message ?? e), "OperationError");
    }
    // Each Write is freed once read, wiping its value in wasm memory; the
    // JavaScript copies are wiped once the backend has stored them.
    const writes = state.mls.takeWrites().map((w) => {
      const pair = [w.key, w.value];
      w.free();
      return pair;
    });
    if (writes.length > 0) {
      try {
        state.version = await backend.apply(writes);
      } catch (e) {
        opened = undefined;
        state.mls.free();
        throw new DOMException(`storing the MLS state failed: ${e?.message ?? e}`, "OperationError");
      } finally {
        for (const [, value] of writes) value?.fill(0);
      }
    }
    return out;
  }));
  queue = result.catch(() => {});
  return result;
}

// Argument conversion, as Firefox's MLSTypeUtils.cpp does it.

/** The MLSObjectType values (MLS.webidl). */
const TYPES = new Set([
  "group-epoch", "group-identifier", "group-info", "client-identifier",
  "credential-basic", "key-package", "proposal", "commit-output",
  "commit-processed", "welcome", "exporter-output", "exporter-label",
  "exporter-context", "application-message-ciphertext",
  "application-message-plaintext",
]);

/**
 * Returns a copy of the bytes of an (MLSBytes or Uint8Array) argument.
 * An MLSBytes must carry `type`, unless `type` is null (Firefox's
 * ...WithUnknownType). With `nonEmpty`, empty bytes are a TypeError.
 */
function bytes(arg, type, name, nonEmpty = true) {
  let content;
  if (arg instanceof Uint8Array) {
    content = arg;
  } else if (arg !== null && typeof arg === "object") {
    if (!TYPES.has(arg.type) || !(arg.content instanceof Uint8Array)) {
      throw new TypeError(`${name} is not an MLSBytes or a Uint8Array`);
    }
    if (type !== null && arg.type !== type) {
      throw new TypeError("Input data has an invalid type");
    }
    content = arg.content;
  } else {
    throw new TypeError(`${name} is not an MLSBytes or a Uint8Array`);
  }
  if (nonEmpty && content.length === 0) {
    throw new TypeError(`The ${name} must not be empty`);
  }
  return content.slice();
}

/**
 * Returns the bytes of an (MLSBytes or Uint8Array or UTF8String)
 * argument: anything but an object is converted to a string and encoded
 * as UTF-8, as WebIDL does. null and undefined are not strings there but
 * the union's dictionary, MLSBytes, without its required `type`: a
 * TypeError, not the text "null" or "undefined".
 */
function bytesOrString(arg, type, name, nonEmpty = true) {
  if (arg === null || arg === undefined) {
    throw new TypeError(`${name} is not an MLSBytes, a Uint8Array or a string`);
  }
  if (typeof arg !== "object") {
    const encoded = new TextEncoder().encode(String(arg));
    if (nonEmpty && encoded.length === 0) {
      throw new TypeError(`The ${name} must not be empty`);
    }
    return encoded;
  }
  return bytes(arg, type, name, nonEmpty);
}

/** Converts a length as WebIDL's `unsigned long long` does, to a BigInt. */
function unsignedLongLong(value) {
  const n = Math.trunc(Number(value));
  return BigInt.asUintN(64, BigInt(Number.isFinite(n) ? n : 0));
}

/** Returns an MLSCommitOutput of the group. */
function commitOutput(groupId, out) {
  const dict = { type: "commit-output", groupId: groupId.slice(), commit: out.commit };
  if (out.welcome !== undefined) dict.welcome = out.welcome;
  return dict;
}

/** Returns an MLSReceived of the group. */
function received(groupId, r) {
  const dict = { type: r.kind, groupId: groupId.slice() };
  if (r.epoch !== undefined) dict.groupEpoch = r.epoch;
  if (r.content !== undefined) dict.content = r.content;
  if (r.commit !== undefined) dict.commitOutput = commitOutput(groupId, r.commit);
  return dict;
}

/** Guards the MLSGroupView constructor, which the page cannot call. */
const token = Symbol("MLSGroupView");

// Every operation is an async method: it converts and copies its
// arguments when called, as WebIDL does, so a buffer the page changes
// afterwards does not change what is sent, and a conversion error
// rejects the promise. Only then is the operation queued.

/** The MLS interface of MLS.webidl. */
export class MLS {
  /** Deletes every identity, KeyPackage and group of the origin. */
  async deleteState() {
    return run((mls) => {
      mls.deleteState();
    });
  }

  /** Makes a signature key pair; resolves with its client identifier. */
  async generateIdentity() {
    return run((mls) => ({ type: "client-identifier", content: mls.generateIdentity() }));
  }

  /** Resolves with the encoded basic credential of `credentialContent`. */
  async generateCredential(credentialContent) {
    const content = bytesOrString(credentialContent, "credential-basic", "credential content");
    return run(() => ({ type: "credential-basic", content: Polyfill.generateCredential(content) }));
  }

  /** Makes a KeyPackage for the client, keeping its private keys. */
  async generateKeyPackage(clientId, credential) {
    const id = bytes(clientId, "client-identifier", "client identifier");
    const cred = bytes(credential, "credential-basic", "credential");
    return run((mls) => ({ type: "key-package", content: mls.generateKeyPackage(id, cred) }));
  }

  /** Creates a group with a random ID; resolves with its view. */
  async groupCreate(clientId, credential) {
    const id = bytes(clientId, "client-identifier", "client identifier");
    const cred = bytes(credential, "credential-basic", "credential");
    return run((mls) => new MLSGroupView(token, mls.groupCreate(id, cred), id));
  }

  /**
   * Resolves with a view of a group the client holds. Rejects if it
   * holds none, as Firefox does, though the IDL allows null.
   */
  async groupGet(groupId, clientId) {
    const group = bytes(groupId, "group-identifier", "group identifier");
    const id = bytes(clientId, "client-identifier", "client identifier");
    return run((mls) => {
      if (!mls.groupExists(group, id)) {
        throw new DOMException("the client holds no state for this group", "OperationError");
      }
      return new MLSGroupView(token, group, id);
    });
  }

  /** Joins a group from a Welcome; resolves with its view. */
  async groupJoin(clientId, welcome) {
    const id = bytes(clientId, "client-identifier", "client identifier");
    const w = bytes(welcome, "welcome", "welcome");
    return run((mls) => new MLSGroupView(token, mls.groupJoin(id, w), id));
  }

  /** Resolves with the group ID a message names. */
  async getGroupIdFromMessage(message) {
    const m = bytes(message, null, "message");
    return run(() => ({ type: "group-identifier", content: Polyfill.groupIdFromMessage(m) }));
  }

  /** Resolves with the epoch a message names, eight bytes little-endian. */
  async getGroupEpochFromMessage(message) {
    const m = bytes(message, null, "message");
    return run(() => ({ type: "group-epoch", content: Polyfill.groupEpochFromMessage(m) }));
  }
}

/** The MLSGroupView interface of MLS.webidl: one client's view of a group. */
export class MLSGroupView {
  /** The group ID the operations address, which the page never sees. */
  #groupId;
  /** The client identifier the operations address. */
  #clientId;
  /** The copy of the group ID the getter hands out. */
  #shownGroupId;
  /** The copy of the client identifier the getter hands out. */
  #shownClientId;

  constructor(guard, groupId, clientId) {
    if (guard !== token) throw new TypeError("Illegal constructor");
    this.#groupId = groupId;
    this.#clientId = clientId;
    this.#shownGroupId = groupId.slice();
    this.#shownClientId = clientId.slice();
  }

  /**
   * The group ID; the same array on every read, as in Firefox. Changing
   * it does not change the group the view's operations address.
   */
  get groupId() {
    return this.#shownGroupId;
  }

  /** The client identifier; the same array on every read, likewise. */
  get clientId() {
    return this.#shownClientId;
  }

  /** Deletes the client's state for the group. */
  async deleteState() {
    return run((mls) => {
      mls.deleteGroup(this.#groupId, this.#clientId);
    });
  }

  /** Commits adding a KeyPackage's client; the commit stays pending. */
  async add(keyPackage) {
    const kp = bytes(keyPackage, "key-package", "key package");
    return run((mls) => commitOutput(this.#groupId, mls.add(this.#groupId, this.#clientId, kp)));
  }

  /** Proposes adding a KeyPackage's client. */
  async proposeAdd(keyPackage) {
    const kp = bytes(keyPackage, "key-package", "key package");
    return run((mls) => ({
      type: "proposal",
      content: mls.proposeAdd(this.#groupId, this.#clientId, kp),
    }));
  }

  /** Commits removing the member with a client identifier. */
  async remove(remClientId) {
    const removed = bytes(remClientId, "client-identifier", "remove client identifier");
    return run((mls) =>
      commitOutput(this.#groupId, mls.remove(this.#groupId, this.#clientId, removed)),
    );
  }

  /** Proposes removing the member with a client identifier. */
  async proposeRemove(remClientId) {
    const removed = bytes(remClientId, "client-identifier", "removed client identifier");
    return run((mls) => ({
      type: "proposal",
      content: mls.proposeRemove(this.#groupId, this.#clientId, removed),
    }));
  }

  /** Commits removing every other member. */
  async close() {
    return run((mls) => commitOutput(this.#groupId, mls.close(this.#groupId, this.#clientId)));
  }

  /** Resolves with the group's epoch and members. */
  async details() {
    return run((mls) => {
      const d = mls.details(this.#groupId, this.#clientId);
      return {
        type: "group-info",
        groupId: this.#groupId.slice(),
        groupEpoch: d.epoch,
        members: d.members.map((m) => ({ clientId: m.clientId, credential: m.credential })),
      };
    });
  }

  /** Encrypts application data; empty data is allowed. */
  async send(message) {
    const data = bytesOrString(message, "application-message-plaintext", "message", false);
    return run((mls) => ({
      type: "application-message-ciphertext",
      content: mls.send(this.#groupId, this.#clientId, data),
    }));
  }

  /** Processes a message of the group. */
  async receive(message) {
    const m = bytes(message, null, "received message");
    return run((mls) => received(this.#groupId, mls.receive(this.#groupId, this.#clientId, m)));
  }

  /** Resolves with whether proposals wait for a commit (a boolean, as in Firefox). */
  async hasPendingProposals() {
    return run((mls) => mls.hasPendingProposals(this.#groupId, this.#clientId));
  }

  /** Forgets the cached proposals; resolves with true. */
  async clearPendingProposals() {
    return run((mls) => mls.clearPendingProposals(this.#groupId, this.#clientId));
  }

  /** Resolves with whether the client's own commit is pending. */
  async hasPendingCommit() {
    return run((mls) => mls.hasPendingCommit(this.#groupId, this.#clientId));
  }

  /** Forgets the pending commit; resolves with true. */
  async clearPendingCommit() {
    return run((mls) => mls.clearPendingCommit(this.#groupId, this.#clientId));
  }

  /** Applies the pending commit, as receiving it back would. */
  async applyPendingCommit() {
    return run((mls) =>
      received(this.#groupId, mls.applyPendingCommit(this.#groupId, this.#clientId)),
    );
  }

  /** Exports a secret of the current epoch (RFC 9420 §8.5). */
  async exportSecret(label, context, length) {
    const l = bytesOrString(label, "exporter-label", "label");
    const c = bytes(context, "exporter-context", "context", false);
    const n = unsignedLongLong(length);
    if (n === 0n) throw new TypeError("The length must not be zero");
    return run((mls) => {
      const e = mls.exportSecret(this.#groupId, this.#clientId, l, c, n);
      return {
        type: "exporter-output",
        groupId: this.#groupId.slice(),
        groupEpoch: e.epoch,
        label: l,
        context: c,
        secret: e.secret,
      };
    });
  }
}

// Backends: load() resolves with every [key, value] record; apply(writes)
// stores [key, value] pairs, deleting the key where value is undefined, as
// one transaction, and resolves with the backend's new version (the
// polyfill wipes the arrays it passed once apply settles, and those
// load() returned once restored, so a backend keeps copies); version()
// resolves with the current one, a value that changes, compared with ===,
// whenever any page applies writes. A backend without version() makes the
// polyfill reload every record before each operation. `local: true` marks
// a backend no other page can see, which needs no Web Lock.

/**
 * A backend that keeps the records in memory, for tests and pages without
 * IndexedDB. It is `local`: the records are this page's alone, unless
 * the page shares the backend with another polyfill itself.
 */
export function memoryBackend() {
  const records = new Map();
  let version = 0;
  const hex = (key) => Array.from(key, (b) => b.toString(16).padStart(2, "0")).join("");
  return {
    local: true,
    async version() {
      return version;
    },
    async load() {
      return Array.from(records.values(), ([k, v]) => [k.slice(), v.slice()]);
    },
    async apply(writes) {
      for (const [key, value] of writes) {
        if (value === undefined) records.delete(hex(key));
        else records.set(hex(key), [key.slice(), value.slice()]);
      }
      version += 1;
      return version;
    },
  };
}

/**
 * A backend over IndexedDB: one object store of binary keys in the
 * database `name`, and under the string key "version" (which no binary
 * key equals) a random token replaced by every write. Same-origin script
 * can read it; see README.md.
 */
export function indexedDBBackend(name = "emls-webmls") {
  const STORE = "records";
  const VERSION = "version";
  const request = (r) =>
    new Promise((resolve, reject) => {
      r.onsuccess = () => resolve(r.result);
      r.onerror = () => reject(r.error);
    });
  // The open connection, kept while it works: a failed open is tried
  // again by the next operation, and so is one the browser closed (its
  // site data cleared or evicted) or that another script's upgrade or
  // deletion asked to close.
  let db;
  const database = () => {
    db ??= (async () => {
      const r = indexedDB.open(name, 1);
      r.onupgradeneeded = () => r.result.createObjectStore(STORE);
      const connection = await request(r);
      connection.onclose = () => {
        db = undefined;
      };
      connection.onversionchange = () => {
        connection.close();
        db = undefined;
      };
      return connection;
    })().catch((e) => {
      db = undefined;
      throw e;
    });
    return db;
  };
  return {
    async version() {
      const tx = (await database()).transaction(STORE, "readonly").objectStore(STORE);
      return request(tx.get(VERSION));
    },
    async load() {
      const tx = (await database()).transaction(STORE, "readonly").objectStore(STORE);
      const [keys, values] = await Promise.all([request(tx.getAllKeys()), request(tx.getAll())]);
      return keys.flatMap((k, i) =>
        k instanceof ArrayBuffer ? [[new Uint8Array(k), new Uint8Array(values[i])]] : [],
      );
    },
    async apply(writes) {
      // Strict, not the browser's default (relaxed in Chrome, which
      // reports a write complete before it reaches the disk): a write
      // lost to a crash after its result was shown would roll the state
      // back, and the page would reuse a ratchet's keys and nonces for a
      // different message.
      const tx = (await database()).transaction(STORE, "readwrite", { durability: "strict" });
      const store = tx.objectStore(STORE);
      for (const [key, value] of writes) {
        if (value === undefined) store.delete(key);
        else store.put(value, key);
      }
      const version = crypto.randomUUID();
      store.put(version, VERSION);
      await new Promise((resolve, reject) => {
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
      return version;
    },
  };
}
