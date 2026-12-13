// Tests of the JavaScript surface: Firefox's argument handling, return
// shapes and promise behaviour, two polyfills talking to each other, and
// persistence through a backend. Run with `npm test`, which builds first.

import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const wasm = readFileSync(new URL("../pkg/emls_webmls_bg.wasm", import.meta.url));

let instances = 0;

/**
 * Imports a fresh copy of the polyfill module, as another page (or
 * browser) would load it, with its own state over `backend`.
 */
async function polyfill(backend) {
  instances += 1;
  const mod = await import(`../js/mls.js?instance=${instances}`);
  mod.configure({ backend: backend ?? mod.memoryBackend(), wasm });
  return mod;
}

const hex = (bytes) => Buffer.from(bytes).toString("hex");

/** Two polyfills, as two browsers: Alice creates a group and adds Bob. */
async function aliceAndBob() {
  const a = await polyfill();
  const b = await polyfill();
  const alice = new a.MLS();
  const bob = new b.MLS();
  const aliceId = await alice.generateIdentity();
  const bobId = await bob.generateIdentity();
  const bobKp = await bob.generateKeyPackage(bobId, await bob.generateCredential("bob"));
  const aliceGroup = await alice.groupCreate(aliceId, await alice.generateCredential("alice"));
  const out = await aliceGroup.add(bobKp);
  await aliceGroup.receive(out.commit);
  const bobGroup = await bob.groupJoin(bobId, out.welcome);
  return { a, b, alice, bob, aliceId, bobId, aliceGroup, bobGroup };
}

test("two polyfills join, exchange messages and agree on the exporter", async () => {
  const { aliceGroup, bobGroup } = await aliceAndBob();
  assert.equal(hex(aliceGroup.groupId), hex(bobGroup.groupId));

  const hello = new TextEncoder().encode("Hello World !");
  const ct = await bobGroup.send(hello);
  assert.equal(ct.type, "application-message-ciphertext");
  const pt = await aliceGroup.receive(ct);
  assert.deepEqual(Object.keys(pt).sort(), ["content", "groupId", "type"]);
  assert.equal(pt.type, "application-message-plaintext");
  assert.equal(hex(pt.content), hex(hello));
  assert.equal(hex(pt.groupId), hex(aliceGroup.groupId));

  const reply = await bobGroup.receive(await aliceGroup.send("hi bob"));
  assert.equal(new TextDecoder().decode(reply.content), "hi bob");

  const context = new TextEncoder().encode("context");
  const ea = await aliceGroup.exportSecret("label", context, 15);
  const eb = await bobGroup.exportSecret("label", context, 15);
  assert.equal(ea.type, "exporter-output");
  assert.equal(ea.secret.length, 15);
  assert.equal(hex(ea.secret), hex(eb.secret));
  assert.equal(hex(ea.groupEpoch), "0100000000000000");
  assert.equal(hex(ea.label), hex(new TextEncoder().encode("label")));
  assert.equal(hex(ea.context), hex(context));
});

test("an add returns Firefox's commit output and stays pending until applied", async () => {
  const mod = await polyfill();
  const mls = new mod.MLS();
  const alice = await mls.generateIdentity();
  const bob = await mls.generateIdentity();
  const bobKp = await mls.generateKeyPackage(bob, await mls.generateCredential("bob"));
  const group = await mls.groupCreate(alice, await mls.generateCredential("alice"));

  await group.add(bobKp);
  assert.equal(await group.hasPendingCommit(), true);
  assert.equal(await group.clearPendingCommit(), true);
  assert.equal(await group.hasPendingCommit(), false);

  const out = await group.add(bobKp);
  assert.deepEqual(Object.keys(out).sort(), ["commit", "groupId", "type", "welcome"]);
  assert.equal(out.type, "commit-output");
  const applied = await group.applyPendingCommit();
  assert.equal(applied.type, "commit-processed");
  assert.equal(hex(applied.groupEpoch), "0100000000000000");
  assert.equal(await group.hasPendingCommit(), false);

  // Both clients of one origin, as in Firefox's own tests.
  const bobGroup = await mls.groupJoin(bob, out.welcome);
  const details = await bobGroup.details();
  assert.equal(details.type, "group-info");
  assert.deepEqual(
    details.members.map((m) => hex(m.clientId)),
    [hex(alice.content), hex(bob.content)],
  );
  assert.equal(new TextDecoder().decode(details.members[1].credential.subarray(3)), "bob");
});

test("a received proposal comes back committed, and the epoch is read from messages", async () => {
  const { b, aliceGroup, bobGroup } = await aliceAndBob();
  const carol = new (await polyfill()).MLS();
  const carolId = await carol.generateIdentity();
  const kp = await carol.generateKeyPackage(carolId, await carol.generateCredential("carol"));

  const proposal = await bobGroup.proposeAdd(kp);
  assert.equal(proposal.type, "proposal");
  assert.equal(await bobGroup.hasPendingProposals(), true);
  const r = await aliceGroup.receive(proposal);
  assert.equal(r.type, "commit-output");
  assert.equal(r.commitOutput.type, "commit-output");
  const commit = r.commitOutput.commit;

  const mls = new b.MLS();
  const gid = await mls.getGroupIdFromMessage(commit);
  assert.equal(gid.type, "group-identifier");
  assert.equal(hex(gid.content), hex(aliceGroup.groupId));
  const epoch = await mls.getGroupEpochFromMessage({ type: "commit-output", content: commit });
  assert.deepEqual(epoch, { type: "group-epoch", content: new Uint8Array([1, 0, 0, 0, 0, 0, 0, 0]) });

  await aliceGroup.receive(commit);
  assert.equal(hex((await bobGroup.receive(commit)).groupEpoch), "0200000000000000");
  const carolGroup = await carol.groupJoin(carolId, r.commitOutput.welcome);
  const e = await carolGroup.exportSecret("x", new Uint8Array(), 32);
  assert.equal(hex(e.secret), hex((await aliceGroup.exportSecret("x", new Uint8Array(), 32)).secret));
});

test("a removed member gets epoch ff..ff and its group is gone", async () => {
  const { b, bobId, aliceGroup, bobGroup } = await aliceAndBob();
  const out = await aliceGroup.remove(bobGroup.clientId);
  assert.equal(out.welcome, undefined);
  await aliceGroup.receive(out.commit);
  const r = await bobGroup.receive(out.commit);
  assert.equal(hex(r.groupEpoch), "ffffffffffffffff");
  await assert.rejects(new b.MLS().groupGet(bobGroup.groupId, bobId), { name: "OperationError" });
});

test("arguments are checked as Firefox checks them", async () => {
  const mod = await polyfill();
  const mls = new mod.MLS();
  const id = await mls.generateIdentity();
  const cred = await mls.generateCredential("alice");

  // A typed MLSBytes of the wrong type, empty bytes, and non-bytes reject with TypeError.
  await assert.rejects(mls.generateKeyPackage({ type: "group-identifier", content: id.content }, cred), TypeError);
  await assert.rejects(mls.groupCreate(new Uint8Array(), cred), TypeError);
  await assert.rejects(mls.groupCreate(42, cred), TypeError);
  await assert.rejects(mls.generateCredential(""), TypeError);
  // A raw Uint8Array is accepted where an MLSBytes is.
  const group = await mls.groupCreate(id.content, cred.content);
  await assert.rejects(group.exportSecret("", new Uint8Array(), 32), TypeError);
  await assert.rejects(group.exportSecret("l", new Uint8Array(), 0), TypeError);
  // null and undefined are not the strings "null" and "undefined".
  await assert.rejects(group.send(undefined), TypeError);
  await assert.rejects(group.exportSecret(null, new Uint8Array(), 32), TypeError);
  await assert.rejects(mls.generateCredential(null), TypeError);
  // A failure of the MLS operation rejects with an OperationError.
  await assert.rejects(group.receive(new Uint8Array([1, 2, 3])), { name: "OperationError" });
  await assert.rejects(mls.groupGet(new Uint8Array(32), id), { name: "OperationError" });

  const view = await mls.groupGet({ type: "group-identifier", content: group.groupId }, id);
  assert.equal(hex(view.groupId), hex(group.groupId));
  assert.equal(view.groupId, view.groupId, "the same array on every read");
  assert.throws(() => new mod.MLSGroupView(), TypeError);

  await group.deleteState();
  await assert.rejects(mls.groupGet(group.groupId, id), { name: "OperationError" });
  await mls.deleteState();
  await assert.rejects(mls.groupCreate(id, cred), { name: "OperationError" });
});

test("the state survives a reload from the backend, and a failed write is not kept", async () => {
  const mod = await polyfill();
  const backend = mod.memoryBackend();
  let failNext = false;
  const flaky = {
    local: true,
    load: () => backend.load(),
    apply: (writes) => {
      if (failNext) {
        failNext = false;
        return Promise.reject(new Error("disk full"));
      }
      return backend.apply(writes);
    },
  };
  const first = await polyfill(flaky);
  const mls = new first.MLS();
  const id = await mls.generateIdentity();
  const group = await mls.groupCreate(id, await mls.generateCredential("alice"));
  const before = await group.exportSecret("l", new Uint8Array(), 32);

  // What a failed write would have stored is dropped with the in-memory
  // state, which the next operation reloads from the backend.
  const stored = (await backend.load()).length;
  failNext = true;
  await assert.rejects(mls.generateIdentity(), { name: "OperationError" });
  assert.equal((await backend.load()).length, stored);
  assert.equal(hex((await group.exportSecret("l", new Uint8Array(), 32)).secret), hex(before.secret));

  const second = await polyfill(backend);
  const view = await new second.MLS().groupGet(group.groupId, id);
  const after = await view.exportSecret("l", new Uint8Array(), 32);
  assert.equal(hex(after.secret), hex(before.secret));
});

test("install() leaves a native MLS alone", async () => {
  const mod = await polyfill();
  assert.equal(mod.install(), true);
  assert.equal(globalThis.MLS, mod.MLS);
  assert.equal(mod.install(), false);
  delete globalThis.MLS;
  delete globalThis.MLSGroupView;
});

/**
 * Installs a Web Locks stand-in on `navigator` (Node has none) that runs
 * the requests for one name one at a time, as a browser does across the
 * tabs of an origin. Returns the names requested and a function removing
 * it.
 */
function installLocks() {
  const names = [];
  let tail = Promise.resolve();
  const locks = {
    request(name, fn) {
      names.push(name);
      const held = tail.then(() => fn());
      tail = held.catch(() => {});
      return held;
    },
  };
  Object.defineProperty(globalThis.navigator, "locks", { value: locks, configurable: true });
  return { names, remove: () => delete globalThis.navigator.locks };
}

test("two tabs over one backend take turns and see each other's writes", async () => {
  const locks = installLocks();
  try {
    const shared = (await polyfill()).memoryBackend();
    shared.local = false;
    const tab1 = await polyfill(shared);
    const tab2 = await polyfill(shared);
    const b = await polyfill();
    const alice = new tab1.MLS();
    const bob = new b.MLS();
    const aliceId = await alice.generateIdentity();
    const bobId = await bob.generateIdentity();
    const bobKp = await bob.generateKeyPackage(bobId, await bob.generateCredential("bob"));
    const group1 = await alice.groupCreate(aliceId, await alice.generateCredential("alice"));
    const out = await group1.add(bobKp);
    await group1.receive(out.commit);
    const bobGroup = await bob.groupJoin(bobId, out.welcome);
    // Both tabs have loaded the group before either sends.
    const group2 = await new tab2.MLS().groupGet(group1.groupId, aliceId);

    // Each tab encrypts with the next ratchet generation, never the one
    // the other used: Bob opens both.
    const [x, y] = await Promise.all([group1.send("x"), group2.send("y")]);
    assert.equal(new TextDecoder().decode((await bobGroup.receive(x)).content), "x");
    assert.equal(new TextDecoder().decode((await bobGroup.receive(y)).content), "y");

    // A commit in one tab moves the other to the new epoch.
    const close = await group1.remove(bobId);
    await group1.receive(close.commit);
    assert.equal(hex((await group2.details()).groupEpoch), hex((await group1.details()).groupEpoch));
    assert.ok(locks.names.length > 0 && locks.names.every((n) => n === "emls-webmls"));
  } finally {
    locks.remove();
  }
});

test("without Web Locks, a backend other tabs see is refused", async () => {
  const shared = (await polyfill()).memoryBackend();
  shared.local = false;
  const tab = await polyfill(shared);
  await assert.rejects(new tab.MLS().generateIdentity(), { name: "NotSupportedError" });
});

test("arguments are read when the method is called, not when it runs", async () => {
  const { aliceGroup, bobGroup } = await aliceAndBob();
  const buffer = new TextEncoder().encode("first");
  const sent = aliceGroup.send(buffer);
  buffer.set(new TextEncoder().encode("later"));
  const pt = await bobGroup.receive(await sent);
  assert.equal(new TextDecoder().decode(pt.content), "first");

  // A conversion error rejects the promise rather than throwing.
  const rejected = aliceGroup.send({ type: "nonsense", content: new Uint8Array(1) });
  assert.ok(rejected instanceof Promise);
  await assert.rejects(rejected, { name: "TypeError" });
});

test("changing a view's groupId or clientId does not retarget the view", async () => {
  const { aliceGroup, bobGroup } = await aliceAndBob();
  const groupId = hex(aliceGroup.groupId);
  assert.equal(aliceGroup.groupId, aliceGroup.groupId);
  aliceGroup.groupId.fill(0);
  aliceGroup.clientId.fill(0);
  assert.equal(hex((await aliceGroup.details()).groupId), groupId);
  const pt = await bobGroup.receive(await aliceGroup.send("still here"));
  assert.equal(new TextDecoder().decode(pt.content), "still here");
});

test("a failed load is an OperationError, and the next operation loads again", async () => {
  const backend = (await polyfill()).memoryBackend();
  let failNext = true;
  const flaky = {
    local: true,
    load: () => {
      if (failNext) {
        failNext = false;
        return Promise.reject(new Error("database blocked"));
      }
      return backend.load();
    },
    apply: (writes) => backend.apply(writes),
  };
  const mls = new (await polyfill(flaky)).MLS();
  await assert.rejects(mls.generateIdentity(), { name: "OperationError", message: /database blocked/ });
  const id = await mls.generateIdentity();
  assert.equal(id.type, "client-identifier");
});

test("a trap in the wasm module stores nothing of its operation, and the next one works", async () => {
  const { Polyfill } = await import("../pkg/emls_webmls.js");
  const backend = (await polyfill()).memoryBackend();
  const a = await polyfill(backend);
  const b = await polyfill();
  const alice = new a.MLS();
  const bob = new b.MLS();
  const aliceId = await alice.generateIdentity();
  const bobId = await bob.generateIdentity();
  const bobKp = await bob.generateKeyPackage(bobId, await bob.generateCredential("bob"));
  const aliceGroup = await alice.groupCreate(aliceId, await alice.generateCredential("alice"));
  const out = await aliceGroup.add(bobKp);
  await aliceGroup.receive(out.commit);
  const bobGroup = await bob.groupJoin(bobId, out.welcome);
  const stored = JSON.stringify((await backend.load()).map(([k, v]) => [hex(k), hex(v)]).sort());

  // send runs to completion, its writes queued, then the module traps.
  const send = Polyfill.prototype.send;
  Polyfill.prototype.send = function (...args) {
    send.apply(this, args);
    throw new WebAssembly.RuntimeError("unreachable");
  };
  try {
    await assert.rejects(aliceGroup.send("lost"), { name: "OperationError" });
  } finally {
    Polyfill.prototype.send = send;
  }
  await aliceGroup.details();
  assert.equal(JSON.stringify((await backend.load()).map(([k, v]) => [hex(k), hex(v)]).sort()), stored);
  const pt = await bobGroup.receive(await aliceGroup.send("after"));
  assert.equal(new TextDecoder().decode(pt.content), "after");
});

test("the values handed to the backend are wiped once stored", async () => {
  const backend = (await polyfill()).memoryBackend();
  const seen = [];
  const keeping = {
    local: true,
    load: () => backend.load(),
    apply: (writes) => {
      for (const [, value] of writes) if (value !== undefined) seen.push(value);
      return backend.apply(writes);
    },
  };
  const mls = new (await polyfill(keeping)).MLS();
  await mls.generateIdentity();
  assert.ok(seen.length > 0);
  assert.ok(seen.every((v) => v.length > 0 && v.every((b) => b === 0)), "every value array is zeroed");
  // The backend stored copies, which are intact.
  assert.ok((await backend.load()).every(([, v]) => v.some((b) => b !== 0)));
});

test("a rejection's message carries the cause emls gave", async () => {
  const { aliceGroup, bobGroup } = await aliceAndBob();
  const ct = await bobGroup.send("once");
  await aliceGroup.receive(ct);
  // A replayed message's key is already used and erased.
  await assert.rejects(aliceGroup.receive(ct), (e) => {
    assert.equal(e.name, "OperationError");
    assert.match(e.message, /^the MLS operation failed: ./);
    return true;
  });
});

/**
 * A minimal stand-in for the browser's `indexedDB`, enough for
 * `indexedDBBackend`: one database of one object store in memory. It
 * records the options of every transaction in `transactions`, counts the
 * opens in `opens`, and fails the next open while `failOpen` is set.
 */
function fakeIndexedDB() {
  const fake = { transactions: [], opens: 0, failOpen: false, connections: [] };
  const records = new Map();
  const later = (f) => setTimeout(f, 0);
  const request = (result) => {
    const r = { result };
    later(() => r.onsuccess?.());
    return r;
  };
  fake.open = () => {
    fake.opens += 1;
    const r = {};
    later(() => {
      if (fake.failOpen) {
        r.error = new Error("the database cannot be opened");
        return r.onerror?.();
      }
      const db = {
        objectStoreNames: { contains: () => true },
        createObjectStore: () => {},
        close: () => {},
        transaction: (_store, mode, options) => {
          fake.transactions.push({ mode, options });
          const tx = {};
          tx.objectStore = () => ({
            get: (k) => request(records.get(String(k))),
            getAll: () => request([...records.values()].map(([, v]) => v)),
            getAllKeys: () => request([...records.values()].map(([k]) => k)),
            put: (v, k) => records.set(typeof k === "string" ? k : Buffer.from(k).toString("hex"), [k, v]),
            delete: (k) => records.delete(Buffer.from(k).toString("hex")),
          });
          later(() => later(() => tx.oncomplete?.()));
          return tx;
        },
      };
      fake.connections.push(db);
      r.result = db;
      r.onsuccess?.();
    });
    return r;
  };
  return fake;
}

test("IndexedDB writes are durable before an operation's result is shown", async () => {
  const fake = fakeIndexedDB();
  globalThis.indexedDB = fake;
  try {
    const backend = (await polyfill()).indexedDBBackend("durable");
    await backend.apply([[new Uint8Array([1]), new Uint8Array([2])]]);
    const writes = fake.transactions.filter((t) => t.mode === "readwrite");
    assert.equal(writes.length, 1);
    assert.deepEqual(writes[0].options, { durability: "strict" });
  } finally {
    delete globalThis.indexedDB;
  }
});

test("IndexedDB is opened again after a failed open or a closed connection", async () => {
  const fake = fakeIndexedDB();
  globalThis.indexedDB = fake;
  try {
    const backend = (await polyfill()).indexedDBBackend("reopen");
    fake.failOpen = true;
    await assert.rejects(backend.load(), /cannot be opened/);
    fake.failOpen = false;
    await backend.load();
    assert.equal(fake.opens, 2, "the failed open is not kept");
    await backend.load();
    assert.equal(fake.opens, 2, "a working connection is kept");
    // The browser closes the connection, as when site data is cleared.
    fake.connections.at(-1).onclose();
    await backend.load();
    assert.equal(fake.opens, 3, "a closed connection is replaced");
    // Another script upgrades or deletes the database.
    fake.connections.at(-1).onversionchange();
    await backend.load();
    assert.equal(fake.opens, 4, "a connection asked to close is replaced");
  } finally {
    delete globalThis.indexedDB;
  }
});
