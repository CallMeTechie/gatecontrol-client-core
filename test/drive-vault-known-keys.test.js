'use strict';

// Drive's vault folders and Tresor notebooks: the keys this PC knows (services/drive-vault.js "known keys"): a new key
// is used when a holder of the one before made it or a person confirmed it; older keys and a backup brought back.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const DriveVault = require('../src/services/drive-vault');
const NotesVault = require('../src/services/notes-vault');
const V = require('../src/utils/drive-vault');
const VEC = require('./fixtures/vault-next-key-vectors.json');

const code = (c) => (e) => e && e.code === c;

/** A PC of its own with one vault of `versions` keys; `plain`: wrapped as apps before this version do. */
async function pc(Class = DriveVault, F = V) {
  const mem = new Map();
  const store = { get: (k) => mem.get(k), set: (k, v) => mem.set(k, structuredClone(v)) };
  const xor = (b) => Buffer.from(b.map((x) => x ^ 0x5a));
  const id = F.newVaultId();
  const srv = { keyVersion: 1, keys: [] };
  const api = { vaultKeys: async (_, deviceId) => ({ deviceId, state: 'approved', keyVersion: srv.keyVersion, keys: srv.keys }) };
  const make = () => new Class({ api, store, protect: { available: () => true, encrypt: xor, decrypt: xor }, scope: () => 'server' });
  const s = make();
  const pub = F.unb64u((await s.device()).publicKey, 32);
  const tks = [null, F.newVaultKey()];
  srv.keys = [{ keyVersion: 1, wrap: F.wrapKey(tks[1], pub, id, 1) }];
  const add = (linked, tk = F.newVaultKey()) => {
    const v = ++srv.keyVersion;
    srv.keys = [...srv.keys.filter((k) => k.keyVersion < v), { keyVersion: v, wrap: linked ? F.wrapNext(tk, pub, tks[v - 1], id, v) : F.wrapKey(tk, pub, id, v) }];
    tks[v] = tk;
    return v;
  };
  return { s, make, id, srv, pub, tks, add, mem };
}

for (const [name, Class, F] of [['Drive', DriveVault, V], ['Notizen', NotesVault, NotesVault.crypto]]) {
  describe(`${name}: known keys`, () => {
    it('a key a holder of the one before made is used at once, also two in a row', async () => {
      const x = await pc(Class, F);
      await x.s.open(x.id);
      x.add(true);
      x.add(true);
      await x.s.open(x.id, { fresh: true });
      assert.equal(x.s.current(x.id).keyVersion, 3);
      assert.equal(x.s.checkOf(x.id), null);
    });

    it('another login while an answer is on its way: what that one knows stays as it is', async () => {
      const mem = new Map();
      const store = { get: (k) => mem.get(k), set: (k, v) => mem.set(k, structuredClone(v)) };
      const xor = (b) => Buffer.from(b.map((x) => x ^ 0x5a));
      let scope = 'B';
      let onAnswer = () => {};
      const vaults = new Map(); // id → { keys, recoveryPub }
      const view = (id) => ({ id, keyVersion: 1, recoveryPub: vaults.get(id).recoveryPub, state: 'approved', myDevices: [] });
      const api = {
        createVault: async (b) => { vaults.set(b.id, { keys: [{ keyVersion: 1, wrap: b.wrap }], recoveryPub: b.recoveryPub, recovery: [{ keyVersion: 1, wrap: b.recoveryWrap }] }); onAnswer(); return { vault: view(b.id), node: { id: 1 }, notebook: { id: 1 } }; },
        vaultKeys: async (id, deviceId) => ({ deviceId, state: 'approved', keyVersion: 1, keys: vaults.get(id).keys }),
        vaultRecovery: async (id) => ({ keyVersion: 1, recoveryPub: vaults.get(id).recoveryPub, keys: vaults.get(id).recovery }),
        askVault: async () => { onAnswer(); return { state: 'approved' }; },
      };
      const s = new Class({ api, store, protect: { available: () => true, encrypt: xor, decrypt: xor }, scope: () => scope });
      await s.create(1, 'von B');
      const known = () => mem.get(s._knownKey).servers;
      const ofB = structuredClone(known());
      assert.equal(Object.keys(ofB).length, 1);
      scope = 'A';
      const made = await s.create(1, 'von A');
      const idOfA = [...vaults.keys()].pop();
      const key = Object.keys(ofB)[0];
      for (const job of [() => s.create(1, 'noch einer von A'), () => s.recover(idOfA, made.recoveryKey)]) {
        scope = 'A';
        s._ensureScope();
        onAnswer = () => { scope = 'B'; };
        await job().catch((e) => assert.equal(e.code, 'vault_locked'));
        onAnswer = () => {};
        assert.equal(scope, 'B');
        assert.equal(known()[key], ofB[key]);
        assert.deepEqual([...s._loadKnown().keys()], [[...vaults.keys()][0]]);
      }
    });

    it('another one: older names stay readable, nothing new is encrypted until a person confirms it', async () => {
      const x = await pc(Class, F);
      await x.s.open(x.id);
      const old = x.s.encryptName(x.id, 'Alt');
      x.add(false);
      for (const s of [x.s, x.make()]) {
        await s.open(x.id, { fresh: true });
        assert.equal(F.decryptName(s.keysOf(x.id), x.id, old.nameCipher), 'Alt');
        assert.throws(() => s.encryptName(x.id, 'Neu'), code('vault_key_check'));
        await assert.rejects(s.withCurrent(x.id, async () => 'x'), code('vault_key_check'));
        await assert.rejects(s.approve(x.id, 'd', 'n'), code('vault_key_check'));
        await assert.rejects(s.rotate(x.id), code('vault_key_check'));
        assert.equal(s.keyCheck(x.id).check, 'key');
      }
      assert.throws(() => x.s.confirmKey(x.id, 'falsch'), code('safety'));
      // nobody made it: remembered, also after a restart
      assert.equal(x.s.confirmKey(x.id, x.s.keyCheck(x.id).code, { deny: true }).denied, true);
      const later = x.make();
      await later.open(x.id);
      assert.deepEqual([later.keyCheck(x.id).check, later.keyCheck(x.id).denied], ['key', true]);
      assert.throws(() => later.encryptName(x.id, 'Neu'), code('vault_key_check'));
      assert.equal(x.s.confirmKey(x.id, x.s.keyCheck(x.id).code).check, null);
      assert.equal(x.s.encryptName(x.id, 'Neu').keyVersion, 2);
      const again = x.make();
      await again.open(x.id);
      assert.equal(again.encryptName(x.id, 'Neu').keyVersion, 2);
    });

    it('another key under a version known already counts as a new one', async () => {
      const x = await pc(Class, F);
      await x.s.open(x.id);
      x.srv.keys = [{ keyVersion: 1, wrap: F.wrapKey(F.newVaultKey(), x.pub, x.id, 1) }];
      await x.s.open(x.id, { fresh: true });
      assert.throws(() => x.s.current(x.id), code('vault_key_check'));
    });

    it('locked while a key is handed on: nothing goes out, no key that was wiped', async () => {
      const x = await pc(Class, F);
      const sent = [];
      const peer = F.generateKeyPair ? F.generateKeyPair() : V.generateKeyPair();
      const d = { deviceId: F.deviceId(peer.publicRaw), publicKey: F.b64u ? F.b64u(peer.publicRaw) : V.b64u(peer.publicRaw), state: 'approved', name: 'Handy', platform: 'android', userId: 2 };
      let lock = () => {};
      Object.assign(x.s.api, {
        vaultDevices: async () => { await null; lock(); return [d]; },
        vault: async () => ({ id: x.id, keyVersion: 1, recoveryPub: V.b64u(V.generateKeyPair().publicRaw), myDevices: [] }),
        approveVaultDevice: async (...a) => { sent.push(a); return d; },
        rotateVault: async (...a) => { sent.push(a); return {}; },
      });
      await x.s.open(x.id);
      lock = () => x.s.forget();
      await assert.rejects(x.s.approve(x.id, d.deviceId, F.safetyNumber(peer.publicRaw)), code('vault_locked'));
      await x.s.open(x.id);
      await assert.rejects(x.s.rotate(x.id, { devices: [{ deviceId: d.deviceId, safetyNumber: F.safetyNumber(peer.publicRaw) }], newRecovery: true }), code('vault_locked'));
      assert.deepEqual(sent, []);
      assert.throws(() => F.wrapKey(Buffer.alloc(32), peer.publicRaw, x.id, 1), code('vault_locked'));
      assert.throws(() => F.encryptName(Buffer.alloc(32), x.id, 1, 'Name'), code('vault_locked'));
    });

    it('locked while a vault is made: it is made and its recovery key comes, but it stays closed', async () => {
      for (const locked of [false, true]) {
        const x = await pc(Class, F);
        let sent;
        x.s.api.createVault = async (b) => {
          sent = b;
          if (locked) x.s.forget();
          return { vault: { id: b.id, keyVersion: 1, nameCipher: b.nameCipher, myDevices: [] }, node: { id: 7 }, notebook: { id: 7 } };
        };
        const r = await x.s.create(Class === DriveVault ? 7 : 'private', 'Steuer');
        assert.equal(x.s.isOpen(sent.id), !locked);
        assert.equal(x.s.keysOf(sent.id) === null, locked);
        const rk = F.recoveryKeyPair(await F.parseRecoveryKey(r.recoveryKey));
        assert.equal(F.b64u(rk.publicRaw), sent.recoveryPub);
        const tk = F.unwrapKey(sent.recoveryWrap, rk.privateRaw, rk.publicRaw, sent.id, 1);
        assert.equal(F.decryptName(new Map([[1, tk]]), sent.id, sent.nameCipher), 'Steuer');
      }
    });

    it('a backup from before a key change: asked once, nothing new is encrypted until then; then the next change goes on', async () => {
      const x = await pc(Class, F);
      await x.s.open(x.id);
      const before = x.srv.keys;
      x.add(true);
      await x.s.open(x.id, { fresh: true });
      assert.equal(x.s.current(x.id).keyVersion, 2);
      const first = x.s.current(x.id).tk;
      x.srv.keys = before;
      x.srv.keyVersion = 1;
      const old = x.tks[1];
      for (const s of [x.s, x.make()]) {
        await s.open(x.id, { fresh: true });
        assert.deepEqual([s.keyCheck(x.id).check, s.keyCheck(x.id).kind], ['key', 'earlier']);
        assert.throws(() => s.encryptName(x.id, 'Neu'), code('vault_key_check'));
      }
      // one more change on top of it does not lead past the question
      const at1 = structuredClone([x.srv.keys, x.srv.keyVersion]);
      x.add(true);
      await x.s.open(x.id, { fresh: true });
      assert.deepEqual([x.s.keyCheck(x.id).check, x.s.keyCheck(x.id).kind], ['key', 'new']);
      // nobody: it stays; the later key again: no question
      [x.srv.keys, x.srv.keyVersion] = structuredClone(at1);
      await x.s.open(x.id, { fresh: true });
      assert.equal(x.s.confirmKey(x.id, x.s.keyCheck(x.id).code, { deny: true }).denied, true);
      x.srv.keys = [...before, { keyVersion: 2, wrap: F.wrapKey(first, x.pub, x.id, 2) }];
      x.srv.keyVersion = 2;
      await x.s.open(x.id, { fresh: true });
      assert.deepEqual([x.s.checkOf(x.id), x.s.current(x.id).keyVersion], [null, 2]);
      // confirmed: written with, also after a restart, and the next change follows it
      [x.srv.keys, x.srv.keyVersion] = structuredClone(at1);
      await x.s.open(x.id, { fresh: true });
      assert.equal(x.s.confirmKey(x.id, x.s.keyCheck(x.id).code).check, null);
      assert.ok(x.s.current(x.id).tk.equals(old));
      x.tks[1] = old;
      x.add(true);
      const later = x.make();
      await later.open(x.id);
      assert.equal(later.current(x.id).keyVersion, 2);
      assert.ok(!later.current(x.id).tk.equals(first), 'the key the server has now');
    });

    it('a key confirmed in a version before this one: not asked about again', async () => {
      const x = await pc(Class, F);
      await x.s.open(x.id);
      x.add(false);
      await x.s.open(x.id, { fresh: true });
      const k = x.s._knownOf(x.id);
      k.keys = { 2: [F.keyPrint(x.tks[2])] }; // as it left the record: a new list, `top` untouched
      x.s._saveKnown();
      const s = x.make();
      await s.open(x.id);
      assert.deepEqual([s.checkOf(x.id), s.current(x.id).keyVersion], [null, 2]);
    });

    it('another key of the same generation by now: looked at before anything is written, also after a long upload; nothing goes out with the old one', async () => {
      const x = await pc(Class, F);
      const before = structuredClone(x.srv.keys);
      await x.s.open(x.id);
      x.add(true);
      await x.s.open(x.id, { fresh: true });
      const mine = x.s.current(x.id).tk;
      assert.equal(await x.s.withCurrent(x.id, async (cur) => cur.keyVersion), 2);
      // a backup, and another change: generation 2 again, with another key
      const other = () => {
        x.srv.keys = structuredClone(before);
        x.srv.keyVersion = 1;
        x.add(true);
      };
      other();
      let t = Date.now() + 60000;
      x.s.now = () => t;
      const sent = [];
      await assert.rejects(x.s.withCurrent(x.id, async (cur) => { sent.push(cur.tk); }), code('vault_key_check'));
      await assert.rejects(x.s.approve(x.id, 'd', 'n'), code('vault_key_check'));
      assert.deepEqual([sent.length, x.s.keyCheck(x.id).kind], [0, 'new']);
      x.s.confirmKey(x.id, x.s.keyCheck(x.id).code);
      await x.s.withCurrent(x.id, async (cur) => { assert.ok(!cur.tk.equals(mine)); });
      // while a file goes up
      const at = x.srv.keyVersion;
      await assert.rejects(x.s.withCurrent(x.id, async (cur) => {
        other();
        t += 60000;
        await x.s.sure(x.id, cur);
        sent.push(cur.tk);
      }), code('vault_key_check'));
      assert.deepEqual([sent.length, x.srv.keyVersion], [0, at]);
    });

    it('looked at again also after the clock was put back; taken out of the vault: nothing is written any more', async () => {
      const x = await pc(Class, F);
      let t = Date.now();
      x.s.now = () => t;
      await x.s.open(x.id);
      let asked = 0;
      const keys = x.s.api.vaultKeys;
      x.s.api.vaultKeys = async (...a) => { asked++; return keys(...a); };
      await x.s.withCurrent(x.id, async () => 1);
      assert.equal(asked, 0);
      t -= 3600000;
      await x.s.withCurrent(x.id, async () => 1);
      assert.equal(asked, 1);
      x.s.api.vaultKeys = async (i, d) => ({ deviceId: d, state: 'revoked', keyVersion: 1, keys: [] });
      t += 60000;
      let wrote = 0;
      await assert.rejects(x.s.withCurrent(x.id, async () => { wrote++; }), code('vault_no_access'));
      assert.equal(wrote, 0);
    });

    it('a record of a version before this one: nothing is asked at first, from then on an earlier key is', async () => {
      const x = await pc(Class, F);
      await x.s.open(x.id);
      const before = structuredClone(x.srv.keys);
      x.add(true);
      await x.s.open(x.id, { fresh: true });
      delete x.s._knownOf(x.id).top;
      x.s._saveKnown();
      const s = x.make();
      await s.open(x.id);
      assert.deepEqual([s.checkOf(x.id), s.current(x.id).keyVersion], [null, 2]);
      x.srv.keys = before;
      x.srv.keyVersion = 1;
      await s.open(x.id, { fresh: true });
      assert.equal(s.keyCheck(x.id).kind, 'earlier');
    });
  });
}

describe('the shared vectors (every app)', () => {
  for (const [k, F] of [['drive', V], ['notes', NotesVault.crypto]]) {
    it(k, () => {
      for (const x of VEC[k]) {
        const u = (s) => V.unb64u(s, 32);
        assert.equal(F.wrapNext(u(x.next), u(x.publicKey), u(x.before), x.vaultId, x.keyVersion), x.wrap);
        assert.ok(F.unwrapKey(x.wrap, u(x.privateKey), u(x.publicKey), x.vaultId, x.keyVersion).equals(u(x.next)));
        assert.ok(F.follows(x.wrap, u(x.next), u(x.publicKey), u(x.before), x.vaultId, x.keyVersion));
        assert.ok(!F.follows(x.wrap, u(x.next), u(x.publicKey), u(x.next), x.vaultId, x.keyVersion));
      }
    });
  }
});
