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
      assert.throws(() => F.wrapKey(Buffer.alloc(32), peer.publicRaw, x.id, 1), code('invalid'));
      assert.throws(() => F.encryptName(Buffer.alloc(32), x.id, 1, 'Name'), code('invalid'));
    });

    it('a backup from before a key change, then another change: no question', async () => {
      const x = await pc(Class, F);
      await x.s.open(x.id);
      const before = x.srv.keys;
      x.add(true);
      await x.s.open(x.id, { fresh: true });
      assert.equal(x.s.current(x.id).keyVersion, 2);
      const first = x.s.current(x.id).tk;
      x.srv.keys = before;
      x.srv.keyVersion = 1;
      await x.s.open(x.id, { fresh: true });
      assert.equal(x.s.current(x.id).keyVersion, 1);
      x.add(true);
      await x.s.open(x.id, { fresh: true });
      assert.equal(x.s.current(x.id).keyVersion, 2);
      assert.ok(!x.s.current(x.id).tk.equals(first), 'the key the server has now');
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
