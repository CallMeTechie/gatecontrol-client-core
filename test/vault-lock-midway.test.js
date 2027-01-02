'use strict';

// The Vault locked in the middle of something (by hand, after the time, with Windows, signing out): whatever reached the
// server by then is made with the real keys, or nothing did. Each flow is cut at each of its requests, before and after it.

const { describe, it, after, before } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const VaultService = require('../src/services/vault');
const vc = require('../src/utils/vault-crypto');
const DV = require('../src/utils/drive-vault');
const { vaultServer } = require('./fixtures/vault-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const PW = 'Sonnenblume-Kanu-Turm-47';
const PW2 = 'Leuchtturm-Birne-Zaun-58';
const KDF = { m: 19456, t: 2 };
const dirs = [];
before(() => vc.ready());
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function device(srv, uid, name) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-vault-mid-'));
  dirs.push(dir);
  return new VaultService({ api: srv.transport(uid, name), dir, kdf: KDF, deviceName: name, log, timing: { recheckMs: 1e9, retryMinMs: 1e9, syncMs: 1e9 } });
}
const login = (title) => ({ type: 'login', title, fields: { username: 'a', password: 'b' } });
const number = async (s, uid) => (await s.people()).find((p) => p.id === uid).safetyNumber;
const copyOf = (k) => ({ userKey: k.userKey.slice(), publicKey: k.publicKey.slice(), secretKey: k.secretKey.slice() });
const tryIt = (fn) => { try { return fn(); } catch { return null; } };

/** Anna (2, the device under test), Marc (3) in a shared vault, Lena (4); entries in both vaults. */
async function world() {
  const srv = vaultServer();
  const w = { srv, keys: new Map(), rks: new Map() };
  for (const uid of [3, 4, 2]) {
    const s = device(srv, uid, 'pc');
    await s.check();
    w.rks.set(uid, (await s.setup({ password: PW })).recoveryKey);
    await s.confirmSetup();
    w.keys.set(uid, copyOf(s._keys));
    if (uid === 2) w.anna = s; else s.lock();
  }
  const s = w.anna;
  w.fam = (await s.createVault('Familie')).id;
  await s.addMember(w.fam, 3, 'write', await number(s, 3));
  await s.save({ vaultId: w.fam, data: login('Geteilt') });
  await s.save({ vaultId: s._state.vaults.find((v) => v.kind === 'personal').id, data: login('Eigen') });
  await s.sync();
  return w;
}

/** What is on the server is whole: every account opens, every sealed key is the vault's, every entry and name can be read. */
function whole({ srv, keys, rks }, passwords, what) {
  for (const [uid, acc] of srv.accounts) {
    const opened = (uid === 2 ? passwords : [PW]).map((p) => tryIt(() => vc.unlock(acc, p))).filter(Boolean);
    assert.equal(opened.length, 1, `${what}: the account of ${uid} opens with one password`);
    assert.deepEqual([...opened[0].userKey], [...keys.get(uid).userKey], what);
    if (rks.get(uid)) assert.ok(tryIt(() => vc.unlockWithRecovery(acc, rks.get(uid))), `${what}: the recovery key of ${uid}`);
  }
  for (const v of srv.vaults.values()) {
    const all = new Map();
    for (const [uid, m] of v.members) {
      for (const [rev, sealed] of [[v.keyRev, m.sealedKey], [v.pendingKeyRev, m.pendingKey]]) {
        if (!rev || !sealed) continue;
        const key = vc.openSealed(sealed, keys.get(uid).publicKey, keys.get(uid).secretKey);
        assert.ok(key.some((x) => x !== 0), `${what}: a lost key for ${uid}`);
        if (all.has(rev)) assert.deepEqual([...key], [...all.get(rev)], what); else all.set(rev, key);
      }
    }
    assert.ok(vc.decryptName(all.get(v.keyRev), v.id, v.nameEnc), what);
    for (const i of srv.items.values()) if (i.vaultId === v.id && i.blob) assert.ok(vc.decryptItem(all.get(i.keyRev), i).title, what);
  }
  for (const e of srv.emergency.values()) {
    if (e.sealedKey) assert.deepEqual([...vc.openSealed(e.sealedKey, keys.get(e.grantee).publicKey, keys.get(e.grantee).secretKey)], [...keys.get(e.grantor).userKey], what);
  }
}

/** Runs `job` once per request and side (before / after it is answered), locked there; last without a lock: it works. */
async function everywhere(name, { prepare = async () => {}, job, check = (w, what) => whole(w, [PW], what), worked }) {
  for (let n = 0; n < 60; n++) {
    let cut = false;
    for (const side of ['before', 'after']) {
      const w = await world();
      await prepare(w);
      const s = w.device || w.anna;
      const call = s.api._call;
      let i = 0;
      const lock = () => { cut = true; s.lock(['manual', 'idle', 'windows', 'suspend'][n % 4]); };
      s.api._call = async (...a) => {
        const at = i++;
        if (at === n && side === 'before') lock();
        try { return await call.apply(s.api, a); } finally { if (at === n && side === 'after') lock(); }
      };
      let err = null;
      await job(w, s).catch((e) => { err = e; });
      s.api._call = call;
      check(w, `${name}: locked ${side} request ${n}`);
      if (!cut) { assert.equal(err, null, name); assert.ok(n > 0 && worked(w, s), name); return; }
    }
  }
  assert.fail(`${name}: no end`);
}

describe('Vault: locked in the middle', () => {
  it('a new password', () => everywhere('password', {
    job: (w, s) => s.changePassword({ current: PW, password: PW2 }),
    check: (w, what) => whole(w, [PW, PW2], what),
    worked: (w) => tryIt(() => vc.unlock(w.srv.accounts.get(2), PW2)),
  }));

  it('a recovery: new password and new recovery key', () => everywhere('recovery', {
    prepare: async (w) => { w.anna.lock(); await w.anna.recover({ recoveryKey: w.rks.get(2) }); w.old = w.rks.get(2); w.rks.delete(2); },
    job: async (w, s) => { w.made = (await s.completeRecovery({ password: PW2 })).recoveryKey; },
    check: (w, what) => {
      whole(w, [PW, PW2], what);
      // either the record of before, or a whole new one
      const acc = w.srv.accounts.get(2);
      assert.equal(!!tryIt(() => vc.unlockWithRecovery(acc, w.old)), !!tryIt(() => vc.unlock(acc, PW)), what);
    },
    worked: (w) => vc.unlockWithRecovery(w.srv.accounts.get(2), w.made),
  }));

  it('the first set-up', () => everywhere('setup', {
    prepare: async (w) => { w.srv.users.set(5, { id: 5, name: 'Neu' }); w.device = device(w.srv, 5, 'neu'); await w.device.check(); },
    job: async (w, s) => {
      const r = await s.setup({ password: PW });
      if (s._pendingSetup) { w.rks.set(5, r.recoveryKey); w.keys.set(5, copyOf(s._pendingSetup.keys)); }
      await s.confirmSetup();
    },
    worked: (w) => w.srv.accounts.has(5),
  }));

  it('the account set up again from the copy', () => everywhere('again', {
    prepare: async (w) => {
      w.srv.accounts.delete(2);
      for (const [id, v] of w.srv.vaults) if (v.members.has(2)) { w.srv.vaults.delete(id); for (const [k, i] of w.srv.items) if (i.vaultId === id) w.srv.items.delete(k); }
      await w.anna.sync();
      assert.equal(w.anna.status().gone, 'none');
    },
    job: (w, s) => s.restoreAccount(PW),
    worked: (w) => w.srv.accounts.has(2) && w.srv.items.size === 1,
  }));

  it('entries, a new vault, a member, a trusted person', () => everywhere('more', {
    job: async (w, s) => {
      await s.save({ vaultId: s._state.vaults.find((v) => v.kind === 'personal').id, data: login('Neu') });
      await s.sync();
      const v = await s.createVault('Werkstatt');
      await s.addMember(v.id, 4, 'write', await number(s, 4));
      await s.emergencyAdd(3, 24, await number(s, 3));
      await s.save({ vaultId: v.id, data: login('Bohrer') });
      await s.sync();
    },
    worked: (w) => w.srv.items.size === 4 && w.srv.emergency.size === 1,
  }));

  it('a key change after a member left', () => everywhere('rekey', {
    job: async (w, s) => {
      await s.addMember(w.fam, 4, 'write', await number(s, 4));
      await s.removeMember(w.fam, 3);
      await s.sync();
      await s.sync();
    },
    worked: (w) => w.srv.vaults.get(w.fam).keyRev === 2,
  }));

  it('a user key of zeros is never wrapped; Drive and Notizen refuse a lost vault key everywhere', async () => {
    const w = await world();
    const acc = w.srv.accounts.get(2);
    const zero = { ...w.keys.get(2), userKey: new Uint8Array(32) };
    const gone = (e) => e.code === 'invalid';
    assert.throws(() => vc.changePassword(acc, zero, PW2, KDF), gone);
    assert.throws(() => vc.recover(acc, zero, PW2, KDF), gone);
    assert.throws(() => vc.sealForEmergency(zero, w.keys.get(3).publicKey), gone);
    assert.throws(() => vc.createAccount(PW, 'x', { ...KDF, rnd: { userKey: new Uint8Array(32) } }), gone);
    const src = path.join(dirs[0], 'datei.txt');
    fs.writeFileSync(src, 'x');
    for (const V of [DV, DV.withPrefix('gcnotes-v1')]) {
      const pub = V.recoveryKeyPair(Buffer.alloc(32, 7)).publicRaw;
      const good = Buffer.alloc(32, 9);
      for (const bad of [Buffer.alloc(32), Buffer.alloc(0), null]) {
        assert.throws(() => V.encryptName(bad, 'v', 1, 'x'));
        assert.throws(() => V.encryptBuffer(bad, 'v', 1, Buffer.from('x')));
        assert.throws(() => V.wrapKey(bad, pub, 'v', 1));
        assert.throws(() => V.wrapNext(bad, pub, good, 'v', 2));
        assert.throws(() => V.wrapNext(good, pub, bad, 'v', 2));
        await assert.rejects(V.encryptFile(bad, 'v', 1, src, `${src}.enc`));
      }
    }
  });
});
