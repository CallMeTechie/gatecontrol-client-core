'use strict';

// services/vault.js: a package of the account that holds no key (sealed once by a device that had lost it). The right password
// says so and only the right one; the recovery key mends it, or the vault open here by another way and the password typed once
// more (repairPassword) — never by itself, never with a key that is not this account's. Trusted people: asked about once.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');
const sodium = require('libsodium-wrappers-sumo');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const VaultService = require('../src/services/vault');
const vc = require('../src/utils/vault-crypto');
const { vaultServer } = require('./fixtures/vault-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const KDF = { m: 19456, t: 2 };
const PW = 'Sonnenblume-Kanu-Turm-47';
const PW2 = 'Leuchtturm-Mond-Fahrrad-92';

const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function tmpDir() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-vault-'));
  dirs.push(d);
  return d;
}

/** A device of person `uid`: its own folder (or `dir`), the server's transport. */
function device(srv, uid, name = 'pc', extra = {}) {
  const dir = extra.dir || tmpDir();
  const s = new VaultService({
    api: srv.transport(uid, name), dir, kdf: KDF, deviceName: name, log,
    timing: { recheckMs: 1e9, retryMinMs: 1e9, syncMs: 1e9, ...(extra.timing || {}) },
    ...extra, dir,
  });
  s.dir = dir;
  return s;
}

async function setUp(s, password = PW) {
  await s.check();
  const { recoveryKey } = await s.setup({ password });
  await s.confirmSetup();
  await s.sync();
  return recoveryKey;
}

const code = (c) => (e) => e && e.code === c;
const xor = (b) => Buffer.from(Buffer.from(b).map((x) => x ^ 0x5a));
const protect = { available: () => true, encrypt: xor, decrypt: xor };

/** `plain` under `key`, as utils/vault-crypto.js wraps it (which refuses to do that with an empty key). */
function wrapped(key, plain, ad) {
  const n = sodium.randombytes_buf(24);
  return vc.b64(Uint8Array.from([1, ...n, ...sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(plain, Buffer.from(ad), null, n, key)]));
}

/** An account whose password opens an empty package; `s` still opens it with the kept sign-in. */
async function empty(what = 'pw') {
  await sodium.ready;
  const srv = vaultServer();
  const s = device(srv, 2, 'pc', { protect });
  const rk = await setUp(s);
  await s.setSettings({ remember: true });
  const real = Buffer.from(s._keys.userKey);
  const acc = srv.accounts.get(2);
  const key = what === 'pw' ? vc.masterKey(PW, acc.kdf) : vc.parseRecoveryKey(rk);
  const field = what === 'pw' ? 'userKeyPw' : 'userKeyRk';
  srv.accounts.set(2, { ...acc, [field]: wrapped(key, new Uint8Array(32), vc.AD[field]), rev: acc.rev + 1, seq: ++srv.seq });
  const before = JSON.stringify(srv.accounts.get(2));
  const fresh = device(srv, 2, 'neu', { protect });
  await fresh.check();
  s._state = { ...s._state, kept: null };
  await s.sync();
  return { srv, s, fresh, rk, real, same: () => JSON.stringify(srv.accounts.get(2)) === before };
}

describe('VaultService: a package without a key', () => {
  it('the right password says so, a wrong one is wrong; what the server alone can make says nothing of the kind', async () => {
    const { srv, fresh, same } = await empty();
    await assert.rejects(fresh.unlock({ password: PW2 }), code('wrong_password'));
    assert.equal(fresh.status().passwordDamaged, false);
    await assert.rejects(fresh.unlock({ password: PW }), code('user_key_damaged'));
    assert.deepEqual([fresh.status().passwordDamaged, fresh.status().unlocked], [true, false]);
    assert.ok(same(), 'nothing is set anew by itself');
    // without the password: zeros, something else, sealed with an empty key
    const acc = srv.accounts.get(2);
    for (const junk of [vc.b64(Uint8Array.from([1, ...new Uint8Array(72)])), wrapped(vc.newVaultKey(), new Uint8Array(32), vc.AD.userKeyPw), wrapped(new Uint8Array(32), new Uint8Array(32), vc.AD.userKeyPw)]) {
      srv.accounts.set(2, { ...acc, userKeyPw: junk, rev: ++acc.rev, seq: ++srv.seq });
      const d = device(srv, 2, 'neu');
      await d.check();
      await assert.rejects(d.unlock({ password: PW }), code('wrong_password'));
      assert.equal(d.status().passwordDamaged, false);
    }
  });

  it('with the recovery key: open, a new password and recovery key, the real key again', async () => {
    const { srv, fresh, rk, real } = await empty();
    await assert.rejects(fresh.unlock({ password: PW }), code('user_key_damaged'));
    await fresh.recover({ recoveryKey: rk });
    const { recoveryKey } = await fresh.completeRecovery({ password: PW2 });
    assert.equal(fresh.status().passwordDamaged, false);
    const acc = srv.accounts.get(2);
    assert.ok(Buffer.from(vc.unlock(acc, PW2).userKey).equals(real));
    assert.ok(Buffer.from(vc.unlockWithRecovery(acc, recoveryKey).userKey).equals(real));
  });

  it('open here by another way: the same password typed once more puts the real key back; anything else changes nothing', async () => {
    const { srv, s, fresh, real, same } = await empty();
    await assert.rejects(s.changePassword({ current: PW, password: PW2 }), code('user_key_damaged'));
    assert.equal(s.status().passwordDamaged, true);
    s.lock();
    await assert.rejects(s.repairPassword({ password: PW }), code('locked'));
    await s.unlockRemembered();
    await assert.rejects(s.repairPassword({ password: PW2 }), code('wrong_password'));
    await assert.rejects(s.repairPassword({ password: '' }), code('invalid'));
    // a key that is not this account's
    const keep = s._keys.userKey.slice();
    for (const bad of [0, 7]) {
      s._keys.userKey.fill(bad);
      await assert.rejects(s.repairPassword({ password: PW }), code('key_mismatch'));
    }
    s._keys.userKey.set(keep);
    // locked while the account is asked for
    const req = s._req;
    s._req = async (...a) => { const r = await req.apply(s, a); s.lock(); return r; };
    await assert.rejects(s.repairPassword({ password: PW }), code('locked'));
    s._req = req;
    await s.unlockRemembered();
    srv.offline = true;
    await assert.rejects(s.repairPassword({ password: PW }));
    srv.offline = false;
    assert.ok(same());
    await s.repairPassword({ password: PW });
    assert.equal(s.status().passwordDamaged, false);
    assert.ok(Buffer.from(vc.unlock(srv.accounts.get(2), PW).userKey).equals(real));
    await fresh.unlock({ password: PW });
    // sound again: nothing to do
    const done = JSON.stringify(srv.accounts.get(2));
    await assert.rejects(s.repairPassword({ password: PW }), code('not_damaged'));
    assert.equal(JSON.stringify(srv.accounts.get(2)), done);
  });

  it('the recovery key whose package is empty: said as that, not as a wrong key', async () => {
    const { fresh, rk, same } = await empty('rk');
    await assert.rejects(fresh.recover({ recoveryKey: rk }), code('recovery_key_damaged'));
    assert.equal(fresh.status().unlocked, false);
    assert.ok(same());
    await fresh.unlock({ password: PW });
  });

  it('another recovery key, the vault open: the password once more; the old one goes on until the new one is kept', async () => {
    const { srv, s, rk, real, same } = await empty('rk');
    await assert.rejects(s.newRecoveryKey({ password: PW2 }), code('wrong_password'));
    await assert.rejects(s.confirmRecoveryKey(), code('no_recovery_key'));
    // shown, then not wanted, or locked: nothing changed
    await s.newRecoveryKey({ password: PW });
    assert.deepEqual(await s.cancelRecoveryKey(), { unsure: false });
    await assert.rejects(s.confirmRecoveryKey(), code('no_recovery_key'));
    await s.newRecoveryKey({ password: PW });
    s.lock();
    await assert.rejects(s.confirmRecoveryKey(), code('locked'));
    await s.unlock({ password: PW });
    await assert.rejects(s.confirmRecoveryKey(), code('no_recovery_key'));
    // locked while the account is asked for
    const req = s._req;
    s._req = async (...a) => { const r = await req.apply(s, a); s.lock(); return r; };
    await assert.rejects(s.newRecoveryKey({ password: PW }), code('locked'));
    s._req = req;
    await s.unlock({ password: PW });
    // a key that is not this account's is never sealed
    await s.newRecoveryKey({ password: PW });
    const keep = s._keys.userKey.slice();
    s._keys.userKey.fill(7);
    await assert.rejects(s.confirmRecoveryKey(), code('key_mismatch'));
    await assert.rejects(s.newRecoveryKey({ password: PW }), code('key_mismatch'));
    s._keys.userKey.set(keep);
    assert.ok(same());
    // sent, but the answer is lost: which one counts is open; once more settles it
    const { recoveryKey } = await s.newRecoveryKey({ password: PW });
    s._req = async (...a) => { const r = await req.apply(s, a); if (a[0] === 'PUT') throw Object.assign(new Error('gone'), { code: 'network', transient: true }); return r; };
    await assert.rejects(s.confirmRecoveryKey(), code('network'));
    s._req = req;
    const pw = srv.accounts.get(2).userKeyPw;
    await s.confirmRecoveryKey();
    const acc = srv.accounts.get(2);
    assert.equal(acc.userKeyPw, pw, 'the password stays as it was');
    assert.ok(Buffer.from(vc.unlock(acc, PW).userKey).equals(real));
    assert.ok(Buffer.from(vc.unlockWithRecovery(acc, recoveryKey).userKey).equals(real));
    assert.throws(() => vc.unlockWithRecovery(acc, rk));
    const other = device(srv, 2, 'neu');
    await other.check();
    await other.recover({ recoveryKey });
    await assert.rejects(other.newRecoveryKey({ password: PW }), code('invalid'), 'after a recovery the new password brings one');
    // not wanted after a lost answer: both are to be kept
    await s.newRecoveryKey({ password: PW });
    s._req = async (...a) => { const r = await req.apply(s, a); if (a[0] === 'PUT') throw Object.assign(new Error('gone'), { code: 'network', transient: true }); return r; };
    await assert.rejects(s.confirmRecoveryKey(), code('network'));
    s._req = req;
    assert.deepEqual(await s.cancelRecoveryKey(), { unsure: true });
  });

  it('after a recovery: the old password and recovery key go on until the new one is kept; a lost answer is settled by the server', async () => {
    const { srv, fresh, rk, real } = await empty();
    await fresh.recover({ recoveryKey: rk });
    const old = JSON.stringify(srv.accounts.get(2));
    await assert.rejects(fresh.prepareRecovery({ password: 'kurz' }), code('weak_password'));
    await fresh.prepareRecovery({ password: PW2 });
    assert.equal(JSON.stringify(srv.accounts.get(2)), old, 'shown, nothing sent');
    fresh.lock();
    await fresh.recover({ recoveryKey: rk });
    await assert.rejects(fresh.confirmRecoveryKey(), code('no_recovery_key'));
    const { recoveryKey } = await fresh.prepareRecovery({ password: PW2 });
    // sent, the answer lost, then locked: open, until the server's account is seen
    const req = fresh._req;
    fresh._req = async (...a) => { const r = await req.apply(fresh, a); if (a[0] === 'PUT') throw Object.assign(new Error('gone'), { code: 'network', transient: true }); return r; };
    await assert.rejects(fresh.confirmRecoveryKey(), code('network'));
    assert.equal(fresh.status().recoverySent, 'open');
    fresh._req = req;
    fresh.lock();
    await fresh.refreshAccount();
    assert.equal(fresh.status().recoverySent, 'taken');
    await fresh.unlock({ password: PW2 });
    assert.equal((await fresh.recoverySeen()).recoverySent, null);
    const acc = srv.accounts.get(2);
    assert.ok(Buffer.from(vc.unlock(acc, PW2).userKey).equals(real));
    assert.ok(Buffer.from(vc.unlockWithRecovery(acc, recoveryKey).userKey).equals(real));
    // the first answer lost, the second try never arrives: it is the first that counts, and that is said
    const twice = await fresh.newRecoveryKey({ password: PW2 });
    fresh._req = async (...a) => { const r = await req.apply(fresh, a); if (a[0] === 'PUT') throw Object.assign(new Error('gone'), { code: 'network', transient: true }); return r; };
    await assert.rejects(fresh.confirmRecoveryKey(), code('network'));
    fresh._req = async (...a) => { if (a[0] === 'PUT') throw Object.assign(new Error('gone'), { code: 'network', transient: true }); return req.apply(fresh, a); };
    await assert.rejects(fresh.confirmRecoveryKey(), code('network'));
    fresh._req = req;
    await fresh.cancelRecoveryKey();
    await fresh.refreshAccount();
    assert.equal(fresh.status().recoverySent, 'taken');
    vc.unlockWithRecovery(srv.accounts.get(2), twice.recoveryKey);
    await fresh.recoverySeen();
    // never arrived: the old ones go on, and that is said
    await fresh.newRecoveryKey({ password: PW2 });
    fresh._req = async (...a) => { if (a[0] === 'PUT') throw Object.assign(new Error('gone'), { code: 'network', transient: true }); return req.apply(fresh, a); };
    await assert.rejects(fresh.confirmRecoveryKey(), code('network'));
    fresh._req = req;
    assert.deepEqual(await fresh.cancelRecoveryKey(), { unsure: true });
    await fresh.refreshAccount();
    assert.equal(fresh.status().recoverySent, 'not');
    // kept at once: both new ones count, the recovery is over
    const d = device(srv, 2, 'drei');
    await d.check();
    await d.recover({ recoveryKey: twice.recoveryKey });
    await d.prepareRecovery({ password: PW });
    await d.confirmRecoveryKey();
    assert.deepEqual([d.status().recovering, d.status().recoverySent], [false, null]);
    vc.unlock(srv.accounts.get(2), PW);
  });

  it('another account there, or another person signed in, with the same rev: nothing is changed in it', async () => {
    const PW3 = 'Ganz-Anders-Turm-77';
    const ways = {
      password: async (s) => () => s.changePassword({ current: PW, password: PW2 }),
      key: async (s) => { await s.newRecoveryKey({ password: PW }); return () => s.confirmRecoveryKey(); },
      recovery: async (s, rk) => { s.lock(); await s.recover({ recoveryKey: rk }); await s.prepareRecovery({ password: PW2 }); return () => s.confirmRecoveryKey(); },
      recoveryOld: async (s, rk) => { s.lock(); await s.recover({ recoveryKey: rk }); return () => s.completeRecovery({ password: PW2 }); },
    };
    for (const [way, prepare] of Object.entries(ways)) {
      for (const what of ['set up anew', 'set up anew just before the change', 'signed in before', 'signed in just before the change']) {
        const srv = vaultServer();
        const s = device(srv, 2);
        const rk = await setUp(s);
        const marc = device(srv, 3);
        const rk3 = await setUp(marc, PW3);
        const go = await prepare(s, rk);
        const theirs = srv.accounts.get(3);
        const late = what.endsWith('the change');
        const swap = () => {
          if (what.startsWith('set up')) srv.accounts.set(2, { ...theirs, rev: srv.accounts.get(2).rev });
          else s.api = { ...srv.transport(3), _call: srv.transport(3)._call };
        };
        const call = s._req.bind(s);
        s._req = async (method, p, o) => {
          if (late && method === 'PUT') swap(); // (between our look and the change)
          return call(method, p, o);
        };
        if (!late) swap();
        await assert.rejects(go(), (e) => ['account_gone', 'locked'].includes(e.code), `${way}, ${what}`);
        for (const uid of what.startsWith('set up') ? [2, 3] : [3]) {
          const acc = srv.accounts.get(uid);
          vc.unlock(acc, PW3);
          vc.unlockWithRecovery(acc, rk3);
        }
        if (!what.startsWith('set up')) {
          vc.unlock(srv.accounts.get(2), PW);
          vc.unlockWithRecovery(srv.accounts.get(2), rk);
          assert.equal(s._state.gone || null, null, 'the copy here is still of the account there');
        }
      }
    }
  });

  it('another login while an answer is on its way: the copy of that one stays as it is, unsent changes too', async () => {
    const entry = (title) => ({ type: 'login', title, fields: { username: 'a', password: 'b' } });
    const jobs = {
      setup: async (s) => { await s.setup({ password: PW }); return () => s.confirmSetup(); },
      deleteAccount: (s) => () => s.deleteAccount({ confirm: 'DELETE' }),
      createVault: (s) => () => s.createVault('Neu'),
      save: (s) => async () => { await s.save({ vaultId: s._state.vaults[0].id, data: entry('von A') }); await s.sync(); },
    };
    for (const [name, prepare] of Object.entries(jobs)) {
      const srv = vaultServer();
      const s = device(srv, 3, 'pc', { protect });
      await setUp(s);
      const mine = s._state.vaults[0].id;
      srv.offline = true;
      await s.save({ vaultId: mine, data: entry('ungesendet') });
      await s.flush();
      srv.offline = false;
      const apiB = s.api;
      s.api = srv.transport(2, 'pc');
      await s.resetForNewServer();
      await s.check();
      if (name !== 'setup') await setUp(s);
      const fileOfA = s._stateFile(s._owner);
      const go = await prepare(s);
      const call = s.api._call;
      s.api._call = async (method, ...rest) => {
        const r = await call.call(s.api, method, ...rest);
        if (method !== 'GET') { s.api = apiB; await s.resetForNewServer(); await s.unlock({ password: PW }); }
        return r;
      };
      const calls = srv.calls.length;
      await go().catch((e) => assert.equal(e.code, 'locked', name));
      await s.flush();
      assert.deepEqual(srv.calls.slice(calls).filter((c) => c.uid === 3 && c.method !== 'GET' && !/\/items$/.test(c.path)), [], name);
      for (const d of [s, device(srv, 3, 'pc', { dir: s.dir, protect })]) {
        d.api = apiB;
        await d._ensureLoaded();
        assert.deepEqual([d._state.vaults.map((v) => v.id), d._state.account.publicKey, d._state.gone || null], [[mine], srv.accounts.get(3).publicKey, null], name);
        if (!d.status().unlocked) await d.unlock({ password: PW });
        assert.ok((await d.entries({})).entries.some((e) => e.title === 'ungesendet'), name);
      }
      if (name === 'deleteAccount') assert.equal(fs.existsSync(fileOfA), false, 'the copy of the deleted account is gone');
    }
  });

  it('locked while the setup is under way: closed, and it opens with the master password', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    await s.check();
    const { recoveryKey } = await s.setup({ password: PW });
    const call = s.api._call;
    s.api._call = async (method, ...rest) => { const r = await call.call(s.api, method, ...rest); if (method === 'POST') s.lock(); return r; };
    await assert.rejects(s.confirmSetup(), code('locked'));
    s.api._call = call;
    assert.deepEqual([s.status().unlocked, s.status().setupPending, s._keys], [false, false, null]);
    await s.unlock({ password: PW });
    assert.ok(vc.isUserKey(srv.accounts.get(2), s._keys.userKey));
    vc.unlockWithRecovery(srv.accounts.get(2), recoveryKey);
  });

  it('another login while the plugin is looked for, also there and back: known at once, and the account with it', async () => {
    for (const at of [1, 2]) for (const back of [false, true, 'same']) {
      const srv = vaultServer();
      const s = device(srv, 3);
      await setUp(s);
      const apiB = s.api;
      s.api = srv.transport(2, 'pc');
      await s.resetForNewServer();
      await setUp(s);
      const apiA = s.api;
      // (a start with an empty copy: the plugins, then the account)
      const f = device(srv, 2, 'neu');
      f.api = apiA;
      const call = apiA._call;
      let n = 0;
      let second = null;
      apiA._call = async (...a) => {
        const r = await call.apply(apiA, a);
        if (++n === at) {
          if (back !== 'same') { f.api = apiB; await f.resetForNewServer(); second = f.check(); }
          if (back) { f.api = apiA; await f.resetForNewServer(); second = f.check(); }
        }
        return r;
      };
      await f.check();
      await second;
      assert.deepEqual([f.status().state, f._state.account && f._state.account.publicKey], ['available', srv.accounts.get(back ? 2 : 3).publicKey], `${at} ${back}`);
      apiA._call = call;
    }
  });

  it('another login while a sync is under way: its end says nothing about the next one, which syncs itself', async () => {
    const srv = vaultServer();
    const s = device(srv, 3);
    await setUp(s);
    const apiB = s.api;
    const phone = device(srv, 3, 'handy');
    await phone.check();
    await phone.unlock({ password: PW });
    s.api = srv.transport(2, 'pc');
    await s.resetForNewServer();
    await setUp(s);
    await s.save({ vaultId: s._state.vaults[0].id, data: { type: 'login', title: 'von A', fields: {} } });
    await s.sync();
    await phone.sync();
    await phone.save({ vaultId: phone._state.vaults[0].id, data: { type: 'login', title: 'vom Handy', fields: {} } });
    await phone.sync();
    const call = s.api._call;
    let next = null;
    s.api._call = async (method, ...rest) => {
      const r = await call.call(s.api, method, ...rest);
      if (!next) { s.api = apiB; await s.resetForNewServer(); await s._ensureLoaded(); next = s.sync(); }
      return r;
    };
    await s.sync();
    await next;
    assert.deepEqual([s.status().sync.state, s.status().sync.code], ['done', null]);
    await s.unlock({ password: PW });
    assert.ok((await s.entries({})).entries.some((e) => e.title === 'vom Handy'));
  });

  it('a change that arrives late: what was said after a look in between does not stay', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    await setUp(s);
    const { recoveryKey } = await s.newRecoveryKey({ password: PW });
    const req = s._req;
    let late = null;
    s._req = async (...a) => { if (a[0] === 'PUT') { late = a; throw Object.assign(new Error('gone'), { code: 'network', transient: true }); } return req.apply(s, a); };
    await assert.rejects(s.confirmRecoveryKey(), code('network'));
    s._req = req;
    await s.cancelRecoveryKey();
    await s.refreshAccount();
    assert.equal(s.status().recoverySent, 'not');
    assert.equal((await s.recoverySeen()).recoverySent, null);
    await req.apply(s, late);
    await s.sync();
    assert.deepEqual([s.status().recoverySent, s.status().recoveryWithPassword], ['taken', false]);
    assert.equal((await s.recoverySeen()).recoverySent, null);
    vc.unlockWithRecovery(srv.accounts.get(2), recoveryKey);
  });

  it('a backup brought back, and the server counts an account anew since: the password of now opens the copy', async () => {
    const BASE = 500 * 1024;
    for (const [what, rev, opens] of [['older', BASE + 1, true], ['changed elsewhere', BASE + 5, false]]) {
      const srv = vaultServer();
      const s = device(srv, 2);
      await setUp(s);
      const first = { ...srv.accounts.get(2) };
      await s.changePassword({ current: PW, password: PW2 });
      await s.sync();
      assert.equal(s._state.account.rev, 2);
      srv.accounts.set(2, { ...first, rev, seq: ++srv.seq });
      await s.sync();
      s.lock();
      await assert.rejects(s.unlock({ password: 'Ganz-Anders-Turm-77' }), code('wrong_password'));
      if (opens) await s.unlock({ password: PW2 }); else await assert.rejects(s.unlock({ password: PW2 }), code('password_changed'));
      assert.equal(s.status().unlocked, opens, what);
    }
  });

  it('arrived after all, and the password was set again elsewhere since: only the recovery key is said to be the new one', async () => {
    for (const elsewhere of [false, true]) {
      const srv = vaultServer();
      const s = device(srv, 2);
      const rk = await setUp(s);
      s.lock();
      await s.recover({ recoveryKey: rk });
      await s.prepareRecovery({ password: PW2 });
      const req = s._req;
      s._req = async (...a) => { const r = await req.apply(s, a); if (a[0] === 'PUT') throw Object.assign(new Error('gone'), { code: 'network', transient: true }); return r; };
      await assert.rejects(s.confirmRecoveryKey(), code('network'));
      s._req = req;
      if (elsewhere) { const d = device(srv, 2, 'handy'); await d.check(); await d.unlock({ password: PW2 }); await d.changePassword({ current: PW2, password: 'Ganz-Anders-Turm-77' }); }
      await s.refreshAccount();
      assert.deepEqual([s.status().recoverySent, s.status().recoveryWithPassword], ['taken', !elsewhere]);
    }
  });

  it('another recovery key when the package of the password is empty: that first', async () => {
    const { s, same } = await empty();
    await assert.rejects(s.newRecoveryKey({ password: PW }), code('user_key_damaged'));
    assert.ok(same());
  });

  it('trusted people: an empty access is said; the person is asked once about those named in the time', async () => {
    await sodium.ready;
    const srv = vaultServer();
    const day = 86400000;
    const check = { from: Date.now() - day, until: Date.now() + day };
    const anna = device(srv, 2, 'pc', { emergencyCheck: check });
    await setUp(anna);
    const marc = device(srv, 3, 'pc');
    await setUp(marc);
    const number = (await anna.people()).find((p) => p.id === 3).safetyNumber;
    const e = await anna.emergencyAdd(3, 48, number);
    const row = srv.emergency.get(e.id);
    const sound = row.sealedKey;
    row.sealedKey = vc.b64(sodium.crypto_box_seal(new Uint8Array(32), marc._keys.publicKey));
    await marc.emergencyStep(e.id, 'request');
    assert.equal((await anna.emergency()).granted[0].check, false, 'not while something is asked for');
    await anna.emergencyStep(e.id, 'approve');
    await assert.rejects(marc.emergencyOpen(e.id), code('access_damaged'));
    await anna.emergencyStep(e.id, 'deny');
    assert.equal((await anna.emergency()).granted[0].check, true);
    // sealed anew: the same access, the same waiting time
    const again = await anna.emergencyAdd(3, 48, number);
    assert.deepEqual([again.id, again.waitHours], [e.id, 48]);
    assert.notEqual(row.sealedKey, sound);
    await anna.emergencyChecked(e.id);
    assert.equal((await anna.emergency()).granted[0].check, false);
    const later = device(srv, 2, 'pc', { dir: anna.dir, emergencyCheck: check });
    await later.check();
    await later.setSettings({ autoLockMinutes: 15 });
    assert.equal((await later.emergency()).granted[0].check, false, 'after a restart');
    // named before or after the time, or no time set
    for (const w of [{ from: 0, until: day }, null]) assert.equal((await device(srv, 2, 'neu', { emergencyCheck: w }).emergency()).granted[0].check, false);
    // the time of the shipped app
    const app = device(srv, 2, 'neu');
    for (const [at, asked] of [['2026-10-23T21:08:59Z', false], ['2026-10-23T21:09:00Z', true], ['2027-04-02T05:49:27Z', true], ['2027-04-02T05:49:28Z', false]]) {
      row.createdAt = at;
      assert.equal((await app.emergency()).granted[0].check, asked, at);
    }
  });
});
