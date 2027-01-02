'use strict';

// "Vault": the keys a device knows (utils/vault-trust.js, services/vault.js "Known keys"): the personal vault keeps its
// key, a shared vault's new key is used when a holder of the old one made it or a person confirmed it, members' keys
// are compared once, and older keys stay (a backup brought back, a lock in between). Against fixtures/vault-server.js.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const VaultService = require('../src/services/vault');
const vc = require('../src/utils/vault-crypto');
const trust = require('../src/utils/vault-trust');
const { vaultServer } = require('./fixtures/vault-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const PW = 'Sonnenblume-Kanu-Turm-47';
const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function device(srv, uid, name = 'pc', dir = null) {
  let d = dir;
  if (!d) {
    d = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-vault-known-'));
    dirs.push(d);
  }
  const s = new VaultService({
    api: srv.transport(uid, name), dir: d, kdf: { m: 19456, t: 2 }, deviceName: name, log,
    timing: { recheckMs: 1e9, retryMinMs: 1e9, syncMs: 1e9 },
  });
  s.dir = d;
  return s;
}
async function setUp(s) {
  await s.check();
  await s.setup({ password: PW });
  await s.confirmSetup();
  await s.sync();
  return s;
}
async function open(s) {
  await s.check();
  await s.unlock({ password: PW });
  await s.sync();
  return s;
}
const login = (title, password = 'Geheim-123!') => ({ type: 'login', title, urls: [], fields: { username: 'anna', password } });
const titles = async (s, vaultId) => (await s.entries({ vaultId })).entries.map((e) => e.title).sort();
const code = (c) => (e) => e && e.code === c;
const personal = (s) => s._state.vaults.find((v) => v.kind === 'personal').id;
const view = async (s, id) => (await s.vaults()).vaults.find((v) => v.id === id);
const opens = (key, item) => { try { return !!vc.decryptItem(key, item); } catch { return false; } };

/** Anna (2) manages "Familie" with Marc (3) and Lena (4), added on her device; one entry. */
async function family({ role = 'manage' } = {}) {
  const srv = vaultServer();
  const anna = await setUp(device(srv, 2));
  const marc = await setUp(device(srv, 3, 'marc'));
  const lena = await setUp(device(srv, 4, 'lena'));
  const fam = await anna.createVault('Familie');
  await anna.people();
  await anna.addMember(fam.id, 3, role, (await anna.people()).find((p) => p.id === 3).safetyNumber);
  await anna.addMember(fam.id, 4, 'write', (await anna.people()).find((p) => p.id === 4).safetyNumber);
  const { id } = await anna.save({ vaultId: fam.id, data: login('Router') });
  for (const s of [anna, marc, lena]) await s.sync();
  return { srv, anna, marc, lena, fam: fam.id, item: id };
}

/** A key change as apps before this version make it: sealed without saying which key it follows. */
function olderChange(srv, vaultId, key, { start = true } = {}) {
  const v = srv.vaults.get(vaultId);
  for (const [uid, m] of v.members) m.pendingKey = vc.sealKey(key, srv.accounts.get(uid).publicKey);
  if (start) v.pendingKeyRev = v.keyRev + 1;
  srv.seq++;
}

/** The copy on disk as a version before this one left it. */
function earlierCopy(dir) {
  for (const f of fs.readdirSync(dir)) {
    if (f.startsWith('known-')) fs.rmSync(path.join(dir, f));
    if (!f.startsWith('vault-')) continue;
    const o = JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8'));
    for (const k of ['hadKeys', 'before', 'back', 'epoch']) delete o[k];
    fs.writeFileSync(path.join(dir, f), JSON.stringify(o));
  }
}

describe('vault-crypto: a key that follows another', () => {
  it('opens like any sealed key; only the key before, this vault and this generation match', async () => {
    await vc.ready();
    const me = vc.createAccount(PW, 'P', { m: 19456, t: 2 }).keys;
    const before = vc.newVaultKey();
    const next = vc.newVaultKey();
    const sealed = vc.sealNext(next, me.publicKey, before, 'vault-aaaaaaaaaaaa', 2);
    assert.equal(vc.unb64(sealed).length, 80);
    assert.deepEqual(Buffer.from(vc.openSealed(sealed, me.publicKey, me.secretKey)), Buffer.from(next));
    const f = (...a) => vc.follows(...a);
    assert.equal(f(sealed, next, me.publicKey, before, 'vault-aaaaaaaaaaaa', 2), true);
    assert.equal(f(sealed, next, me.publicKey, vc.newVaultKey(), 'vault-aaaaaaaaaaaa', 2), false);
    assert.equal(f(sealed, next, me.publicKey, before, 'vault-bbbbbbbbbbbb', 2), false);
    assert.equal(f(sealed, next, me.publicKey, before, 'vault-aaaaaaaaaaaa', 3), false);
    assert.equal(f(vc.sealKey(next, me.publicKey), next, me.publicKey, before, 'vault-aaaaaaaaaaaa', 2), false);
  });

  it('the shared vectors (every app)', async () => {
    await vc.ready();
    const V = require('./fixtures/vault-next-key-vectors.json');
    for (const x of V.vault) {
      assert.equal(vc.sealNext(vc.unb64(x.next), vc.unb64(x.publicKey), vc.unb64(x.before), x.vaultId, x.rev), x.sealed);
      assert.deepEqual(vc.b64(vc.openSealed(x.sealed, vc.unb64(x.publicKey), vc.unb64(x.secretKey))), x.next);
      assert.equal(vc.follows(x.sealed, vc.unb64(x.next), vc.unb64(x.publicKey), vc.unb64(x.before), x.vaultId, x.rev), true);
    }
  });
});

describe('Vault: the personal vault keeps its key', () => {
  for (const kind of ['personal', 'shared']) {
    it(`another key for it (listed as ${kind}) is not used, entries stay as they are`, async () => {
      const srv = vaultServer();
      const anna = await setUp(device(srv, 2));
      const pid = personal(anna);
      const { id } = await anna.save({ vaultId: pid, data: login('Bank') });
      await anna.sync();
      const before = structuredClone(srv.items.get(id));
      const other = vc.newVaultKey();
      srv.vaults.get(pid).kind = kind;
      srv.vaults.get(pid).needsRekey = true;
      olderChange(srv, pid, other);
      await anna.sync();
      assert.equal(srv.items.get(id).blob, before.blob);
      await anna.save({ vaultId: pid, data: login('Neu') });
      await anna.save({ id, vaultId: pid, data: login('Bank 2') });
      await anna.sync();
      for (const c of srv.calls) for (const it of (c.body && c.body.items) || []) assert.equal(opens(other, { ...it, rev: it.baseRev + 1 }), false);
      const v = await view(anna, pid);
      assert.deepEqual([v.kind, v.rekeying, v.needsRekey, v.check], ['personal', false, false, null]);
      assert.deepEqual(await titles(anna, pid), ['Bank 2', 'Neu']);
    });
  }

  it('the same after a restart, with a changed key of the same generation', async () => {
    const srv = vaultServer();
    const anna = await setUp(device(srv, 2));
    const pid = personal(anna);
    await anna.flush();
    const other = vc.newVaultKey();
    srv.vaults.get(pid).members.get(2).sealedKey = vc.sealKey(other, srv.accounts.get(2).publicKey);
    const again = await open(device(srv, 2, 'pc', anna.dir));
    const { id } = await again.save({ vaultId: pid, data: login('Neu') });
    await again.sync();
    assert.equal(opens(other, srv.items.get(id)), false);
    assert.deepEqual(await titles(again, pid), ['Neu']);
  });

  it('a copy of an earlier version: what it held counts, not what the server lists now', async () => {
    const srv = vaultServer();
    const anna = await setUp(device(srv, 2));
    const pid = personal(anna);
    await anna.flush();
    earlierCopy(anna.dir);
    const v = srv.vaults.get(pid);
    v.kind = 'shared';
    const other = vc.newVaultKey();
    olderChange(srv, pid, other);
    let again;
    for (let i = 0; i < 2; i++) { // the list arrives before the unlock, and the app starts once more
      again = device(srv, 2, 'pc', anna.dir);
      await again.sync();
      await again.flush();
    }
    await open(again);
    assert.equal((await view(again, pid)).kind, 'personal');
    const { id } = await again.save({ vaultId: pid, data: login('Neu') });
    await again.sync();
    assert.ok(!srv.items.has(id) || !opens(other, srv.items.get(id)));
  });

  it('a second personal vault is listed as a shared one; nobody is added to the personal one', async () => {
    const { srv, anna, fam } = await family();
    srv.vaults.get(fam).kind = 'personal';
    srv.seq++;
    await anna.sync();
    assert.equal((await view(anna, fam)).kind, 'shared');
    await assert.rejects(anna.addMember(personal(anna), 3, 'write'), code('forbidden'));
  });
});

describe('Vault: a shared vault gets a new key', () => {
  it('members to compare: the page is told, also when nothing else changes', async () => {
    const { srv, marc, fam } = await family();
    // it reads the vaults when `dataRev` changes, and only then
    let rev = null;
    let seen = null;
    marc.on('state', (st) => { if (st.dataRev !== rev) { rev = st.dataRev; seen = marc._checkOf(marc._vault(fam)); } });
    srv.vaults.get(fam).members.delete(4);
    srv.vaults.get(fam).needsRekey = true;
    srv.seq++;
    await marc.sync();
    for (let i = 0; i < 100 && (await marc.keyCheck(fam)).check !== 'members'; i++) await new Promise((r) => setTimeout(r, 5));
    assert.equal((await marc.keyCheck(fam)).check, 'members');
    assert.equal(seen, 'members');
  });

  it('made by another manager: taken over without a question, also half way', async () => {
    const { srv, anna, marc, lena, fam, item } = await family();
    // Marc removes Lena; he never compared Anna's key
    await marc.removeMember(fam, 4);
    await marc.sync();
    assert.equal(srv.vaults.get(fam).pendingKeyRev, null);
    const q = await marc.keyCheck(fam);
    assert.deepEqual([q.check, q.members.map((m) => [m.userId, m.changed])], ['members', [[2, false]]]);
    assert.equal(q.members[0].safetyNumber, anna.status().safetyNumber);
    await assert.rejects(marc.confirmKeys(fam, { members: [{ userId: 2, safetyNumber: '1' }] }), code('safety'));
    await marc.confirmKeys(fam, { members: q.members });
    await marc.sync();
    assert.equal(srv.vaults.get(fam).keyRev, 2);
    await anna.sync();
    assert.equal((await view(anna, fam)).check, null);
    const { id } = await anna.save({ vaultId: fam, data: login('Neu') });
    await anna.sync();
    await marc.sync();
    assert.equal(srv.items.get(id).keyRev, 2);
    assert.deepEqual(await titles(marc, fam), ['Neu', 'Router']);
    assert.equal(srv.items.get(item).keyRev, 2);
    assert.equal((await lena.sync()).state, 'done');
  });

  it('made by an older app: readable, saves wait, a person confirms it once', async () => {
    const { srv, anna, fam, item } = await family();
    const key = vc.newVaultKey();
    const old = srv.items.get(item).blob;
    olderChange(srv, fam, key);
    await anna.sync();
    assert.equal(srv.items.get(item).blob, old, 'nothing is encrypted anew with it');
    const { id } = await anna.save({ vaultId: fam, data: login('Neu') });
    const mine = await anna.save({ vaultId: personal(anna), data: login('Eigenes') });
    await anna.sync();
    assert.ok(!srv.items.has(id));
    assert.ok(srv.items.has(mine.id), 'other vaults go on');
    assert.deepEqual(await titles(anna, fam), ['Neu', 'Router']);
    await assert.rejects(anna.renameVault(fam, 'X'), code('rekeying'));
    const q = await anna.keyCheck(fam);
    assert.equal(q.check, 'key');
    assert.equal((await view(anna, fam)).check, 'key');
    await assert.rejects(anna.confirmKeys(fam, { code: 'falsch' }), code('safety'));
    assert.equal((await anna.confirmKeys(fam, { code: q.code })).check, null);
    await anna.sync();
    assert.ok(opens(key, srv.items.get(id)));
  });

  it('not confirmed, or nobody made it: nothing is ever encrypted with it, also after restarts; confirmed after all', async () => {
    const { srv, anna, fam, item } = await family();
    const key = vc.newVaultKey();
    olderChange(srv, fam, key);
    let s = anna;
    const ids = [];
    for (const step of ['open', 'deny', 'restart', 'restart']) {
      if (step === 'restart') {
        await s.flush();
        s.lock();
        s = await open(device(srv, 2, 'pc', anna.dir));
      }
      await s.sync();
      const q = await s.keyCheck(fam);
      if (step === 'deny') assert.equal((await s.confirmKeys(fam, { code: q.code, deny: true })).denied, true);
      else assert.equal(q.denied, step !== 'open');
      ids.push((await s.save({ vaultId: fam, data: login(`Neu ${step} ${ids.length}`) })).id);
      await s.save({ id: item, vaultId: fam, data: login(`Router ${ids.length}`) });
      await s.retag({ from: 'x', to: 'y' });
      await s.sync();
      assert.equal((await view(s, fam)).check, 'key');
      assert.equal((await view(s, fam)).denied, step !== 'open');
      assert.equal(s.status().pending, ids.length + 1, 'waits on this device');
    }
    for (const c of srv.calls) for (const it of (c.body && c.body.items) || []) assert.equal(opens(key, { ...it, rev: it.baseRev + 1 }), false);
    assert.equal(opens(key, srv.items.get(item)), false);
    await s.confirmKeys(fam, { code: (await s.keyCheck(fam)).code });
    await s.sync();
    assert.equal(s.status().pending, 0);
    for (const id of ids) assert.ok(opens(key, srv.items.get(id)));
  });

  it('a finished change of an older app: an entry that only the new key opens is not edited before', async () => {
    const { srv, anna, fam, item } = await family();
    const key = vc.newVaultKey();
    const v = srv.vaults.get(fam);
    const was = srv.items.get(item);
    const data = vc.decryptItem(anna._open(v.members.get(2).sealedKey), was);
    olderChange(srv, fam, key, { start: false });
    for (const m of v.members.values()) { m.sealedKey = m.pendingKey; m.pendingKey = null; }
    v.keyRev = 2;
    v.nameEnc = vc.encryptName(key, fam, 'Familie');
    srv.items.set(item, { ...was, rev: 2, keyRev: 2, blob: vc.encryptItem(key, { vaultId: fam, itemId: item, rev: 2 }, data), seq: ++srv.seq });
    await anna.sync();
    assert.deepEqual(await titles(anna, fam), ['Router']);
    await assert.rejects(anna.save({ id: item, vaultId: fam, data: login('Anders') }), code('key_check'));
    await assert.rejects(anna.renameVault(fam, 'X'), code('key_check'));
    await anna.confirmKeys(fam, { code: (await anna.keyCheck(fam)).code });
    await anna.save({ id: item, vaultId: fam, data: login('Anders') });
    await anna.sync();
    assert.ok(opens(key, srv.items.get(item)));
  });

  it('a member whose key is another one than compared, or a member added elsewhere: asked first', async () => {
    const { srv, anna, fam } = await family();
    const other = vc.createAccount(PW, 'P', { m: 19456, t: 2 }).keys.publicKey;
    srv.accounts.get(3).publicKey = vc.b64(other);
    await anna.removeMember(fam, 4);
    await anna.sync();
    assert.equal(srv.vaults.get(fam).pendingKeyRev, null);
    const q = await anna.keyCheck(fam);
    assert.deepEqual([q.check, q.members.map((m) => [m.userId, m.name, m.changed])], ['members', [[3, 'Marc', true]]]);
    assert.ok(!('publicKey' in q.members[0]));
  });

  it('after a confirmed key only that one and those that follow it count, not the one it replaced', async () => {
    const { srv, anna, fam, item } = await family();
    const v = srv.vaults.get(fam);
    const pk = srv.accounts.get(2).publicKey;
    const first = anna._open(v.members.get(2).sealedKey);
    const key = vc.newVaultKey();
    olderChange(srv, fam, key);
    await anna.sync();
    await anna.confirmKeys(fam, { code: (await anna.keyCheck(fam)).code });
    const old = srv.items.get(item).blob;
    // another one that follows the replaced key, and one that follows that
    const a = vc.newVaultKey();
    const b = vc.newVaultKey();
    const m = v.members.get(2);
    Object.assign(v, { keyRev: 1, pendingKeyRev: 2 });
    m.pendingKey = vc.sealNext(a, pk, first, fam, 2);
    srv.items.get(item).blob = old;
    srv.seq++;
    await anna.sync();
    Object.assign(v, { keyRev: 2, pendingKeyRev: 3 });
    m.sealedKey = vc.sealKey(key, pk);
    m.pendingKey = vc.sealNext(b, pk, a, fam, 3);
    srv.seq++;
    await anna.sync();
    assert.equal((await view(anna, fam)).check, 'key');
    for (const c of srv.calls) for (const it of (c.body && c.body.items) || []) for (const k of [a, b]) assert.equal(opens(k, { ...it, rev: it.baseRev + 1 }), false);
  });

  it('the member whose number was compared is the one who gets the key', async () => {
    const srv = vaultServer();
    const anna = await setUp(device(srv, 2));
    await setUp(device(srv, 3, 'marc'));
    const fam = (await anna.createVault('Familie')).id;
    const shown = (await anna.people()).find((p) => p.id === 3).safetyNumber;
    srv.accounts.get(3).publicKey = vc.b64(vc.createAccount(PW, 'P', { m: 19456, t: 2 }).keys.publicKey);
    await anna.people(); // the list is loaded again meanwhile
    await assert.rejects(anna.addMember(fam, 3, 'write', shown), code('safety'));
    await assert.rejects(anna.emergencyAdd(3, 48, shown), code('safety'));
    await assert.rejects(anna.addMember(fam, 3, 'write'), code('safety'));
    assert.equal(srv.vaults.get(fam).members.size, 1);
    assert.equal(srv.emergency.size, 0);
  });

  it('an interrupted change goes on on the same device after a restart', async () => {
    const { srv, anna, fam, item } = await family();
    const real = srv.transport(2, 'pc');
    let cut = true;
    anna.api = { ...real, scope: real.scope, _call: async (m, p, o) => {
      if (cut && m === 'POST' && p.endsWith('/items')) { srv.offline = true; try { return await real._call(m, p, o); } finally { srv.offline = false; } }
      return real._call(m, p, o);
    } };
    await anna.removeMember(fam, 4);
    await anna.sync();
    assert.equal(srv.vaults.get(fam).pendingKeyRev, 2);
    cut = false;
    await anna.flush();
    anna.lock();
    const again = await open(device(srv, 2, 'pc', anna.dir));
    await again.sync();
    assert.deepEqual([srv.vaults.get(fam).keyRev, srv.vaults.get(fam).pendingKeyRev, srv.items.get(item).keyRev], [2, null, 2]);
    assert.deepEqual(await titles(again, fam), ['Router']);
  });
});

describe('Vault: older keys stay on the device', () => {
  const copyOf = (srv) => structuredClone({ vaults: srv.vaults, items: srv.items, history: srv.history, accounts: srv.accounts, seq: srv.seq });

  it('a backup from before a key change: everything readable, asked once per device; then saving and the next change work', async () => {
    const { srv, anna, marc, fam, item } = await family();
    const backup = copyOf(srv);
    await anna.removeMember(fam, 4);
    await anna.sync();
    await marc.sync();
    assert.equal(srv.vaults.get(fam).keyRev, 2);
    for (const bump of [0, 1e6]) {
      Object.assign(srv, structuredClone(backup));
      srv.seq += bump;
      for (const s of [anna, marc]) {
        await s.sync();
        await s.flush();
        s.lock();
        await open(s);
        assert.deepEqual([await titles(s, fam), s.status().unreadable], [['Router'], 0]);
        const v = await view(s, fam);
        assert.deepEqual([v.check, v.checkKind, (await s.keyCheck(fam)).kind], ['key', 'earlier', 'earlier']);
      }
    }
    // until then a change waits here, encrypted with the later key
    const { id } = await anna.save({ vaultId: fam, data: login('Danach') });
    await anna.sync();
    assert.equal(srv.items.get(id), undefined);
    assert.deepEqual(await titles(anna, fam), ['Danach', 'Router']);
    for (const s of [anna, marc]) assert.equal((await s.confirmKeys(fam, { code: (await s.keyCheck(fam)).code })).check, null);
    await anna.sync();
    assert.equal(srv.items.get(id).keyRev, 1);
    // the same generation once more, with another key
    await anna.removeMember(fam, 4);
    await anna.sync();
    await marc.sync();
    assert.equal(srv.vaults.get(fam).keyRev, 2);
    assert.equal((await view(marc, fam)).check, null);
    assert.deepEqual(await titles(marc, fam), ['Danach', 'Router']);
    assert.equal(marc.status().unreadable, 0);
    assert.ok(srv.items.get(item));
  });

  it('an earlier key: a change on top of it does not lead past the question; nobody did it, and the later key is there again: none', async () => {
    const { srv, anna, marc, lena, fam } = await family();
    const backup = copyOf(srv);
    await anna.removeMember(fam, 4);
    await anna.sync();
    await marc.sync();
    const later = copyOf(srv);
    Object.assign(srv, structuredClone(backup));
    srv.seq += 1e6;
    await marc.sync();
    assert.equal((await marc.keyCheck(fam)).kind, 'earlier');
    // somebody who still has the earlier key makes the next one
    const key = vc.newVaultKey();
    const old = lena._open(srv.vaults.get(fam).members.get(4).sealedKey);
    for (const [uid, m] of srv.vaults.get(fam).members) m.pendingKey = vc.sealNext(key, srv.accounts.get(uid).publicKey, old, fam, 2);
    srv.vaults.get(fam).pendingKeyRev = 2;
    srv.seq++;
    await marc.sync();
    assert.deepEqual([(await view(marc, fam)).check, (await marc.keyCheck(fam)).kind], ['key', 'new']);
    Object.assign(srv, structuredClone(backup));
    srv.seq += 2e6;
    await marc.sync();
    const q = await marc.keyCheck(fam);
    assert.equal(q.kind, 'earlier');
    assert.equal((await marc.confirmKeys(fam, { code: q.code, deny: true })).denied, true);
    assert.equal((await view(marc, fam)).denied, true);
    Object.assign(srv, structuredClone(later));
    srv.seq += 3e6;
    await marc.sync();
    assert.deepEqual([(await view(marc, fam)).check, (await view(marc, fam)).denied], [null, false]);
  });

  it('an entry nobody else has yet, a backup, another key change, and only then the answer here: it arrives everywhere', async () => {
    for (const how of ['done', 'pending', 'restart']) {
      const x = await family();
      const { srv, anna, fam } = x;
      let { marc } = x;
      srv.epoch = 'a';
      for (const d of [anna, marc]) await d.sync();
      const backup = copyOf(srv);
      await anna.removeMember(fam, 4);
      await anna.sync();
      await marc.sync();
      await marc.save({ vaultId: fam, data: login('Nur bei Marc') });
      await marc.sync();
      Object.assign(srv, structuredClone(backup), { epoch: 'b' });
      srv.seq += 1e6;
      await anna.sync();
      await anna.confirmKeys(fam, { code: (await anna.keyCheck(fam)).code });
      const key = vc.newVaultKey();
      if (how === 'pending') {
        const cur = anna._open(srv.vaults.get(fam).members.get(2).sealedKey);
        for (const [uid, m] of srv.vaults.get(fam).members) m.pendingKey = vc.sealNext(key, srv.accounts.get(uid).publicKey, cur, fam, 2);
        srv.vaults.get(fam).pendingKeyRev = 2;
        srv.seq++;
      } else {
        await anna.removeMember(fam, 4);
        await anna.sync();
      }
      await marc.sync();
      const q = await marc.keyCheck(fam);
      assert.deepEqual([q.check, q.kind], ['key', 'new'], how);
      await marc.confirmKeys(fam, { code: q.code });
      if (how === 'restart') {
        await marc.flush();
        marc = await open(device(srv, 3, 'marc', marc.dir));
      }
      for (let i = 0; i < 2; i++) for (const s of [marc, anna]) await s.sync();
      assert.deepEqual([await titles(marc, fam), await titles(anna, fam), marc.status().pending], [['Nur bei Marc', 'Router'], ['Nur bei Marc', 'Router'], 0], how);
      assert.equal((await view(marc, fam)).check, null);
    }
  });

  it('a change that waits, a backup and another key change of the same generation: asked before it goes out, also without `epoch`', async () => {
    for (const ep of [true, false]) {
      const { srv, anna, marc, fam } = await family();
      if (ep) srv.epoch = 'a';
      for (const d of [anna, marc]) await d.sync();
      const backup = copyOf(srv);
      await anna.removeMember(fam, 4);
      await anna.sync();
      await marc.sync();
      srv.offline = true;
      const { id } = await marc.save({ vaultId: fam, data: login('Wartet') });
      await marc.sync();
      srv.offline = false;
      assert.equal(marc._state.outbox.length, 1);
      Object.assign(srv, structuredClone(backup), ep ? { epoch: 'b' } : {});
      srv.seq += 1e6;
      await anna.sync();
      await anna.confirmKeys(fam, { code: (await anna.keyCheck(fam)).code });
      await anna.removeMember(fam, 4);
      await anna.sync();
      await marc.sync();
      assert.equal(srv.items.get(id), undefined, `epoch ${ep}`);
      assert.equal((await marc.keyCheck(fam)).kind, 'new');
      await marc.confirmKeys(fam, { code: (await marc.keyCheck(fam)).code });
      await marc.sync();
      const now = anna._open(srv.vaults.get(fam).members.get(2).sealedKey);
      assert.ok(opens(now, { ...srv.items.get(id), id, vaultId: fam }));
      assert.equal(marc.status().pending, 0);
    }
  });

  it('an answer from before a key change that comes after it: no question', async () => {
    const { srv, anna, marc, fam } = await family();
    const req = marc._req.bind(marc);
    let late;
    marc._req = async (m, p, o) => { const r = await req(m, p, o); if (m !== 'GET' && /vaults\/[^/]+$/.test(p) && !late) await new Promise((ok) => { late = ok; }); return r; };
    const p = marc.renameVault(fam, 'Andere');
    while (!late) await new Promise((ok) => { setTimeout(ok, 5); });
    await anna.sync();
    await anna.removeMember(fam, 4);
    await anna.sync();
    await marc.sync();
    late();
    await p;
    assert.equal((await view(marc, fam)).check, null);
    await marc.sync();
    assert.deepEqual([marc._vault(fam).keyRev, srv.vaults.get(fam).keyRev, (await view(marc, fam)).name], [2, 2, 'Andere']);
  });

  it('key changes without an answer: only the last attempt is remembered, the vault\'s key stays', async () => {
    const { srv, anna, fam } = await family();
    let on = true;
    const req = anna._req.bind(anna);
    anna._req = async (m, p, o) => { if (on && /rekey\/start$/.test(p)) throw Object.assign(new Error('network'), { code: 'network' }); return req(m, p, o); };
    await anna.removeMember(fam, 4).catch(() => {});
    for (let i = 0; i < 60; i++) await anna._rekey(fam).catch(() => {});
    const keys = anna._trust.vaults.get(fam).keys;
    assert.deepEqual(keys.map((k) => [k.rev, !!k.tried]), [[1, false], [2, true]]);
    assert.ok(anna._writeKey(anna._vault(fam)));
    // also after a restart
    const again = await open(device(srv, 2, 'pc', anna.dir));
    await again.sync();
    on = false;
    await anna.sync();
    await anna.sync();
    assert.equal(srv.vaults.get(fam).keyRev, 2);
    assert.ok(anna._trust.vaults.get(fam).keys.every((k) => !k.tried));
    assert.equal((await view(anna, fam)).check, null);
  });

  it('a backup from before some changes: newer entries of the devices come back once, different ones as a copy', async () => {
    const { srv, anna, marc, fam, item } = await family();
    srv.epoch = 'a';
    for (const s of [anna, marc]) await s.sync();
    const backup = copyOf(srv);
    await anna.save({ id: item, vaultId: fam, data: login('Router', 'Neues-Passwort-9') });
    await anna.save({ vaultId: fam, data: login('Später') });
    await anna.sync();
    await marc.sync();
    Object.assign(srv, structuredClone(backup), { epoch: 'b' });
    for (let i = 0; i < 2; i++) for (const s of [anna, marc]) await s.sync();
    for (const s of [anna, marc]) {
      assert.deepEqual(await titles(s, fam), ['Router', 'Router (Konflikt)', 'Später']);
      assert.equal(s.status().unreadable, 0);
      assert.equal(s.status().pending, 0);
      assert.equal((await s.entry(item)).data.fields.password, 'Geheim-123!');
    }
    assert.equal([...srv.items.values()].filter((i) => i.vaultId === fam).length, 3);
  });

  for (const waiting of [false, true]) {
    it(`a backup, and a change of this device not sent yet${waiting ? ' (waiting for a confirmation)' : ''}: the change stays`, async () => {
      const { srv, marc, fam, item } = await family();
      srv.epoch = 'a';
      await marc.sync();
      const backup = copyOf(srv);
      const { id } = await marc.save({ vaultId: fam, data: login('Neu', 'Alt-Alt-Alt-1') });
      await marc.sync();
      if (waiting) olderChange(srv, fam, vc.newVaultKey());
      else srv.offline = true;
      if (waiting) await marc.sync();
      await marc.save({ id, vaultId: fam, data: login('Neu', 'Ungesendet-1') });
      await marc.save({ id: item, vaultId: fam, data: login('Router', 'Ungesendet-2') });
      await marc.sync();
      srv.offline = false;
      Object.assign(srv, structuredClone(backup), { epoch: 'b' });
      for (let i = 0; i < 3; i++) await marc.sync();
      assert.equal((await marc.entry(id)).data.fields.password, 'Ungesendet-1');
      assert.equal((await marc.entry(item)).data.fields.password, 'Ungesendet-2');
      assert.deepEqual([marc.status().pending, await titles(marc, fam)], [0, ['Neu', 'Router']]);
      const other = await open(device(srv, 2, 'neu'));
      assert.equal((await other.entry(id)).data.fields.password, 'Ungesendet-1');
      assert.equal((await other.entry(item)).data.fields.password, 'Ungesendet-2');
    });
  }

  for (const why of ['the record is gone', 'the record is not readable for a while', 'a key not confirmed yet']) {
    it(`a backup while ${why}: what is here stays until the question is answered`, async () => {
      const { srv, anna, fam, item } = await family();
      srv.epoch = 'a';
      const first = anna._open(srv.vaults.get(fam).members.get(2).sealedKey);
      const key = vc.newVaultKey();
      if (why.startsWith('a key')) olderChange(srv, fam, key);
      await anna.sync();
      const backup = copyOf(srv);
      const later = (k) => { // another device saves, this one reads it
        const it = srv.items.get(item);
        const was = vc.decryptItem(opens(k, it) ? k : first, it);
        const data = { ...was, fields: { ...was.fields, password: 'Neuer-1' } };
        srv.items.set(item, { ...it, rev: it.rev + 1, keyRev: srv.vaults.get(fam).pendingKeyRev || it.keyRev, blob: vc.encryptItem(k, { vaultId: fam, itemId: item, rev: it.rev + 1 }, data), seq: ++srv.seq });
      };
      later(why.startsWith('a key') ? key : first);
      await anna.sync();
      srv.offline = true;
      const unsent = await anna.save({ vaultId: fam, data: login('Ungesendet', 'Neuer-2') });
      await anna.flush();
      anna.lock();
      srv.offline = false;
      Object.assign(srv, structuredClone(backup), { epoch: 'b' });
      const file = path.join(anna.dir, fs.readdirSync(anna.dir).find((f) => f.startsWith('known-')));
      const text = fs.readFileSync(file, 'utf8');
      if (!why.startsWith('a key')) fs.rmSync(file);
      if (why.includes('for a while')) fs.mkdirSync(file);
      const s = await open(device(srv, 2, 'pc', anna.dir));
      for (let i = 0; i < 3; i++) await s.sync();
      assert.equal((await s.entry(item)).data.fields.password, 'Neuer-1');
      if (why.includes('for a while')) {
        await assert.rejects(s.createVault('Neu'), code('locked'));
        fs.rmdirSync(file);
        fs.writeFileSync(file, text);
      } else {
        await s.confirmKeys(fam, { code: (await s.keyCheck(fam)).code });
      }
      for (let i = 0; i < 3; i++) await s.sync();
      const all = (await s.entries({ vaultId: fam })).entries;
      const passwords = await Promise.all(all.map(async (e) => (await s.entry(e.id)).data.fields.password));
      for (const p of ['Neuer-1', 'Neuer-2']) assert.ok(passwords.includes(p), p);
      assert.ok(srv.items.has(unsent.id));
      assert.equal(s.status().pending, 0);
    });
  }

  for (const counter of ['as in the backup', 'raised']) {
    it(`a backup, then another device changes the same entry first (counter ${counter}): both versions stay`, async () => {
      const { srv, anna, marc, fam, item } = await family();
      srv.epoch = 'a';
      await marc.sync();
      const backup = copyOf(srv);
      await anna.save({ id: item, vaultId: fam, data: login('Router', 'Von-Anna-1') });
      await anna.sync();
      Object.assign(srv, structuredClone(backup), { epoch: 'b' });
      if (counter === 'raised') srv.seq += 1000;
      await marc.sync();
      for (const p of ['Von-Marc-1', 'Von-Marc-2']) {
        await marc.save({ id: item, vaultId: fam, data: login('Router', p) });
        await marc.sync();
      }
      for (let i = 0; i < 3; i++) { await anna.sync(); await marc.sync(); }
      for (const s of [anna, marc]) {
        const list = (await s.entries({ vaultId: fam })).entries;
        const passwords = await Promise.all(list.map(async (e) => (await s.entry(e.id)).data.fields.password));
        assert.deepEqual(passwords.sort(), ['Von-Anna-1', 'Von-Marc-2']);
      }
    });
  }

  it('a change of an entry deleted elsewhere becomes a copy, once', async () => {
    const { srv, anna, marc, fam, item } = await family();
    srv.offline = true;
    await marc.save({ id: item, vaultId: fam, data: login('Router 2') });
    await marc.sync();
    srv.offline = false;
    await anna.purge(item);
    for (let i = 0; i < 2; i++) await marc.sync();
    assert.deepEqual([marc.status().pending, await titles(marc, fam)], [0, ['Router 2 (Konflikt)']]);
    srv.items.delete(item);
  });

  it('found while locked: done after the unlock, also after a restart', async () => {
    const { srv, marc, fam } = await family();
    const backup = copyOf(srv);
    await marc.save({ vaultId: fam, data: login('Später') });
    await marc.sync();
    marc.lock();
    Object.assign(srv, structuredClone(backup));
    await marc.sync();
    await marc.flush();
    const again = await open(device(srv, 3, 'marc', marc.dir));
    await again.sync();
    assert.deepEqual(await titles(again, fam), ['Router', 'Später']);
    assert.equal(again.status().pending, 0);
  });

  it('a save made offline before the change is sent after a lock', async () => {
    const { srv, anna, marc, fam } = await family();
    srv.offline = true;
    const { id } = await marc.save({ vaultId: fam, data: login('Unterwegs') });
    await marc.sync();
    await marc.flush();
    marc.lock();
    srv.offline = false;
    await anna.removeMember(fam, 4);
    await anna.sync();
    await marc.sync(); // locked: only the list arrives
    await marc.flush();
    const again = await open(device(srv, 3, 'marc', marc.dir));
    await again.sync();
    assert.equal(srv.items.get(id).keyRev, 2);
    await anna.sync();
    assert.deepEqual(await titles(anna, fam), ['Router', 'Unterwegs']);
  });
});

describe('vault-trust: the record', () => {
  it('opens only with the user key; damaged → null', async () => {
    await vc.ready();
    const key = vc.newVaultKey();
    const t = trust.empty();
    t.personal = 'vault-aaaaaaaaaaaa';
    trust.add(t, 'vault-aaaaaaaaaaaa', 1, vc.newVaultKey());
    trust.setPerson(t, 'vault-aaaaaaaaaaaa', 3, vc.b64(new Uint8Array(32).fill(7)));
    const text = trust.seal(t, key);
    assert.deepEqual(trust.open(text, key), t);
    assert.equal(trust.open(text, vc.newVaultKey()), null);
    assert.equal(trust.open(text.slice(0, -4), key), null);
    assert.equal(trust.open('', key), null);
  });

  it('not readable for a moment, damaged or gone: nothing is taken for known', async () => {
    const { srv, anna, fam } = await family();
    const pid = personal(anna);
    const key = vc.newVaultKey();
    olderChange(srv, fam, key);
    await anna.sync();
    await anna.flush();
    anna.lock();
    const file = path.join(anna.dir, fs.readdirSync(anna.dir).find((f) => f.startsWith('known-')));
    const text = fs.readFileSync(file, 'utf8');
    // not readable (a folder in its place)
    fs.rmSync(file);
    fs.mkdirSync(file);
    let s = await open(device(srv, 2, 'pc', anna.dir));
    await assert.rejects(s.save({ vaultId: fam, data: login('Neu') }), code('locked'));
    assert.deepEqual(await titles(s, fam), ['Router']);
    fs.rmdirSync(file);
    fs.writeFileSync(file, text);
    await s.sync();
    assert.equal((await view(s, fam)).check, 'key');
    await s.save({ vaultId: pid, data: login('Eigenes') });
    await s.sync();
    assert.equal(s.status().pending, 0);
    assert.equal(fs.readFileSync(file, 'utf8'), text, 'not written over');
    await s.flush();
    s.lock();
    for (const broken of ['x', null]) {
      if (broken) fs.writeFileSync(file, broken); else fs.rmSync(file);
      s = await open(device(srv, 2, 'pc', anna.dir));
      assert.equal((await view(s, fam)).check, 'key');
      assert.equal((await view(s, pid)).check, 'key');
      assert.deepEqual(await titles(s, pid), ['Eigenes']);
      await s.flush();
      s.lock();
    }
    s = await open(device(srv, 2, 'pc', anna.dir));
    const own = await s.keyCheck(pid);
    await s.confirmKeys(pid, { code: own.code, entries: own.entries.seen });
    await s.save({ vaultId: pid, data: login('Wieder') });
    await s.sync();
    assert.deepEqual([s.status().pending, await titles(s, pid)], [0, ['Eigenes', 'Wieder']]);
  });

  it('the own vault, its key not remembered any more: tried on every entry here with that key alone; what was shown counts, and only that', async () => {
    const srv = vaultServer();
    const anna = await setUp(device(srv, 2));
    const pid = personal(anna);
    const a = await anna.save({ vaultId: pid, data: login('Eins') });
    await anna.save({ vaultId: pid, data: login('Zwei') });
    await anna.sync();
    await anna.flush();
    anna.lock();
    const forget = () => fs.rmSync(path.join(anna.dir, fs.readdirSync(anna.dir).find((f) => f.startsWith('known-'))));
    forget();
    const s = await open(device(srv, 2, 'pc', anna.dir));
    const q = await s.keyCheck(pid);
    assert.deepEqual([q.check, q.kind, { ...q.entries, seen: null }], ['key', 'personal', { total: 2, opens: 2, titles: ['Eins', 'Zwei'], seen: null }]);
    await assert.rejects(s.confirmKeys(pid, { code: q.code }), code('safety'));
    // another key named by the server, and one entry made with it: the others are read with keys known here, but not with that one
    const key = vc.newVaultKey();
    srv.vaults.get(pid).members.get(2).sealedKey = vc.sealKey(key, srv.accounts.get(2).publicKey);
    const it = srv.items.get(a.id);
    it.rev++;
    it.blob = vc.encryptItem(key, { vaultId: pid, itemId: a.id, rev: it.rev }, { v: 1, ...login('Eins') });
    it.seq = ++srv.seq;
    srv.vaults.get(pid).seq = ++srv.seq;
    await s.sync();
    const bad = await s.keyCheck(pid);
    assert.notEqual(bad.code, q.code);
    assert.deepEqual([bad.entries.total, bad.entries.opens, bad.entries.titles], [2, 1, ['Eins']]);
    await assert.rejects(s.confirmKeys(pid, { code: bad.code, entries: q.entries.seen }), code('safety'));
    assert.equal((await view(s, pid)).check, 'key');
    // none opens: refused
    it.blob = vc.encryptItem(vc.newVaultKey(), { vaultId: pid, itemId: a.id, rev: ++it.rev }, { v: 1, ...login('Eins') });
    it.seq = ++srv.seq;
    await s.sync();
    const none = await s.keyCheck(pid);
    assert.deepEqual([none.entries.total, none.entries.opens], [2, 0]);
    await assert.rejects(s.confirmKeys(pid, { code: none.code, entries: none.entries.seen }), code('safety'));
  });

  it('the own vault with one damaged entry: taken after a look at the others; the damaged one and a waiting change like it stay here', async () => {
    const srv = vaultServer();
    const anna = await setUp(device(srv, 2));
    const pid = personal(anna);
    const a = await anna.save({ vaultId: pid, data: login('Eins') });
    const b = await anna.save({ vaultId: pid, data: login('Zwei') });
    await anna.sync();
    const it = srv.items.get(a.id);
    it.blob = vc.encryptItem(vc.newVaultKey(), { vaultId: pid, itemId: a.id, rev: ++it.rev }, { v: 1, ...login('Eins') });
    it.seq = ++srv.seq;
    await anna.sync();
    await anna.flush();
    anna.lock();
    fs.rmSync(path.join(anna.dir, fs.readdirSync(anna.dir).find((f) => f.startsWith('known-'))));
    const s = await open(device(srv, 2, 'pc', anna.dir));
    const rev = srv.items.get(b.id).rev;
    s._setState({ ...s._state, outbox: [{ id: b.id, vaultId: pid, keyRev: 1, baseRev: rev, blob: vc.encryptItem(vc.newVaultKey(), { vaultId: pid, itemId: b.id, rev: rev + 1 }, { v: 1, ...login('Zwei', 'neu') }) }] });
    const both = await s.keyCheck(pid);
    assert.deepEqual([both.entries.total, both.entries.opens], [2, 0], 'an entry counts once, and only with its waiting change');
    const c = { id: 'eintrag-nummer-drei', vaultId: pid, keyRev: 1, baseRev: 0 };
    s._setState({ ...s._state, outbox: [{ ...c, blob: vc.encryptItem(vc.newVaultKey(), { vaultId: pid, itemId: c.id, rev: 1 }, { v: 1, ...login('Drei') }) }] });
    const q = await s.keyCheck(pid);
    assert.deepEqual([q.entries.total, q.entries.opens, q.entries.titles], [3, 1, ['Zwei']]);
    assert.equal((await s.confirmKeys(pid, { code: q.code, entries: q.entries.seen })).check, null);
    assert.equal(s.status().stuck, 1);
    // (the status is asked for all the time: a change that waits is opened once, not with every status)
    const { decryptItem } = vc;
    let opened = 0;
    vc.decryptItem = (...x) => { opened++; return decryptItem(...x); };
    try { for (let i = 0; i < 5; i++) assert.equal(s.status().stuck, 1); } finally { vc.decryptItem = decryptItem; }
    assert.equal(opened, 0);
    await s.save({ vaultId: pid, data: login('Vier') });
    await s.sync();
    await s.sync();
    assert.deepEqual([srv.items.has(c.id), s._state.outbox.map((o) => o.id), s._state.items.has(a.id), srv.items.size], [false, [c.id], true, 3]);
    assert.deepEqual(await titles(s, pid), ['Vier', 'Zwei']);
  });

  it('nothing readable on disk; gone with the account', async () => {
    const srv = vaultServer();
    const anna = await setUp(device(srv, 2));
    const file = fs.readdirSync(anna.dir).find((f) => f.startsWith('known-'));
    const text = fs.readFileSync(path.join(anna.dir, file), 'utf8');
    assert.match(text, /^[A-Za-z0-9_-]+$/);
    await anna.deleteAccount({ confirm: 'DELETE' });
    assert.ok(!fs.readdirSync(anna.dir).some((f) => f.startsWith('known-')));
  });
});
