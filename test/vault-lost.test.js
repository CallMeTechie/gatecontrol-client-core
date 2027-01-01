'use strict';

// A vault the server does not list any more: what is here stays (a backup from before the vault was brought back), to
// read and to take over into a new vault — once, also after an interruption, a double click or on a second device. A
// vault that ended (deleted, or no member any more) goes as before, except for changes never sent.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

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

const passwords = async (s, vaultId) => {
  const out = [];
  for (const e of (await s.entries({ vaultId })).entries) out.push(`${e.title}=${(await s.entry(e.id)).data.fields.password}`);
  return out.sort();
};
const copyOf = (srv) => structuredClone({ vaults: srv.vaults, items: srv.items, history: srv.history, accounts: srv.accounts, seq: srv.seq });

/** "Familie" was made after the backup that is brought back now; Marc had changes the server never got. */
async function lostFamily({ plugin = true } = {}) {
  const srv = vaultServer();
  if (plugin) { srv.epoch = 'a'; srv.ended = new Map(); }
  const anna = await setUp(device(srv, 2));
  const marc = await setUp(device(srv, 3, 'marc'));
  const backup = copyOf(srv);
  const fam = (await anna.createVault('Familie')).id;
  await anna.addMember(fam, 3, 'write', (await anna.people()).find((p) => p.id === 3).safetyNumber);
  const { id: item } = await anna.save({ vaultId: fam, data: login('Router', 'Alt-Alt-1') });
  await anna.save({ vaultId: fam, data: login('Bank') });
  const { id: bin } = await anna.save({ vaultId: fam, data: login('Weg') });
  await anna.sync();
  await anna.trash(bin);
  for (const s of [anna, marc]) await s.sync();
  srv.offline = true;
  await marc.save({ id: item, vaultId: fam, data: login('Router', 'Ungesendet-1') });
  await marc.save({ vaultId: fam, data: login('Neu', 'Ungesendet-2') });
  await marc.sync();
  srv.offline = false;
  const restore = () => {
    if (!plugin) srv.seq += 1000;
    const seq = plugin ? backup.seq : srv.seq;
    Object.assign(srv, structuredClone(backup), { seq }, plugin ? { epoch: 'b' } : {});
  };
  return { srv, anna, marc, fam, item, restore };
}
const ALL = ['Bank=Geheim-123!', 'Neu=Ungesendet-2', 'Router=Ungesendet-1'];

describe('Vault: a vault the server does not list any more', () => {
  for (const plugin of [true, false]) {
    it(`stays here to read, also after a restart (${plugin ? 'the server says what ended' : 'an earlier plugin, nothing else to tell'})`, async () => {
      const { srv, marc, fam, item, restore } = await lostFamily({ plugin });
      restore();
      await marc.sync();
      await marc.flush();
      marc.lock();
      const s = await open(device(srv, 3, 'marc', marc.dir));
      const v = await view(s, fam);
      assert.deepEqual([v.name, v.canWrite, v.canManage, v.check, v.count, v.trash, v.lost], ['Familie', false, false, null, 3, 1, { ended: false, unsent: 2, taking: false }]);
      assert.deepEqual(await passwords(s, fam), ALL);
      await assert.rejects(s.save({ id: item, vaultId: fam, data: login('Router') }));
      await assert.rejects(s.save({ vaultId: fam, data: login('x') }));
      assert.equal(s.status().pending, 0);
    });
  }

  it('taken over: everything in the new vault, the copy goes only once the server has it all', async () => {
    const { srv, marc, fam, restore } = await lostFamily();
    restore();
    await marc.sync();
    const { vaultId } = await marc.takeLost(fam);
    for (let i = 0; i < 2; i++) await marc.sync();
    assert.equal(await view(marc, fam), undefined);
    const v = await view(marc, vaultId);
    assert.deepEqual([v.name, v.canManage, v.count, v.trash, v.lost], ['Familie', true, 3, 1, null]);
    assert.deepEqual(await passwords(marc, vaultId), ALL);
    const other = await open(device(srv, 3, 'handy'));
    assert.deepEqual(await passwords(other, vaultId), ALL);
    await assert.rejects(marc.takeLost(fam), code('not_found'));
  });

  it('twice at once, and again on another device of the person: no doubles', async () => {
    const { srv, marc, fam, restore } = await lostFamily();
    const tablet = await open(device(srv, 3, 'tablet'));
    restore();
    await marc.sync();
    await tablet.sync();
    const [a] = await Promise.all([marc.takeLost(fam), marc.takeLost(fam).catch(() => null)]);
    await marc.sync();
    // the other one never had Marc's unsent changes: its older version of the router stays next to it
    const b = await tablet.takeLost(fam);
    assert.equal(b.vaultId, a.vaultId);
    for (let i = 0; i < 2; i++) { await tablet.sync(); await marc.sync(); }
    for (const s of [marc, tablet]) {
      assert.deepEqual(await passwords(s, a.vaultId), [...ALL, 'Router (Konflikt)=Alt-Alt-1'].sort());
      assert.equal(await view(s, fam), undefined);
    }
    assert.equal([...srv.vaults.values()].filter((v) => v.kind === 'shared').length, 1);
  });

  for (const at of ['before the vault is made', 'after the vault was made, its answer lost', 'before the entries are sent', 'after the entries were sent, the answer lost']) {
    it(`interrupted ${at}: nothing lost, nothing twice`, async () => {
      const { srv, marc, fam, restore } = await lostFamily();
      restore();
      await marc.sync();
      const real = marc._req;
      let cut = true;
      marc._req = async function req(method, route, o) {
        const hit = cut && method === 'POST' && route === (at.includes('vault') ? 'vaults' : 'items');
        if (hit && at.startsWith('before')) throw Object.assign(new Error('offline'), { code: 'network' });
        const r = await real.call(this, method, route, o);
        if (hit) throw Object.assign(new Error('offline'), { code: 'network' });
        return r;
      };
      await marc.takeLost(fam).catch(() => {});
      await marc.sync().catch(() => {});
      assert.ok(await view(marc, fam), 'the copy stays');
      cut = false;
      await marc.flush();
      marc.lock();
      const s = await open(device(srv, 3, 'marc', marc.dir));
      if (await view(s, fam)) await s.takeLost(fam);
      for (let i = 0; i < 2; i++) await s.sync();
      assert.equal(await view(s, fam), undefined);
      const [v] = (await s.vaults()).vaults.filter((x) => !x.personal);
      assert.equal((await s.vaults()).vaults.length, 2);
      assert.deepEqual(await passwords(s, v.id), ALL);
    });
  }

  it('a vault of that id with another key is never written to', async () => {
    const { srv, marc, fam, restore } = await lostFamily();
    restore();
    await marc.sync();
    const real = marc._req;
    const other = vc.newVaultKey();
    let planted = null;
    marc._req = async function req(method, route, o) {
      if (method === 'POST' && route === 'vaults' && !planted) {
        planted = o.body.id;
        srv.vaults.set(planted, { id: planted, kind: 'shared', ownerId: 3, nameEnc: vc.encryptName(other, planted, 'Familie'), keyRev: 1, pendingKeyRev: null, needsRekey: false, members: new Map([[3, { role: 'manage', sealedKey: vc.sealKey(other, srv.accounts.get(3).publicKey), pendingKey: null }]]), updatedAt: null });
      }
      return real.call(this, method, route, o);
    };
    const { vaultId } = await marc.takeLost(fam);
    for (let i = 0; i < 2; i++) await marc.sync();
    assert.notEqual(vaultId, planted);
    assert.deepEqual(await passwords(marc, vaultId), ALL);
    for (const it of srv.items.values()) assert.equal(opens(other, it), false);
  });

  it('the server has it again: back in its place, the unsent changes go out', async () => {
    const { srv, marc, fam, restore } = await lostFamily();
    const now = copyOf(srv);
    restore();
    await marc.sync();
    assert.ok((await view(marc, fam)).lost);
    Object.assign(srv, structuredClone(now), { epoch: 'c' });
    for (let i = 0; i < 3; i++) await marc.sync();
    const v = await view(marc, fam);
    assert.deepEqual([v.lost, v.canWrite, marc.status().pending], [null, true, 0]);
    assert.deepEqual(await passwords(marc, fam), ALL);
  });

  it('removed only on request', async () => {
    const { marc, fam, restore } = await lostFamily();
    restore();
    for (let i = 0; i < 3; i++) await marc.sync();
    assert.ok(await view(marc, fam));
    await marc.removeLost(fam);
    await marc.sync();
    assert.equal(await view(marc, fam), undefined);
    await assert.rejects(marc.removeLost(fam), code('not_found'));
  });
});

describe('Vault: a vault that ended for the person', () => {
  for (const how of ['deleted', 'removed']) {
    it(`${how}: gone as before; with unsent changes only those stay until the person has seen them`, async () => {
      const { srv, anna, marc, fam } = await lostFamily();
      const tablet = await open(device(srv, 3, 'tablet'));
      if (how === 'deleted') await anna.deleteVault(fam); else await anna.removeMember(fam, 3);
      await tablet.sync();
      assert.equal(await view(tablet, fam), undefined);
      await marc.sync();
      const v = await view(marc, fam);
      assert.deepEqual([v.count, v.trash, v.lost], [2, 0, { ended: true, unsent: 2, taking: false }]);
      assert.deepEqual(await passwords(marc, fam), ['Neu=Ungesendet-2', 'Router=Ungesendet-1']);
      await marc.flush();
      assert.equal(JSON.parse(fs.readFileSync(path.join(marc.dir, fs.readdirSync(marc.dir).find((f) => f.startsWith('vault-'))), 'utf8')).lost[0].items.length, 0, 'nothing else left on disk');
      await marc.removeLost(fam);
      assert.equal(await view(marc, fam), undefined);
    });
  }

  it('a vault left or deleted here asks nothing', async () => {
    const { anna, fam } = await lostFamily();
    await anna.deleteVault(fam);
    await anna.sync();
    assert.equal(await view(anna, fam), undefined);
  });
});
