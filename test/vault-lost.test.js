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
    Object.assign(srv, structuredClone(backup), plugin ? { epoch: 'b' } : {});
  };
  return { srv, anna, marc, fam, item, restore };
}
const ALL = ['Bank=Geheim-123!', 'Neu=Ungesendet-2', 'Router=Ungesendet-1'];

describe('Vault: a vault the server does not list any more', () => {
  for (const plugin of [true, false]) {
    it(`stays here to read, also after a restart (${plugin ? 'the server says what ended' : 'an earlier plugin, its counter went back'})`, async () => {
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

  it('the new vault seen with another key before: written to only with the key that belongs to it', async () => {
    const { srv, marc, fam, restore } = await lostFamily();
    const tablet = await open(device(srv, 3, 'tablet'));
    restore();
    await marc.sync();
    const { vaultId } = await marc.takeLost(fam);
    await marc.sync();
    const m = srv.vaults.get(vaultId).members.get(3);
    const [right, rightName] = [m.sealedKey, srv.vaults.get(vaultId).nameEnc];
    const other = vc.newVaultKey();
    const show = (key) => { m.sealedKey = key ? vc.sealKey(key, srv.accounts.get(3).publicKey) : right; srv.vaults.get(vaultId).nameEnc = key ? vc.encryptName(key, vaultId, 'x') : rightName; srv.seq++; };
    show(other);
    await tablet.sync();
    show(null);
    const real = tablet._req;
    tablet._req = async function req(method, route, o) {
      if (method === 'POST' && route === 'items') show(other);
      return real.call(this, method, route, o);
    };
    await tablet.takeLost(fam).catch(() => {});
    for (let i = 0; i < 3; i++) await tablet.sync().catch(() => {});
    for (const c of srv.calls) for (const it of (c.body && c.body.items) || []) assert.equal(opens(other, { ...it, rev: it.baseRev + 1 }), false);
  });

  it('two devices, and the server takes no more entries: nothing of the second one goes before it is there', async () => {
    const { srv, marc, fam, restore } = await lostFamily();
    const tablet = await open(device(srv, 3, 'tablet'));
    restore();
    await marc.sync();
    await tablet.sync();
    const { vaultId } = await tablet.takeLost(fam); // (without the changes Marc never sent)
    await tablet.sync();
    const real = marc._req;
    let full = true;
    marc._req = async function req(method, route, o) {
      const r = await real.call(this, method, route, o);
      if (!full || method !== 'POST' || route !== 'items') return r;
      return { ...r, results: r.results.map((x, i) => { if (!x.ok) return x; srv.items.delete(o.body.items[i].id); return { id: x.id, ok: false, code: 'limit' }; }) };
    };
    await marc.takeLost(fam);
    for (let i = 0; i < 2; i++) await marc.sync();
    assert.ok((await passwords(marc, fam)).some((x) => x.endsWith('=Ungesendet-1')), 'still here');
    full = false;
    await marc.takeLost(fam);
    for (let i = 0; i < 2; i++) await marc.sync();
    assert.equal(await view(marc, fam), undefined);
    assert.deepEqual(await passwords(marc, vaultId), ['Bank=Geheim-123!', 'Neu=Ungesendet-2', 'Router (Konflikt)=Ungesendet-1', 'Router=Alt-Alt-1']);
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

  it('another vault under the same id, then deleted: the copy of the one known here stays', async () => {
    for (const locked of [false, true]) {
      const { srv, marc, fam, restore } = await lostFamily();
      await marc.flush();
      restore();
      if (locked) marc.lock();
      const key = vc.newVaultKey();
      const pk = srv.accounts.get(3).publicKey;
      const second = { id: fam, kind: 'shared', ownerId: 2, nameEnc: vc.encryptName(key, fam, 'Familie'), keyRev: 1, pendingKeyRev: null, needsRekey: false, created: '2027-02-02T00:00:00.000Z', updatedAt: null, members: new Map([[3, { role: 'write', sealedKey: vc.sealKey(key, pk), pendingKey: null }]]) };
      srv.vaults.set(fam, second);
      srv.seq += 1000;
      for (let i = 0; i < 2; i++) await marc.sync();
      srv.ended.set(3, new Map([[fam, second.created]]));
      srv.vaults.delete(fam);
      for (let i = 0; i < 2; i++) await marc.sync();
      const s = locked ? await open(device(srv, 3, 'marc', marc.dir)) : marc;
      assert.deepEqual([(await view(s, fam)).lost.ended, await passwords(s, fam)], [false, ALL]);
      for (const c of srv.calls) for (const it of (c.body && c.body.items) || []) assert.equal(opens(key, { ...it, rev: it.baseRev + 1 }), false);
    }
  });

  it('another vault under the same id with the very key, the time of the first one seen only while locked: the copy stays', async () => {
    const { srv, marc, fam } = await lostFamily();
    const old = structuredClone(srv.vaults.get(fam));
    // a copy from before the server named the time, then synced once while locked
    marc._state = { ...marc._state, sure: [], vaults: marc._state.vaults.map((v) => ({ ...v, created: null })) };
    await marc.flush();
    marc.lock();
    await marc.sync();
    assert.ok(marc._state.vaults.find((v) => v.id === fam).created);
    const second = { ...old, created: '2027-02-02T00:00:00.000Z' };
    srv.vaults.set(fam, second);
    for (const [id, i] of srv.items) if (i.vaultId === fam) srv.items.delete(id);
    srv.epoch = 'b';
    await marc.unlock({ password: PW });
    for (let i = 0; i < 2; i++) await marc.sync();
    srv.vaults.delete(fam);
    srv.ended.set(3, new Map([[fam, second.created]]));
    for (let i = 0; i < 2; i++) await marc.sync();
    assert.deepEqual([(await view(marc, fam)).lost, await passwords(marc, fam)], [{ ended: false, unsent: 2, taking: false }, ALL]);
  });

  it('a vault never seen with a key known here: an end is not believed, a person decides', async () => {
    const { srv, marc, fam } = await lostFamily();
    const c = marc._state;
    marc._state = { ...c, sure: [], vaults: c.vaults.map((v) => ({ ...v, created: null })) };
    const created = srv.vaults.get(fam).created;
    srv.vaults.delete(fam);
    srv.ended.set(3, new Map([[fam, created]]));
    await marc.sync();
    assert.equal((await view(marc, fam)).lost.ended, false);
  });

  it('an earlier plugin that does not say: gone as before, only what was never sent stays', async () => {
    const { srv, anna, marc, fam } = await lostFamily({ plugin: false });
    const tablet = await open(device(srv, 3, 'tablet'));
    await anna.removeMember(fam, 3);
    await tablet.sync();
    assert.equal(await view(tablet, fam), undefined);
    await marc.sync();
    assert.deepEqual([(await view(marc, fam)).lost, await passwords(marc, fam)], [{ ended: true, unsent: 2, taking: false }, ['Neu=Ungesendet-2', 'Router=Ungesendet-1']]);
  });

  it('a vault left or deleted here asks nothing', async () => {
    const { anna, fam } = await lostFamily();
    await anna.deleteVault(fam);
    await anna.sync();
    assert.equal(await view(anna, fam), undefined);
  });
});

describe('Vault: the server does not know the account any more', () => {
  const onDisk = (dir) => JSON.parse(fs.readFileSync(path.join(dir, fs.readdirSync(dir).find((f) => /^vault-/.test(f))), 'utf8'));
  /** The server from before Marc set up Vault. */
  async function lostAccount() {
    const r = await lostFamily();
    await r.marc.save({ vaultId: personal(r.marc), data: login('Eigenes', 'Eigen-1') });
    await r.marc.sync();
    return { ...r, drop: () => { for (const [id, v] of r.srv.vaults) if (v.members.has(3)) { v.members.delete(3); if (!v.members.size) r.srv.vaults.delete(id); } r.srv.accounts.delete(3); for (const [id, i] of r.srv.items) if (!r.srv.vaults.has(i.vaultId)) r.srv.items.delete(id); r.srv.ended = new Map(); r.srv.seq = 1; r.srv.epoch = 'b'; } };
  }

  it('the copy stays, readable, also after a lock and a restart; nothing is set up anew over it', async () => {
    const { srv, marc, drop } = await lostAccount();
    const pid = personal(marc);
    drop();
    for (const ask of ['sync', 'refreshAccount', 'check']) await marc[ask]().catch(() => {});
    assert.deepEqual([marc.status().account, marc.status().gone, marc.status().unlocked], ['ready', 'none', true]);
    assert.deepEqual(await titles(marc, pid), ['Eigenes']);
    await assert.rejects(marc.setup({ password: PW }), code('exists'));
    await marc.flush();
    marc.lock();
    const s = device(srv, 3, 'marc', marc.dir);
    await s.check();
    await s.unlock({ password: PW });
    await s.sync().catch(() => {});
    assert.equal(s.status().gone, 'none');
    assert.deepEqual(await passwords(s, pid), ['Eigenes=Eigen-1']);
  });

  it('set up again from the copy: the same master password, recovery key and entries; shared vaults stay to be taken over', async () => {
    const { srv, marc, fam, drop } = await lostAccount();
    const pid = personal(marc);
    await marc.save({ vaultId: pid, data: login('Danach', 'Eigen-2') });
    drop();
    await marc.sync().catch(() => {});
    await marc.save({ vaultId: pid, data: login('Wartet', 'Eigen-3') });
    await marc.restoreAccount(PW);
    for (let i = 0; i < 2; i++) await marc.sync();
    assert.deepEqual([marc.status().gone, marc.status().pending], [null, 0]);
    const other = await open(device(srv, 3, 'handy'));
    assert.deepEqual(await passwords(other, pid), ['Danach=Eigen-2', 'Eigenes=Eigen-1', 'Wartet=Eigen-3']);
    assert.ok((await view(marc, fam)).lost);
    await assert.rejects(marc.restoreAccount(PW), code('account_back'));
    await assert.rejects(marc.dropCopy({ confirm: true }), code('account_back'));
  });

  it('it is there again: everything goes on', async () => {
    const { srv, marc, drop } = await lostAccount();
    const now = copyOf(srv);
    drop();
    await marc.sync().catch(() => {});
    assert.equal(marc.status().gone, 'none');
    Object.assign(srv, structuredClone(now), { epoch: 'c' });
    for (let i = 0; i < 3; i++) await marc.sync();
    assert.deepEqual([marc.status().gone, marc.status().pending, await titles(marc, personal(marc))], [null, 0, ['Eigenes']]);
  });

  it('another account instead: the copy and its password stay; the other one only after a confirmation', async () => {
    const { srv, marc, drop } = await lostAccount();
    const pid = personal(marc);
    drop();
    const tablet = device(srv, 3, 'tablet');
    await tablet.check();
    await tablet.setup({ password: 'Ganz-anderes-Passwort-9' });
    await tablet.confirmSetup();
    await tablet.sync();
    for (let i = 0; i < 2; i++) await marc.sync().catch(() => {});
    assert.equal(marc.status().gone, 'other');
    await assert.rejects(marc.restoreAccount(PW), code('exists'));
    await marc.flush();
    marc.lock();
    const s = device(srv, 3, 'marc', marc.dir);
    await s.check();
    await s.unlock({ password: PW });
    assert.deepEqual(await titles(s, pid), ['Eigenes']);
    await assert.rejects(s.dropCopy({}), code('invalid'));
    await s.dropCopy({ confirm: true });
    assert.deepEqual([s.status().unlocked, s.status().account, s.status().gone], [false, 'ready', null]);
    await s.unlock({ password: 'Ganz-anderes-Passwort-9' });
  });

  it('an encrypted export of the copy, read again with its password', async () => {
    const { marc, drop } = await lostAccount();
    drop();
    await marc.sync().catch(() => {});
    const file = path.join(marc.dir, 'x.gcvault');
    marc.dialog = { showSaveDialog: async () => ({ filePath: file }) };
    await assert.rejects(marc.exportEncrypted('falsch-falsch-1'), code('wrong_password'));
    assert.equal(fs.existsSync(file), false);
    assert.equal((await marc.exportEncrypted(PW)).count, 4);
    const text = fs.readFileSync(file, 'utf8');
    assert.doesNotMatch(text, /Eigenes|Eigen-1|Familie/);
    const srv = vaultServer();
    const anna = await setUp(device(srv, 2));
    await assert.rejects(anna.importParse(text), code('import_password'));
    await assert.rejects(anna.importParse(text, { password: 'falsch-falsch-1' }), code('wrong_password'));
    await anna.importParse(text, { password: PW, vaultId: personal(anna) });
    await anna.importSave(personal(anna));
    await anna.sync();
    assert.deepEqual(await passwords(anna, personal(anna)), [...ALL, 'Eigenes=Eigen-1'].sort());
  });

  it('the same account with a wrap that does not open: the one that opened stays', async () => {
    const { srv, marc } = await lostAccount();
    const acc = srv.accounts.get(3);
    const junk = vc.b64(vc.newVaultKey());
    srv.accounts.set(3, { ...acc, userKeyPw: junk + junk + junk, seq: ++srv.seq });
    await marc.sync();
    await marc.flush();
    marc.lock();
    const s = device(srv, 3, 'marc', marc.dir);
    await s.check();
    await s.unlock({ password: PW });
    assert.deepEqual(await titles(s, personal(s)), ['Eigenes']);
    await assert.rejects(s.unlock({ password: 'falsch-falsch-1' }), code('wrong_password'));
  });

  it('a refusal that is none of the plugin (a blocked address, a maintenance page) is a disturbance, nothing else', async () => {
    for (const err of [{ status: 403, code: 'http_403' }, { status: 403, code: 'forbidden' }, { status: 403 }, { status: 503, code: 'http_503' }, { page: '<html>' }, { page: { ok: false } }, { page: {} }]) {
      const { srv, marc, fam, item } = await lostFamily();
      const pid = personal(marc);
      const real = marc._req;
      marc._req = async () => { if (err.page) return err.page; throw Object.assign(new Error('x'), err); };
      for (const what of ['sync', 'refreshAccount', 'sync']) await marc[what]().catch(() => {});
      await assert.rejects(marc.deleteAccount({ confirm: 'DELETE' }));
      await assert.rejects(marc.deleteVault(fam));
      await assert.rejects(marc.removeMember(fam, 3));
      const s0 = marc.status();
      assert.deepEqual([s0.account, s0.gone, s0.pending, (await view(marc, fam)).lost], ['ready', null, 2, null], JSON.stringify(err));
      assert.deepEqual(await passwords(marc, fam), ALL);
      marc._req = real;
      for (let i = 0; i < 2; i++) await marc.sync();
      assert.equal(marc.status().pending, 0);
      assert.ok(srv.items.get(item).rev > 1);
      assert.ok(await view(marc, pid));
    }
  });

  it('a password changed on another device: the old one neither opens nor sets up again', async () => {
    const { srv, marc, drop } = await lostAccount();
    const tablet = await open(device(srv, 3, 'tablet'));
    const NEW = 'Neues-Passwort-Kanu-3';
    await tablet.changePassword({ current: PW, password: NEW });
    await marc.sync();
    marc.dialog = { showSaveDialog: async () => ({ canceled: true }) };
    await assert.rejects(marc.exportEncrypted(PW), code('password_changed'));
    await assert.rejects(marc.exportEncrypted(NEW), code('cancelled'));
    drop();
    await marc.sync().catch(() => {});
    await assert.rejects(marc.restoreAccount(PW), code('password_changed'));
    await marc.flush();
    marc.lock();
    await assert.rejects(marc.unlock({ password: PW }), code('password_changed'));
    await assert.rejects(marc.unlock({ password: 'falsch-falsch-1' }), code('wrong_password'));
    await marc.unlock({ password: NEW });
    await marc.restoreAccount(NEW);
    assert.equal(marc.status().gone, null);
  });

  it('the copy goes when the person says so', async () => {
    const { marc, drop } = await lostAccount();
    drop();
    await marc.sync().catch(() => {});
    await marc.dropCopy({ confirm: true });
    assert.deepEqual([marc.status().account, marc.status().gone], ['none', null]);
    await marc.flush();
    assert.deepEqual([onDisk(marc.dir).items.length, onDisk(marc.dir).account], [0, null]);
    assert.ok(!fs.readdirSync(marc.dir).some((f) => f.startsWith('known-')));
  });
});
