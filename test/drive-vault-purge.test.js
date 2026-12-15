'use strict';

// Drive 1.37 'vaultPurge' on Windows: nothing of a vault goes into the trash — DELETE nodes/<id> of a vault node answers
// `purged: true` (the vault's own folder 403 vault_delete), ops/check `forGood` and a job of those without "Rückgängig",
// the time travel preview's `forGood`; „Tresor löschen“ gets the way 'member' (an own approved device of the vault, not
// this PC: `confirm` alone) and 'manage' while devices are still approved. Without the feature everything stays as it
// was. Against the fake Drive server (test/fixtures/drive-server.js).

const { describe, it, afterEach } = require('node:test');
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

const drive = require('../src/utils/drive');
const DriveService = require('../src/services/drive');
const DriveApi = require('../src/services/drive-api');
const ApiClient = require('../src/services/api-client');
const { registerDriveHandlers } = require('../src/ipc/drive-handlers');
const { createMemoryStore } = require('./fixtures/memory-store');
const { driveServer } = require('./fixtures/drive-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const cleanup = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) { try { await fn(); } catch { /* ignore */ } }
});

function tmpDir(prefix) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  cleanup.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

async function until(fn, ms = 8000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out');
    await new Promise((r) => setTimeout(r, 10));
  }
}

function fakeProtect() {
  const x = (b) => Buffer.from(Buffer.from(b).map((c) => c ^ 0xa5));
  return { available: () => true, encrypt: (b) => Buffer.concat([Buffer.from('DPAPI:'), x(b)]), decrypt: (b) => x(Buffer.from(b).subarray(6)) };
}

const PURGE = ['devices', 'vault', 'vaultsApart', 'vaultDelete', 'bulk', 'timeTravel', 'vaultPurge'];
const BEFORE = PURGE.filter((f) => f !== 'vaultPurge');

async function service(srv) {
  const apiClient = new ApiClient(srv.url, 'gc_token', log);
  const api = new DriveApi({ apiClient, log, getLang: () => 'de', sleep: async () => {} });
  const tmp = tmpDir('dvp-tmp-');
  const svc = new DriveService({
    apiClient, api, log, store: createMemoryStore(), protect: fakeProtect(), deviceName: () => 'Desktop-PC', tempDir: () => tmp,
    timing: { progressMs: 0, opPollMs: 20 }, shell: { openPath: async () => '', openExternal: async () => {} },
  });
  svc.start();
  cleanup.push(() => svc.stop());
  await svc.check();
  const events = [];
  svc.on('op', (p) => events.push(p));
  return { svc, events };
}

async function setup(features = PURGE) {
  const srv = await driveServer({ features });
  cleanup.push(() => srv.close());
  const { svc, events } = await service(srv);
  const made = await svc.vaultCreate(1, 'Privat');
  assert.equal(made.ok, true);
  const a = (await svc.mkdir(made.node.id, 'Steuer 2025')).node;
  const b = (await svc.mkdir(made.node.id, 'Ausweise')).node;
  return { srv, svc, events, vault: made.vault, vaultNode: made.node, a, b };
}

describe('utils/drive: the answers of Drive 1.37', () => {
  it("ways: 'member' is known now; the deleted answer keeps via 'member'", () => {
    const s = drive.normalizeVaultSummary({ summary: { vaultId: 'Vt9bJm0n2QwErTyUiOpAsD', ways: ['device', 'member', 'recovery', 'manage', 'admin'] } });
    assert.deepEqual(s.ways, ['device', 'member', 'recovery', 'manage']);
    assert.equal(drive.normalizeVaultDeleted({ deleted: true, via: 'member' }).via, 'member');
  });

  it('ops/check forGood (0 without it); the time travel preview forGood', () => {
    assert.equal(drive.normalizeOpCheck({ files: 2, forGood: 2 }).forGood, 2);
    assert.equal(drive.normalizeOpCheck({ files: 2 }).forGood, 0);
    assert.equal(drive.normalizeOpCheck({ files: 2, forGood: -3 }).forGood, 0);
    assert.equal(drive.normalizeTimeTravelPreview({ trash: 3, forGood: true }).forGood, true);
    assert.equal(drive.normalizeTimeTravelPreview({ trash: 3 }).forGood, undefined);
  });
});

describe("DriveService: deleting in a vault with 'vaultPurge'", () => {
  it('one node: gone for good (purged), not in the trash; the vault folder itself only by „Tresor löschen“', async () => {
    const { srv, svc, vaultNode, a } = await setup();
    const r = await svc.remove(a.id);
    assert.equal(r.ok, true);
    assert.equal(r.purged, true);
    assert.equal(srv.state.nodes.has(a.id), false, 'not in the trash: gone');
    assert.equal((await svc.trashList()).items.some((n) => n.id === a.id), false);
    await assert.rejects(svc.remove(vaultNode.id), (e) => e.code === 'forbidden' && e.body && e.body.reason === 'vault_delete');
    assert.equal(srv.state.nodes.has(vaultNode.id), true);
  });

  it('several: ops/check says forGood, the job (meta forGood) offers no "Rückgängig"', async () => {
    const { srv, svc, events, a, b } = await setup();
    const c = await svc.opsCheck({ op: 'trash', ids: [a.id, b.id] });
    assert.equal(c.ok, true);
    assert.equal(c.forGood, 2);
    const r = await svc.opsStart({ op: 'trash', ids: [a.id, b.id], meta: { name: 'Steuer 2025', count: 2, forGood: true } });
    assert.equal(r.ok, true);
    assert.equal(r.op.forGood, true);
    const done = await until(() => events.find((e) => e.state === 'done'));
    assert.equal(done.kind, 'trash');
    assert.equal(done.forGood, true);
    assert.equal(done.undoable, false);
    assert.equal(done.undoUntil, null);
    assert.equal(srv.state.nodes.has(a.id), false);
    assert.equal(srv.state.nodes.has(b.id), false);
  });

  it('IPC drive:ops:start passes meta.forGood on to the job: the row (and the event drive:op) keep it', async () => {
    const { svc, a, b } = await setup();
    const h = {};
    const sent = [];
    registerDriveHandlers((ch, fn) => { h[ch] = fn; }, { drive: svc, getMainWindow: () => ({ isDestroyed: () => false, webContents: { send: (c, p) => sent.push([c, p]) } }), log });
    assert.equal((await h['drive:ops:start'](null, { op: 'trash', ids: [a.id], meta: { forGood: 'yes' } })).code, 'invalid');
    const r = await h['drive:ops:start'](null, { op: 'trash', ids: [a.id, b.id], meta: { name: 'Steuer 2025', count: 2, parents: [], forGood: true } });
    assert.equal(r.ok, true);
    assert.equal(r.op.forGood, true);
    const [, done] = await until(() => sent.find(([ch, p]) => ch === 'drive:op' && p && p.state === 'done'));
    assert.equal(done.forGood, true);
    assert.equal(done.undoable, false);
  });

  it('forGood in meta only counts for a trash; a row of an undo never has it', async () => {
    const { svc, a } = await setup();
    const r = await svc.opsStart({ op: 'trash', ids: [a.id], meta: { forGood: 'yes' } });
    assert.equal(r.op.forGood, false, 'only true counts');
  });

  it('without the feature (older Drive): into the trash as before, no purged, forGood 0, "Rückgängig" offered', async () => {
    const { srv, svc, events, a, b } = await setup(BEFORE);
    const r = await svc.remove(a.id);
    assert.equal(r.ok, true);
    assert.equal(r.purged, undefined);
    assert.equal(srv.state.nodes.get(a.id).deleted, true);
    const c = await svc.opsCheck({ op: 'trash', ids: [b.id] });
    assert.equal(c.forGood, 0);
    await svc.opsStart({ op: 'trash', ids: [b.id], meta: { count: 1 } });
    const done = await until(() => events.find((e) => e.state === 'done'));
    assert.equal(done.forGood, false);
    assert.equal(done.undoable, true);
  });
});

describe("„Tresor löschen“ with the ways of Drive 1.37", () => {
  it("another PC of the person (an approved device elsewhere): how 'member', „LÖSCHEN“ — confirm alone, via member", async () => {
    const { srv, svc: first, vault } = await setup();
    const { svc } = await service(srv);
    const info = await svc.vaultDeleteInfo(vault.id);
    assert.equal(info.ok, true);
    assert.ok(info.summary.ways.includes('member'));
    assert.equal(info.how, 'member');
    assert.equal(info.name, null);
    const r = await svc.vaultDelete(vault.id, { via: 'member' });
    assert.equal(r.ok, true);
    assert.equal(r.via, 'member');
    assert.deepEqual(srv.state.vaultDeletes.at(-1), { confirm: 'DELETE' });
    assert.equal(srv.state.vaults.has(vault.id), false);
    assert.equal((await first.vaults()).vaults.length, 0);
  });

  it("this PC approved and unlocked stays 'device' (its name, its proof) even with 'member' offered", async () => {
    const { svc, vault } = await setup();
    const info = await svc.vaultDeleteInfo(vault.id);
    assert.equal(info.how, 'device');
    assert.equal(info.name, 'Privat');
  });

  it("via 'member' without the feature: refused before anything is sent", async () => {
    const { srv, svc, vault } = await setup(BEFORE);
    const before = srv.state.vaultDeletes.length;
    await assert.rejects(svc.vaultDelete(vault.id, { via: 'member' }), (e) => e.code === 'invalid');
    assert.equal(srv.state.vaultDeletes.length, before);
  });

  it('IPC takes the way member', async () => {
    const { srv, vault } = await setup();
    const { svc } = await service(srv);
    const handlers = {};
    registerDriveHandlers((ch, fn) => { handlers[ch] = fn; }, { drive: svc, getMainWindow: () => null, log });
    assert.equal((await handlers['drive:vault:delete'](null, { vaultId: vault.id, via: 'owner' })).code, 'invalid');
    const r = await handlers['drive:vault:delete'](null, { vaultId: vault.id, via: 'member' });
    assert.equal(r.ok, true);
    assert.equal(r.via, 'member');
  });

  describe('from the summary alone', () => {
    const svcWith = (summary, features, device = 'none') => {
      const svc = Object.create(DriveService.prototype);
      Object.assign(svc, {
        _run: (fn) => fn(), _feature: async () => {}, _vaultBlocking: () => [],
        api: { vaultSummary: async () => ({ ...summary, local: [] }), has: async (f) => features.includes(f) },
        vault: { deviceState: async () => device },
        vaultLock: { isUnlocked: () => false },
      });
      return svc;
    };
    const base = { vaultId: 'Vt9bJm0n2QwErTyUiOpAsD', areaId: 'family:1', scope: 'family', keyless: false, ways: ['manage', 'recovery'] };

    it("'manage' while devices are approved — with vaultPurge; before it the recovery key", async () => {
      assert.equal((await svcWith(base, ['vaultPurge']).vaultDeleteInfo(base.vaultId)).how, 'manage');
      assert.equal((await svcWith(base, []).vaultDeleteInfo(base.vaultId)).how, 'recovery');
      assert.equal((await svcWith({ ...base, keyless: true }, []).vaultDeleteInfo(base.vaultId)).how, 'manage');
    });

    it("'member' comes before 'manage'; this PC approved but locked stays 'unlock'", async () => {
      const both = { ...base, ways: ['device', 'member', 'recovery', 'manage'] };
      assert.equal((await svcWith(both, ['vaultPurge']).vaultDeleteInfo(base.vaultId)).how, 'member');
      assert.equal((await svcWith(both, ['vaultPurge'], 'approved').vaultDeleteInfo(base.vaultId)).how, 'unlock');
      // 'member' without the feature is not trusted (an older Drive never sends it)
      assert.equal((await svcWith({ ...base, ways: ['member', 'recovery'] }, []).vaultDeleteInfo(base.vaultId)).how, 'recovery');
    });
  });
});
