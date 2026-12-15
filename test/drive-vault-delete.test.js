'use strict';

// Drive 1.35 'vaultDelete' („Tresor löschen“) on Windows: at once and for good — the summary first (what goes, how this
// PC may delete it), the device's proof of a server challenge (HPKE to the device key, only while unlocked), the recovery
// key's proof, or as the area's manager when no device is approved any more; 409 local_only with the folders of „Nur auf
// diesem Gerät“; afterwards — and on the live event `vault` 'deleted' — the vault's keys, names, viewers, decrypted copies
// and waiting uploads go on this PC. Against the fake Drive server (test/fixtures/drive-server.js).

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const EventEmitter = require('node:events');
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
const V = require('../src/utils/drive-vault');
const DriveService = require('../src/services/drive');
const DriveApi = require('../src/services/drive-api');
const DriveVaultViews = require('../src/services/drive-vault-view');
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

function fakeProtect() {
  const x = (b) => Buffer.from(Buffer.from(b).map((c) => c ^ 0xa5));
  return { available: () => true, encrypt: (b) => Buffer.concat([Buffer.from('DPAPI:'), x(b)]), decrypt: (b) => x(Buffer.from(b).subarray(6)) };
}

const FEATURES = ['devices', 'vault', 'vaultsApart', 'vaultDelete'];

function service(srv, { pushClient = null, consent } = {}) {
  const apiClient = new ApiClient(srv.url, 'gc_token', log);
  const api = new DriveApi({ apiClient, log, getLang: () => 'de', sleep: async () => {} });
  const tmp = tmpDir('dvd-tmp-');
  const svc = new DriveService({
    apiClient, api, log, store: createMemoryStore(), protect: fakeProtect(), deviceName: () => 'Desktop-PC', tempDir: () => tmp, timing: { progressMs: 0 },
    shell: { openPath: async () => '', openExternal: async () => {} }, pushClient, ...(consent !== undefined ? { consent } : {}),
  });
  svc.start();
  cleanup.push(() => svc.stop());
  return svc;
}

async function setup({ features = FEATURES, pushClient = null, consent } = {}) {
  const srv = await driveServer({ features });
  cleanup.push(() => srv.close());
  const svc = service(srv, { pushClient, consent });
  await svc.check();
  const made = await svc.vaultCreate(1, 'Privat');
  assert.equal(made.ok, true);
  const sub = await svc.mkdir(made.node.id, 'Steuer 2025');
  assert.equal(sub.ok, true);
  return { srv, svc, vault: made.vault, vaultNode: made.node, sub: sub.node, recoveryKey: made.recoveryKey };
}

const SUMMARY = {
  summary: {
    vaultId: 'Vt9bJm0n2QwErTyUiOpAsD', nodeId: 40, areaId: 'family:1', scope: 'family', files: 214, folders: 12, bytes: 1932735283,
    versions: { count: 3, bytes: 1200 }, trash: { files: 2, bytes: 90 }, people: 4, devices: 6, keyless: false, canDelete: true,
    ways: ['device', 'bogus', 'recovery'],
    local: [{ nodeId: 41, parentId: 40, nameCipher: 'AAAA', keyVersion: 1, deviceId: 'PixelDevice00000000000A', deviceName: 'Pixel\n8', platform: 'android', deviceState: 'approved', state: 'local', since: '2026-11-27T10:00:00.000Z' }, { state: 'gone' }],
  },
};

describe('utils/drive: the answers of „Tresor löschen“ (Drive 1.35)', () => {
  it('normalizeVaultSummary: counts, scope, ways (known ones only), the blocking folders', () => {
    const s = drive.normalizeVaultSummary(SUMMARY);
    assert.equal(s.vaultId, 'Vt9bJm0n2QwErTyUiOpAsD');
    assert.equal(s.scope, 'family');
    assert.equal(s.files, 214);
    assert.equal(s.bytes, 1932735283);
    assert.deepEqual(s.versions, { count: 3, bytes: 1200 });
    assert.equal(s.people, 4);
    assert.equal(s.keyless, false);
    assert.deepEqual(s.ways, ['device', 'recovery']);
    assert.equal(s.local.length, 1);
    assert.equal(s.local[0].deviceName, 'Pixel 8');
    assert.equal(s.local[0].since, Date.parse('2026-11-27T10:00:00.000Z'));
    assert.equal(drive.normalizeVaultSummary({ summary: { ...SUMMARY.summary, vaultId: '../x' } }), null);
    assert.equal(drive.normalizeVaultSummary(null), null);
    assert.equal(drive.normalizeVaultSummary({ summary: { vaultId: SUMMARY.summary.vaultId, scope: 'x', files: -1 } }).files, 0);
  });

  it('normalizeVaultDeleted: only a real deletion', () => {
    const d = drive.normalizeVaultDeleted({ ok: true, deleted: true, vaultId: SUMMARY.summary.vaultId, nodeId: 40, files: 3, folders: 1, bytes: 9, via: 'device' });
    assert.deepEqual(d, { vaultId: SUMMARY.summary.vaultId, nodeId: 40, files: 3, folders: 1, bytes: 9, via: 'device' });
    assert.equal(drive.normalizeVaultDeleted({ ok: true }), null);
    assert.equal(drive.normalizeVaultDeleted({ deleted: true, via: 'x' }).via, null);
  });
});

describe('utils/drive-vault: the device proof (local-proof)', () => {
  const challenge = (pub, vaultId, deviceId, secret, prefix = 'gcdrive-v1') => V.b64u(Buffer.concat([Buffer.from([1]), V.hpkeSeal(pub, Buffer.from(`${prefix}:local-proof:${vaultId}:${deviceId}`), Buffer.alloc(0), secret)]));

  it('opens a challenge sealed to the device key → base64url of the 32 bytes', () => {
    const k = V.generateKeyPair();
    const secret = crypto.randomBytes(32);
    assert.equal(V.openProof(challenge(k.publicRaw, 'vA', 'dB', secret), k.privateRaw, k.publicRaw, 'vA', 'dB'), secret.toString('base64url'));
  });

  it('another vault, device, key or prefix, a tampered or malformed challenge: refused', () => {
    const k = V.generateKeyPair();
    const other = V.generateKeyPair();
    const c = challenge(k.publicRaw, 'vA', 'dB', crypto.randomBytes(32));
    assert.throws(() => V.openProof(c, k.privateRaw, k.publicRaw, 'vX', 'dB'), (e) => e.code === 'decrypt');
    assert.throws(() => V.openProof(c, k.privateRaw, k.publicRaw, 'vA', 'dX'), (e) => e.code === 'decrypt');
    assert.throws(() => V.openProof(c, other.privateRaw, other.publicRaw, 'vA', 'dB'), (e) => e.code === 'decrypt');
    assert.throws(() => V.openProof(challenge(k.publicRaw, 'vA', 'dB', crypto.randomBytes(32), 'gcnotes-v1'), k.privateRaw, k.publicRaw, 'vA', 'dB'), (e) => e.code === 'decrypt');
    const raw = Buffer.from(c, 'base64url');
    raw[40] ^= 1;
    assert.throws(() => V.openProof(raw.toString('base64url'), k.privateRaw, k.publicRaw, 'vA', 'dB'), (e) => e.code === 'decrypt');
    const v2 = Buffer.from(c, 'base64url');
    v2[0] = 2;
    assert.throws(() => V.openProof(v2.toString('base64url'), k.privateRaw, k.publicRaw, 'vA', 'dB'), (e) => e.code === 'invalid');
    assert.throws(() => V.openProof('short', k.privateRaw, k.publicRaw, 'vA', 'dB'), (e) => e.code === 'invalid');
  });
});

describe('DriveService: „Tresor löschen“ (Drive 1.35)', () => {
  it('this PC approved and unlocked: the summary with the name to type; deleted with the device proof — everything of it goes', async () => {
    const { srv, svc, vault, vaultNode } = await setup();
    const info = await svc.vaultDeleteInfo(vault.id);
    assert.equal(info.ok, true);
    assert.equal(info.how, 'device');
    assert.equal(info.name, 'Privat');
    assert.equal(info.summary.scope, 'mine');
    assert.equal(info.summary.folders, 1);
    assert.deepEqual(info.blocked, []);
    assert.ok(svc.vault.isOpen(vault.id));
    assert.equal(svc.vault.knownName(vaultNode.id), 'Privat');

    const r = await svc.vaultDelete(vault.id, { via: 'device' });
    assert.equal(r.ok, true);
    assert.equal(r.via, 'device');
    assert.equal(r.folders, 1);
    const dev = await svc.vault.device({ create: false });
    const sent = srv.state.vaultDeletes.at(-1);
    assert.equal(sent.confirm, 'DELETE');
    assert.equal(sent.deviceId, dev.id);
    assert.match(sent.proof, /^[A-Za-z0-9_-]{43}$/);
    assert.equal(sent.recoveryAuth, undefined);
    assert.equal(srv.state.vaults.has(vault.id), false);
    // the keys and names of the vault are gone here, the device key stays
    assert.equal(svc.vault.keysOf(vault.id), null);
    assert.equal(svc.vault.knownName(vaultNode.id), null);
    assert.ok(await svc.vault.device({ create: false }));
    assert.deepEqual((await svc.vaults()).vaults, []);
  });

  it('a proof belongs to its vault and is used once (a failed try uses it up)', async () => {
    const { srv, svc, vault } = await setup();
    const other = await svc.vaultCreate(1, 'Andere');
    const p = await svc.vault.deleteProof(vault.id);
    await assert.rejects(svc.api.deleteVault(other.vault.id, p), (e) => e.status === 403 && e.body.reason === 'proof');
    await assert.rejects(svc.api.deleteVault(vault.id, p), (e) => e.status === 403 && e.body.reason === 'proof');
    assert.equal(srv.state.vaults.has(vault.id), true);
    assert.equal((await svc.vaultDelete(vault.id, { via: 'device' })).ok, true);
    assert.equal(srv.state.vaults.has(other.vault.id), true);
  });

  it('approved but locked (Windows Hello): how "unlock", and no proof is made while locked', async () => {
    const consent = { available: async () => ({ available: true }), verify: async () => ({ status: 'verified' }) };
    const { srv, svc, vault } = await setup({ consent });
    svc.vaultLock.lock('manual');
    const info = await svc.vaultDeleteInfo(vault.id);
    assert.equal(info.how, 'unlock');
    assert.equal(info.name, null);
    await assert.rejects(svc.vaultDelete(vault.id, { via: 'device' }), (e) => e.code === 'vault_locked');
    assert.equal(srv.state.vaults.has(vault.id), true);
    // after Windows Hello: the name, and the delete goes through
    await svc.vaultUnlock(vault.id);
    const after = await svc.vaultDeleteInfo(vault.id);
    assert.equal(after.how, 'device');
    assert.equal(after.name, 'Privat');
    assert.equal((await svc.vaultDelete(vault.id, { via: 'device' })).ok, true);
  });

  it('409 local_only: the folders of „Nur auf diesem Gerät“ with their names and devices; nothing deleted', async () => {
    const { srv, svc, vault, sub } = await setup();
    srv.setLocal(sub.id, { deviceName: 'Pixel 8' });
    const info = await svc.vaultDeleteInfo(vault.id);
    assert.deepEqual(info.blocked, [{ nodeId: sub.id, name: 'Steuer 2025', deviceName: 'Pixel 8', platform: 'android', state: 'local' }]);
    const r = await svc.vaultDelete(vault.id, { via: 'device' });
    assert.equal(r.ok, false);
    assert.equal(r.code, 'local_only');
    assert.deepEqual(r.blocked.map((b) => [b.name, b.deviceName]), [['Steuer 2025', 'Pixel 8']]);
    assert.equal(srv.state.vaults.has(vault.id), true);
    assert.ok(svc.vault.isOpen(vault.id), 'the keys stay');
  });

  it('another PC without a device of the vault: the recovery key (a wrong one refused, nothing sent for a malformed one)', async () => {
    const { srv, svc: first, vault, recoveryKey } = await setup();
    const svc = service(srv);
    await svc.check();
    const info = await svc.vaultDeleteInfo(vault.id);
    assert.equal(info.how, 'recovery');
    assert.equal(info.name, null);
    const before = srv.state.vaultDeletes.length;
    await assert.rejects(svc.vaultDelete(vault.id, { via: 'recovery', recoveryKey: 'nonsense' }), (e) => e.code === 'recovery_key');
    assert.equal(srv.state.vaultDeletes.length, before);
    const other = await V.newRecoveryKey();
    await assert.rejects(svc.vaultDelete(vault.id, { via: 'recovery', recoveryKey: other.text }), (e) => e.code === 'forbidden' && e.body.reason === 'recovery_auth');
    // a device way from a PC that has none: refused before anything is sent
    await assert.rejects(svc.vaultDelete(vault.id, { via: 'device' }), (e) => e.code === 'forbidden');
    const r = await svc.vaultDelete(vault.id, { via: 'recovery', recoveryKey: recoveryKey.toLowerCase() });
    assert.equal(r.ok, true);
    assert.equal(r.via, 'recovery');
    assert.equal(srv.state.vaultDeletes.at(-1).recoveryAuth.length, 43);
    assert.equal((await first.vaults()).vaults.length, 0);
  });

  it('no device approved any more, the person manages the area: „LÖSCHEN“ (via manage, nothing but confirm)', async () => {
    const { srv, svc, vault } = await setup();
    const dev = await svc.vault.device({ create: false });
    await svc.vaultDecline(vault.id, dev.id);
    const info = await svc.vaultDeleteInfo(vault.id);
    assert.equal(info.summary.keyless, true);
    assert.equal(info.how, 'manage');
    const r = await svc.vaultDelete(vault.id, { via: 'manage' });
    assert.equal(r.ok, true);
    assert.deepEqual(srv.state.vaultDeletes.at(-1), { confirm: 'DELETE' });
  });

  it('without the feature: unsupported, nothing asked', async () => {
    const { srv, svc, vault } = await setup({ features: ['devices', 'vault', 'vaultsApart'] });
    await assert.rejects(svc.vaultDeleteInfo(vault.id), (e) => e.code === 'unsupported');
    await assert.rejects(svc.vaultDelete(vault.id, { via: 'manage' }), (e) => e.code === 'unsupported');
    assert.equal(srv.state.requests.some((r) => /\/summary$|\/delete$/.test(r.path)), false);
  });

  it('the live event vault deleted (elsewhere): keys, names, viewers and decrypted copies of that vault go; the page hears it', async () => {
    const pushClient = new EventEmitter();
    const { svc, vault, vaultNode } = await setup({ pushClient });
    const other = await svc.vaultCreate(1, 'Andere');
    const events = [];
    svc.on('vault', (e) => events.push(e));
    // a decrypted copy of a file of each vault
    const dirA = path.join(svc.tempDir(), 'vault', 'aaaa');
    const dirB = path.join(svc.tempDir(), 'vault', 'bbbb');
    for (const d of [dirA, dirB]) { fs.mkdirSync(d, { recursive: true }); fs.writeFileSync(path.join(d, 'x.txt'), 'x'); }
    svc._vaultOpenedIn.set(dirA, vault.id);
    svc._vaultOpenedIn.set(dirB, other.vault.id);
    const closed = [];
    svc.vaultViews.closeVault = async (id) => { closed.push(id); };
    pushClient.emit('event', { event: 'plugin', data: { plugin: 'gatecontrol-drive', type: 'vault', data: { vault: vault.id, event: 'deleted', node: vaultNode.id } } });
    await new Promise((r) => setTimeout(r, 50));
    assert.deepEqual(events, [{ vault: vault.id, event: 'deleted', device: null, keyVersion: null }]);
    assert.equal(svc.vault.keysOf(vault.id), null);
    assert.equal(svc.vault.knownName(vaultNode.id), null);
    assert.ok(svc.vault.isOpen(other.vault.id), 'another vault stays open');
    assert.deepEqual(closed, [vault.id]);
    assert.equal(fs.existsSync(dirA), false);
    assert.equal(fs.existsSync(dirB), true);
  });

  it('a click on the push „Tresor wurde gelöscht“ opens nothing', async () => {
    const { svc, vault, vaultNode } = await setup();
    const entry = { topic: 'plugin:gatecontrol-drive:vault', data: { drive: { vault: vault.id, node: vaultNode.id, area: 'mine:2', event: 'deleted' } } };
    assert.equal(svc.clickContext(entry), null);
    assert.equal(svc.clickContext({ ...entry, data: { drive: { ...entry.data.drive, event: 'request' } } }).kind, 'vault');
  });

  it('IPC: the arguments are checked; local_only reaches the page with the list', async () => {
    const { srv, svc, vault, sub } = await setup();
    const handlers = {};
    registerDriveHandlers((ch, fn) => { handlers[ch] = fn; }, { drive: svc, getMainWindow: () => null, log });
    assert.equal((await handlers['drive:vault:delete-info'](null, { vaultId: '../x' })).code, 'invalid');
    assert.equal((await handlers['drive:vault:delete'](null, { vaultId: vault.id, via: 'admin' })).code, 'invalid');
    assert.equal((await handlers['drive:vault:delete'](null, { vaultId: vault.id, via: 'recovery' })).code, 'invalid');
    const info = await handlers['drive:vault:delete-info'](null, { vaultId: vault.id });
    assert.equal(info.how, 'device');
    srv.setLocal(sub.id);
    const blocked = await handlers['drive:vault:delete'](null, { vaultId: vault.id, via: 'device' });
    assert.equal(blocked.ok, false);
    assert.equal(blocked.code, 'local_only');
    assert.equal(blocked.blocked[0].name, 'Steuer 2025');
    srv.clearLocal(sub.id);
    const r = await handlers['drive:vault:delete'](null, { vaultId: vault.id, via: 'device' });
    assert.equal(r.ok, true);
    const gone = await handlers['drive:vault:delete-info'](null, { vaultId: vault.id });
    assert.equal(gone.ok, false);
    assert.equal(gone.code, 'not_found');
  });
});

describe('„LÖSCHEN“ only from summary.ways and summary.keyless', () => {
  const svcWith = (summary, device = 'none') => {
    const svc = Object.create(DriveService.prototype);
    Object.assign(svc, {
      _run: (fn) => fn(), _feature: async () => {}, _vaultBlocking: () => [],
      api: { vaultSummary: async () => ({ ...summary, local: [] }), has: async () => false },
      vault: { deviceState: async () => device },
      vaultLock: { isUnlocked: () => false },
    });
    return svc;
  };
  const base = { vaultId: 'Vt9bJm0n2QwErTyUiOpAsD', areaId: 'family:1', scope: 'family', keyless: true, ways: ['manage', 'recovery'] };

  it('a family vault without an approved device: manage when the server offers it (parents), whatever the area', async () => {
    assert.equal((await svcWith(base).vaultDeleteInfo(base.vaultId)).how, 'manage');
    assert.equal((await svcWith({ ...base, areaId: 'team:1', scope: 'team' }).vaultDeleteInfo(base.vaultId)).how, 'manage');
  });

  it('not without keyless or without manage in ways (then the recovery key)', async () => {
    assert.equal((await svcWith({ ...base, keyless: false }).vaultDeleteInfo(base.vaultId)).how, 'recovery');
    assert.equal((await svcWith({ ...base, ways: ['recovery'] }).vaultDeleteInfo(base.vaultId)).how, 'recovery');
    assert.equal((await svcWith({ ...base, scope: 'mine', areaId: 'mine:2', ways: [] }).vaultDeleteInfo(base.vaultId)).how, null);
  });
});

describe('DriveVaultViews.closeVault', () => {
  it('closes the viewers of that vault only', async () => {
    const views = new DriveVaultViews({ dir: () => tmpDir('dvd-view-'), log });
    const closed = [];
    views.close = async (t) => { closed.push(t); views._views.delete(t); return true; };
    views._views.set('a'.repeat(32), { vaultId: 'v1' });
    views._views.set('b'.repeat(32), { vaultId: 'v2' });
    views._views.set('c'.repeat(32), { vaultId: 'v1' });
    await views.closeVault('v1');
    assert.deepEqual(closed.sort(), ['a'.repeat(32), 'c'.repeat(32)]);
    assert.equal(views.size, 1);
  });
});
