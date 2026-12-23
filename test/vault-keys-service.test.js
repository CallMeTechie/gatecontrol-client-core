'use strict';

// Signing keys from files in VaultService against the in-memory plugin (fixtures/vault-server.js) with the real crypto:
// files picked / dropped (read in main, at most 20 KB), the check list with passwords checked in main (never in a
// row), „Nicht importieren“, the save into a vault, duplicates by fingerprint, the detail's file info, „… speichern“
// through the Save dialog, the lock forgetting everything, and the IPC. Throwaway keys of
// fixtures/signing-key-vectors.json (password „test123“).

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
const { registerBaseHandlers } = require('../src/ipc/base-handlers');
const { vaultServer } = require('./fixtures/vault-server');
const V = require('./fixtures/signing-key-vectors.json');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const KDF = { m: 19456, t: 2 };
const PW = 'Sonnenblume-Kanu-Turm-47';

const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });
function tmpDir() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-vault-keys-'));
  dirs.push(d);
  return d;
}
const bytes = (name) => Buffer.from(V.files[name], 'base64');
/** Writes vector files into a folder → their paths (as: another name). */
function put(d, list) {
  return list.map(([name, as = name]) => {
    const p = path.join(d, as);
    fs.writeFileSync(p, bytes(name));
    return p;
  });
}

function device(srv, uid, name = 'pc', extra = {}) {
  return new VaultService({
    api: srv.transport(uid, name), dir: tmpDir(), kdf: KDF, deviceName: name, log,
    timing: { recheckMs: 1e9, retryMinMs: 1e9, syncMs: 1e9 }, ...extra,
  });
}
async function setUp(s) {
  await s.check();
  await s.setup({ password: PW });
  await s.confirmSetup();
  await s.sync();
}
const personal = (s) => s._state.vaults.find((v) => v.kind === 'personal').id;
const code = (c) => (e) => e && e.code === c;
const row = (r, title) => r.rows.find((x) => x.title === title);

describe('VaultService: signing keys from files', () => {
  it('files → check list → passwords checked in main → saved; duplicates and skipped files stay visible', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    await setUp(s);
    const d = tmpDir();
    const big = path.join(d, 'big-store.jks');
    fs.writeFileSync(big, Buffer.alloc(48 * 1024, 7));
    const [jks, key, pub, deploy, notes] = put(d, [['upload.jks', 'upload-keystore.jks'], ['id_ed25519'], ['id_ed25519.pub'], ['deploy.pub'], ['notizen.txt']]);
    const r = await s.keysAdd([jks, key, pub, deploy, notes, big, path.join(d, 'gone.key'), d, 'relative.key']);
    assert.deepEqual(r.rows.map((x) => [x.title, x.files.length, x.state, x.code]), [
      ['upload-keystore.jks', 1, 'locked', ''],
      ['id_ed25519', 2, 'passphrase', ''],
      ['deploy.pub', 1, 'public', ''],
      ['notizen.txt', 1, 'skipped', 'no_key'],
      ['big-store.jks', 1, 'skipped', 'too_large'],
      ['gone.key', 1, 'skipped', 'missing'],
      [path.basename(d), 1, 'skipped', 'missing'],
    ]);
    assert.deepEqual(r.counts, { files: 8, entries: 3, skipped: 4, waiting: 2 });
    assert.equal(row(r, 'big-store.jks').files[0].size, 48 * 1024);
    // the same path again is not read twice
    assert.equal((await s.keysAdd([jks])).rows.length, 7);

    const jksRow = row(r, 'upload-keystore.jks');
    const keyRow = row(r, 'id_ed25519');
    let c = await s.keysCheck({ row: jksRow.id, password: 'falsch' });
    assert.deepEqual(row(c, 'upload-keystore.jks').errors, { password: 'wrong' });
    c = await s.keysCheck({ row: jksRow.id, password: 'test123' });
    c = await s.keysCheck({ row: keyRow.id, passphrase: 'test123' });
    assert.deepEqual([row(c, 'upload-keystore.jks').state, row(c, 'id_ed25519').state, c.counts.waiting], ['ready', 'ready', 0]);
    assert.equal(JSON.stringify(c).includes('test123'), false, 'no password in what the page gets');
    await assert.rejects(s.keysCheck({ row: 'Aa1111111111111111111a', password: 'x' }), code('not_found'));

    // „Nicht importieren“ at deploy.pub
    const saved = await s.keysSave(personal(s), { skip: [row(c, 'deploy.pub').id] });
    assert.deepEqual(saved, { saved: 2, skipped: 5 });
    await s.sync();
    const list = (await s.entries()).entries;
    assert.deepEqual(list.map((e) => [e.title, e.type, e.preset]).sort(), [['id_ed25519', 'apikey', 'ssh'], ['upload-keystore.jks', 'apikey', 'keystore']]);
    const ks = await s.entry(list.find((e) => e.preset === 'keystore').id);
    assert.deepEqual(ks.keyFile, { kind: 'keystore', fileName: 'upload-keystore.jks', ext: '.jks', size: bytes('upload.jks').length, format: 'jks', intact: true, subject: 'CN=Beispiel, O=Beispiel' });
    assert.equal(ks.expires, V.expect['upload.jks'].validTo);
    assert.equal(ks.data.custom.find((x) => x.name === 'Keystore-Passwort').value, 'test123');
    const ssh = await s.entry(list.find((e) => e.preset === 'ssh').id);
    assert.deepEqual([ssh.keyFile.kind, ssh.keyFile.privateName, ssh.keyFile.publicName, ssh.keyFile.intact], ['ssh', 'id_ed25519', 'id_ed25519.pub', true]);

    // the draft is gone after the save; the same keystore again is a duplicate
    assert.deepEqual((await s.keysRows()).rows, []);
    await assert.rejects(s.keysCheck({ row: jksRow.id, password: 'test123' }), code('no_import'));
    const again = await s.keysAdd(put(tmpDir(), [['upload.jks'], ['id_ed25519.pub']]));
    assert.deepEqual(again.rows.map((x) => x.state), ['duplicate', 'duplicate']);
    assert.deepEqual(await s.keysSave(personal(s)), { saved: 0, skipped: 2 });
  });

  it('the lock forgets files and passwords; „Abbrechen“ too', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    await setUp(s);
    const r = await s.keysAdd(put(tmpDir(), [['signing.p12']]));
    await s.keysCheck({ row: r.rows[0].id, password: 'test123' });
    s.lock();
    await assert.rejects(s.keysRows(), code('locked'));
    await s.unlock({ password: PW });
    assert.deepEqual((await s.keysRows()).rows, []);
    await assert.rejects(s.keysSave(personal(s)), code('no_import'));
    await s.keysAdd(put(tmpDir(), [['cert.pem']]));
    s.keysClear();
    assert.deepEqual((await s.keysRows()).rows, []);
  });

  it('„Dateien wählen …“: several files, the filters „Schlüssel“ and „Alle Dateien“; cancelled', async () => {
    const srv = vaultServer();
    const [p] = put(tmpDir(), [['rsa-v2.ppk']]);
    let answer = { canceled: false, filePaths: [p] };
    let asked = null;
    const s = device(srv, 2, 'pc', { dialog: { showOpenDialog: async (...a) => { asked = a.at(-1); return answer; } } });
    await setUp(s);
    const r = await s.keysPick();
    assert.deepEqual(asked.properties, ['openFile', 'multiSelections']);
    assert.deepEqual(asked.filters.map((f) => f.extensions), [['jks', 'keystore', 'p12', 'pfx', 'key', 'pub', 'pem', 'ppk'], ['*']]);
    assert.deepEqual([r.rows[0].title, r.rows[0].format, r.rows[0].state], ['rsa-v2.ppk', 'ppk', 'passphrase']);
    answer = { canceled: true, filePaths: [] };
    await assert.rejects(s.keysPick(), code('cancelled'));
    await assert.rejects(device(srv, 2, 'x').keysPick(), code('locked'));
  });

  it('„… speichern“: the Save dialog with the original name; the private key with LF; cancelled', async () => {
    const srv = vaultServer();
    const out = tmpDir();
    let target = null;
    let asked = null;
    const s = device(srv, 2, 'pc', { dialog: { showSaveDialog: async (...a) => { asked = a.at(-1); return target ? { canceled: false, filePath: target } : { canceled: true }; } } });
    await setUp(s);
    const d = tmpDir();
    const crlf = path.join(d, 'id_rsa');
    fs.writeFileSync(crlf, bytes('id_rsa').toString().replace(/\n/g, '\r\n'));
    const [jks, pub] = put(d, [['upload.jks', 'release.keystore'], ['id_rsa.pub']]);
    const r = await s.keysAdd([jks, crlf, pub]);
    await s.keysCheck({ row: row(r, 'release.keystore').id, password: 'test123' });
    await s.keysSave(personal(s));
    const list = (await s.entries()).entries;
    const ks = list.find((e) => e.preset === 'keystore').id;
    const ssh = list.find((e) => e.preset === 'ssh').id;

    target = path.join(out, 'kopie.keystore');
    assert.deepEqual(await s.keyExport(ks, 'file'), { path: target });
    assert.equal(asked.defaultPath, 'release.keystore');
    assert.deepEqual(asked.filters[0], { name: '.keystore', extensions: ['keystore'] });
    assert.ok(fs.readFileSync(target).equals(bytes('upload.jks')));
    target = path.join(out, 'id_rsa');
    await s.keyExport(ssh, 'private');
    assert.equal(asked.defaultPath, 'id_rsa');
    assert.equal(fs.readFileSync(target, 'utf8'), bytes('id_rsa').toString());
    target = path.join(out, 'id_rsa.pub');
    await s.keyExport(ssh, 'public');
    assert.equal(asked.defaultPath, 'id_rsa.pub');
    assert.equal(fs.readFileSync(target, 'utf8'), `${V.expect['id_rsa.pub'].publicKey}\n`);
    await assert.rejects(s.keyExport(ks, 'private'), code('empty'));
    target = null;
    await assert.rejects(s.keyExport(ks, 'file'), code('cancelled'));
    await assert.rejects(device(srv, 2, 'y').keyExport(ks, 'file'), code('unsupported'));
  });

  it('IPC: arguments checked, rows without secrets, save and export', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    const handlers = {};
    registerBaseHandlers({ handle: (ch, fn) => { handlers[ch] = fn; }, on() {} }, {
      app: { getVersion: () => '1.0.0' }, dialog: {}, getMainWindow: () => null, store: { get() {}, set() {}, store: {} },
      wgService: {}, apiClient: {}, killSwitch: {}, log, connectTunnel() {}, disconnectTunnel() {}, toggleKillSwitch() {},
      installUpdate() {}, getTunnelState: () => ({}), wgConfigFile: 'wg.conf', vault: s,
    });
    const call = (ch, arg) => handlers[ch](null, arg);
    await setUp(s);
    assert.equal((await call('vault:keys:files', { paths: 'x' })).code, 'invalid');
    assert.equal((await call('vault:keys:files', { paths: [7] })).code, 'invalid');
    assert.equal((await call('vault:keys:files', { paths: Array(61).fill('/a') })).code, 'invalid');
    const r = await call('vault:keys:files', { paths: put(tmpDir(), [['two-alias.jks']]) });
    assert.equal(r.ok, true);
    const id = r.rows[0].id;
    assert.equal((await call('vault:keys:check', { row: 'kurz', password: 'x' })).code, 'invalid');
    assert.equal((await call('vault:keys:check', { row: id, password: 7 })).code, 'invalid');
    assert.equal((await call('vault:keys:check', { row: id, password: 'x'.repeat(1025) })).code, 'invalid');
    let c = await call('vault:keys:check', { row: id, password: 'test123', alias: 'release' });
    assert.deepEqual([c.rows[0].state, c.rows[0].errors], ['key_password', { keyPassword: 'wrong' }]);
    c = await call('vault:keys:check', { row: id, keyPassword: 'test123-key' });
    assert.deepEqual([c.rows[0].state, c.rows[0].alias], ['ready', 'release']);
    assert.equal(JSON.stringify(c).includes('test123'), false);
    assert.deepEqual((await call('vault:keys:rows')).rows.map((x) => x.state), ['ready']);
    assert.equal((await call('vault:keys:save', { vaultId: personal(s), skip: ['x'] })).code, 'invalid');
    const sv = await call('vault:keys:save', { vaultId: personal(s) });
    assert.deepEqual([sv.ok, sv.saved], [true, 1]);
    const e = (await call('vault:entries', {})).entries[0];
    assert.equal((await call('vault:keys:export', { id: e.id, what: 'everything' })).code, 'invalid');
    assert.equal((await call('vault:keys:export', { id: e.id, what: 'file' })).code, 'unsupported');
    const copy = await call('vault:entry', { id: e.id });
    assert.deepEqual([copy.entry.keyFile.format, copy.entry.keyFile.fileName], ['jks', 'two-alias.jks']);
    assert.equal((await call('vault:keys:clear')).ok, true);
  });
});
