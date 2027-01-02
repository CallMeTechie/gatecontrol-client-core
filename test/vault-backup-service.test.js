'use strict';

// Backup codes (plugin gatecontrol-vault 1.8.0) in VaultService against the in-memory plugin (fixtures/vault-server.js)
// with the real crypto: a paste, files (text, PDF) read in memory with the target suggestion, „Originaldatei löschen?“
// (recycle bin, only the file read), a new set replacing the old one (history), ticking with read / write roles, the
// note offer, the import of other managers, a conflict of ticks only merged without a copy "(Konflikt)", and the IPC.
// All codes are made up.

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
const { registerBaseHandlers } = require('./fixtures/ipc');
const { vaultServer } = require('./fixtures/vault-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const KDF = { m: 19456, t: 2 };
const PW = 'Sonnenblume-Kanu-Turm-47';
const PDFDIR = path.join(__dirname, 'fixtures', 'backup-pdf');
const FILE = 'BEISPIEL-CLOUD BACKUP-CODES\ntestperson\n\n1. 1047 2291    6. 6219 0458\n2. 3385 6102    7. 8803 1462\n3. 7741 9023    8. 2950 7781\n'
  + '4. 5520 7314    9. 4416 3307\n5. 9068 2475   10. 1173 8864\n\n* Jeder Code kann nur einmal verwendet werden.\n* Erstellt am 18.12.2026\n';

const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });
function tmpDir() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-vault-bk-'));
  dirs.push(d);
  return d;
}

function device(srv, uid, name = 'pc', extra = {}) {
  const dir = tmpDir();
  return new VaultService({
    api: srv.transport(uid, name), dir, kdf: KDF, deviceName: name, log,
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
const cloud = (extra = {}) => ({ type: 'login', title: 'Beispiel-Cloud', urls: ['https://cloud.example.test'], fields: { username: 'testperson', password: 'Geheim-123!' }, ...extra });
const ten = (used = 0) => Array.from({ length: 10 }, (_, i) => ({ c: `1047 ${2000 + i}`, ...(i < used ? { used: '2026-12-01' } : {}) }));

async function family() {
  const srv = vaultServer();
  const anna = device(srv, 2, 'anna');
  const marc = device(srv, 3, 'marc');
  const lena = device(srv, 4, 'lena');
  await setUp(anna);
  await setUp(marc);
  await setUp(lena);
  const fam = await anna.createVault('Familie');
  await anna.addMember(fam.id, 3, 'write', (await anna.people()).find((p) => p.id === 3).safetyNumber);
  await anna.addMember(fam.id, 4, 'read', (await anna.people()).find((p) => p.id === 4).safetyNumber);
  return { srv, anna, marc, lena, fam };
}

/** fn() with an empty temp folder of its own (other test files use the shared one meanwhile) → { result, left: what is in it afterwards }. */
async function withOwnTemp(fn) {
  const own = tmpDir();
  const keys = ['TMPDIR', 'TEMP', 'TMP'];
  const old = keys.map((k) => process.env[k]);
  for (const k of keys) process.env[k] = own;
  try {
    assert.equal(os.tmpdir(), own);
    const result = await fn();
    return { result, left: fs.readdirSync(own) };
  } finally {
    keys.forEach((k, i) => { if (old[i] === undefined) delete process.env[k]; else process.env[k] = old[i]; });
  }
}

describe('VaultService: backup codes (plugin 1.8.0)', () => {
  it('a paste: codes, service and account, the entry it belongs to; a new set replaces the old one (history keeps it)', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    await setUp(s);
    const pv = personal(s);
    const { id } = await s.save({ vaultId: pv, data: cloud({ backup: { codes: ten(3), added: '2026-11-01', source: 'file' } }) });
    await s.save({ vaultId: pv, data: cloud({ title: 'Mail-Konto' }) });
    await s.sync();
    const r = await s.backupParse({ text: FILE, fileName: 'beispiel-cloud-backup-codes.txt' });
    assert.equal(r.kind, 'text');
    assert.equal(r.found.codes.filter((c) => c.sure).length, 10);
    assert.deepEqual([r.found.service, r.found.account, r.found.shape.key, r.found.expected], ['Beispiel-Cloud', 'testperson', '4+4 digit', 10]);
    assert.equal(r.target.best, id);
    assert.deepEqual(r.target.ranked[0], { id, score: 6, why: ['title', 'user'], vaultId: pv, title: 'Beispiel-Cloud', username: 'testperson', backupTotal: 10, backupLeft: 7 });

    const saved = await s.backupSave({ id, codes: r.found.codes.filter((c) => c.sure).map((c) => ({ c: c.c, used: c.used })), source: 'paste' });
    assert.deepEqual(saved, { id, total: 10 });
    const e = await s.entry(id);
    assert.deepEqual([e.data.backup.codes[0], e.data.backup.source, e.backupLeft, e.backupTotal], [{ c: '1047 2291' }, 'paste', 10, 10]);
    assert.equal(e.data.fields.password, 'Geheim-123!', 'the rest of the entry stays');
    await s.sync();
    const h = await s.history(id);
    assert.ok(h.some((x) => x.data.backup && x.data.backup.codes[0].c === '1047 2000'), 'the old set is in the history');

    // „Neuer Eintrag“: a login without a password, only with the codes
    const n = await s.backupSave({ vaultId: pv, title: 'Chat-App', codes: [{ c: 'k7m2-qp9x' }, { c: 't4wd-8nhe', used: true }, { c: 'r2xa-5vbc' }], source: 'file' });
    const ne = await s.entry(n.id);
    assert.deepEqual([ne.type, ne.data.fields, ne.backupLeft, ne.backupTotal, ne.data.backup.codes[1].used], ['login', {}, 2, 3, ne.data.backup.added]);
    await assert.rejects(s.backupSave({ vaultId: pv, title: '', codes: [{ c: '1047 2291' }] }), code('invalid'));
    await assert.rejects(s.backupSave({ id, codes: [{ c: '' }] }), code('empty'));
    await assert.rejects(s.backupParse({ text: 'x'.repeat(65537) }), code('too_large'));
  });

  it('ticking: used today, open again; never for a note, a later shape or a read role', async () => {
    const { anna, marc, lena, fam } = await family();
    const { id } = await anna.save({ vaultId: fam.id, data: cloud({ backup: { codes: ten(7) } }) });
    await anna.sync();
    await marc.sync();
    await lena.sync();
    assert.deepEqual(await marc.backupMark(id, '1047-2008', true), { left: 2, total: 10 });
    const e = await marc.entry(id);
    assert.match(e.data.backup.codes[8].used, /^\d{4}-\d{2}-\d{2}$/);
    assert.equal(e.backupLeft, 2);
    assert.deepEqual(await marc.backupMark(id, '1047 2008', false), { left: 3, total: 10 });
    await assert.rejects(marc.backupMark(id, '9999 9999', true), code('not_found'));
    await assert.rejects(lena.backupMark(id, '1047 2009', true), code('read_only'), 'read role: shown, never ticked');
    const later = (await anna.save({ vaultId: fam.id, data: cloud({ title: 'Später', backup: { codes: 'v2' } }) })).id;
    await assert.rejects(anna.backupMark(later, '1047 2009', true), code('read_only'));
    const note = (await anna.save({ vaultId: fam.id, data: { type: 'note', title: 'N', backup: { codes: ten() } } })).id;
    await assert.rejects(anna.backupMark(note, '1047 2000', true), code('invalid'));
    assert.deepEqual((await anna.entry(note)).data.backup.codes.length, 10, 'a note keeps the key');
  });

  it('a conflict of ticks only (two people at the same time) is merged: no copy "(Konflikt)", both marks kept', async () => {
    const { srv, anna, marc, fam } = await family();
    const { id } = await anna.save({ vaultId: fam.id, data: cloud({ backup: { codes: ten() } }) });
    await anna.sync();
    await marc.sync();
    srv.offline = true;
    await anna.backupMark(id, '1047 2000', true);
    await anna.sync();
    srv.offline = false;
    await marc.backupMark(id, '1047 2001', true);
    await marc.sync();
    await anna.sync();
    const titles = (await anna.entries()).entries.map((e) => e.title);
    assert.deepEqual(titles, ['Beispiel-Cloud'], 'no copy "(Konflikt)"');
    assert.ok(!anna.status().notices.some((n) => n.code === 'conflict'));
    assert.equal(anna.status().pending, 0);
    await marc.sync();
    for (const s of [anna, marc]) {
      const e = await s.entry(id);
      assert.deepEqual([e.backupLeft, !!e.data.backup.codes[0].used, !!e.data.backup.codes[1].used], [8, true, true]);
    }
    assert.equal(srv.items.get(id).rev, 3, 'created, marc\'s tick, anna\'s merged save');

    // three-way: one side only ticked since the version the other changed — the change and the tick both stay
    srv.offline = true;
    await anna.save({ id, vaultId: fam.id, data: { ...(await anna.entry(id)).data, title: 'Von Anna' } });
    await anna.sync();
    srv.offline = false;
    await marc.backupMark(id, '1047 2002', true);
    await marc.sync();
    await anna.sync();
    assert.deepEqual((await anna.entries()).entries.map((e) => e.title), ['Von Anna']);
    assert.equal((await anna.entry(id)).backupLeft, 7);

    // both sides changed more than ticks: a normal conflict (the copy)
    await marc.sync();
    srv.offline = true;
    await anna.save({ id, vaultId: fam.id, data: { ...(await anna.entry(id)).data, title: 'Anna 2' } });
    await anna.sync();
    srv.offline = false;
    await marc.save({ id, vaultId: fam.id, data: { ...(await marc.entry(id)).data, title: 'Marc 2' } });
    await marc.sync();
    await anna.sync();
    assert.deepEqual((await anna.entries()).entries.map((e) => e.title).sort(), ['Anna 2 (Konflikt)', 'Marc 2']);
  });

  it('files: text and PDF read in memory, rejected ones named; „Originaldatei löschen?“ only for the very file read', async () => {
    const srv = vaultServer();
    const trashed = [];
    const s = device(srv, 2, 'pc', { trashItem: async (p) => { trashed.push(p); fs.rmSync(p); } });
    await setUp(s);
    await s.save({ vaultId: personal(s), data: cloud() });
    await s.sync();
    const d = tmpDir();
    const txt = path.join(d, 'beispiel-cloud-backup-codes.txt');
    fs.writeFileSync(txt, Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from(FILE, 'utf16le')]));
    const pdf = path.join(d, 'chat-app-backup-codes.pdf');
    fs.copyFileSync(path.join(PDFDIR, 'chat-app-backup-codes.pdf'), pdf);
    const scan = path.join(d, 'scan.pdf');
    fs.copyFileSync(path.join(PDFDIR, 'scan.pdf'), scan);
    const locked = path.join(d, 'protected.pdf');
    fs.copyFileSync(path.join(PDFDIR, 'protected.pdf'), locked);
    const exe = path.join(d, 'codes.exe');
    fs.writeFileSync(exe, 'MZ');
    const big = path.join(d, 'big.txt');
    fs.writeFileSync(big, '1047 2291\n'.repeat(30000));

    const { result: r, left } = await withOwnTemp(() => s.backupFiles([txt, pdf, scan, locked, exe, big, path.join(d, 'gone.txt'), d, 'relative.txt']));
    assert.deepEqual(r.files.map((f) => [f.name, f.kind, f.found.codes.filter((c) => c.sure).length, f.found.service]),
      [['beispiel-cloud-backup-codes.txt', 'text', 10, 'Beispiel-Cloud'], ['chat-app-backup-codes.pdf', 'pdf', 10, 'Chat-App']]);
    assert.deepEqual(r.rejected, [
      { name: 'scan.pdf', code: 'no_text' }, { name: 'protected.pdf', code: 'encrypted' }, { name: 'codes.exe', code: 'format' },
      { name: 'big.txt', code: 'too_large' }, { name: 'gone.txt', code: 'missing' }, { name: path.basename(d), code: 'missing' },
      { name: 'relative.txt', code: 'invalid' },
    ]);
    assert.ok(r.files.every((f) => typeof f.token === 'string'));
    assert.deepEqual(left, [], 'no temporary file');

    // changed meanwhile: not trashed
    fs.appendFileSync(pdf, '\n');
    await assert.rejects(s.backupTrash(r.files[1].token), code('changed'));
    assert.ok(fs.existsSync(pdf));
    await s.backupTrash(r.files[0].token);
    assert.deepEqual(trashed, [txt]);
    await assert.rejects(s.backupTrash(r.files[0].token), code('not_found'), 'a token works once');
    await assert.rejects(s.backupTrash('Aa1111111111111111111a'), code('not_found'));
    // the lock forgets the tokens
    const again = await s.backupFiles([pdf]);
    s.lock();
    await s.unlock({ password: PW });
    await assert.rejects(s.backupTrash(again.files[0].token), code('not_found'));
    // without a recycle bin: no token, no offer
    const plain = device(srv, 2, 'other');
    await plain.check();
    await plain.unlock({ password: PW });
    await plain.sync();
    const p = await plain.backupFiles([pdf]);
    assert.equal(p.files[0].token, null);
    await assert.rejects(plain.backupTrash('Aa1111111111111111111a'), code('unsupported'));
  });

  it('the file dialog: text and PDF filters, cancelled', async () => {
    const srv = vaultServer();
    const d = tmpDir();
    const f = path.join(d, 'download (2).pdf');
    fs.copyFileSync(path.join(PDFDIR, 'codeplattform-recovery-codes.pdf'), f);
    let answer = { canceled: false, filePaths: [f] };
    let asked = null;
    const dialog = { showOpenDialog: async (...a) => { asked = a.at(-1); return answer; } };
    const s = device(srv, 2, 'pc', { dialog });
    await setUp(s);
    const r = await s.backupPick();
    assert.deepEqual(asked.filters[0].extensions, ['txt', 'text', 'csv', 'md', 'pdf']);
    assert.deepEqual([r.files[0].name, r.files[0].found.codes.filter((c) => c.sure).length, r.files[0].found.service, r.files[0].found.serviceFrom], ['download (2).pdf', 8, 'Codeplattform', 'head']);
    answer = { canceled: true, filePaths: [] };
    await assert.rejects(s.backupPick(), code('cancelled'));
    await assert.rejects(device(srv, 2, 'x').backupPick(), code('locked'));
  });

  it('codes in a note or a custom field: the offer, taken over (the lines leave the note)', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    await setUp(s);
    const { id } = await s.save({ vaultId: personal(s), data: cloud({ notes: 'PIN 4711\nBackup-Codes:\n1047 2291\n3385 6102\n7741 9023' }) });
    const { offer } = await s.backupOffer(id);
    assert.deepEqual([offer.from, offer.codes.length, offer.lines], ['note', 3, [1, 2, 3, 4]]);
    assert.deepEqual(await s.backupTakeOver(id), { id, total: 3 });
    const e = await s.entry(id);
    assert.deepEqual([e.data.notes, e.data.backup.source, e.backupTotal], ['PIN 4711', 'note', 3]);
    assert.equal((await s.backupOffer(id)).offer, null);
    await assert.rejects(s.backupTakeOver(id), code('empty'));
  });

  it('import: a file of codes is sent to the backup code import; „Backup-Codes übernehmen“ of other managers', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    await setUp(s);
    const pv = personal(s);
    await assert.rejects(s.importParse(FILE), code('import_backup_codes'));
    const bw = JSON.stringify({ encrypted: false, items: [
      { type: 1, name: 'Beispiel-Cloud', login: { username: 'testperson' }, fields: [{ name: 'Recovery Codes', value: '1047 2291\n3385 6102\n7741 9023', type: 1 }] },
      { type: 1, name: 'Ohne', login: { username: 'x' } },
    ] });
    const p = await s.importParse(bw, { vaultId: pv });
    assert.equal(p.backup, 1);
    assert.equal((await s.importPreview({ takeBackup: false })).backup, 1);
    await s.importSave(pv);
    const list = (await s.entries()).entries;
    const e = list.find((x) => x.title === 'Beispiel-Cloud');
    assert.deepEqual([e.backupTotal, e.backupLeft], [3, 3]);
    assert.deepEqual((await s.entry(e.id)).data.custom, [], 'the field became the codes');
  });

  it('IPC: vault:backup:* — arguments checked; the copy of one code (cleared after 30 s like a password)', async () => {
    const srv = vaultServer();
    const clip = { text: '', writeText(t) { this.text = t; }, readText() { return this.text; } };
    const s = device(srv, 2, 'pc', { clipboard: clip });
    const handlers = {};
    registerBaseHandlers({ handle: (c, fn) => { handlers[c] = fn; }, on() {} }, {
      app: { getVersion: () => '1.0.0' }, dialog: {}, getMainWindow: () => null, store: { get() {}, set() {}, store: {} },
      wgService: {}, apiClient: {}, killSwitch: {}, log, connectTunnel() {}, disconnectTunnel() {}, toggleKillSwitch() {},
      installUpdate() {}, getTunnelState: () => ({}), wgConfigFile: 'wg.conf', vault: s,
    });
    const call = (ch, arg) => handlers[ch](null, arg);
    await setUp(s);
    const pv = personal(s);
    const { id } = await call('vault:save', { vaultId: pv, data: cloud({ backup: { codes: ten(1) } }) });
    assert.equal((await call('vault:backup:parse', { text: 7 })).code, 'invalid');
    assert.equal((await call('vault:backup:parse', { text: 'x'.repeat(65537) })).code, 'invalid');
    const pr = await call('vault:backup:parse', { text: FILE, fileName: 'beispiel-cloud-backup-codes.txt' });
    assert.deepEqual([pr.ok, pr.target.best], [true, id]);
    assert.equal((await call('vault:backup:save', { id, codes: [] })).code, 'invalid');
    assert.equal((await call('vault:backup:save', { id, codes: [{ c: 5 }] })).code, 'invalid');
    assert.equal((await call('vault:backup:save', { codes: [{ c: '1047 2291' }] })).code, 'invalid', 'no id: vault and title');
    assert.equal((await call('vault:backup:save', { id, codes: [{ c: '1047 2291' }], source: 'web' })).code, 'invalid');
    assert.deepEqual(await call('vault:backup:save', { id, codes: pr.found.codes, source: 'paste' }), { ok: true, id, total: 10 });
    assert.equal((await call('vault:backup:mark', { id, code: '1047 2291', used: 'yes' })).code, 'invalid');
    assert.deepEqual(await call('vault:backup:mark', { id, code: '1047 2291', used: true }), { ok: true, left: 9, total: 10 });
    assert.equal((await call('vault:backup:files', { paths: 'C:\\x' })).code, 'invalid');
    assert.equal((await call('vault:backup:trash', { token: '../x' })).code, 'invalid');
    assert.equal((await call('vault:backup:trash', { token: 'Aa1111111111111111111a' })).code, 'unsupported');
    assert.equal((await call('vault:backup:pick')).code, 'unsupported');
    assert.deepEqual(await call('vault:backup:offer', { id }), { ok: true, offer: null });
    const c = await call('vault:copy', { id, field: 'backup:1' });
    assert.equal(c.ok, true);
    assert.equal(clip.text, '3385 6102');
    assert.equal((await call('vault:copy', { id, field: 'backup:42' })).code, 'empty');
  });
});
