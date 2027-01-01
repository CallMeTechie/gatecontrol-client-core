'use strict';

// Drive (plugin gatecontrol-drive): the pure helpers (utils/drive.js —
// names, cleaned answers, request bodies), the service (services/drive.js —
// availability from the plugin list, browse / change, uploads with
// "same file" and taken names, resumable uploads, open / save as, previews,
// the folder last picked per server), its IPC (drive:*), and "In Drive
// speichern" of the other plugins: Messenger (chat:to-drive), Schule
// (attachments, school:attachment:drive) and GateDrop ("Mein Drive").

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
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
const DriveService = require('../src/services/drive');
const DriveApi = require('../src/services/drive-api');
const ApiClient = require('../src/services/api-client');
const MessengerApi = require('../src/services/messenger-api');
const SchoolService = require('../src/services/school');
const school = require('../src/utils/school');
const gd = require('../src/utils/gatedrop');
const { registerDriveHandlers } = require('../src/ipc/drive-handlers');
const { registerSchoolHandlers } = require('../src/ipc/school-handlers');
const { registerMessengerHandlers } = require('../src/ipc/messenger-handlers');
const { createMemoryStore } = require('./fixtures/memory-store');
const { driveServer } = require('./fixtures/drive-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };

const { watchMarks, reallyMarked } = require('./fixtures/marks');

const cleanup = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) { try { await fn(); } catch { /* ignore */ } }
});

function tmpDir(prefix) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  cleanup.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

async function until(fn, ms = 5000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error('timed out');
    await new Promise((r) => setTimeout(r, 10));
  }
}

async function setup(opts = {}, { store = createMemoryStore(), shell = null, dialog = null, partSize, resumableFrom, token = 'gc_token' } = {}) {
  const srv = await driveServer(opts);
  cleanup.push(() => srv.close());
  const apiClient = new ApiClient(srv.url, token, log);
  const temp = tmpDir('drive-tmp-');
  const api = new DriveApi({ apiClient, log, getLang: () => 'de', sleep: async () => {}, partSize, resumableFrom });
  const svc = new DriveService({ apiClient, api, log, store, shell, dialog, tempDir: () => temp, timing: { progressMs: 0 } });
  svc.start();
  cleanup.push(() => svc.stop());
  await svc.check();
  return { srv, svc, store, temp, apiClient };
}

describe('utils/drive', () => {
  it('names: forbidden characters, trailing dots, .gcdrive', () => {
    assert.equal(drive.safeName('Brief: 1/2?.pdf'), 'Brief_ 1_2_.pdf');
    assert.equal(drive.safeName('  Notizen.  '), 'Notizen');
    assert.equal(drive.safeName('...'), null);
    assert.equal(drive.safeName('.gcdrive'), null);
    assert.equal(drive.safeName('x'.repeat(300)).length, 255);
    assert.equal(drive.validName('Urlaub 2026'), true);
    assert.equal(drive.validName('a/b'), false);
    assert.equal(drive.validName('Ende.'), false);
    assert.equal(drive.validName('   '), false);
    assert.equal(drive.validName(42), false);
  });

  it('nodes: ids, preview flag, snippet only for text matches, times in ms', () => {
    const n = drive.normalizeNode({
      id: 5, areaId: 'mine:2', parentId: '1', name: 'Foto\u0007.jpg', isDir: false, size: 10, mime: 'image/jpeg', mediaId: 'abcdef12',
      rev: 3, mtime: '2026-10-20T10:00:00.000Z', preview: { url: '/x' }, sha256: 'A'.repeat(64), match: 'text', snippet: 'die Miete', extra: 1,
    });
    assert.equal(n.name, 'Foto .jpg');
    assert.equal(n.parentId, 1);
    assert.equal(n.preview, true);
    assert.equal(n.sha256, 'a'.repeat(64));
    assert.equal(n.mtime, Date.parse('2026-10-20T10:00:00.000Z'));
    assert.equal(n.snippet, 'die Miete');
    assert.equal(n.extra, undefined);
    assert.equal(drive.normalizeNode({ id: 5, areaId: 'mine:2', name: 'x', match: 'name', snippet: 's' }).snippet, null);
    assert.equal(drive.normalizeNode({ id: 5, areaId: 'mine:2', name: 'x', mediaId: 'abcdef12', preview: null }).preview, false);
    assert.equal(drive.normalizeNode({ id: 0, areaId: 'mine:2', name: 'x' }), null);
    assert.equal(drive.normalizeNode({ id: 1, areaId: 'bad area', name: 'x' }), null);
    assert.equal(drive.normalizeNode({ id: 1, areaId: 'mine:2', name: '' }), null);
  });

  it('areas: writable only for write / manage and not archived; sorted mine, family, child, team', () => {
    const { areas } = drive.normalizeAreas({
      areas: [
        { id: 'team:1', kind: 'team', label: 'Büro', role: 'write', rootId: 4, archived: true },
        { id: 'child:7', kind: 'child', label: 'Lena', role: 'read', rootId: 3 },
        { id: 'family:1', kind: 'family', label: 'Familie', role: 'write', rootId: 2, storage: { bytes: 5, quota: 10, target: { label: 'NAS' } } },
        { id: 'mine:2', kind: 'mine', label: 'Meine Dateien', role: 'manage', rootId: 1 },
        { id: 'x', kind: 'mine', role: 'manage' },
      ],
    });
    assert.deepEqual(areas.map((a) => [a.id, a.writable]), [['mine:2', true], ['family:1', true], ['child:7', false], ['team:1', false]]);
    assert.deepEqual(areas[1].storage, { bytes: 5, quota: 10, form: null, target: 'NAS', state: null });
  });

  it('me, folder, versions, links, saved', () => {
    const me = drive.normalizeMe({ me: { id: 2, name: 'Marc', seat: 'weird' }, licence: { valid: true, tier: 'combo' }, areas: [], people: [{ id: 2, name: 'Marc' }, { id: 'x' }] });
    assert.equal(me.me.seat, null);
    assert.deepEqual(me.people, [{ id: 2, name: 'Marc' }]);
    const f = drive.normalizeFolder(
      { node: { id: 10, areaId: 'mine:2', name: 'Dokumente', isDir: true, crumbs: [{ id: 1, name: 'Meine Dateien' }, { id: 10, name: 'Dokumente' }, { id: 'x' }] } },
      { items: [{ id: 12, areaId: 'mine:2', name: 'Brief.pdf' }, { id: -1 }], role: 'write' },
    );
    assert.equal(f.writable, true);
    assert.equal(f.items.length, 1);
    assert.equal(f.crumbs.length, 2);
    assert.equal(drive.normalizeFolder({ node: {} }, { items: [] }), null);
    // as the plugin answers GET nodes/<id>: the top folder of an area has the name '' and no parent, `crumbs` are the
    // folders above (the top folder first, with the name '')
    const top = drive.normalizeFolder({ ok: true, node: { id: 1, areaId: 'family:1', parentId: null, name: '', isDir: true, role: 'write', crumbs: [] } }, { items: [], role: 'write' });
    assert.ok(top, 'the top folder of an area opens');
    assert.equal(top.node.name, '');
    assert.deepEqual(top.crumbs, [{ id: 1, name: '' }]);
    const sub = drive.normalizeFolder({ node: { id: 7, areaId: 'family:1', parentId: 5, name: '2026', isDir: true, crumbs: [{ id: 1, name: '' }, { id: 5, name: 'Fotos' }] } }, { items: [] });
    assert.deepEqual(sub.crumbs, [{ id: 1, name: '' }, { id: 5, name: 'Fotos' }, { id: 7, name: '2026' }]);
    // only a top folder may be without a name
    assert.equal(drive.normalizeNode({ id: 7, areaId: 'family:1', parentId: 5, name: '', isDir: true }), null);
    assert.equal(drive.normalizeNode({ id: 1, areaId: 'family:1', parentId: null, name: '', isDir: false }), null);
    const v = drive.normalizeVersions({ current: { id: 1, areaId: 'mine:2', name: 'a' }, versions: [{ id: 3, rev: 1 }, { id: 4, rev: 2 }, { id: 'x' }] });
    assert.deepEqual(v.versions.map((x) => x.id), [4, 3]);
    const l = drive.normalizeLinks({ links: [{ token: 'tok_old_1', active: false, createdAt: '2026-10-01T00:00:00Z' }, { token: 'tok_new_1', active: true, url: 'javascript:alert(1)', pin: true }, { token: '!' }] });
    assert.deepEqual(l.links.map((x) => x.token), ['tok_new_1', 'tok_old_1']);
    assert.equal(l.links[0].url, null);
    assert.equal(l.links[0].pin, true);
    assert.deepEqual(drive.savedOf({ saved: { nodeId: 812, name: 'Brief.pdf', where: 'Familie › Schule › Lena › Brief.pdf' } }), { nodeId: 812, name: 'Brief.pdf', where: 'Familie › Schule › Lena › Brief.pdf' });
    assert.deepEqual(drive.savedOf({}), { nodeId: null, name: null, where: null });
  });

  it('request bodies: link (PIN 4–12 digits), children query', () => {
    assert.deepEqual(drive.linkBody({ nodeId: 5, mode: 'view', expires: '7d', pin: '1234' }), { nodeId: 5, mode: 'view', expires: '7d', pin: '1234' });
    assert.deepEqual(drive.linkBody({ nodeId: 5, mode: 'download', expires: 'never', pin: '' }), { nodeId: 5, mode: 'download', expires: 'never' });
    assert.equal(drive.linkBody({ nodeId: 5, mode: 'view', expires: '7d', pin: '12' }), null);
    assert.equal(drive.linkBody({ nodeId: 5, mode: 'edit', expires: '7d' }), null);
    assert.equal(drive.linkBody({ nodeId: 5, mode: 'view', expires: '1h' }), null);
    assert.deepEqual(drive.childrenQuery({}), { sort: 'name', order: 'asc', offset: 0, limit: 500 });
    assert.deepEqual(drive.childrenQuery({ sort: 'size', limit: 5000 }), { sort: 'size', order: 'desc', offset: 0, limit: 1000 });
    assert.equal(drive.errorCode({ code: 'no_seat' }), 'no_seat');
    assert.equal(drive.errorCode({ code: 'bad code!' }), 'failed');
  });
});

describe('DriveService', () => {
  it('available when the server lists the plugin, unavailable without', async () => {
    const { svc } = await setup();
    assert.equal(svc.status().state, 'available');
    assert.equal(svc.status().version, '1.4.0');
    const off = await setup({ plugin: false });
    assert.equal(off.svc.status().state, 'unavailable');
    assert.equal(off.svc.status().reason, 'not_installed');
    await assert.rejects(off.svc.areas(), (e) => e.code === 'drive_unavailable');
  });

  it('me: usable only with a seat and a valid licence; Drive codes pass through', async () => {
    const { svc } = await setup();
    const me = await svc.me();
    assert.equal(me.usable, true);
    assert.equal(me.areas[0].id, 'mine:2');
    const noSeat = await setup({ seat: null });
    assert.equal((await noSeat.svc.me()).usable, false);
    await assert.rejects(noSeat.svc.areas(), (e) => e.code === 'no_seat' && e.status === 403);
    const noLicence = await setup({ licence: false });
    await assert.rejects(noLicence.svc.folder(1), (e) => e.code === 'not_licensed');
  });

  it('browses a folder (crumbs, role) and sends the language', async () => {
    const { svc, srv } = await setup();
    const f = await svc.folder(10);
    // Drive sends the folders above (the area's top folder without a name); the folder itself is added
    assert.deepEqual(f.crumbs, [{ id: 1, name: '' }, { id: 10, name: 'Dokumente' }]);
    assert.equal(f.writable, true);
    assert.deepEqual(f.items.map((i) => i.name), ['Brief.pdf']);
    const childrenCall = srv.state.requests.find((r) => r.path.endsWith('/nodes/10/children'));
    assert.deepEqual(childrenCall.query, { sort: 'name', order: 'asc', offset: '0', limit: '500', lang: 'de' });
    // the top folder of an area: no name in Drive, no parent — it opens (it used to be refused as bad_response)
    const root = await svc.folder(1);
    assert.equal(root.node.name, '');
    assert.equal(root.node.parentId, null);
    assert.deepEqual(root.crumbs, [{ id: 1, name: '' }]);
    assert.deepEqual(root.items.map((i) => [i.name, i.isDir, i.preview]), [['Dokumente', true, false], ['Foto.jpg', false, true], ['setup.exe', false, false]]);
    const ro = await svc.folder(3);
    assert.equal(ro.writable, false);
  });

  it('new folder, rename, move, trash, restore, purge', async () => {
    const { svc } = await setup();
    await assert.rejects(svc.mkdir(1, 'a/b'), (e) => e.code === 'invalid_name');
    const made = await svc.mkdir(1, 'Urlaub');
    assert.equal(made.node.name, 'Urlaub');
    assert.equal((await svc.mkdir(1, 'Urlaub')).node.name, 'Urlaub (2)');
    assert.equal((await svc.rename(made.node.id, 'Reisen')).node.name, 'Reisen');
    await assert.rejects(svc.rename(made.node.id, 'Dokumente'), (e) => e.code === 'exists');
    assert.equal((await svc.move(12, made.node.id)).node.parentId, made.node.id);
    await assert.rejects(svc.move(12, 3), (e) => e.code === 'forbidden');
    assert.deepEqual(await svc.remove(12), { ok: true, id: 12, trashed: true });
    const trash = await svc.trashList();
    assert.deepEqual(trash.items.map((i) => [i.id, i.from]), [[12, 'Meine Dateien/Reisen']]);
    assert.equal((await svc.restore(12)).node.id, 12);
    await svc.remove(12);
    assert.deepEqual(await svc.purge(12), { ok: true, id: 12 });
    assert.equal((await svc.trashList()).items.length, 0);
  });

  it('versions and restoring one', async () => {
    const { svc } = await setup();
    const v = await svc.versions(11);
    assert.equal(v.current.rev, 2);
    assert.deepEqual(v.versions.map((x) => [x.id, x.rev]), [[501, 1]]);
    assert.equal((await svc.restoreVersion(11, 501)).node.rev, 3);
  });

  it('search by name and recognised text (snippet)', async () => {
    const { svc } = await setup();
    await assert.rejects(svc.search('a'), (e) => e.code === 'invalid');
    const r = await svc.search('Miete');
    assert.deepEqual(r.items.map((i) => [i.name, i.match, i.snippet]), [['Brief.pdf', 'text', '… die Miete für Oktober …']]);
    assert.equal((await svc.search('brief')).items[0].path, 'Dokumente');
  });

  it('links: create (mode, validity, PIN), list, end', async () => {
    const { svc, srv } = await setup();
    await assert.rejects(svc.createLink({ nodeId: 12, mode: 'view', expires: '7d', pin: '1' }), (e) => e.code === 'invalid');
    const { link } = await svc.createLink({ nodeId: 12, mode: 'download', expires: '7d', pin: '4711' });
    assert.ok(link.url.startsWith('https://gc.example.com/s/'));
    assert.equal(link.pin, true);
    assert.deepEqual(srv.state.requests.findLast((r) => r.method === 'POST').body, { nodeId: 12, mode: 'download', expires: '7d', pin: '4711' });
    assert.equal((await svc.links()).links.length, 1);
    assert.deepEqual(await svc.endLink(link.token), { ok: true, ended: true });
    assert.equal((await svc.links()).links[0].active, false);
    await assert.rejects(svc.createLink({ nodeId: 3, mode: 'view', expires: '1d' }), (e) => e.code === 'forbidden');
  });

  it('uploads a new file, skips the same file, asks for a taken name', async () => {
    const { svc, srv } = await setup();
    const dir = tmpDir('drive-up-');
    const changed = [];
    svc.on('changed', (c) => changed.push(c));
    const fresh = path.join(dir, 'Neu?.txt');
    fs.writeFileSync(fresh, 'hallo');
    const same = path.join(dir, 'Brief.pdf');
    fs.writeFileSync(same, '%PDF-1.4 brief');
    const r = await svc.upload(10, [fresh, same, path.join(dir, 'gone.txt'), 'relative.txt']);
    assert.equal(r.queued.length, 2);
    assert.deepEqual(r.rejected.map((x) => x.code).sort(), ['missing']);
    await until(() => svc.transfers().every((t) => !['queued', 'running'].includes(t.state)));
    const rows = svc.transfers();
    assert.deepEqual(rows.map((t) => [t.name, t.state]), [['Neu_.txt', 'done'], ['Brief.pdf', 'same']]);
    assert.deepEqual(changed, [{ folderId: 10 }]);

    // A taken name with other content: the person chooses.
    const other = path.join(dir, 'Foto.jpg');
    fs.writeFileSync(other, 'new photo bytes');
    const q = await svc.upload(1, [other]);
    await until(() => svc.transfers().find((t) => t.id === q.queued[0] && t.state === 'conflict'));
    svc.resolve(q.queued[0], 'version');
    await until(() => svc.transfers().find((t) => t.id === q.queued[0] && t.state === 'done'));
    assert.equal(srv.state.nodes.get(11).rev, 3);
    const commit = srv.state.requests.filter((x) => x.path.endsWith('uploads/commit')).at(-1);
    assert.equal(commit.body.onConflict, 'version');

    fs.writeFileSync(other, 'newer photo bytes');
    const q2 = await svc.upload(1, [other]);
    await until(() => svc.transfers().find((t) => t.id === q2.queued[0] && t.state === 'conflict'));
    svc.resolve(q2.queued[0], null);
    assert.equal(svc.transfers().find((t) => t.id === q2.queued[0]).state, 'skipped');
    assert.throws(() => svc.resolve(q2.queued[0], 'rename'), (e) => e.code === 'not_found');
    assert.equal(svc.clearTransfers().transfers.length, 0);
  });

  it('uploads larger files resumable and goes on after a cut', async () => {
    const { svc, srv } = await setup({}, { resumableFrom: 1000, partSize: 128 * 1024 });
    const dir = tmpDir('drive-big-');
    const big = path.join(dir, 'Video.mp4');
    const data = Buffer.alloc(300 * 1024, 7);
    fs.writeFileSync(big, data);
    srv.cutUploadAfter = 70 * 1024;
    await svc.upload(1, [big]);
    await until(() => svc.transfers().find((t) => t.state === 'done' || t.state === 'failed'));
    assert.equal(svc.transfers()[0].state, 'done');
    const n = [...srv.state.nodes.values()].find((x) => x.name === 'Video.mp4');
    assert.equal(srv.state.media.get(n.mediaId).data.length, data.length);
    assert.ok(srv.state.uploadCalls.length >= 3);
    assert.ok(srv.state.uploadCalls.every((c) => c.uploadId));
  });

  it('a refused upload fails its row with the Drive code', async () => {
    const { svc, srv } = await setup();
    srv.state.fail['POST uploads/commit'] = { status: 507, code: 'quota' };
    const dir = tmpDir('drive-q-');
    const f = path.join(dir, 'a.txt');
    fs.writeFileSync(f, 'x');
    await svc.upload(1, [f]);
    await until(() => svc.transfers().find((t) => t.state === 'failed'));
    assert.equal(svc.transfers()[0].code, 'quota');
  });

  it('opens a file named like a Windows device under a renamed local copy', async () => {
    const opened = [];
    const shell = { openPath: async (p) => { opened.push(p); return ''; } };
    const { svc, srv, temp } = await setup({}, { shell });
    srv.state.nodes.get(12).name = 'CON.pdf';
    const r = await svc.open(12);
    assert.equal(r.ok, true);
    assert.equal(r.path, path.join(temp, '12-1', '_CON.pdf'));
    assert.deepEqual(opened, [r.path]);
  });

  it('opens a file from the temp folder, never an executable; save as', async () => {
    const opened = [];
    const shell = { openPath: async (p) => { opened.push(p); return ''; }, showItemInFolder: (p) => opened.push(`show:${p}`) };
    const dest = path.join(tmpDir('drive-save-'), 'Kopie.pdf');
    const dialog = { showSaveDialog: async (...a) => ({ canceled: false, filePath: a.at(-1).defaultPath === 'Brief.pdf' ? dest : null }) };
    const { svc, temp } = await setup({}, { shell, dialog });
    const r = await svc.open(12);
    assert.equal(r.ok, true);
    assert.equal(r.path, path.join(temp, '12-1', 'Brief.pdf'));
    assert.equal(fs.readFileSync(r.path, 'utf8'), '%PDF-1.4 brief');
    assert.deepEqual(opened, [r.path]);
    assert.equal(fs.readdirSync(path.dirname(r.path)).length, 1); // no .part left
    const exe = await svc.open(13);
    assert.equal(exe.code, 'unsafe');
    assert.equal(opened.length, 1);
    const v = await svc.open(11, { versionId: 501 });
    assert.equal(fs.readFileSync(v.path, 'utf8'), 'old');
    const saved = await svc.saveAs(12);
    assert.deepEqual(saved, { ok: true, path: dest });
    assert.equal(fs.readFileSync(dest, 'utf8'), '%PDF-1.4 brief');
    assert.deepEqual(svc.showItem(dest), { ok: true });
    assert.throws(() => svc.showItem('C:\\Windows\\notepad.exe'), (e) => e.code === 'invalid');
    const cancelled = await (await setup({}, { shell, dialog: { showSaveDialog: async () => ({ canceled: true }) } })).svc.saveAs(12);
    assert.equal(cancelled.cancelled, true);
  });

  it('files from others: marked before the first byte (open, save as), a turned name is saved without', async () => {
    const seen = watchMarks(cleanup);
    const dest = path.join(tmpDir('drive-save-'), 'Kopie.pdf');
    let offered = null;
    const dialog = { showSaveDialog: async (...a) => { offered = a.at(-1).defaultPath; return { canceled: false, filePath: dest }; } };
    const { svc, srv } = await setup({}, { shell: { openPath: async () => '' }, dialog });
    srv.state.nodes.get(12).name = 'Bild\u202efdp.pdf';
    const r = await svc.open(12);
    assert.equal(path.basename(r.path), 'Bildfdp.pdf');
    await svc.saveAs(12);
    assert.equal(path.basename(offered), 'Bildfdp.pdf');
    assert.deepEqual(seen.map((x) => x.size), [0, 0]);
    assert.ok(reallyMarked(r.path) && reallyMarked(dest));
    await svc.open(12);
    assert.equal(seen.at(-1).file, r.path);
    // cut to its length: the name on this PC counts
    const count = seen.length;
    for (const e of ['exe', 'bat', 'hta']) {
      srv.state.nodes.get(12).name = `${'Rechnung '.repeat(20).slice(0, 119 - e.length)}.${e}.abcdefghijklmnop`;
      srv.state.nodes.get(12).rev += 1;
      const long = await svc.open(12);
      assert.doesNotMatch(long.path || '', new RegExp(`\\.${e}$`));
    }
    assert.ok(seen.length > count);
    srv.state.nodes.get(12).name = 'Bild\u202efdp.theme';
    assert.equal((await svc.open(12)).code, 'unsafe');
  });

  it('empty files (Drive 1.5 emptyFiles): up without media, open and save as an empty file; older Drives refuse', async () => {
    const opened = [];
    const shell = { openPath: async (p) => { opened.push(p); return ''; } };
    const { svc, srv } = await setup({ features: ['emptyFiles'] }, { shell });
    const dir = tmpDir('drive-empty-');
    const leer = path.join(dir, 'Leer.txt');
    fs.writeFileSync(leer, '');
    const r = await svc.upload(10, [leer]);
    await until(() => svc.transfers().every((t) => !['queued', 'running'].includes(t.state)));
    assert.equal(svc.transfers().find((t) => t.id === r.queued[0]).state, 'done');
    const body = srv.state.requests.filter((x) => x.path.endsWith('uploads/commit')).at(-1).body;
    assert.equal(body.size, 0);
    assert.equal('mediaId' in body, false);
    assert.equal(srv.state.uploadCalls.length, 0, 'no media upload');
    const n = [...srv.state.nodes.values()].find((x) => x.name === 'Leer.txt');
    assert.equal(n.size, 0);
    const o = await svc.open(n.id);
    assert.equal(o.ok, true);
    assert.equal(fs.readFileSync(o.path, 'utf8'), '');

    const old = await setup();
    const q = await old.svc.upload(10, [leer]);
    await until(() => old.svc.transfers().every((t) => !['queued', 'running'].includes(t.state)));
    assert.deepEqual(old.svc.transfers().filter((t) => t.id === q.queued[0]).map((t) => [t.state, t.code]), [['failed', 'empty_file']]);
    assert.deepEqual(drive.normalizeMe({ features: ['devices', 'bad key', 7] }).features, ['devices']);
    assert.deepEqual(drive.normalizeContent({ empty: true, name: 'x' }), { mediaId: null, name: 'x', mime: null, size: 0, empty: true });
    assert.equal(drive.normalizeDevice({ device: { id: 'pc-1', name: 'PC', folder: { id: 5, name: 'PC' } } }).folder.id, 5);
    assert.equal(drive.normalizeDevice({ device: { id: 'bad id!' } }), null);
  });

  it('previews: cached by mediaId; still being made → preview_pending', async () => {
    const { svc, srv } = await setup();
    const p = await svc.preview('photoMedia000001');
    assert.equal(p.mime, 'image/jpeg');
    await svc.preview('photoMedia000001');
    assert.equal(srv.state.requests.filter((r) => r.path.endsWith('/preview')).length, 1);
    srv.state.pending.add('oldMedia00000001');
    await assert.rejects(svc.preview('oldMedia00000001'), (e) => e.code === 'preview_pending');
    await assert.rejects(svc.preview('../x'), (e) => e.code === 'invalid');
  });

  it('remembers the folder last picked per server', async () => {
    const store = createMemoryStore();
    const { svc, apiClient } = await setup({}, { store });
    assert.deepEqual(svc.lastFolder(), { ok: true, folderId: null });
    svc.rememberFolder(10);
    assert.deepEqual(svc.lastFolder(), { ok: true, folderId: 10 });
    assert.equal(JSON.stringify(store.get(DriveService.STORE_KEY)).includes('gc_token'), false);
    apiClient.configure('https://other.example.com', 'other_token');
    assert.deepEqual(svc.lastFolder(), { ok: true, folderId: null });
    assert.throws(() => svc.rememberFolder(0), (e) => e.code === 'invalid');
  });

  for (const [who, change, goes, answer] of [
    ['the same person with a new access', () => {}, true],
    ['another person', (srv) => { srv.state.meId = 3; }, false],
    ['another installation, the same number and name, and it is them', (srv, api) => { api.installation = 'd'.repeat(32); }, true, true],
    ['another installation, the same number, another name', (srv, api) => { srv.state.meName = 'Anna'; api.installation = 'd'.repeat(32); }, false, false],
    ['the same installation and name, another number, and it is them', (srv, api) => { srv.state.meId = 3; api.installation = 'c'.repeat(32); }, true, true],
    ['another installation, number and name', (srv, api) => { srv.state.meId = 3; srv.state.meName = 'Anna'; api.installation = 'd'.repeat(32); }, false],
    ['the same number with another name, and it is them', (srv) => { srv.state.meName = 'Anna'; }, true, true],
    ['the same number with another name, and it is not', (srv) => { srv.state.meName = 'Anna'; }, false, false],
    ['the same person, the number is another folder now', (srv) => { srv.state.nodes.get(10).name = 'Gemeinsame Fotos'; }, false],
    ['the same person, the folder lies in another area', (srv) => { srv.state.nodes.get(10).areaId = 'family:1'; }, false],
    ['the same person with a new name at the same installation', (srv, api) => { srv.state.meName = 'Anna'; api.installation = 'c'.repeat(32); }, true],
  ]) {
    it(`files on their way at a change: ${who}`, async () => {
      const { srv, svc, apiClient } = await setup();
      srv.state.tokens = ['gc_token', 'gc_new'];
      const dropped = [];
      svc.on('dropped', (e) => dropped.push(e));
      const dir = tmpDir('drive-p-');
      const files = ['eins.txt', 'zwei.txt', 'drei.txt'].map((n) => { const f = path.join(dir, n); fs.writeFileSync(f, n); return f; });
      let go;
      const gate = new Promise((r) => { go = r; });
      const upload = svc.api.upload.bind(svc.api);
      let ups = 0;
      svc.api.upload = async (...a) => { const r = await upload(...a); if (++ups === 1) await gate; return r; };
      const asks = [];
      svc.on('ask', (e) => asks.push(e));
      if (/installation/.test(who)) apiClient.installation = 'c'.repeat(32);
      const q = await svc.upload(10, files);
      await until(() => ups === 1 && svc._places.get(10));
      apiClient.configure(srv.url, 'gc_new');
      change(srv, apiClient);
      const reset = svc.resetForNewServer();
      await svc._cancelJob(svc._jobs.get(q.queued[2]));
      go();
      await reset;
      if (answer !== undefined) {
        await until(() => asks.length);
        const { id } = asks[0];
        assert.deepEqual([asks, svc.unsent(), dropped, ups], [[{ id, count: 2, was: 'Marc', now: srv.state.meName || 'Marc', why: srv.state.meName ? 'name' : srv.state.meId ? 'number' : 'installation' }], 2, [], 1]);
        assert.deepEqual(svc.question(), asks[0]);
        for (const wrong of [[true], ['x', true], [undefined, true], [id]]) assert.equal(await svc.answerHeld(...wrong), false);
        assert.deepEqual([svc.unsent(), dropped], [2, []]);
        assert.equal(await svc.answerHeld(id, answer), true);
        assert.deepEqual([svc.question(), await svc.answerHeld(id, answer)], [null, false]);
      }
      const states = () => q.queued.map((id) => svc.transfers().find((t) => t.id === id).state);
      await until(() => !svc._pumping && !svc._held && !svc._queue.length && !states().includes('running'));
      assert.deepEqual(states(), goes ? ['done', 'done', 'cancelled'] : ['skipped', 'skipped', 'cancelled']);
      assert.deepEqual(dropped, goes ? [] : [{ count: 2 }]);
      if (answer === undefined) assert.deepEqual(asks, []);
      const names = [...srv.state.nodes.values()].filter((n) => /^(eins|zwei|drei)/.test(n.name)).map((n) => n.name).sort();
      assert.deepEqual(names, goes ? ['eins.txt', 'zwei.txt'] : []);
      assert.ok(files.every((f) => fs.existsSync(f)));
    });
  }

  it('an answer to the question of an access before does not count for the one of now', async () => {
    const { srv, svc, apiClient } = await setup();
    srv.state.tokens = ['gc_token', 'gc_b', 'gc_c'];
    const dir = tmpDir('drive-q-');
    const file = path.join(dir, 'eins.txt');
    fs.writeFileSync(file, 'eins');
    let go;
    const gate = new Promise((r) => { go = r; });
    const upload = svc.api.upload.bind(svc.api);
    let ups = 0;
    svc.api.upload = async (...a) => { ups++; if (ups === 1) await gate; return upload(...a); };
    await svc.upload(10, [file]);
    await until(() => ups === 1 && svc._places.get(10));
    const told = [];
    svc.on('question', (q) => told.push(q && q.now));
    const change = async (token, name) => { srv.state.meName = name; apiClient.configure(srv.url, token); await svc.resetForNewServer(); await until(() => svc.question()); return svc.question(); };
    const first = change('gc_b', 'Anna');
    go();
    const b = await first;
    const c = await change('gc_c', 'Kim');
    assert.notEqual(b.id, c.id);
    assert.deepEqual(told, ['Anna', null, 'Kim']);
    assert.equal(await svc.answerHeld(b.id, true), false);
    assert.deepEqual([ups, svc.unsent(), svc.question()], [1, 1, c]);

    // another access while the answer is on its way
    const me = svc.api.me.bind(svc.api);
    let hold;
    const held = new Promise((r) => { hold = r; });
    svc.api.me = async () => { svc.api.me = me; await held; return me(); };
    const late = svc.answerHeld(c.id, true);
    srv.state.meName = 'Anna';
    apiClient.configure(srv.url, 'gc_b');
    const reset = svc.resetForNewServer();
    hold();
    assert.equal(await late, false);
    await reset;
    await until(() => svc.question());
    assert.deepEqual([ups, svc.question().now], [1, 'Anna']);
    assert.equal(await svc.answerHeld(svc.question().id, true), true);
    await until(() => !svc._pumping && !svc._jobs.size);
    assert.equal(ups, 2);

    // taken back in the list of transfers: nothing to answer any more
    svc.api.upload = async (...a) => { ups++; await new Promise((r) => { a[1].signal.addEventListener('abort', r); }); throw new Error('aborted'); };
    fs.writeFileSync(path.join(dir, 'zwei.txt'), 'zwei');
    await svc.upload(10, [path.join(dir, 'zwei.txt')]);
    await until(() => ups === 3 && svc._places.get(10));
    await change('gc_c', 'Kim');
    svc.cancelUploads();
    assert.deepEqual([svc.question(), svc.unsent(), told.at(-1)], [null, 0, null]);
  });

  for (const [what, later, when, start = (srv, api) => { srv.state.meId = 3; api.installation = 'c'.repeat(32); }] of [
    ['another number', (srv) => { srv.state.meId = 4; }, 'before'],
    ['another name', (srv) => { srv.state.meName = 'Lena'; }, 'before', (srv) => { srv.state.meName = 'Anna'; }],
    ['another number while the folder is asked for', (srv) => { srv.state.meId = 4; }, 'within'],
    ['another number, seen by another question', (srv) => { srv.state.meId = 4; }, 'seen'],
  ]) {
    it(`an answer does not count when the same access belongs to somebody else since: ${what}`, async () => {
      const { srv, svc, apiClient } = await setup();
      srv.state.tokens = ['gc_token', 'gc_b'];
      if (when !== 'before' || what !== 'another name') apiClient.installation = 'c'.repeat(32);
      const dir = tmpDir('drive-k1-');
      const file = path.join(dir, 'eins.txt');
      fs.writeFileSync(file, 'eins');
      let go;
      const gate = new Promise((r) => { go = r; });
      const upload = svc.api.upload.bind(svc.api);
      let ups = 0;
      svc.api.upload = async (...x) => { ups++; if (ups === 1) await gate; return upload(...x); };
      await svc.upload(10, [file]);
      await until(() => ups === 1 && svc._places.get(10));
      apiClient.configure(srv.url, 'gc_b');
      start(srv, apiClient); // not certain: asked
      const reset = svc.resetForNewServer();
      go();
      await reset;
      await until(() => svc.question());
      const first = svc.question();
      const asks = [];
      const dropped = [];
      svc.on('ask', (q) => asks.push(q));
      svc.on('dropped', (e) => dropped.push(e.count));
      if (when === 'within') {
        const isPlace = svc.api.isPlace.bind(svc.api);
        svc.api.isPlace = async (...x) => { const r = await isPlace(...x); later(srv); await svc.me(); return r; };
      } else later(srv);
      if (when === 'seen') {
        await svc.me();
        assert.notEqual(svc.question().id, first.id);
      }
      assert.equal(await svc.answerHeld(first.id, true), false);
      const now = svc.question();
      assert.notEqual(now.id, first.id);
      assert.deepEqual([now.now, asks, ups, svc.unsent(), dropped], [srv.state.meName || 'Marc', [now], 1, 1, []]);
      // the new one counts
      if (when !== 'within') {
        assert.equal(await svc.answerHeld(now.id, true), true);
        await until(() => !svc._pumping && !svc._jobs.size);
        assert.deepEqual([ups, svc.question()], [2, null]);
      }
    });
  }

  it('the same access set up anew while a file goes up under a new name: it arrives once', async () => {
    for (const at of ['upload', 'extra', 'commit']) {
      const { srv, svc } = await setup();
      const file = path.join(tmpDir('drive-once-'), 'eins.txt');
      fs.writeFileSync(file, 'eins');
      const jobs = [];
      let reset = null;
      // what runs does not notice that it was stopped
      const again = async () => { if (!reset) { await until(() => svc._person && svc._places.get(10)); reset = svc.resetForNewServer(); await until(() => !svc._held); } };
      const upload = svc.api.upload.bind(svc.api);
      svc.api.upload = async (...x) => { const r = await upload(x[0], { ...x[1], signal: null }); if (at === 'upload') await again(); return r; };
      const extra = svc._commitExtra.bind(svc);
      svc._commitExtra = async (...x) => { const r = await extra(...x); if (at === 'extra') await again(); return r; };
      const commit = svc.api.commit.bind(svc.api);
      svc.api.commit = async (c) => { const r = await commit(c); jobs.push(c.name); if (at === 'commit') await again(); return r; };
      const q = await svc.upload(10, [file]);
      svc._jobs.get(q.queued[0]).choice = 'rename';
      await until(() => reset && !svc._pumping && !svc._jobs.size && !svc._held);
      assert.deepEqual([at, jobs, svc.question()], [at, ['eins.txt'], null]);
      assert.equal(svc._transfers.find((x) => x.id === q.queued[0]).state, 'done', at);
    }
  });

  it('which installation it is must be answered before a file goes on; known before and not told now: asked', async () => {
    const A = 'a'.repeat(32);
    const { srv, svc, apiClient } = await setup({});
    srv.state.ping = { installation: A };
    await apiClient.ping();
    await svc.me();
    srv.state.tokens = ['gc_token', 'gc_b'];
    const file = path.join(tmpDir('drive-inst-'), 'eins.txt');
    fs.writeFileSync(file, 'eins');
    let go;
    const gate = new Promise((r) => { go = r; });
    const upload = svc.api.upload.bind(svc.api);
    let ups = 0;
    svc.api.upload = async (...x) => { ups++; if (ups === 1) await gate; return upload(...x); };
    await svc.upload(10, [file]);
    await until(() => ups === 1 && svc._places.get(10));
    srv.state.pingFails = true;
    apiClient.configure(srv.url, 'gc_b');
    const reset = svc.resetForNewServer();
    go();
    await reset;
    await svc.check();
    assert.deepEqual([ups, svc.question(), svc.unsent()], [1, null, 1]);
    srv.state.pingFails = false;
    srv.state.ping = null;
    await svc.check();
    await until(() => svc.question());
    assert.deepEqual([ups, svc.question().why], [1, 'installation']);
  });

  it('files waiting for a second folder go on as well: where they go is known from the beginning', async () => {
    const { srv, svc, apiClient } = await setup();
    srv.state.tokens = ['gc_token', 'gc_new'];
    const dropped = [];
    svc.on('dropped', (e) => dropped.push(e));
    const dir = tmpDir('drive-two-');
    const [a, b] = ['eins.txt', 'zwei.txt'].map((n) => { const f = path.join(dir, n); fs.writeFileSync(f, n); return f; });
    let go;
    const gate = new Promise((r) => { go = r; });
    const upload = svc.api.upload.bind(svc.api);
    let ups = 0;
    svc.api.upload = async (...x) => { const r = await upload(...x); if (++ups === 1) await gate; return r; };
    await svc.upload(10, [a]);
    await svc.upload(1, [b]);
    const sub = path.join(dir, 'Ordner', 'tief');
    fs.mkdirSync(sub, { recursive: true });
    fs.writeFileSync(path.join(sub, 'drei.txt'), 'drei.txt');
    await svc.upload(1, [path.join(dir, 'Ordner')]);
    await until(() => ups === 1 && svc._places.get(10) && svc._places.get(1));
    apiClient.configure(srv.url, 'gc_new');
    const reset = svc.resetForNewServer();
    go();
    await reset;
    await until(() => !svc._pumping && !svc._held && !svc._jobs.size);
    assert.deepEqual([svc.transfers().every((t) => t.state === 'done'), dropped], [true, []]);
    const at = (n) => [...srv.state.nodes.values()].find((x) => x.name === n);
    assert.deepEqual(['eins.txt', 'zwei.txt', 'drei.txt'].map((n) => at(n).parentId), [10, 1, at('tief').id]);
  });

  it('the answer about a place for the access of before changes nothing for the one of now', async () => {
    const { svc } = await setup();
    const answers = [];
    svc.api.placeOf = () => new Promise((yes, no) => { answers.push({ yes, no }); });
    const before = svc._notePlace(10);
    svc._places.clear();
    svc._placing.clear();
    const now = svc._notePlace(10);
    await until(() => answers.length === 2);
    answers[1].yes({ name: 'Neu', areaId: 'mine:2', area: null });
    await now;
    answers[0].no(new Error('late'));
    await before;
    assert.equal(svc._places.get(10).name, 'Neu');
    assert.equal(svc._placing.size, 0);
  });

  it('files on their way at a change to another server: told at once', async () => {
    const { svc, apiClient } = await setup();
    const other = await driveServer();
    cleanup.push(() => other.close());
    const dropped = [];
    svc.on('dropped', (e) => dropped.push(e));
    const f = path.join(tmpDir('drive-o-'), 'Foto.jpg');
    fs.writeFileSync(f, 'other');
    await svc.upload(1, [f]);
    await until(() => svc.transfers().find((t) => t.state === 'conflict') && svc._person);
    apiClient.configure(other.url, 'gc_token');
    const reset = svc.resetForNewServer();
    assert.deepEqual([dropped, svc.transfers()[0].state], [[{ count: 1 }], 'skipped']);
    await reset;
  });

  it('a new server drops waiting uploads and asks again', async () => {
    const { svc } = await setup();
    const dir = tmpDir('drive-r-');
    const f = path.join(dir, 'Foto.jpg');
    fs.writeFileSync(f, 'other');
    const q = await svc.upload(1, [f]);
    await until(() => svc.transfers().find((t) => t.state === 'conflict'));
    svc._person = null; // nobody knows whose they are
    const st = await svc.resetForNewServer();
    assert.equal(st.state, 'available');
    assert.equal(svc.transfers().find((t) => t.id === q.queued[0]).state, 'skipped');
  });
});

describe('drive:* IPC', () => {
  function register(svc) {
    const handlers = {};
    const sent = [];
    const win = { isDestroyed: () => false, webContents: { send: (ch, p) => sent.push([ch, p]) } };
    registerDriveHandlers((ch, fn) => { handlers[ch] = fn; }, { drive: svc, getMainWindow: () => win, log });
    return { handlers, sent, call: (ch, arg) => handlers[ch]({}, arg) };
  }

  it('checks arguments and passes events on', async () => {
    const { svc } = await setup();
    const { call, sent } = register(svc);
    assert.equal((await call('drive:folder', { id: 'x' })).code, 'invalid');
    assert.equal((await call('drive:mkdir', { parentId: 1, name: '' })).code, 'invalid');
    assert.equal((await call('drive:upload', { parentId: 1, paths: 'C:\\x' })).code, 'invalid');
    assert.equal((await call('drive:upload:resolve', { id: 'u1', choice: 'delete' })).code, 'invalid');
    assert.equal((await call('drive:link:create', { nodeId: 12, mode: 'view', expires: '7d', pin: 1234 })).code, 'invalid');
    assert.equal((await call('drive:rename', { id: 12, name: 'a:b' })).code, 'invalid_name');
    const f = await call('drive:folder', { id: 10, sort: 'size' });
    assert.equal(f.ok, true);
    const p = await call('drive:preview', { mediaId: 'photoMedia000001' });
    assert.ok(p.data instanceof Uint8Array);
    assert.equal((await call('drive:last-folder:set', { folderId: 10 })).folderId, 10);
    assert.equal((await call('drive:last-folder')).folderId, 10);
    svc.emit('changed', { folderId: 10 });
    assert.deepEqual(sent.at(-1), ['drive:changed', { folderId: 10 }]);
  });
});

describe('"In Drive speichern" of other plugins', () => {
  it('Messenger: POST messages/<id>/to-drive { folderId } → saved', async () => {
    const calls = [];
    const api = new MessengerApi({ apiClient: { client: { request: async (o) => { calls.push(o); return { status: 200, data: { ok: true, saved: { nodeId: 9, name: 'Foto.jpg', where: 'Meine Dateien › Messenger › Foto.jpg' } } }; } } } });
    const r = await api.toDrive(55, 12);
    assert.equal(calls[0].url, '/api/v1/client/plugins/gatecontrol-messenger/api/messages/55/to-drive');
    assert.deepEqual(calls[0].data, { folderId: 12 });
    assert.equal(r.saved.where, 'Meine Dateien › Messenger › Foto.jpg');
    await api.toDrive(55);
    assert.deepEqual(calls[1].data, {});

    const handlers = {};
    const m = Object.assign(new EventEmitter(), { toDrive: async (id, folderId) => ({ nodeId: 9, name: 'x', where: `${id}/${folderId}` }) });
    registerMessengerHandlers((ch, fn) => { handlers[ch] = fn; }, { messenger: m, getMainWindow: () => null, log });
    assert.deepEqual(await handlers['chat:to-drive']({}, { id: 55, folderId: 12 }), { ok: true, saved: { nodeId: 9, name: 'x', where: '55/12' } });
    assert.equal((await handlers['chat:to-drive']({}, { id: 55, folderId: -1 })).code, 'invalid');
  });

  it('Schule: attachments and the drive flag of app/messages; POST …/attachments/<id>/drive with its own timeout', async () => {
    const r = school.normalizeMessages({
      drive: true,
      messages: [{ id: 77, subject: 'Elternbrief', hasAttachments: true, attachments: [{ id: 'a1', name: 'Brief.pdf', size: 1200, mime: 'application/pdf' }, { id: '../x' }, { id: 3, name: null, size: -1 }] }],
    });
    assert.equal(r.drive, true);
    assert.deepEqual(r.messages[0].attachments, [{ id: 'a1', name: 'Brief.pdf', size: 1200, mime: 'application/pdf' }, { id: 3, name: '3', size: null, mime: null }]);
    assert.equal(school.normalizeMessages({ messages: [] }).drive, false);
    assert.equal(school.attachmentDrivePath(77, 'a1'), 'app/messages/77/attachments/a1/drive');
    assert.equal(school.attachmentDrivePath(77, '../x'), null);

    const calls = [];
    const api = { scope: () => 's', _call: async (method, p, o) => { calls.push({ method, p, o }); return { ok: true, saved: { nodeId: 812, name: 'Brief.pdf', where: 'Familie › Schule › Lena › Brief.pdf' } }; } };
    const svc = new SchoolService({ apiClient: null, api, log });
    const saved = await svc.attachmentToDrive({ messageId: 77, attachmentId: 'a1', folderId: 17 });
    assert.deepEqual(saved, { ok: true, saved: { nodeId: 812, name: 'Brief.pdf', where: 'Familie › Schule › Lena › Brief.pdf' } });
    assert.equal(calls[0].p, '/api/v1/client/plugins/gatecontrol-schule/api/app/messages/77/attachments/a1/drive');
    assert.deepEqual(calls[0].o.body, { folderId: 17 });
    assert.equal(calls[0].o.timeout, 90000);
    await svc.attachmentToDrive({ messageId: 77, attachmentId: 'a1' });
    assert.deepEqual(calls[1].o.body, {});
    await assert.rejects(svc.attachmentToDrive({ messageId: 77, attachmentId: 'a1', folderId: 'x' }), (e) => e.code === 'invalid');

    const handlers = {};
    registerSchoolHandlers((ch, fn) => { handlers[ch] = fn; }, { school: Object.assign(new EventEmitter(), { attachmentToDrive: async (a) => ({ ok: true, a }) }), getMainWindow: () => null, log });
    assert.deepEqual(await handlers['school:attachment:drive']({}, { messageId: 77, attachmentId: 'a1', folderId: 17 }), { ok: true, a: { messageId: 77, attachmentId: 'a1', folderId: 17 } });
    assert.equal((await handlers['school:attachment:drive']({}, { messageId: {}, attachmentId: 'a1' })).code, 'invalid');
  });

  it('GateDrop: "Mein Drive" target (true | { folderId }), files only, deliveries with where', () => {
    assert.equal(gd.normalizeTargets({ drive: true }).drive, true);
    assert.equal(gd.normalizeTargets({}).drive, false);
    assert.deepEqual(gd.sendTargets({ drive: true }), { people: [], devices: [], nas: [], drive: true });
    assert.deepEqual(gd.sendTargets({ drive: { folderId: 12 } }).drive, { folderId: 12 });
    assert.deepEqual(gd.sendTargets({ drive: {} }).drive, true);
    assert.equal(gd.sendTargets({ drive: { folderId: 'x' } }), null);
    assert.equal(gd.sendTargets({ drive: 'yes' }), null);
    assert.equal(gd.sendTargets({ drive: false }), null);
    const d = gd.normalizeDelivery({ kind: 'drive', target: 'mine', label: 'Meine Dateien › GateDrop', status: 'delivered', where: ['Meine Dateien › GateDrop › Foto.jpg', 5] });
    assert.deepEqual(d.where, ['Meine Dateien › GateDrop › Foto.jpg']);
    assert.equal(d.targetName, 'Meine Dateien › GateDrop');
  });
});
