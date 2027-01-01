'use strict';

// GateDropService against a stub GateControl server with the GateDrop
// plugin: availability and presence, sending through the server (resumable
// upload), receiving a send (download to Downloads\GateControl with unique
// names, toast with "Ordner öffnen" / "Anzeigen"), direct transfers between
// two PCs (push, pull, fallback to the server) and the IPC channels.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const EventEmitter = require('node:events');
const fs = require('node:fs');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');

const ApiClient = require('../src/services/api-client');
const GateDropService = require('../src/services/gatedrop');
const GateDropApi = require('../src/services/gatedrop-api');
const GateDropListener = require('../src/services/gatedrop-listener');
const NotificationCenter = require('../src/services/notification-center');
const { registerGateDropHandlers } = require('../src/ipc/gatedrop-handlers');
const { createMemoryStore } = require('./fixtures/memory-store');
const { gatedropServer } = require('./fixtures/gatedrop-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const loopback = (v) => { const m = /^(127\.0\.0\.1):(\d+)$/.exec(v); return m ? { host: m[1], port: Number(m[2]) } : null; };
const KEY_B64 = () => crypto.randomBytes(32).toString('base64');
const TICKET = () => `tkt_${crypto.randomBytes(12).toString('base64url')}`;

class FakeNotification extends EventEmitter {
  constructor(opts) { super(); this.opts = opts; FakeNotification.shown.push(this); }
  static isSupported() { return true; }
  show() { this.visible = true; }
  close() { this.visible = false; }
}
FakeNotification.shown = [];

const { watchMarks, reallyMarked } = require('./fixtures/marks');

const cleanup = [];
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) { try { await fn(); } catch { /* ignore */ } }
  FakeNotification.shown = [];
});

function tmpDir(prefix) {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  cleanup.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

async function setup(srv, { withListener = true, nc = false, shell = null, resumableFrom, partSize, timing, logTo = null } = {}) {
  const apiClient = new ApiClient(srv.url, 'gc_token', log);
  const store = createMemoryStore();
  const downloads = tmpDir('gd-dl-');
  const listener = withListener ? new GateDropListener({ log, port: 0, bindAddresses: ['127.0.0.1'], isAllowedPeer: () => true }) : false;
  const center = nc ? new NotificationCenter({ store, log, Notification: FakeNotification, platform: 'win32', protocol: 'gatecontrol-pro' }) : null;
  const api = new GateDropApi({ apiClient, log, sleep: async () => {}, resumableFrom, partSize });
  const svc = new GateDropService({
    apiClient, api, log: logTo ? { ...log, info: (m) => logTo.push(m) } : log, store, listener, notificationCenter: center, downloadsDir: () => downloads,
    Notification: FakeNotification, platform: 'win32', protocol: 'gatecontrol-pro', shell, resolveCandidate: loopback,
    getInterfaces: () => ({}), timing,
  });
  svc.start();
  cleanup.push(async () => { svc.stop(); await svc.idle(); });
  await svc.check();
  return { svc, store, downloads, center, listener, apiClient };
}

function writeFile(dir, name, data) {
  const p = path.join(dir, name);
  fs.writeFileSync(p, data);
  return p;
}

describe('GateDropService', () => {
  it('available with the plugin: listener on, presence with LAN, port and listening', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv);
    const st = svc.status();
    assert.equal(st.state, 'available');
    assert.equal(st.version, '1.0.0');
    assert.equal(st.listening, true);
    assert.deepEqual(srv.state.presence[0], { lan: [{ ip: '127.0.0.1', prefix: 24 }], port: 47731, listening: true });
  });

  it('unavailable without the plugin (no listener, no presence)', async () => {
    const srv = await gatedropServer({ plugin: false });
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv);
    assert.equal(svc.status().state, 'unavailable');
    assert.equal(svc.status().reason, 'not_installed');
    assert.equal(svc.status().listening, false);
    assert.equal(srv.state.presence.length, 0);
    await assert.rejects(svc.send({ text: 'x', to: { people: [8] } }), (e) => e.code === 'unavailable');
  });

  it('"Mein Drive" (GateDrop 1.3): files go up and to.drive goes along; text only is refused; Drive gone → drive_unavailable', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv);
    const dir = tmpDir('gd-drive-');
    const prep = await svc.prepareFiles([writeFile(dir, 'Rechnung.pdf', Buffer.from('%PDF'))]);
    const r = await svc.send({ files: prep.files.map((f) => f.id), to: { drive: { folderId: 12 } } });
    assert.equal(r.ok, true);
    assert.deepEqual(srv.state.sends.get(r.id).to, { people: [], devices: [], nas: [], drive: { folderId: 12 } });
    assert.equal(srv.state.sends.get(r.id).items.length, 1);
    await assert.rejects(svc.send({ text: 'nur Text', to: { drive: true } }), (e) => e.code === 'drive_needs_files');
    srv.state.failCreate = { status: 409, code: 'unavailable' };
    const again = await svc.prepareFiles([writeFile(dir, 'Foto.jpg', Buffer.from('jpg'))]);
    await assert.rejects(svc.send({ files: again.files.map((f) => f.id), to: { drive: true } }), (e) => e.code === 'drive_unavailable');
  });

  it('sends through the server: upload (resumable after a cut), then POST sends', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv, { resumableFrom: 1000, partSize: 128 * 1024 });
    const dir = tmpDir('gd-src-');
    const big = crypto.randomBytes(300000);
    const small = Buffer.from('kleine Datei');
    const prep = await svc.prepareFiles([writeFile(dir, 'gross.bin', big), writeFile(dir, 'klein.txt', small), dir, path.join(dir, 'fehlt.pdf'), 'relativ.txt']);
    assert.deepEqual(prep.files.map((f) => [f.name, f.size]), [['gross.bin', big.length], ['klein.txt', small.length]]);
    assert.deepEqual(prep.rejected.map((r) => r.reason), ['directory', 'missing', 'invalid']);
    assert.ok(!('path' in prep.files[0]), 'no paths to the renderer');

    srv.cutUploadAfter = 100000; // first part breaks off; the server kept 65536 bytes
    const events = [];
    svc.on('progress', (p) => events.push(p));
    const r = await svc.send({ files: prep.files.map((f) => f.id), text: 'Für dich', note: 'Angebot', to: { people: [8] }, job: 'job-1' });
    assert.equal(r.ok, true);
    // the caller's job id from the first upload byte to the end
    assert.equal(r.job, 'job-1');
    assert.ok(events.every((e) => e.id === 'job-1' && e.dir === 'out'));
    assert.equal(events[0].phase, 'upload');
    assert.deepEqual(events.slice(-2).map((e) => e.phase), ['sent', 'done']);
    assert.deepEqual([events.at(-1).via, events.at(-1).sendId, events.at(-1).sent], ['server', r.id, big.length + small.length]);
    const sent = srv.state.sends.get(r.id);
    assert.equal(sent.text, 'Für dich');
    assert.deepEqual(sent.to, { people: ['8'], devices: [], nas: [] });
    assert.equal(sent.items.length, 2);
    assert.deepEqual(srv.state.media.get(sent.items[0].mediaId).data, big);
    assert.deepEqual(srv.state.media.get(sent.items[1].mediaId).data, small);
    const parts = srv.state.uploadCalls.filter((u) => u.uploadId);
    assert.deepEqual(parts.map((u) => u.offset), [0, 65536, 65536 + 131072]);
    assert.equal(parts[0].range, `bytes 0-131071/${big.length}`);
    assert.equal(parts[1].range, `bytes 65536-196607/${big.length}`);
    assert.equal(parts[2].range, `bytes 196608-${big.length - 1}/${big.length}`);
    assert.ok(parts.every((u) => u.offset % 65536 === 0));
    assert.equal(new Set(parts.map((u) => u.uploadId)).size, 1);
    assert.match(parts[0].uploadId, /^[A-Za-z0-9_-]{8,64}$/);
    await assert.rejects(svc.send({ files: ['unknown'], to: { people: [8] } }), (e) => e.code === 'invalid');
    await assert.rejects(svc.send({ text: 'x', to: {} }), (e) => e.code === 'no_target');
    // the server refuses the send → the job ends with 'error'; an unusable job id → an own one
    srv.state.failCreate = { status: 403, code: 'forbidden' };
    events.length = 0;
    await assert.rejects(svc.send({ text: 'x', to: { people: [8] }, job: 'bad id!' }));
    assert.equal(events.length, 1);
    assert.equal(events[0].phase, 'error');
    assert.match(events[0].id, /^[0-9a-f]{16}$/);
  });

  it('a public link answer is passed on (url + PIN)', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv);
    const dir = tmpDir('gd-src-');
    const prep = await svc.prepareFiles([writeFile(dir, 'steuer.zip', 'zip')]);
    const r = await svc.send({ files: [prep.files[0].id], to: { link: { expires: 'once', pin: true } } });
    assert.match(r.link.url, /^https:\/\/gc\.example\/s\//);
    assert.equal(r.link.pin, '4711');
  });

  it('receives a send: download to Downloads\\GateControl with unique names, toast with buttons', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const shellCalls = [];
    const shell = { showItemInFolder: (p) => shellCalls.push(['show', p]), openPath: async (p) => { shellCalls.push(['open', p]); return ''; } };
    const { svc, downloads, center } = await setup(srv, { nc: true, shell });
    fs.writeFileSync(path.join(downloads, 'angebot.pdf'), 'old');
    const send = srv.addSend({ from: { name: 'Büro-PC' }, items: [{ name: 'angebot.pdf', data: Buffer.from('%PDF-neu') }, { name: '../../boese.exe', data: Buffer.from('MZ') }] });

    const received = new Promise((r) => svc.once('received', r));
    const entry = center.handleNotification({ seq: 5, id: 50, topic: 'plugin:gatecontrol-gatedrop:received', title: 'Büro-PC hat dir 2 Dateien geschickt', body: '', data: { gatedrop: { send: send.id } } });
    const rec = await received;
    await svc.idle();

    assert.ok(entry, 'kept in the inbox');
    // GateDrop 1.5: saved → acknowledged at once (POST sends/<id>/opened is the pick-up), not only by the next GET pending
    assert.deepEqual(srv.state.opened, [send.id]);
    assert.deepEqual(rec.files.map((f) => path.basename(f.path)), ['angebot (2).pdf', 'boese.exe']);
    assert.equal(fs.readFileSync(path.join(downloads, 'angebot (2).pdf'), 'utf8'), '%PDF-neu');
    assert.equal(fs.readFileSync(path.join(downloads, 'angebot.pdf'), 'utf8'), 'old');
    assert.deepEqual(fs.readdirSync(downloads).filter((f) => f.endsWith('.gdpart')), []);
    assert.equal(fs.readdirSync(path.dirname(downloads)).includes('boese.exe'), false);

    // One toast — ours, not the center's — with both buttons.
    assert.equal(FakeNotification.shown.length, 1);
    const xml = FakeNotification.shown[0].opts.toastXml;
    assert.match(xml, /Büro-PC hat dir 2 Dateien geschickt/);
    assert.match(xml, /Ordner öffnen/);
    assert.match(xml, /Anzeigen/);
    const nonces = [...xml.matchAll(/gatecontrol-pro:\/\/notify\/action\?t=([A-Za-z0-9_-]+)/g)].map((m) => m[1]);
    assert.equal(nonces.length, 2);
    assert.equal(center.handleProtocolUrl(`gatecontrol-pro://notify/action?t=${nonces[1]}`), true);
    await new Promise((r) => setTimeout(r, 30));
    assert.deepEqual(shellCalls[0], ['show', path.join(downloads, 'angebot (2).pdf')]);
    assert.deepEqual(srv.state.opened, [send.id], 'acknowledged once');

    // The page: the received entry knows its saved files; only those may be shown.
    srv.state.inbox.received = [{ id: send.id, from: { name: 'Büro-PC' }, items: send.items }];
    const inbox = await svc.inbox({ kind: 'received', refresh: true });
    assert.equal(inbox.items[0].local.length, 2);
    assert.equal(svc.isSavedPath(inbox.items[0].local[0].path), true);
    assert.throws(() => svc.showItem('C:\\Windows\\system32\\cmd.exe'), (e) => e.code === 'invalid');

    // A replay of the same push is ignored.
    center.handleNotification({ seq: 6, id: 51, topic: 'plugin:gatecontrol-gatedrop:received', title: 'x', data: { gatedrop: { send: send.id } } });
    await svc.idle();
    assert.equal(fs.readdirSync(downloads).length, 3);
  });

  it('"Speicherort für empfangene Dateien": a chosen folder, checked, used, reset; gone → Downloads\\GateControl', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc, downloads, store } = await setup(srv);
    const chosen = tmpDir('gd-chosen-');
    const states = [];
    svc.on('state', (st) => states.push(st));
    assert.deepEqual(svc.folderInfo(), { ok: true, folder: downloads, custom: false, defaultFolder: downloads });

    await assert.rejects(svc.setFolder('relative\\dir'), (e) => e.code === 'invalid');
    await assert.rejects(svc.setFolder(path.join(chosen, 'missing')), (e) => e.code === 'folder_missing');
    assert.deepEqual(await svc.setFolder(chosen), { ok: true, folder: chosen, custom: true, defaultFolder: downloads });
    assert.deepEqual(fs.readdirSync(chosen), [], 'the write check leaves nothing behind');
    assert.equal(store.get('gatedropFolder'), chosen);
    assert.equal(svc.status().folder, chosen);
    assert.equal(svc.status().folderCustom, true);
    assert.equal(states.at(-1).folder, chosen);

    // received files go to the chosen folder
    const send = srv.addSend({ from: { name: 'Büro-PC' }, items: [{ name: 'plan.pdf', data: Buffer.from('%PDF') }] });
    const r = await svc.saveSend(send.id);
    assert.equal(r.ok, true);
    assert.equal(fs.readFileSync(path.join(chosen, 'plan.pdf'), 'utf8'), '%PDF');

    // the chosen folder is gone (USB drive …): Downloads\GateControl, nothing is lost
    fs.rmSync(chosen, { recursive: true, force: true });
    const send2 = srv.addSend({ from: { name: 'Büro-PC' }, items: [{ name: 'b.txt', data: Buffer.from('b') }] });
    assert.equal((await svc.saveSend(send2.id)).ok, true);
    assert.equal(fs.readFileSync(path.join(downloads, 'b.txt'), 'utf8'), 'b');

    assert.deepEqual(svc.resetFolder(), { ok: true, folder: downloads, custom: false, defaultFolder: downloads });
    assert.equal(svc.status().folderCustom, false);
  });

  it('a folder this process may not write into is refused', { skip: process.platform === 'win32' || process.getuid?.() === 0 ? 'root / Windows: no read-only folder' : false }, async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv);
    const ro = tmpDir('gd-ro-');
    fs.chmodSync(ro, 0o555);
    cleanup.push(() => fs.chmodSync(ro, 0o755));
    await assert.rejects(svc.setFolder(ro), (e) => e.code === 'folder_readonly');
    assert.equal(svc.folderInfo().custom, false);
  });

  it('a text send: toast with "Kopieren"; data pushes are not stored, quiet hours stay silent', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const copied = [];
    const { svc, center } = await setup(srv, { nc: true });
    svc.clipboard = { writeText: async (t) => { copied.push(t); } }; // as Electron ≥ 44
    const send = srv.addSend({ from: { name: 'Anna' }, text: 'Code: 4711' });
    const entry = center.handleNotification({ seq: 9, id: 90, kind: 'data', topic: 'plugin:gatecontrol-gatedrop:received', title: '', silent: true, data: { gatedrop: { send: send.id } } });
    await svc.idle();
    assert.equal(entry, null);
    assert.equal(center.list({ filter: 'all' }).items.length, 0);
    const xml = FakeNotification.shown[0].opts.toastXml;
    assert.match(xml, /Anna hat dir einen Text geschickt/);
    const nonce = /t=([A-Za-z0-9_-]+)/.exec(xml)[1];
    center.handleProtocolUrl(`gatecontrol-pro://notify/action?t=${nonce}`);
    await new Promise((r) => setTimeout(r, 20));
    assert.deepEqual(copied, ['Code: 4711']);
    svc.clipboard = { writeText: async () => { throw new Error('busy'); } };
    await assert.rejects(svc.copyText('x'), /busy/, 'not said to be copied');
    await assert.rejects(svc.copyText(''), (e) => e.code === 'invalid');

    // A visible push during quiet hours (`silent`): kept in the inbox, no toast at all.
    const quiet = srv.addSend({ from: { name: 'Lena' }, text: 'psst' });
    const e2 = center.handleNotification({ seq: 10, id: 91, topic: 'plugin:gatecontrol-gatedrop:received', title: 'Lena hat dir einen Text geschickt', silent: true, data: { gatedrop: { send: quiet.id } } });
    await svc.idle();
    assert.ok(e2);
    assert.equal(FakeNotification.shown.length, 1);

    // Other data pushes nobody takes: never shown, never stored, 'data' event.
    const seen = [];
    center.on('data', (d) => seen.push(d));
    assert.equal(center.handleNotification({ seq: 11, id: 92, kind: 'data', topic: 'plugin:x:y', title: '', data: { x: 1 } }), null);
    assert.deepEqual(seen, [{ topic: 'plugin:x:y', data: { x: 1 } }]);
    assert.equal(FakeNotification.shown.length, 1);
  });

  it('files from others: marked before the first byte; types that run something are only shown in their folder', async () => {
    const seen = watchMarks(cleanup);
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const calls = [];
    const shell = { showItemInFolder: (p) => calls.push(['show', path.basename(p)]), openPath: async (p) => { calls.push(['open', path.basename(p)]); return ''; } };
    const { svc, store } = await setup(srv, { shell });
    const send = srv.addSend({ from: { name: 'Büro-PC' }, items: [
      { name: 'Angebot.pdf', data: Buffer.from('%PDF') }, { name: 'Bild\u202egpj.exe', data: Buffer.from('MZ') }, { name: 'Seite.website', data: Buffer.from('x') },
    ] });
    const r = await svc.saveSend(send.id);
    assert.equal(r.ok, true);
    const [pdf, exe, site] = r.record.files.map((f) => f.path);
    assert.deepEqual([pdf, exe, site].map((p) => path.basename(p)), ['Angebot.pdf', 'Bildgpj.exe', 'Seite.website']);
    assert.equal(seen.length, 3);
    assert.ok(seen.every((x) => x.size === 0 && x.file.endsWith('.gdpart')));
    assert.ok([pdf, exe, site].every(reallyMarked));

    srv.state.inbox.received = [{ id: send.id, from: { name: 'Büro-PC' }, items: send.items }];
    const { items } = await svc.inbox({ kind: 'received', refresh: true });
    assert.deepEqual(items[0].local.map((f) => f.unsafe === true), [false, true, true]);
    assert.deepEqual(await svc.openItem(pdf), { ok: true });
    for (const p of [exe, site]) assert.equal((await svc.openItem(p)).code, 'unsafe');
    assert.deepEqual(svc.showItem(exe), { ok: true });
    assert.deepEqual(calls, [['open', 'Angebot.pdf'], ['show', 'Bildgpj.exe']]);
    // marked when it was saved: not again; saved by an older version of the app: before it opens
    assert.equal(seen.length, 3);
    const saved = store.get(svc.storeKey);
    for (const f of saved.items[0].files) delete f.marked;
    store.set(svc.storeKey, saved);
    await svc.openItem(pdf);
    assert.deepEqual(seen.slice(3).map((x) => x.file), [pdf]);
  });

  it('direct push between two PCs: local items, listener learns the ticket from GET transfers/<id>', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const receiver = await setup(srv);
    const rPort = receiver.listener.status().addresses[0].port;
    srv.state.targets.devices = [{ id: 'tok_buero', name: 'Büro-PC', platform: 'windows', online: true, direct: true }];
    srv.state.direct = (body) => {
      const transferId = `tr_${crypto.randomBytes(6).toString('hex')}`;
      const entry = { deviceId: 'tok_buero', transferId, mode: 'push', candidates: [`127.0.0.1:${rPort}`], key: KEY_B64(), ticket: TICKET() };
      return [entry];
    };
    const sender = await setup(srv);
    const dir = tmpDir('gd-src-');
    const data = crypto.randomBytes(2 * 1024 * 1024 + 99);
    const prep = await sender.svc.prepareFiles([writeFile(dir, 'video.mp4', data)]);
    const received = new Promise((r) => receiver.svc.once('received', r));
    const r = await sender.svc.send({ files: [prep.files[0].id], to: { devices: ['tok_buero'] } });
    assert.equal(r.direct.length, 1);
    const sent = srv.state.sends.get(r.id);
    assert.deepEqual(sent.items, [{ idx: 0, mediaId: null, name: 'video.mp4', mime: 'video/mp4', bytes: data.length, local: true }]);
    const rec = await received;
    await sender.svc.idle();
    await receiver.svc.idle();
    assert.deepEqual(fs.readFileSync(rec.files[0].path), data);
    assert.equal(rec.via, 'direct');
    assert.equal(srv.state.results.length, 2);
    assert.ok(srv.state.results.every((x) => x.ok === true && x.bytes === data.length));
    assert.equal(srv.state.uploadCalls.length, 0, 'nothing went through the server');
  });

  it('direct push while this PC gets another access: the connection ends, no file, nothing received', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const receiver = await setup(srv);
    const rPort = receiver.listener.status().addresses[0].port;
    srv.state.targets.devices = [{ id: 'tok_buero', name: 'Büro-PC', platform: 'windows', online: true, direct: true }];
    srv.state.direct = () => [{ deviceId: 'tok_buero', transferId: `tr_${crypto.randomBytes(6).toString('hex')}`, mode: 'push', candidates: [`127.0.0.1:${rPort}`], key: KEY_B64(), ticket: TICKET() }];
    const sender = await setup(srv);
    const data = crypto.randomBytes(40 * 1024 * 1024);
    const prep = await sender.svc.prepareFiles([writeFile(tmpDir('gd-src-'), 'video.mp4', data)]);
    const svc = receiver.svc;
    const sink = svc._sink.bind(svc);
    let received = 0;
    svc.on('received', () => { received++; });
    const dirs = [];
    const changed = new Promise((resolve) => {
      svc._sink = async (m) => {
        const t = await sink(m);
        dirs.push(path.dirname(t.path));
        setTimeout(() => {
          srv.state.tokens = ['gc_token', 'gc_b'];
          svc.api.http.apiClient.configure(srv.url, 'gc_b');
          resolve(svc.resetForNewServer());
        }, 0);
        return t;
      };
    });
    await sender.svc.send({ files: [prep.files[0].id], to: { devices: ['tok_buero'] } });
    await changed;
    for (let i = 0; i < 200 && (svc._direct.size || fs.readdirSync(dirs[0]).length); i++) await new Promise((r) => { setTimeout(r, 10); });
    assert.deepEqual([dirs.length, fs.readdirSync(dirs[0]), received, svc._direct.size], [1, [], 0, 0]);
  });

  it('direct push fails (nobody listening): result ok:false, upload and POST sends/<id>/items', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    srv.state.targets.devices = [{ id: 'tok_buero', name: 'Büro-PC', platform: 'windows', online: true, direct: true }];
    srv.state.direct = () => [{ deviceId: 'tok_buero', transferId: 'tr_dead', mode: 'push', candidates: ['127.0.0.1:1'], key: KEY_B64(), ticket: TICKET() }];
    const sender = await setup(srv);
    const dir = tmpDir('gd-src-');
    const prep = await sender.svc.prepareFiles([writeFile(dir, 'a.txt', 'hallo')]);
    const events = [];
    sender.svc.on('progress', (p) => events.push(p.phase));
    const r = await sender.svc.send({ files: [prep.files[0].id], to: { devices: ['tok_buero'] } });
    await sender.svc.idle();
    assert.equal(srv.state.results[0].ok, false);
    // direct failed → over the server → done
    assert.equal(events.at(-1), 'done');
    assert.ok(events.includes('failed'));
    assert.equal(srv.state.addItems.length, 1);
    assert.equal(srv.state.addItems[0].sendId, r.id);
    const mediaId = srv.state.addItems[0].items[0].mediaId;
    assert.equal(srv.state.media.get(mediaId).data.toString(), 'hallo');
  });

  it('direct pull: the receiving PC fetches from the sending PC', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    srv.state.targets.devices = [{ id: 'tok_b', name: 'B', platform: 'windows', online: true, direct: true }];
    let pushToB = null;
    const sender = await setup(srv);
    const sPort = sender.listener.status().addresses[0].port;
    srv.state.direct = (body) => {
      const entry = { deviceId: 'tok_b', transferId: 'tr_pull1', mode: 'pull', candidates: [`127.0.0.1:${sPort}`], key: KEY_B64(), ticket: TICKET() };
      pushToB = { gatedrop: { transfer: entry.transferId, mode: 'pull', from: { name: 'A' }, items: body.items.map((it) => ({ name: it.name, bytes: it.bytes })), candidates: entry.candidates, key: entry.key, ticket: entry.ticket } };
      return [entry];
    };
    const receiver = await setup(srv, { nc: true });
    const dir = tmpDir('gd-src-');
    const data = crypto.randomBytes(1500000);
    const prep = await sender.svc.prepareFiles([writeFile(dir, 'foto.jpg', data)]);
    const outcome = new Promise((r) => sender.svc.on('progress', (p) => { if (p.phase === 'done' || p.phase === 'error') r(p); }));
    await sender.svc.send({ files: [prep.files[0].id], to: { devices: ['tok_b'] } });
    const received = new Promise((r) => receiver.svc.once('received', r));
    assert.equal(receiver.center.handleNotification({ seq: 1, id: 1, kind: 'data', topic: 'plugin:gatecontrol-gatedrop:received', silent: true, title: '', data: pushToB }), null);
    const rec = await received;
    await sender.svc.idle();
    assert.deepEqual(fs.readFileSync(rec.files[0].path), data);
    assert.deepEqual(srv.state.results.map((x) => x.ok), [true, true]);
    assert.deepEqual([(await outcome).phase, (await outcome).via], ['done', 'direct']);
    assert.match(FakeNotification.shown.at(-1).opts.toastXml, /A hat dir foto\.jpg geschickt/);
  });
});

describe('GateDropService – direct transfer gives up fast', () => {
  it('a device that should pull starts within 15 s, else the server path', () => {
    assert.ok(GateDropService.DEFAULT_TIMING.pullStartMs <= 15000);
    assert.ok(GateDropService.DEFAULT_TIMING.directPollMs <= 3000);
  });

  it('pull: the phone reports that it could not fetch → the PC stops waiting at once, server path', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    srv.state.targets.devices = [{ id: '106', name: 'Pixel', platform: 'android', online: true, direct: true }];
    const lines = [];
    // pullStartMs a minute (as before): only the poll may end the wait early
    const sender = await setup(srv, { timing: { pullStartMs: 60000, directPollMs: 20 }, logTo: lines });
    const sPort = sender.listener.status().addresses[0].port;
    srv.state.direct = () => [{ deviceId: '106', transferId: 'c'.repeat(24), mode: 'pull', candidates: [`127.0.0.1:${sPort}`], key: KEY_B64(), ticket: TICKET() }];
    const dir = tmpDir('gd-src-');
    const prep = await sender.svc.prepareFiles([writeFile(dir, 'foto.jpg', 'pixel')]);
    const outcome = new Promise((r) => sender.svc.on('progress', (p) => { if (p.phase === 'done' || p.phase === 'error') r(p); }));
    const t0 = Date.now();
    const r = await sender.svc.send({ files: [prep.files[0].id], to: { devices: ['106'] } });
    // the phone: GateDropRepository.receiveOffer → transferResult(false, 'pull_failed')
    srv.failTransfer('c'.repeat(24), 'pull_failed');
    const end = await outcome;
    await sender.svc.idle();
    assert.deepEqual([end.phase, end.via], ['done', 'server']);
    assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
    assert.deepEqual(srv.state.results.map((x) => [x.ok, x.error]), [[false, 'receiver_failed']]);
    assert.equal(srv.state.addItems.length, 1);
    assert.equal(srv.state.addItems[0].sendId, r.id);
    assert.ok(lines.some((m) => m.includes('GateDrop direct to 106 failed (receiver_failed: pull_failed) – server path')), lines.join('\n'));
  });

  it('pull: nobody fetches → not_fetched after pullStartMs, server path', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    srv.state.targets.devices = [{ id: '106', name: 'Pixel', platform: 'android', online: true, direct: true }];
    const sender = await setup(srv, { timing: { pullStartMs: 150, directPollMs: 20 } });
    const sPort = sender.listener.status().addresses[0].port;
    srv.state.direct = () => [{ deviceId: '106', transferId: 'd'.repeat(24), mode: 'pull', candidates: [`127.0.0.1:${sPort}`], key: KEY_B64(), ticket: TICKET() }];
    const prep = await sender.svc.prepareFiles([writeFile(tmpDir('gd-src-'), 'a.txt', 'hallo')]);
    const outcome = new Promise((r) => sender.svc.on('progress', (p) => { if (p.phase === 'done' || p.phase === 'error') r(p); }));
    await sender.svc.send({ files: [prep.files[0].id], to: { devices: ['106'] } });
    assert.deepEqual([(await outcome).phase, (await outcome).via], ['done', 'server']);
    await sender.svc.idle();
    assert.deepEqual(srv.state.results.map((x) => [x.ok, x.error]), [[false, 'not_fetched']]);
  });

  it('push to this PC: the phone reports that it could not send → the PC stops waiting (not 10 minutes)', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const lines = [];
    const receiver = await setup(srv, { nc: true, timing: { directPollMs: 20 }, logTo: lines });
    const rPort = receiver.listener.status().addresses[0].port;
    const send = srv.addSend({ from: { userId: 2, name: 'Marc', deviceId: '106', deviceName: 'Pixel' }, items: [{ name: 'bild.jpg', bytes: 5, local: true }] });
    const tid = 'e'.repeat(24);
    const key = KEY_B64();
    const ticket = TICKET();
    srv.state.transfers.set(tid, { id: tid, sendId: send.id, side: 'receiver', mode: 'push', status: 'open', fromDevice: '106', toDevice: '42', candidates: [`127.0.0.1:${rPort}`], key, ticket, expiresAt: new Date(Date.now() + 600000).toISOString(), items: [{ index: 0, name: 'bild.jpg', bytes: 5, mime: 'image/jpeg' }] });
    const failed = new Promise((r) => receiver.svc.on('progress', (p) => { if (p.dir === 'in' && (p.phase === 'failed' || p.phase === 'done')) r(p); }));
    const t0 = Date.now();
    receiver.center.handleNotification({
      seq: 1, id: 1, kind: 'data', topic: 'plugin:gatecontrol-gatedrop:received', silent: true, title: '',
      data: { gatedrop: { transfer: tid, send: send.id, mode: 'push', from: { userId: 2, name: 'Marc', deviceId: '106', deviceName: 'Pixel' }, items: [{ index: 0, name: 'bild.jpg', bytes: 5 }], candidates: [`127.0.0.1:${rPort}`], key, ticket } },
    });
    // the phone could not reach the PC: GateDropRepository.runJob → transferResult(false, 'push_failed')
    setTimeout(() => srv.failTransfer(tid, 'push_failed'), 50);
    assert.equal((await failed).phase, 'failed');
    await receiver.svc.idle();
    assert.ok(Date.now() - t0 < 5000, `took ${Date.now() - t0} ms`);
    assert.equal(receiver.listener.hasIncoming(tid), false);
    assert.deepEqual(srv.state.results.map((x) => [x.ok, x.error]), [[false, 'sender_failed']]);
    assert.ok(lines.some((m) => m.includes('GateDrop direct receive failed (sender_failed: push_failed)')), lines.join('\n'));
  });
});

describe('GateDropService – direct receiving state (why "nicht aktiv")', () => {
  async function make(srv, { listener, firewall = null } = {}) {
    const apiClient = new ApiClient(srv.url, 'gc_token', log);
    const api = new GateDropApi({ apiClient, log, sleep: async () => {} });
    const svc = new GateDropService({
      apiClient, api, log, store: createMemoryStore(), listener, firewall, downloadsDir: () => tmpDir('gd-dl-'),
      Notification: FakeNotification, platform: 'win32', getInterfaces: () => ({}),
    });
    const states = [];
    svc.on('state', (st) => states.push(st));
    svc.start();
    cleanup.push(async () => { svc.stop(); await svc.idle(); });
    await svc.check();
    await svc.idle();
    return { svc, states };
  }

  it('the window learns that the listener runs (state event after the bind)', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const listener = new GateDropListener({ log, port: 0, bindAddresses: ['127.0.0.1'], isAllowedPeer: () => true });
    const { svc, states } = await make(srv, { listener });
    assert.equal(svc.status().listening, true);
    // The last state the window got must say "listening" – before, it was
    // sent while the listener was still starting and never again.
    const last = states[states.length - 1];
    assert.equal(last.listening, true);
    assert.deepEqual(last.direct, { state: 'on', reason: null, detail: null });
  });

  it('no LAN adapter: reason no_lan with the adapters that were left out', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const listener = new GateDropListener({
      log, port: 0, isAllowedPeer: () => true,
      getInterfaces: () => ({ 'vEthernet (Default Switch)': [{ family: 'IPv4', address: '172.26.80.1', netmask: '255.255.240.0', internal: false }] }),
    });
    const { svc, states } = await make(srv, { listener });
    assert.deepEqual(svc.status().direct, { state: 'off', reason: 'no_lan', detail: 'vEthernet (Default Switch) (172.26.80.1)' });
    assert.equal(states[states.length - 1].direct.reason, 'no_lan');
    assert.equal(srv.state.presence[srv.state.presence.length - 1].listening, false);
  });

  it('port taken: reason bind_failed with the error', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const blocker = net.createServer();
    await new Promise((r) => blocker.listen({ host: '127.0.0.1', port: 0 }, r));
    cleanup.push(() => new Promise((r) => blocker.close(r)));
    const listener = new GateDropListener({ log, port: blocker.address().port, bindAddresses: ['127.0.0.1'], isAllowedPeer: () => true });
    const { svc } = await make(srv, { listener });
    assert.equal(svc.status().direct.reason, 'bind_failed');
    assert.match(svc.status().direct.detail, /^127\.0\.0\.1: EADDRINUSE$/);
  });

  it('firewall blocks: shown as warning, presence says not listening (server path right away)', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const listener = new GateDropListener({ log, port: 0, bindAddresses: ['127.0.0.1'], isAllowedPeer: () => true });
    let runs = 0;
    const firewall = { ensure: async () => { runs++; return { checked: true, issues: [{ code: 'firewall_shields_up', detail: 'Public' }], repaired: [] }; } };
    const { svc, states } = await make(srv, { listener, firewall });
    assert.equal(runs, 1);
    assert.equal(svc.status().listening, true);
    assert.deepEqual(svc.status().direct, { state: 'warn', reason: 'firewall_shields_up', detail: 'Public' });
    assert.equal(states[states.length - 1].direct.reason, 'firewall_shields_up');
    assert.equal(srv.state.presence[srv.state.presence.length - 1].listening, false);
  });

  it('firewall repaired: listening is reported', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const listener = new GateDropListener({ log, port: 0, bindAddresses: ['127.0.0.1'], isAllowedPeer: () => true });
    const firewall = { ensure: async () => ({ checked: true, issues: [], repaired: ['removed'] }) };
    const { svc } = await make(srv, { listener, firewall });
    assert.equal(svc.status().direct.state, 'on');
    assert.equal(srv.state.presence[srv.state.presence.length - 1].listening, true);
  });
});

describe('GateDropService – plugin shapes', () => {
  it('fallback "server" uploads nothing; "upload" only the missing indexes as { index, mediaId }', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    srv.state.targets.devices = [{ id: '43', name: 'Büro-PC', platform: 'windows', online: true, direct: true, mode: 'push' }];
    // Files uploaded first (a person is a target too), the direct transfer to the PC fails → the server delivers.
    srv.state.direct = () => [{ deviceId: '43', transferId: 'a'.repeat(24), mode: 'push', candidates: ['127.0.0.1:1'], key: KEY_B64(), ticket: TICKET(), expiresAt: new Date(Date.now() + 600000).toISOString() }];
    const sender = await setup(srv);
    const dir = tmpDir('gd-src-');
    const prep = await sender.svc.prepareFiles([writeFile(dir, 'a.txt', 'eins'), writeFile(dir, 'b.txt', 'zwei')]);
    await sender.svc.send({ files: prep.files.map((f) => f.id), to: { devices: ['43'], people: [8] } });
    await sender.svc.idle();
    assert.equal(srv.state.results.at(-1).ok, false);
    assert.equal(srv.state.addItems.length, 0, 'fallback server: nothing to upload');
    assert.equal(srv.state.uploadCalls.length, 2);

    // Local items; the plugin asks for index 1 only (0 got there another way).
    srv.state.direct = (body, sendId) => {
      setImmediate(() => { const st = srv.state.sends.get(sendId); st.items[0].mediaId = 'f'.repeat(32); });
      return [{ deviceId: '43', transferId: 'b'.repeat(24), mode: 'push', candidates: ['127.0.0.1:1'], key: KEY_B64(), ticket: TICKET() }];
    };
    const prep2 = await sender.svc.prepareFiles([writeFile(dir, 'c.txt', 'drei'), writeFile(dir, 'd.txt', 'vier')]);
    const r = await sender.svc.send({ files: prep2.files.map((f) => f.id), to: { devices: ['43'] } });
    await sender.svc.idle();
    const last = srv.state.addItems.at(-1);
    assert.equal(last.sendId, r.id);
    assert.equal(last.items.length, 1);
    assert.equal(last.items[0].index, 1);
    assert.deepEqual(Object.keys(last.items[0]).sort(), ['index', 'mediaId']);
    assert.equal(srv.state.media.get(last.items[0].mediaId).data.toString(), 'vier');
  });

  it('a direct push without items asks GET transfers/<id>; transfer wins over send', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const receiver = await setup(srv, { nc: true });
    const sender = await setup(srv);
    const sPort = sender.listener.status().addresses[0].port;
    const dir = tmpDir('gd-src-');
    const data = crypto.randomBytes(70000);
    const src = writeFile(dir, 'scan.pdf', data);
    const key = crypto.randomBytes(32);
    const ticket = TICKET();
    const tid = 'c'.repeat(24);
    const send = srv.addSend({ from: { name: 'Marc', deviceName: 'Laptop' }, items: [{ name: 'scan.pdf', bytes: data.length, local: true }] });
    srv.state.transfers.set(tid, { id: tid, sendId: send.id, side: 'receiver', mode: 'pull', status: 'open', fromDevice: '42', toDevice: '43', from: { userId: 2, deviceId: '42', deviceName: 'Laptop' }, candidates: [`127.0.0.1:${sPort}`], key: key.toString('base64'), ticket, expiresAt: new Date(Date.now() + 600000).toISOString(), items: [{ index: 0, name: 'scan.pdf', bytes: data.length, mime: 'application/pdf' }] });
    const offer = sender.listener.offerOutgoing({ transferId: tid, ticket, key, items: [{ path: src, name: 'scan.pdf', size: data.length }] });
    const received = new Promise((res) => receiver.svc.once('received', res));
    const entry = receiver.center.handleNotification({ seq: 3, id: 3, kind: 'data', silent: true, topic: 'plugin:gatecontrol-gatedrop:received', title: '', data: {
      route: 'plg-gatecontrol-gatedrop',
      gatedrop: { transfer: tid, send: send.id, mode: 'pull', from: { userId: 2, name: 'Marc', deviceId: '42', deviceName: 'Laptop' }, items: null, itemCount: 1, candidates: [`127.0.0.1:${sPort}`], key: key.toString('base64'), ticket, expiresAt: new Date(Date.now() + 600000).toISOString() },
    } });
    assert.equal(entry, null);
    const rec = await received;
    await offer.done;
    assert.deepEqual(fs.readFileSync(rec.files[0].path), data);
    assert.equal(rec.sendId, send.id);
    assert.ok(srv.state.requests.some((q) => q.method === 'GET' && q.path.endsWith(`/transfers/${tid}`)));
    // Own device: the toast names the device.
    assert.match(FakeNotification.shown.at(-1).opts.toastXml, /Laptop hat dir scan\.pdf geschickt/);
  });

  it('downloads through items/<id> → url, skips items not on the server, leaves link pushes alone', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc, center } = await setup(srv, { nc: true });
    const send = srv.addSend({ from: { name: 'Anna' }, items: [{ name: 'da.txt', data: Buffer.from('da') }, { name: 'lokal.txt', bytes: 5, local: true }] });
    const received = new Promise((r) => svc.once('received', r));
    center.handleNotification({ seq: 4, id: 4, topic: 'plugin:gatecontrol-gatedrop:received', title: 'Anna hat dir 2 Dateien geschickt', data: { route: 'plg-gatecontrol-gatedrop', gatedrop: { send: send.id } } });
    const rec = await received;
    await svc.idle();
    assert.deepEqual(rec.files.map((f) => path.basename(f.path)), ['da.txt']);
    const paths = srv.state.requests.map((q) => q.path);
    assert.ok(paths.some((x) => x.endsWith(`/api/items/${send.items[0].mediaId}`)));
    assert.ok(paths.some((x) => x === `/api/v1/client/plugins/gatecontrol-gatedrop/media/${send.items[0].mediaId}`));

    const shown = FakeNotification.shown.length;
    const e = center.handleNotification({ seq: 5, id: 5, topic: 'plugin:gatecontrol-gatedrop:link', title: 'Link geladen: steuer.zip', body: '1× heruntergeladen', data: { route: 'plg-gatecontrol-gatedrop', gatedrop: { link: 'abcdefghijklmnopqrstuv', send: send.id } } });
    assert.ok(e, 'a normal inbox entry');
    assert.equal(FakeNotification.shown.length, shown + 1, "the center's own toast");
    assert.deepEqual(svc.clickContext(e), { tab: 'links', sendId: send.id });
  });

  it('targets with limits, link only when allowed', async () => {
    const srv = await gatedropServer();
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv);
    const tg = await svc.targets();
    assert.equal(tg.me.deviceId, '42');
    assert.deepEqual(tg.limits.linkExpires, ['1h', '1d', '7d', 'once']);
    assert.equal(tg.limits.directPort, 47731);
    assert.equal(tg.people[1].colorHex, '#84CC16');
    assert.equal(tg.devices[0].mode, null);
  });
});

describe('GateDropService – who may send to this PC (GateDrop 1.2.0)', () => {
  it('reads and sets the setting; older plugins and unknown devices: not supported', async () => {
    const srv = await gatedropServer({ version: '1.2.0' });
    cleanup.push(() => srv.close());
    const { svc } = await setup(srv);
    assert.deepEqual(await svc.deviceAccess(), { ok: true, supported: true, receiveFrom: 'self' });
    await svc.targets();
    assert.deepEqual(await svc.setDeviceAccess('everyone'), { ok: true, supported: true, receiveFrom: 'everyone' });
    assert.deepEqual(srv.state.deviceCalls.at(-1), { method: 'PUT', body: { receiveFrom: 'everyone' } });
    assert.equal((await svc.targets()).me.receiveFrom, 'everyone', 'the cached targets follow');
    await assert.rejects(svc.setDeviceAccess('friends'), (e) => e.code === 'invalid');
    assert.equal(srv.state.deviceCalls.length, 2);
    srv.state.deviceMode = 404;
    assert.deepEqual(await svc.deviceAccess(), { ok: true, supported: false, receiveFrom: null });
    srv.state.deviceMode = 'no_device';
    assert.deepEqual(await svc.deviceAccess(), { ok: true, supported: false, receiveFrom: null });
  });

  it('sends to another person\'s open device like to an own one; local items when it is direct', async () => {
    const srv = await gatedropServer({ version: '1.2.0' });
    cleanup.push(() => srv.close());
    srv.state.targets.peopleDevices = [
      { id: '51', name: 'Surface', platform: 'windows', online: true, direct: false, owner: { id: 3, name: 'Lena' } },
      { id: '52', name: 'Laptop', platform: 'windows', online: true, direct: true, mode: 'push', owner: { id: 3, name: 'Lena' } },
    ];
    const { svc } = await setup(srv);
    const tg = await svc.targets();
    assert.deepEqual(tg.peopleDevices.map((d) => [d.id, d.owner.name]), [['51', 'Lena'], ['52', 'Lena']]);
    const dir = tmpDir('gd-src-');
    const prep = await svc.prepareFiles([writeFile(dir, 'a.txt', 'hallo'), writeFile(dir, 'b.txt', 'welt')]);

    // through the server: the files go up, the delivery is labelled "Surface (Lena)"
    const r = await svc.send({ files: [prep.files[0].id], to: { devices: ['51'] } });
    assert.deepEqual(srv.state.sends.get(r.id).to.devices, ['51']);
    assert.equal(srv.state.sends.get(r.id).items[0].local, false);
    assert.equal(r.deliveries[0].targetName, 'Surface (Lena)');

    // in the same Wi-Fi: the items stay local (direct transfer)
    const r2 = await svc.send({ files: [prep.files[1].id], to: { devices: ['52'] } });
    assert.equal(srv.state.sends.get(r2.id).items[0].local, true);

    // closed for others meanwhile: 409 unavailable → target_unavailable, the targets are asked again
    srv.state.closed.add('51');
    srv.state.targets.peopleDevices = srv.state.targets.peopleDevices.filter((d) => d.id !== '51');
    const events = [];
    svc.on('progress', (p) => events.push(p));
    await assert.rejects(svc.send({ text: 'hi', to: { devices: ['51'] }, job: 'j9' }), (e) => e.code === 'target_unavailable');
    assert.equal(events.at(-1).phase, 'error');
    assert.equal(events.at(-1).code, 'target_unavailable');
    assert.deepEqual((await svc.targets()).peopleDevices.map((d) => d.id), ['52']);
  });

  it('a send from another person names the person, one from an own device the device', async () => {
    const srv = await gatedropServer({ version: '1.2.0' });
    cleanup.push(() => srv.close());
    const { svc, center } = await setup(srv, { nc: true });
    const other = srv.addSend({ from: { userId: 3, name: 'Lena', deviceId: '51', deviceName: 'Surface', own: false }, text: 'Hallo' });
    center.handleNotification({ seq: 1, id: 1, kind: 'data', topic: 'plugin:gatecontrol-gatedrop:received', title: '', silent: true, data: { gatedrop: { send: other.id } } });
    await svc.idle();
    assert.match(FakeNotification.shown.at(-1).opts.toastXml, /Lena hat dir einen Text geschickt/);
    const own = srv.addSend({ from: { userId: 2, name: 'Marc', deviceId: '43', deviceName: 'Pixel', own: true }, text: 'Notiz' });
    center.handleNotification({ seq: 2, id: 2, kind: 'data', topic: 'plugin:gatecontrol-gatedrop:received', title: '', silent: true, data: { gatedrop: { send: own.id } } });
    await svc.idle();
    assert.match(FakeNotification.shown.at(-1).opts.toastXml, /Pixel hat dir einen Text geschickt/);
    // direct transfers: own unless `own: false`; without `own` (older plugins) as before
    assert.equal(svc._fromName({ id: '3', name: 'Lena', deviceName: 'Surface', own: false }, { device: true }), 'Lena');
    assert.equal(svc._fromName({ id: '2', name: 'Marc', deviceName: 'Pixel', own: true }, { device: true }), 'Pixel');
    assert.equal(svc._fromName({ id: '3', name: 'Lena', deviceName: 'Surface', own: null }, { device: true }), 'Surface');
    assert.equal(svc._fromName({ id: '3', name: 'Lena', deviceName: 'Surface', own: null }), 'Lena');
  });

  it('a direct transfer from another person\'s device: the toast names the person', async () => {
    const srv = await gatedropServer({ version: '1.2.0' });
    cleanup.push(() => srv.close());
    srv.state.targets.peopleDevices = [{ id: 'tok_lena', name: 'Lenas PC', platform: 'windows', online: true, direct: true, mode: 'pull', owner: { id: 3, name: 'Lena' } }];
    let pushToB = null;
    const sender = await setup(srv);
    const sPort = sender.listener.status().addresses[0].port;
    srv.state.direct = (body) => {
      const entry = { deviceId: 'tok_lena', transferId: 'tr_pull_other', mode: 'pull', candidates: [`127.0.0.1:${sPort}`], key: KEY_B64(), ticket: TICKET() };
      pushToB = { gatedrop: { transfer: entry.transferId, mode: 'pull', from: { userId: 2, name: 'Marc', deviceId: '42', deviceName: 'Laptop', own: false }, items: body.items.map((it) => ({ name: it.name, bytes: it.bytes })), candidates: entry.candidates, key: entry.key, ticket: entry.ticket } };
      return [entry];
    };
    const receiver = await setup(srv, { nc: true });
    const dir = tmpDir('gd-src-');
    const prep = await sender.svc.prepareFiles([writeFile(dir, 'foto.jpg', crypto.randomBytes(5000))]);
    await sender.svc.send({ files: [prep.files[0].id], to: { devices: ['tok_lena'] } });
    assert.equal(srv.state.sends.size, 1);
    assert.equal([...srv.state.sends.values()][0].items[0].local, true);
    const received = new Promise((r) => receiver.svc.once('received', r));
    receiver.center.handleNotification({ seq: 1, id: 1, kind: 'data', topic: 'plugin:gatecontrol-gatedrop:received', silent: true, title: '', data: pushToB });
    const rec = await received;
    await sender.svc.idle();
    assert.equal(rec.from.own, false);
    assert.match(FakeNotification.shown.at(-1).opts.toastXml, /Marc hat dir foto\.jpg geschickt/);
  });
});

describe('GateDrop IPC', () => {
  it('checks arguments and forwards events', async () => {
    const handlers = {};
    const sent = [];
    const svc = new EventEmitter();
    const calls = [];
    Object.assign(svc, {
      status: () => ({ state: 'available' }),
      prepareFiles: async (paths) => { calls.push(['prepare', paths]); return { ok: true, files: [], rejected: [] }; },
      send: async (m) => { calls.push(['send', m]); return { ok: true, id: '1' }; },
      showItem: () => { throw Object.assign(new Error('unknown file'), { code: 'invalid' }); },
      inbox: async (o) => ({ ok: true, ...o, items: [] }),
      deviceAccess: async () => ({ ok: true, supported: true, receiveFrom: 'self' }),
      setDeviceAccess: async (m) => { calls.push(['access', m]); return { ok: true, supported: true, receiveFrom: m }; },
      folder: () => 'C:\\Users\\max\\Downloads\\GateControl',
      setFolder: async (dir) => ({ ok: true, folder: dir, custom: true }),
      resetFolder: () => ({ ok: true, folder: 'C:\\Users\\max\\Downloads\\GateControl', custom: false }),
    });
    const asked = [];
    let pickAnswer = { canceled: true, filePaths: [] };
    registerGateDropHandlers((ch, fn) => { handlers[ch] = fn; }, {
      gatedrop: svc, log, getMainWindow: () => ({ webContents: { send: (ch, p) => sent.push([ch, p]) } }),
      dialog: { showOpenDialog: async (_w, o) => { asked.push(o); return pickAnswer; } },
      dialogPath: (key) => `C:\\Users\\max\\${key}`,
    });
    assert.equal((await handlers['gatedrop:prepare']({}, { paths: 'C:\\x' })).code, 'invalid');
    assert.equal((await handlers['gatedrop:send']({}, { files: [], text: 'x'.repeat(20001), to: {} })).code, 'invalid');
    assert.equal((await handlers['gatedrop:send']({}, { files: ['a'], to: { people: [8] }, job: 'j1' })).ok, true);
    assert.equal(calls.find((c) => c[0] === 'send')[1].job, 'j1');
    assert.equal((await handlers['gatedrop:show']({}, { path: 'C:\\x' })).code, 'invalid');
    assert.equal((await handlers['gatedrop:pick']({})).code, 'cancelled');
    assert.equal(asked[0].defaultPath, 'C:\\Users\\max\\documents', 'files to send: the Documents of the person signed in');
    assert.equal((await handlers['gatedrop:folder:pick']({})).code, 'cancelled');
    assert.equal(asked.at(-1).defaultPath, 'C:\\Users\\max\\Downloads\\GateControl', 'the dialog starts in the folder used now');
    assert.deepEqual(asked.at(-1).properties, ['openDirectory', 'createDirectory', 'dontAddToRecent']);
    pickAnswer = { canceled: false, filePaths: ['D:\\Empfang'] };
    assert.deepEqual(await handlers['gatedrop:folder:pick']({}), { ok: true, folder: 'D:\\Empfang', custom: true });
    assert.deepEqual(await handlers['gatedrop:folder:reset']({}), { ok: true, folder: 'C:\\Users\\max\\Downloads\\GateControl', custom: false });
    assert.deepEqual(await handlers['gatedrop:explorer']({}, { enabled: true }), { ok: true, enabled: false, supported: false });
    assert.deepEqual(await handlers['gatedrop:access']({}), { ok: true, supported: true, receiveFrom: 'self' });
    assert.equal((await handlers['gatedrop:access:set']({}, { receiveFrom: 'all' })).code, 'invalid');
    assert.equal((await handlers['gatedrop:access:set']({}, null)).code, 'invalid');
    assert.deepEqual(await handlers['gatedrop:access:set']({}, { receiveFrom: 'everyone' }), { ok: true, supported: true, receiveFrom: 'everyone' });
    assert.deepEqual(calls.filter((c) => c[0] === 'access'), [['access', 'everyone']]);
    svc.emit('compose', { files: [1] });
    svc.emit('progress', { id: 'x' });
    assert.deepEqual(sent.map((s) => s[0]), ['gatedrop:compose', 'gatedrop:progress']);
  });
});

describe('NotificationCenter push handlers', () => {
  it('consumed → not stored; quiet → stored without toast; protocol buttons', () => {
    const store = createMemoryStore();
    const nc = new NotificationCenter({ store, log, Notification: FakeNotification, platform: 'linux' });
    const protocolSeen = [];
    const off = nc.addPushHandler({
      notification: (n) => (n.data && n.data.mode) || false,
      protocol: (nonce) => { protocolSeen.push(nonce); return nonce === 'mine1234'; },
    });
    assert.equal(nc.handleNotification({ seq: 1, id: 1, title: 'a', data: { mode: 'consumed' } }), null);
    assert.ok(nc.handleNotification({ seq: 2, id: 2, title: 'b', data: { mode: 'quiet' } }));
    assert.equal(FakeNotification.shown.length, 0);
    assert.ok(nc.handleNotification({ seq: 3, id: 3, title: 'c' }));
    assert.equal(FakeNotification.shown.length, 1);
    nc.protocol = 'gatecontrol-pro';
    assert.equal(nc.handleProtocolUrl('gatecontrol-pro://notify/action?t=mine1234'), true);
    assert.deepEqual(protocolSeen, ['mine1234']);
    off();
    assert.equal(nc.handleNotification({ seq: 4, id: 4, title: 'd', data: { mode: 'consumed' } }).id, 4);
  });
});
