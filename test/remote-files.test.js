'use strict';

// Files of SSH sessions: names for Windows (utils/remote-files.js), and RemoteFiles with the real ApiClient against the
// test server (fixtures/files-server.js) and a helper for the files of the PC (fixtures/user-files-fake.js) — the ref only in the header, parts, going on after a
// break and a lost answer, stopping, withdrawal, downloads under a provisional name, nothing of it in the log.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const ApiClient = require('../src/services/api-client');
const RemoteFiles = require('../src/services/remote-files');
const RemoteTerm = require('../src/services/remote-term');
const local = require('../src/utils/remote-files');
const UserFiles = require('../src/services/user-files');
const { options } = require('./fixtures/user-files-fake');
const { termServer } = require('./fixtures/term-server');
const { enc } = require('./fixtures/files-server');

const cleanups = [];
afterEach(async () => { while (cleanups.length) await cleanups.pop()(); });

function tempDir() {
  const d = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-files-')));
  cleanups.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}
const code = (c) => (e) => { assert.equal(e.code, c); return true; };
const MiB = 1024 * 1024;

async function setup(o, fake) {
  const srv = await termServer();
  const f = srv.withFiles(o);
  const lines = [];
  const log = Object.fromEntries(['info', 'warn', 'debug', 'error'].map((k) => [k, (...a) => lines.push(a.map(String).join(' '))]));
  const apiClient = new ApiClient(srv.url, 'gc_token', log, null, { clientType: 'pro' });
  const downloads = path.join(tempDir(), 'Downloads');
  // the waits after a break run 200× faster; the limit for „nothing moves“ stays as it is
  const userFiles = new UserFiles({ ...options(downloads, fake), log });
  const rf = new RemoteFiles({ apiClient, userFiles, log, setTimer: (fn, ms) => setTimeout(fn, ms > 100000 ? ms : ms / 200) });
  cleanups.push(async () => { rf.closeAll(); userFiles.stop(); await srv.close(); });
  const id = await rf.ticket(2);
  const chosen = async (name, data) => {
    const p = path.join(tempDir(), name);
    fs.writeFileSync(p, data);
    return Object.assign((await userFiles.choose([p])).items[0], { test: p });
  };
  return { srv, f, rf, id, lines, downloads, apiClient, log, chosen };
}
const begin = async (rf, id, name, size) => (await rf.act(id, { op: 'upload', dir: enc('/home/demo'), name, size, taken: 'ask' })).upload;

describe('names for Windows', () => {
  const n = (s) => local.windowsName(s).name;

  it('forbidden characters, device names, dots and spaces at the end', () => {
    assert.deepEqual(local.windowsName('bericht.pdf'), { name: 'bericht.pdf', changed: false });
    assert.deepEqual(local.windowsName('Straße – 日本 👩‍💻.txt'.replace('\u200d', '')), { name: 'Straße – 日本 👩💻.txt', changed: false });
    assert.equal(n('12:30 a<b>c"d|e?f*g.log'), '12_30 a_b_c_d_e_f_g.log');
    for (const d of ['CON', 'con.txt', 'NUL.tar.gz', 'COM1', 'com¹.txt', 'LPT9.log', 'AUX .txt', 'CONIN$']) assert.equal(n(d), '_' + d);
    for (const d of ['CONTO', 'COM10', 'nullen.txt', 'x.con']) assert.equal(n(d), d);
    assert.equal(n('ende.'), 'ende_');
    assert.equal(n('ende. . '), 'ende____');
    assert.equal(n('CON '), 'CON_');
    assert.equal(n('photo\u202egpj.exe'), 'photo_gpj.exe');
    assert.equal(n('a\u0000b\nc\ud800'), 'a_b_c_');
  });

  it('is never a path and never empty', () => {
    for (const s of ['..', '.', '', '   ', '../../x', '..\\..\\Windows\\x.dll', 'C:\\x', '\\\\srv\\share', '/etc/passwd', 'a.txt:Zone.Identifier', 'a.txt::$DATA', null, undefined, 7]) {
      const r = n(s);
      assert.ok(r.length > 0 && !/[\\/:]/.test(r) && r !== '.' && r !== '..' && !/[. ]$/.test(r), JSON.stringify([s, r]));
      assert.equal(path.win32.basename(r), r);
      assert.equal(path.win32.join('C:\\D', r), 'C:\\D\\' + r);
    }
  });

  it('what the Explorer acts on by itself is no longer that', () => {
    for (const s of ['x.lnk', 'x.URL', 'x.scf', 'x.website', 'x.appref-ms', 'x.theme', 'x.deskthemepack', 'desktop.ini', 'Desktop.INI', 'x.library-ms', 'x.{20D04FE0-3AEA-1069-A2D8-08002B30309D}']) assert.equal(n(s), s + '.download');
    assert.equal(n('setup.exe'), 'setup.exe', 'a program stays one: Windows asks because of the mark');
  });

  it('too long: shortened, the ending stays, no character is halved', () => {
    const r = n('x'.repeat(300) + '.tar.gz');
    assert.equal(r.length, 255);
    assert.ok(r.endsWith('.gz'));
    assert.equal(local.fitName('a'.repeat(50) + '.txt', 20, ' (2)'), 'a'.repeat(12) + ' (2).txt');
    assert.ok(!/[\ud800-\udbff](?![\udc00-\udfff])/.test(local.fitName('👩'.repeat(50) + '.txt', 21)));
    assert.equal(local.fitName('a'.repeat(5) + '.' + 'b'.repeat(40), 10).length, 10);
  });
});

describe('RemoteFiles against the test server', () => {
  it('ticket, start, list; the ref only in the header and never in the log', async () => {
    const { srv, f, rf, id, lines, chosen } = await setup({ mode: 'control', sudo: true });
    assert.deepEqual(rf.info(id), { id, deviceId: 2, deviceName: 'pi-werkstatt', files: { mode: 'control', sudo: true } });
    f.put('/home/demo/a.txt', 'hallo');
    const s = await rf.act(id, { op: 'start' });
    const l = await rf.act(id, { op: 'list', dir: s.dir });
    assert.deepEqual(l.entries.map((e) => e.name), ['a.txt']);
    assert.deepEqual([...f.refs], ['F'.repeat(40) + '001']);
    assert.ok(f.queries.every((q) => !q.includes('FFF')));
    f.password = 'streng-geheim';
    await assert.rejects(rf.act(id, { op: 'root_on' }), code('password_needed'));
    await assert.rejects(rf.act(id, { op: 'root_on', password: 'falsch-geheim' }), (e) => e.code === 'password_wrong' && e.left === 1 && !require('util').inspect(e, { depth: 9 }).includes('falsch-geheim'));
    await rf.act(id, { op: 'root_on', password: 'streng-geheim' });
    await assert.rejects(rf.act(id, { op: 'exec' }), code('invalid'));
    await assert.rejects(rf.act('files_x', { op: 'start' }), code('ended'));
    assert.ok(!/geheim|FFF|a\.txt|home/.test(lines.join('\n')), lines.join('\n'));
    assert.deepEqual(srv.fileTickets, [{}]);
  });

  it('beside a terminal: files only when the list offered them, the same ref', async () => {
    const { srv, f, rf, apiClient, log } = await setup();
    const rt = new RemoteTerm({ apiClient, serverUrl: () => srv.url, log });
    cleanups.push(() => rt.closeAll());
    let st = await rt.open({ deviceId: 2 });
    assert.equal(st.files, null, 'the list was not seen yet');
    assert.equal(rt.filesTicket(st.id), null);
    assert.deepEqual((await rt.devices()).devices[0].files, { mode: 'control', sudo: false });
    st = await rt.open({ deviceId: 2 });
    assert.equal(srv.connects[1].files, true);
    assert.ok(!JSON.stringify(st).includes(srv.REF));
    const id = rf.attach(rt.filesTicket(st.id));
    await rf.act(id, { op: 'start' });
    assert.ok(f.refs.has(srv.REF));
    srv.files = null;
    // an older GateControl: no field, nothing is asked for
    const old = await termServer();
    cleanups.push(() => old.close());
    const rt2 = new RemoteTerm({ apiClient: new ApiClient(old.url, 't', log), serverUrl: () => old.url, log });
    cleanups.push(() => rt2.closeAll());
    assert.ok((await rt2.devices()).devices.every((d) => d.files === null));
    assert.equal((await rt2.open({ deviceId: 2 })).files, null);
    assert.ok(!('files' in old.connects[0]));
  });

  it('the plugin asks for a confirmation', async () => {
    const { srv, rf } = await setup();
    srv.confirm = true;
    await assert.rejects(rf.ticket(2), code('confirm_required'));
    assert.ok(await rf.ticket(2, { confirm: true }));
  });

  it('upload in parts; a break, a lost answer and a busy server do not start it over', async () => {
    const { f, rf, id, chosen } = await setup();
    const data = crypto.randomBytes(5 * MiB + 77);
    const item = await chosen('film.bin', data);
    f.onPart = (n) => ({ 2: 'drop', 4: 'lose', 6: { status: 429, code: 'busy' } }[n]);
    const up = await begin(rf, id, 'film.bin', item.size);
    const said = [];
    await rf.send(id, { item, upload: up }, (sent, again) => said.push([sent, again]));
    assert.ok(said.some(([, again]) => again));
    assert.deepEqual(said.at(-1), [data.length, false]);
    assert.equal(f.parts[0].n, MiB);
    assert.ok(f.parts[2].n < f.parts[1].n, 'after a break the part is smaller');
    await rf.finish(id, { upload: up });
    assert.ok(f.read('/home/demo/film.bin').equals(data));
  });

  it('the answer to the end gets lost: unsure, not sent again', async () => {
    const { f, rf, id, chosen } = await setup();
    const up = await begin(rf, id, 'n.txt', 3);
    await rf.send(id, { bytes: Buffer.from('abc'), upload: up });
    let n = 0;
    f.onOp = (b, res) => {
      if (b.op !== 'upload_finish' || n++) return false;
      f.uploads.delete(b.upload);
      res.socket.destroy();
      return true;
    };
    await assert.rejects(rf.finish(id, { upload: up }), code('unsure'));
  });

  it('stopped in the middle: the request ends at once', async () => {
    const { f, rf, id, chosen } = await setup();
    const item = await chosen('gross', Buffer.alloc(3 * MiB));
    const up = await begin(rf, id, 'gross', item.size);
    const halt = new AbortController();
    f.onPart = (n, { res }) => { if (n === 2) { halt.abort(); res.on('close', () => {}); return 'drop'; } return undefined; };
    await assert.rejects(rf.send(id, { item, upload: up }, () => {}, halt.signal), code('stopped'));
    const seen = f.parts.length;
    await new Promise((r) => { setTimeout(r, 50); });
    assert.equal(f.parts.length, seen);
    await rf.act(id, { op: 'upload_cancel', upload: up });
    assert.equal(f.read('/home/demo/gross'), null);
  });

  it('written to while it is sent: not finished', async () => {
    const { f, rf, id, chosen } = await setup();
    const item = await chosen('log', Buffer.alloc(2 * MiB));
    const up = await begin(rf, id, 'log', item.size);
    f.onPart = (n) => { if (n === 1) fs.appendFileSync(item.test, 'mehr'); };
    await assert.rejects(rf.send(id, { item, upload: up }), code('local_changed'));
  });

  it('withdrawn: what runs ends, nothing more goes out, no way back', async () => {
    const { f, rf, id, chosen } = await setup();
    const item = await chosen('x', Buffer.alloc(3 * MiB));
    const up = await begin(rf, id, 'x', item.size);
    f.onPart = (n) => { if (n === 2) f.end(); };
    const other = rf.act(id, { op: 'list', dir: enc('/home/demo') });
    await other;
    await assert.rejects(rf.send(id, { item, upload: up }), (e) => e.code === 'ended' && e.over === true);
    const seen = f.queries.length;
    await assert.rejects(rf.act(id, { op: 'list', dir: enc('/') }), code('ended'));
    assert.equal(f.queries.length, seen);
  });

  it('a device switched off is no lost connection', async () => {
    const { f, rf, id, chosen } = await setup();
    f.end('device_disabled');
    const item = await chosen('x', 'abc');
    await assert.rejects(rf.send(id, { item, upload: 'a'.repeat(24) }), (e) => e.code === 'device_disabled' && e.over);
    assert.equal(f.queries.length, 1);
  });

  it('download: into the folder, cut off begins anew, never a half file', async () => {
    const { f, rf, id, downloads, chosen } = await setup();
    const data = crypto.randomBytes(2 * MiB);
    f.put('/home/demo/12:30.log', data);
    f.onDownload = (n, res, d) => {
      if (n > 2) return false;
      // once with a length, once without (as a ZIP): both end too early
      res.writeHead(200, n === 1 ? { 'content-length': d.length } : {});
      res.write(d.subarray(0, 100000));
      setTimeout(() => res.destroy(), 20);
      return true;
    };
    const r = await rf.save(id, { dir: enc('/home/demo'), id: enc('12:30.log'), name: '12:30.log' });
    assert.deepEqual([r.name, r.changed, r.marked, 'path' in r], ['12_30.log', true, true, false]);
    assert.ok(fs.readFileSync(path.join(downloads, r.name)).equals(data));
    assert.deepEqual(fs.readdirSync(downloads), ['12_30.log']);
    f.downloads = 1; // the next one ends too early, without a length
    f.onDownload = (n, res, d) => { res.writeHead(200); res.write(d); setTimeout(() => res.destroy(), 20); return true; };
    const z = (await rf.act(id, { op: 'zip', dir: enc('/home/demo'), ids: [enc('12:30.log')], seen: ['file'] })).download;
    await assert.rejects(rf.save(id, { download: z, name: '..\\..\\x.zip' }), code('short'));
    assert.deepEqual(fs.readdirSync(downloads), ['12_30.log']);
  });

  it('download stopped or withdrawn: nothing stays', async () => {
    const { f, rf, id, downloads, chosen } = await setup();
    f.put('/home/demo/a', Buffer.alloc(MiB));
    const halt = new AbortController();
    f.onDownload = (n, res, d) => { res.writeHead(200, { 'content-length': d.length }); res.write(d.subarray(0, 1000)); if (n === 1) setTimeout(() => halt.abort(), 30); else setTimeout(() => f.end(), 30); return true; };
    await assert.rejects(rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a' }, () => {}, halt.signal), code('stopped'));
    await assert.rejects(rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a' }), code('ended'));
    assert.deepEqual(fs.readdirSync(downloads), []);
  });

  it('stopped while the helper goes through a slow folder: at once, and nothing stays on the disk', async () => {
    const wait = (ms) => new Promise((ok) => { setTimeout(ok, ms); });
    // where the download is when the folder begins: not begun, being written, being finished
    for (const at of ['begin', 'write', 'finish']) {
      const { f, rf, id, downloads } = await setup({}, 'alive'); // busy for 1.2 s
      const u = rf.userFiles;
      f.put('/home/demo/a', Buffer.alloc(MiB));
      await u._start();
      const dir = path.join(path.dirname(downloads), 'langsam');
      fs.mkdirSync(dir);
      let choice = null;
      let entered;
      const there = new Promise((ok) => { entered = ok; });
      const slow = (fn) => (...x) => { if (!choice) { choice = u.choose([dir]); entered(); } return fn(...x); };
      const { begin } = u;
      if (at === 'begin') u.begin = slow(begin.bind(u)); else u.begin = async () => { const o = await begin.call(u); o[at] = slow(o[at]); return o; };
      const halt = new AbortController();
      const saving = rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a' }, () => {}, halt.signal);
      await there;
      await wait(50);
      const t = performance.now();
      halt.abort();
      await assert.rejects(saving, code('stopped'));
      assert.ok(performance.now() - t < 300, at);
      await choice;
      // what came too late is dropped right after it came
      const left = () => (fs.existsSync(downloads) ? fs.readdirSync(downloads) : []);
      await wait(100);
      for (let i = 0; i < 100 && left().length; i++) await wait(20);
      assert.deepEqual(left(), [], at);
      assert.equal(u.space.outs.size, 0);
    }
  });

  it('stopped when it was finished already and somebody changed it: it stays, and that is said', async () => {
    const { f, rf, id } = await setup({}, 'kept');
    f.put('/home/demo/a', 'abc');
    const halt = new AbortController();
    const { begin } = rf.userFiles;
    rf.userFiles.begin = async () => { const o = await begin.call(rf.userFiles); const { finish } = o; o.finish = (n) => { setImmediate(() => halt.abort()); finish(n).catch(() => {}); return new Promise(() => {}); }; return o; };
    let kept;
    const said = new Promise((ok) => { kept = ok; });
    await assert.rejects(rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a:b.txt' }, () => {}, halt.signal, kept), code('stopped'));
    assert.equal(await said, 'a_b.txt');
  });

  it('an upload stopped while the helper is busy: at once', async () => {
    const { rf, id, chosen } = await setup();
    const item = await chosen('x', 'abc');
    let closed = 0;
    let open;
    item.open = () => new Promise((ok) => { open = ok; });
    const halt = new AbortController();
    const sending = rf.send(id, { item, upload: 'a'.repeat(24) }, () => {}, halt.signal);
    halt.abort();
    await assert.rejects(sending, code('stopped'));
    open({ close: async () => { closed++; } });
    await new Promise((ok) => { setImmediate(ok); });
    assert.equal(closed, 1);
  });

  it('a picture stays in the memory, at most 30 MB', async () => {
    const { f, rf, id, downloads, chosen } = await setup();
    f.put('/home/demo/p.png', '\x89PNG');
    assert.equal((await rf.picture(id, { dir: enc('/home/demo'), id: enc('p.png') })).length, Buffer.byteLength('\x89PNG'));
    assert.equal(f.ops.at(-1).view, true);
    f.onDownload = (n, res) => { res.writeHead(200, { 'content-length': 31 * MiB }); res.write('x'); return true; };
    await assert.rejects(rf.picture(id, { dir: enc('/home/demo'), id: enc('p.png') }), code('too_large'));
    assert.ok(!fs.existsSync(downloads));
  });

  it('more than there is room for, or without an end: stopped, nothing stays', async () => {
    const { f, rf, id, downloads } = await setup({}, 'full'); // room for 1000 bytes
    f.put('/home/demo/a', Buffer.alloc(5000));
    const get = () => rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a' });
    await assert.rejects(get(), code('local_space'));
    f.onDownload = (n, res, d) => { res.writeHead(200); res.end(d); return true; }; // says no length
    await assert.rejects(get(), code('local_space'));
    assert.deepEqual(fs.readdirSync(downloads), []);
  });

  it('without a helper nothing is saved or sent; list and text go on', async () => {
    const { f, rf, id, downloads } = await setup({}, 'no_shell');
    f.put('/home/demo/a', 'abc');
    await assert.rejects(rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a' }), code('local_helper'));
    assert.ok(!fs.existsSync(downloads));
    assert.equal((await rf.act(id, { op: 'text', dir: enc('/home/demo'), id: enc('a') })).text, 'abc');
  });

  it('another server or sign-in meanwhile: the ref does not go there', async () => {
    const { f, rf, id, apiClient } = await setup();
    const other = await termServer();
    cleanups.push(() => other.close());
    const g = other.withFiles({});
    apiClient.configure(other.url, 'gc_other');
    await assert.rejects(rf.act(id, { op: 'start' }), (e) => e.code === 'ended' && e.over);
    rf.close(id);
    await new Promise((r) => { setTimeout(r, 50); });
    assert.deepEqual([f.queries.length, g.queries.length], [0, 0]);
  });

  it('another server or sign-in: a ticket on its way or of before opens nothing', async () => {
    const { rf, apiClient, srv } = await setup();
    const coming = rf.ticket(2);
    apiClient.configure(srv.url, 'gc_other');
    await assert.rejects(coming, code('ended'));
    const files = { mode: 'control', sudo: true };
    assert.throws(() => rf.attach({ ref: 'a'.repeat(43), deviceId: 2, files, server: `${srv.url}\ngc_token` }), code('ended'));
    assert.ok(rf.attach({ ref: 'a'.repeat(43), deviceId: 2, files, server: `${srv.url}\ngc_other` }));
  });

  it('closed: a goodbye, then nothing', async () => {
    const { f, rf, id, chosen } = await setup();
    await rf.act(id, { op: 'start' });
    rf.close(id);
    for (let i = 0; i < 100 && f.ops.at(-1).op !== 'bye'; i++) await new Promise((r) => { setTimeout(r, 10); });
    assert.equal(f.ops.at(-1).op, 'bye');
    await assert.rejects(rf.act(id, { op: 'start' }), code('ended'));
  });

  it('what refusals mean', () => {
    const c = (s, b) => RemoteFiles.refusal(s, b).code;
    assert.equal(c(404, { error: 'Not found' }), 'ended', 'an older server');
    assert.equal(c(404, { ok: false, error: 'not_found' }), 'not_found');
    assert.equal(c(401, { error: 'x' }), 'ended');
    assert.equal(c(403, { ok: false, error: 'token_required' }), 'ended');
    assert.equal(c(403, { ok: false, error: 'Dieser Zugang gehört zu einem anderen Gerät.' }), 'ended');
    assert.equal(c(403, { ok: false, error: 'denied' }), 'denied');
    assert.equal(c(502, null), 'offline');
    assert.equal(c(503, { error: 'device_disabled' }), 'device_disabled');
    assert.equal(c(409, { ok: false, error: '__proto__<b>' }), 'failed');
  });
});
