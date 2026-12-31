'use strict';

// Files of SSH sessions: the side of this PC (utils/remote-files.js) in a temp folder, and RemoteFiles with the real
// ApiClient against the test server (fixtures/files-server.js) — the ref only in the header, parts, going on after a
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
const { dropWorks, levelIn } = require('../src/utils/integrity');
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

async function setup(o) {
  const srv = await termServer();
  const f = srv.withFiles(o);
  const lines = [];
  const log = Object.fromEntries(['info', 'warn', 'debug', 'error'].map((k) => [k, (...a) => lines.push(a.map(String).join(' '))]));
  const apiClient = new ApiClient(srv.url, 'gc_token', log, null, { clientType: 'pro' });
  const downloads = path.join(tempDir(), 'Downloads');
  // the waits after a break run 200× faster; the limit for „nothing moves“ stays as it is
  const rf = new RemoteFiles({ apiClient, downloads: () => downloads, log, setTimer: (fn, ms) => setTimeout(fn, ms > 100000 ? ms : ms / 200) });
  cleanups.push(async () => { rf.closeAll(); await srv.close(); });
  const id = await rf.ticket(2);
  return { srv, f, rf, id, lines, downloads, apiClient, log };
}
async function chosen(name, data) {
  const p = path.join(tempDir(), name);
  fs.writeFileSync(p, data);
  return (await local.collect([p])).items[0];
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
    for (const s of ['x.lnk', 'x.URL', 'x.scf', 'desktop.ini', 'Desktop.INI', 'x.library-ms', 'x.{20D04FE0-3AEA-1069-A2D8-08002B30309D}']) assert.equal(n(s), s + '.download');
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

describe('what the person chose', () => {
  it('folders with everything in them; links are named, not followed', async () => {
    const d = tempDir();
    const outside = tempDir();
    fs.writeFileSync(path.join(outside, 'geheim.txt'), 'geheim');
    fs.mkdirSync(path.join(d, 'web', 'css'), { recursive: true });
    fs.mkdirSync(path.join(d, 'web', 'leer'));
    fs.writeFileSync(path.join(d, 'web', 'index.html'), '<p>');
    fs.writeFileSync(path.join(d, 'web', 'css', 'a.css'), 'a{}');
    fs.symlinkSync(outside, path.join(d, 'web', 'raus'), 'junction');
    if (process.platform !== 'win32') fs.symlinkSync(path.join(outside, 'geheim.txt'), path.join(d, 'web', 'css', 'link.css'));
    const r = await local.collect([path.join(d, 'web')]);
    assert.deepEqual(r.items.map((i) => [i.folders.join('/'), i.name]), [['web/css', 'a.css'], ['web', 'index.html'], ['web/leer', null]]);
    assert.deepEqual(r.skipped.links, process.platform === 'win32' ? ['web/raus'] : ['web/css/link.css', 'web/raus']);
  });

  it('too many: nothing is taken; no relative path', async () => {
    const d = tempDir();
    for (let i = 0; i < 5; i++) fs.writeFileSync(path.join(d, `f${i}`), '');
    await assert.rejects(local.collect([d], { max: 4 }), code('too_many'));
    await assert.rejects(local.collect(['f1']), code('invalid'));
  });

  it('swapped or written to after it was chosen: not read', async () => {
    const d = tempDir();
    const secret = path.join(tempDir(), 'x.txt');
    fs.writeFileSync(secret, 'abc');
    fs.mkdirSync(path.join(d, 'o'));
    fs.writeFileSync(path.join(d, 'o', 'x.txt'), 'abc');
    const item = async () => (await local.collect([path.join(d, 'o')])).items[0];
    const i = await item();
    await (await local.openChosen(i)).close();
    fs.renameSync(path.join(d, 'o'), path.join(d, 'alt'));
    fs.symlinkSync(path.dirname(secret), path.join(d, 'o'), 'junction');
    await assert.rejects(local.openChosen(i), code('local_changed'));
    fs.rmSync(path.join(d, 'o'));
    fs.renameSync(path.join(d, 'alt'), path.join(d, 'o'));
    fs.writeFileSync(path.join(d, 'o', 'x.txt'), 'abcd');
    await assert.rejects(local.openChosen(i), code('local_changed'));
    fs.rmSync(path.join(d, 'o', 'x.txt'));
    await assert.rejects(local.openChosen(i), code('local_changed'));
  });
});

describe('downloads folder', () => {
  it('provisional name, marked before the first byte, then the name; taken ones get a number', async () => {
    const d = path.join(tempDir(), 'neu');
    const marks = [];
    const s = new local.Saver({ dir: () => d, mark: async (f) => { marks.push([path.basename(f), fs.statSync(f).size]); return true; } });
    fs.mkdirSync(path.join(d, 'a (2).txt'), { recursive: true });
    fs.writeFileSync(path.join(d, 'a.txt'), 'alt');
    const o = await s.begin();
    await o.write(Buffer.from('neu'));
    assert.ok(fs.readdirSync(d).some((x) => local.PART_RE.test(x)));
    assert.match(marks[0][0], local.PART_RE);
    assert.equal(marks[0][1], 0);
    assert.deepEqual(await o.finish('a.txt'), { path: path.join(d, 'a (3).txt'), name: 'a (3).txt', changed: false, marked: true });
    assert.equal(fs.readFileSync(path.join(d, 'a.txt'), 'utf8'), 'alt');
    assert.equal(fs.readFileSync(path.join(d, 'a (3).txt'), 'utf8'), 'neu');
    assert.equal(fs.readdirSync(d).filter((x) => local.PART_RE.test(x)).length, 0);
  });

  it('dropped: nothing stays; old leftovers of ours go, nothing else', async () => {
    const d = tempDir();
    const old = `gc-${'a'.repeat(24)}.gcpart`;
    const fresh = `gc-${'b'.repeat(24)}.gcpart`;
    for (const x of [old, fresh, 'mein.gcpart']) fs.writeFileSync(path.join(d, x), 'x');
    const past = new Date(Date.now() - 2 * 24 * 3600 * 1000);
    for (const x of [old, 'mein.gcpart']) fs.utimesSync(path.join(d, x), past, past);
    const o = await new local.Saver({ dir: () => d }).begin();
    await o.write(Buffer.from('halb'));
    await o.drop();
    await assert.rejects(o.finish('x'), code('stopped'));
    assert.deepEqual(fs.readdirSync(d).sort(), [fresh, 'mein.gcpart'].sort());
  });

  it('a link with the wanted name is not written through', { skip: process.platform === 'win32' }, async () => {
    const d = tempDir();
    const victim = path.join(tempDir(), 'opfer');
    fs.symlinkSync(victim, path.join(d, 'a.txt'));
    const o = await new local.Saver({ dir: () => d }).begin();
    await o.write(Buffer.from('x'));
    assert.equal((await o.finish('a.txt')).name, 'a (2).txt');
    assert.ok(!fs.existsSync(victim));
  });

  it('long folder: the whole path stays short enough for the Explorer', async () => {
    const d = path.join(tempDir(), 'x'.repeat(100), 'y'.repeat(60));
    const o = await new local.Saver({ dir: () => d }).begin();
    const r = await o.finish('z'.repeat(200) + '.pdf');
    assert.ok(r.path.length <= 259 && r.changed && r.name.endsWith('.pdf'));
  });

  it('„Downloads“ must not lead into Windows or programs', () => {
    const env = { SystemRoot: 'C:\\Windows', ProgramFiles: 'C:\\Program Files' };
    for (const d of ['C:\\Windows', 'c:\\windows\\System32', 'C:\\Program Files\\x', '\\\\?\\C:\\Windows\\x']) assert.equal(local.isSystemDir(d, env), true, d);
    for (const d of ['C:\\Users\\demo\\Downloads', 'C:\\WindowsDownloads', 'D:\\Windows']) assert.equal(local.isSystemDir(d, env), false, d);
  });
});

describe('drag and drop from the Explorer', () => {
  it('only when the Explorer has at least the level of the app', () => {
    const api = (mine, theirs) => ({ explorerPid: () => 5, levelOf: (p) => (p === 5 ? theirs : mine) });
    const works = (m, t) => dropWorks({ platform: 'win32', pid: 1, api: api(m, t) });
    assert.equal(works(0x3000, 0x2000), false);
    assert.equal(works(0x3000, 0x3000), true);
    assert.equal(works(0x2000, 0x2000), true);
    assert.equal(works(0x3000, null), false);
    assert.equal(dropWorks({ platform: 'win32', api: { explorerPid() { throw new Error('x'); } } }), false);
    const label = Buffer.alloc(28);
    label.set([1, 1, 0, 0, 0, 0, 0, 16], 16);
    label.writeUInt32LE(0x3000, 24);
    assert.equal(levelIn(label), 0x3000);
    assert.equal(levelIn(Buffer.alloc(28)), null);
  });
});

describe('RemoteFiles against the test server', () => {
  it('ticket, start, list; the ref only in the header and never in the log', async () => {
    const { srv, f, rf, id, lines } = await setup({ mode: 'control', sudo: true });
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
    const { f, rf, id } = await setup();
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
    const { f, rf, id } = await setup();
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
    const { f, rf, id } = await setup();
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
    const { f, rf, id } = await setup();
    const item = await chosen('log', Buffer.alloc(2 * MiB));
    const up = await begin(rf, id, 'log', item.size);
    f.onPart = (n) => { if (n === 1) fs.appendFileSync(item.path, 'mehr'); };
    await assert.rejects(rf.send(id, { item, upload: up }), code('local_changed'));
  });

  it('withdrawn: what runs ends, nothing more goes out, no way back', async () => {
    const { f, rf, id } = await setup();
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
    const { f, rf, id } = await setup();
    f.end('device_disabled');
    const item = await chosen('x', 'abc');
    await assert.rejects(rf.send(id, { item, upload: 'a'.repeat(24) }), (e) => e.code === 'device_disabled' && e.over);
    assert.equal(f.queries.length, 1);
  });

  it('download: into the folder, cut off begins anew, never a half file', async () => {
    const { f, rf, id, downloads } = await setup();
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
    assert.deepEqual([r.name, r.changed, path.dirname(r.path)], ['12_30.log', true, downloads]);
    assert.ok(fs.readFileSync(r.path).equals(data));
    assert.deepEqual(fs.readdirSync(downloads), ['12_30.log']);
    f.downloads = 1; // the next one ends too early, without a length
    f.onDownload = (n, res, d) => { res.writeHead(200); res.write(d); setTimeout(() => res.destroy(), 20); return true; };
    const z = (await rf.act(id, { op: 'zip', dir: enc('/home/demo'), ids: [enc('12:30.log')], seen: ['file'] })).download;
    await assert.rejects(rf.save(id, { download: z, name: '..\\..\\x.zip' }), code('short'));
    assert.deepEqual(fs.readdirSync(downloads), ['12_30.log']);
  });

  it('download stopped or withdrawn: nothing stays', async () => {
    const { f, rf, id, downloads } = await setup();
    f.put('/home/demo/a', Buffer.alloc(MiB));
    const halt = new AbortController();
    f.onDownload = (n, res, d) => { res.writeHead(200, { 'content-length': d.length }); res.write(d.subarray(0, 1000)); if (n === 1) setTimeout(() => halt.abort(), 30); else setTimeout(() => f.end(), 30); return true; };
    await assert.rejects(rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a' }, () => {}, halt.signal), code('stopped'));
    await assert.rejects(rf.save(id, { dir: enc('/home/demo'), id: enc('a'), name: 'a' }), code('ended'));
    assert.deepEqual(fs.readdirSync(downloads), []);
  });

  it('a picture stays in the memory, at most 30 MB', async () => {
    const { f, rf, id, downloads } = await setup();
    f.put('/home/demo/p.png', '\x89PNG');
    assert.equal((await rf.picture(id, { dir: enc('/home/demo'), id: enc('p.png') })).length, Buffer.byteLength('\x89PNG'));
    assert.equal(f.ops.at(-1).view, true);
    f.onDownload = (n, res) => { res.writeHead(200, { 'content-length': 31 * MiB }); res.write('x'); return true; };
    await assert.rejects(rf.picture(id, { dir: enc('/home/demo'), id: enc('p.png') }), code('too_large'));
    assert.ok(!fs.existsSync(downloads));
  });

  it('closed: a goodbye, then nothing', async () => {
    const { f, rf, id } = await setup();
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
