'use strict';

// The files of an SSH device for the tests (contract „Dateien für die GateControl-Apps“): the three addresses of the
// server below /api/v1/client/remote/files over a device that exists only in the memory. Used by term-server.js:
//
//   const srv = await termServer(); const f = srv.withFiles({ mode: 'control', sudo: true });
//   f.put('/home/demo/a.txt', 'text' | Buffer, { mode, owner, mtime }), f.dir('/home/demo/www'), f.read(path) → Buffer | null
//   f.ops (the bodies of do, a password only as true), f.parts ({ at, n } of every part), f.refs (Set of the refs seen)
//   f.end(code = 'ended')          the access is withdrawn: every request is refused, what runs breaks off
//   f.onPart = (n, { req, res }) => 'drop' | 'lose' | { status, code } | undefined    the nth part: connection gone |
//                                  taken, but the answer lost | refused
//   f.onDownload = (n, res, data) => true when it answered itself
//   f.onOp = (body, res) => true when it answered itself
//   f.password = 'geheim'          sudo asks for it (null: it does not ask)

const path = require('node:path').posix;
const crypto = require('node:crypto');

const BASE = '/api/v1/client/remote/files';
const enc = (p) => Buffer.from(p).toString('base64url');
const dec = (s) => Buffer.from(String(s), 'base64url').toString('utf8');
const STATUS = { invalid: 400, denied: 403, read_only: 403, password_wrong: 403, not_found: 404, ended: 410, too_large: 413, busy: 429, device_disabled: 503 };

class Refused extends Error {
  constructor(code, more = {}) { super(code); this.code = code; this.more = more; }
}

function filesDevice({ mode = 'control', sudo = false } = {}) {
  const now = Math.floor(Date.now() / 1000);
  const nodes = new Map(); // path → { type, data, mtime, mode, owner }
  const dir = (p, o = {}) => {
    if (p !== '/' && !nodes.has(path.dirname(p))) dir(path.dirname(p), o);
    if (!nodes.has(p)) nodes.set(p, { type: 'dir', mtime: now, mode: 0o755, owner: 'demo', ...o });
  };
  const f = {
    mode, sudo, over: null, password: 'geheim', root: false, ops: [], parts: [], refs: new Set(), queries: [], uploads: new Map(), keys: new Map(), bin: [],
    jobs: new Map(), searches: new Map(), live: new Set(), downloads: 0, onPart: null, onDownload: null, onOp: null, home: '/home/demo', free: 41 * 1024 ** 3,
    dir,
    put(p, data = '', o = {}) { dir(path.dirname(p)); nodes.set(p, { type: 'file', data: Buffer.from(data), mtime: now, mode: 0o644, owner: 'demo', ...o }); },
    read: (p) => (nodes.has(p) && nodes.get(p).type === 'file' ? nodes.get(p).data : null),
    has: (p) => nodes.has(p),
    list: (p) => below(p).map((x) => path.basename(x)).sort(),
    end(code = 'ended') { f.over = code; for (const r of f.live) r.destroy(); },
  };
  dir('/', { owner: 'root' });
  dir('/home', { owner: 'root' });
  dir(f.home);
  dir('/root', { owner: 'root', mode: 0o700 });
  const below = (p) => [...nodes.keys()].filter((x) => x !== '/' && path.dirname(x) === p);
  const under = (p) => [...nodes.keys()].filter((x) => x === p || x.startsWith(p === '/' ? '/' : p + '/'));
  const move = (from, to) => { for (const x of under(from)) { const n = nodes.get(x); nodes.delete(x); nodes.set(to + x.slice(from.length), n); } };
  const drop = (p) => under(p).forEach((x) => nodes.delete(x));
  const need = (p) => { if (!nodes.has(p)) throw new Refused('not_found'); return nodes.get(p); };
  const entry = (p, asRoot) => {
    const n = nodes.get(p);
    return { id: enc(path.basename(p)), name: path.basename(p), type: n.type, size: n.type === 'file' ? n.data.length : 4096, mtime: n.mtime, hidden: path.basename(p).startsWith('.'), ...(asRoot ? { owner: n.owner } : {}) };
  };
  const stampOf = (n) => crypto.createHash('sha256').update(n.data).update(n.owner + n.mode).digest('hex');
  const free = (p) => {
    const e = path.extname(p);
    for (let i = 2; ; i++) { const x = `${p.slice(0, p.length - e.length)} (${i})${e}`; if (!nodes.has(x)) return x; }
  };
  const toBin = (p) => {
    const n = nodes.get(p);
    f.bin.push({ id: enc('t' + crypto.randomBytes(6).toString('hex')), name: path.basename(p), from: p, at: Date.now(), own: true, type: n.type, size: n.data ? n.data.length : 0, kept: under(p).map((x) => [x, nodes.get(x)]) });
    drop(p);
  };
  const key = (data, name) => { const k = crypto.randomBytes(12).toString('hex'); f.keys.set(k, { data, name }); return k; };
  const at = (b) => path.join(dec(b.dir), dec(b.id));
  const many = (b, fn) => {
    const out = { done: [], failed: [], kept: [] };
    for (const id of b.ids) try { fn(path.join(dec(b.dir), dec(id))); out.done.push(id); } catch (e) { if (!(e instanceof Refused)) throw e; out.failed.push({ id, code: e.code }); }
    return out;
  };

  const ops = {
    start: () => { f.root = false; return { dir: enc(f.home), home: enc(f.home), write: f.mode === 'control', account: 'demo', sudo: f.sudo }; },
    root_on: (b) => {
      if (!f.sudo) throw new Refused('sudo_off');
      if (f.password !== null && b.password === undefined) throw new Refused('password_needed');
      if (f.password !== null && b.password !== f.password) throw new Refused('password_wrong', { left: 1 });
      f.root = true;
      return {};
    },
    root_off: () => { f.root = false; return {}; },
    bye: () => ({}),
    list: (b, root) => {
      const d = dec(b.dir);
      const n = need(d);
      if (n.type !== 'dir') throw new Refused('not_file');
      if (!root && n.owner === 'root' && n.mode === 0o700) throw new Refused('denied');
      const parts = d.split('/').filter(Boolean);
      return { dir: b.dir, crumbs: [{ dir: enc('/'), name: '/' }, ...parts.map((x, i) => ({ dir: enc('/' + parts.slice(0, i + 1).join('/')), name: x }))],
        more: false, free: f.free, total: f.free * 2, readOnly: false, entries: below(d).map((p) => entry(p, root)), ...(root ? { owner: n.owner, ask: n.owner !== 'root' } : {}) };
    },
    has_bin: () => ({ bin: true }),
    mkdir: (b) => { const p = path.join(dec(b.dir), b.name); if (nodes.has(p)) throw new Refused('exists'); dir(p); return { id: enc(b.name) }; },
    folders: (b) => { const p = path.join(dec(b.dir), ...b.names); dir(p); return { dir: enc(p) }; },
    rename: (b) => { const to = path.join(dec(b.dir), b.name); need(at(b)); if (nodes.has(to)) throw new Refused('exists'); move(at(b), to); return { id: enc(b.name) }; },
    remove: (b) => many(b, (p) => { need(p); if (p === '/etc') throw new Refused('system'); if (b.forever) drop(p); else toBin(p); }),
    bin: () => ({ more: false, items: f.bin.map(({ kept, ...i }) => i) }),
    bin_do: (b) => {
      const some = b.what === 'empty' ? f.bin : f.bin.filter((i) => b.ids.includes(i.id));
      if (b.what === 'restore') for (const i of some) for (const [p, n] of i.kept) nodes.set(p, n);
      f.bin = f.bin.filter((i) => !some.includes(i));
      return b.what === 'empty' ? { count: some.length, failed: [] } : { done: some.map((i) => i.id), failed: [] };
    },
    rights: (b) => { const n = need(at(b)); return { type: n.type, mode: n.mode, owner: n.owner, group: n.owner, mine: f.mode === 'control' && n.owner === 'demo' }; },
    chmod: (b) => { const n = need(at(b)); if (n.mode !== b.seen) throw new Refused('changed'); if ((b.mode & ~n.mode & 0o6000) && !b.special) throw new Refused('special'); n.mode = b.mode; return { mode: b.mode }; },
    download: (b) => { const n = need(at(b)); if (n.type !== 'file') throw new Refused('not_file'); return { download: key(n.data, path.basename(at(b))) }; },
    zip: (b) => ({ download: key(Buffer.from('PK\x03\x04 test'), 'x'), name: b.ids.length === 1 ? dec(b.ids[0]) + '.zip' : path.basename(dec(b.dir)) + '.zip', files: b.ids.length, size: 5, left: 0, links: [] }),
    text: (b) => {
      const n = need(at(b));
      if (n.data.length > 1024 * 1024) throw new Refused('too_large');
      if (n.data.includes(0)) throw new Refused('no_text');
      return { text: n.data.toString('utf8'), latin1: false, stamp: stampOf(n), mtime: n.mtime, locked: false, rights: String(n.mode), danger: null, dir: b.dir, id: b.id, path: at(b) };
    },
    upload: (b) => {
      const name = b.name === undefined ? dec(b.id) : b.name;
      let p = path.join(dec(b.dir), name);
      if (nodes.has(p) && b.taken === 'ask') throw new Refused('exists');
      if (nodes.has(p) && b.taken === 'both') p = free(p);
      const id = crypto.randomBytes(12).toString('hex');
      f.uploads.set(id, { p, size: b.size, stamp: b.stamp, got: Buffer.alloc(0) });
      return { upload: id, part: 8 * 1024 * 1024, name: path.basename(p) };
    },
    upload_finish: (b) => {
      const u = f.uploads.get(b.upload);
      if (!u) throw new Refused('not_found');
      if (u.got.length !== u.size) throw new Refused('offset', { at: u.got.length });
      const was = nodes.get(u.p);
      const stamp = b.stamp || u.stamp;
      if (stamp && was && stampOf(was) !== stamp) throw new Refused('stale');
      if (was) toBin(u.p);
      f.uploads.delete(b.upload);
      f.put(u.p, u.got);
      return { id: enc(path.basename(u.p)), stamp: stampOf(nodes.get(u.p)) };
    },
    upload_cancel: (b) => { if (!f.uploads.delete(b.upload)) throw new Refused('not_found'); return {}; },
    find: (b) => { const id = crypto.randomBytes(6).toString('hex'); f.searches.set(id, b); return { search: id }; },
    find_go: (b) => {
      const s = f.searches.get(b.search);
      if (!s) throw new Refused('not_found');
      const d = dec(s.dir);
      const found = under(d).filter((p) => p !== d && path.basename(p).toLowerCase().includes(s.text.toLowerCase()))
        .map((p) => ({ ...entry(p, false), dir: enc(path.dirname(p)), where: path.relative(d, path.dirname(p)) }));
      return { found, seen: under(d).length, done: true, over: 'end', left: { denied: 0, depth: 0, long: 0, made_up: 0, hidden: 0 } };
    },
    find_stop: () => ({}),
    paste: (b) => { const id = crypto.randomBytes(6).toString('hex'); f.jobs.set(id, b); return { job: id }; },
    paste_go: (b) => {
      const j = f.jobs.get(b.job);
      if (!j) throw new Refused('not_found');
      f.jobs.delete(b.job);
      const r = many(j, (p) => {
        const to = path.join(dec(j.to), path.basename(p));
        need(p);
        if (j.move) { if (nodes.has(to)) throw new Refused('exists'); move(p, to); return; }
        const t = nodes.has(to) ? free(to) : to;
        for (const x of under(p)) nodes.set(t + x.slice(p.length), { ...nodes.get(x) });
      });
      return { state: 'done', at: j.ids.length, of: j.ids.length, files: j.ids.length, bytes: 0, all: 0, skipped: [], ...r };
    },
    paste_stop: () => ({}),
  };
  const VIEW = new Set(['start', 'bye', 'list', 'rights', 'find', 'find_go', 'find_stop', 'bin', 'text', 'download', 'zip', 'has_bin', 'root_on', 'root_off']);

  const json = (res, status, body) => { if (res.destroyed) return; const s = JSON.stringify(body); res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(s) }); res.end(s); };
  const refuse = (res, code, more = {}) => json(res, STATUS[code] || 409, { ok: false, error: code, ...more });

  /** One request below BASE. ref: the ticket it has to carry. */
  f.handle = (req, res, ref) => {
    const url = new URL(req.url, 'http://x');
    const p = url.pathname.slice(BASE.length);
    f.queries.push(req.url);
    f.live.add(res);
    res.on('close', () => f.live.delete(res));
    const chunks = [];
    req.on('error', () => {});
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks);
      const given = req.headers['x-gc-remote-ref'];
      f.refs.add(given);
      if (f.over || !ref(given)) return refuse(res, f.over || 'ended');
      const asRoot = (v) => { if (v === 'root' && !f.root) throw new Refused('root_over'); return v === 'root'; };
      try {
        if (p === '/do' && req.method === 'POST') {
          const b = JSON.parse(raw.toString('utf8'));
          f.ops.push({ ...b, ...(b.password !== undefined ? { password: true } : {}) });
          if (f.onOp && f.onOp(b, res)) return undefined;
          if (!Object.hasOwn(ops, b.op)) throw new Refused('invalid');
          if (f.mode !== 'control' && !VIEW.has(b.op)) throw new Refused('read_only');
          return json(res, 200, { ok: true, ...ops[b.op](b, asRoot(b.as)) });
        }
        const up = /^\/upload\/([0-9a-f]{24})$/.exec(p);
        if (up && req.method === 'PUT') {
          asRoot(url.searchParams.get('as'));
          const u = f.uploads.get(up[1]);
          if (!u) throw new Refused('not_found');
          const from = Number(url.searchParams.get('at'));
          f.parts.push({ at: from, n: raw.length });
          const what = f.onPart ? f.onPart(f.parts.length, { req, res }) : undefined;
          if (what === 'drop') return req.socket.destroy();
          if (what && what.status) return refuse(res, what.code);
          if (from !== u.got.length) throw new Refused('offset', { at: u.got.length });
          u.got = Buffer.concat([u.got, raw]);
          if (what === 'lose') return req.socket.destroy();
          return json(res, 200, { ok: true, at: u.got.length });
        }
        const down = /^\/download\/([0-9a-f]{24})$/.exec(p);
        if (down && req.method === 'GET') {
          asRoot(url.searchParams.get('as'));
          const d = f.keys.get(down[1]);
          if (!d) throw new Refused('not_found');
          f.keys.delete(down[1]);
          f.downloads += 1;
          if (f.onDownload && f.onDownload(f.downloads, res, d.data)) return undefined;
          res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-length': d.data.length, 'content-disposition': 'attachment; filename="../../x"' });
          return res.end(d.data);
        }
        return json(res, 404, { error: 'Not found' });
      } catch (e) {
        if (e instanceof Refused) return refuse(res, e.code, e.more);
        return json(res, 500, { ok: false, error: 'failed' });
      }
    });
  };
  return f;
}

module.exports = { filesDevice, BASE, enc, dec };
