'use strict';

// gc-files-helper.exe for the tests: the same protocol (files-helper/PROTOCOL.md) in Node, as a process of its own.
//   node user-files-fake.js [launch]     GC_FAKE_DOWNLOADS=<folder>  GC_FAKE=<how it misbehaves>
// In code: options(folder, fake?) → { exe, spawn } for new UserFiles(…).

const fs = require('node:fs');
const path = require('node:path');

function options(downloads, fake = '') {
  const env = { GC_FAKE_DOWNLOADS: downloads, GC_FAKE: fake, ELECTRON_RUN_AS_NODE: '1' };
  return { exe: process.execPath, spawn: (exe, args, o) => require('node:child_process').spawn(exe, [__filename, ...args], { ...o, env }) };
}
module.exports = { options };
if (require.main !== module) return;

const DOWNLOADS = process.env.GC_FAKE_DOWNLOADS;
const FAKE = process.env.GC_FAKE;
const frame = (kind, b) => { const h = Buffer.alloc(5); h.writeUInt32LE(b.length + 1); h[4] = kind.charCodeAt(0); fs.writeSync(1, Buffer.concat([h, b])); };
const say = (o) => frame('J', Buffer.from(JSON.stringify(o)));
const chosen = new Map();
const outs = new Map();
const saved = new Map();
let next = 0;
const no = (code) => { throw Object.assign(new Error(code), { fake: code }); };

function choose(paths) {
  const items = [];
  const skipped = { links: [], denied: [], other: [], more: 0 };
  const take = (p, folders, link) => { const st = fs.statSync(p); chosen.set(++next, { p, size: st.size, m: st.mtimeMs }); items.push({ n: next, name: path.basename(p), size: st.size, folders, link }); };
  const walk = (d, folders) => {
    const l = fs.readdirSync(d).sort();
    if (!l.length) items.push({ n: null, folders, link: null });
    for (const n of l) {
      const p = path.join(d, n);
      const st = fs.lstatSync(p);
      if (st.isSymbolicLink()) skipped.links.push([...folders, n].join('/')); else if (st.isDirectory()) walk(p, [...folders, n]); else take(p, folders, null);
    }
  };
  for (const p of paths) {
    if (!fs.existsSync(p)) { skipped.denied.push(path.basename(p)); continue; }
    const link = fs.lstatSync(p).isSymbolicLink() ? fs.realpathSync(p) : null;
    if (fs.statSync(p).isDirectory()) { const at = items.length; walk(p, [path.basename(p)]); if (items[at]) items[at].link = link; } else take(p, [], link);
  }
  return { items, skipped };
}
const same = (c) => { try { const st = fs.statSync(c.p); return st.size === c.size && st.mtimeMs === c.m; } catch { return false; } };

function work(m, data) {
  const c = chosen.get(m.n);
  const o = outs.get(m.n);
  switch (m.op) {
    case 'choose': {
      const r = choose(m.paths);
      if (FAKE === 'path-name') r.items[0].name = '..\\..\\x';
      if (FAKE === 'extra') for (const i of r.items) { i.link = 'L'.repeat(3e6); i.extra = 'x'; }
      if (FAKE === 'huge') {
        const folders = Array.from({ length: 60 }, () => 'n'.repeat(1000));
        for (let i = 0; i < 400; i++) say({ r: m.r, more: true, items: [{ n: ++next, name: 'a', size: 1, folders, link: null }] });
      }
      if (FAKE === 'slow') {
        r.items.forEach((x, i) => setTimeout(() => say({ r: m.r, more: true, items: [x] }), 150 * (i + 1)));
        setTimeout(() => say({ r: m.r, skipped: r.skipped }), 150 * (r.items.length + 1));
        return null;
      }
      if (FAKE === 'alive') { // a slow drive: only at the end the items; what else is asked waits
        busy = [];
        const beat = setInterval(() => say({ r: m.r, alive: true }), 150);
        setTimeout(() => {
          clearInterval(beat);
          say({ r: m.r, more: true, items: r.items });
          say({ r: m.r, skipped: r.skipped });
          const later = busy;
          busy = null;
          for (const f of later) f();
        }, 1200);
        return null;
      }
      if (FAKE === 'alive-ever') { busy = []; setInterval(() => say({ r: m.r, alive: true }), 100); return null; }
      if (FAKE === 'parts-ever') { busy = []; setInterval(() => say({ r: m.r, more: true, items: [{ n: ++next, name: 'a', size: 1, folders: [], link: null }] }), 100); return null; }
      if (FAKE === 'empty-parts') { setInterval(() => say({ r: m.r, more: true, items: [] }), 50); return null; }
      if (r.items.length) say({ r: m.r, more: true, items: r.items });
      return { skipped: r.skipped };
    }
    case 'open': if (!c) no('invalid'); if (!same(c)) no('local_changed'); return { size: c.size };
    case 'read': {
      const b = Buffer.alloc(FAKE === 'short-read' ? m.len - 1 : m.len);
      const h = fs.openSync(c.p, 'r');
      const n = fs.readSync(h, b, 0, b.length, m.at);
      fs.closeSync(h);
      if (n < b.length) no('local_changed');
      const r = Buffer.alloc(8);
      r.writeBigUInt64LE(BigInt(m.r));
      frame('D', Buffer.concat([r, b]));
      return null;
    }
    case 'close': return { same: !!c && same(c) };
    case 'forget': chosen.delete(m.n); return {};
    case 'begin': {
      fs.mkdirSync(DOWNLOADS, { recursive: true });
      const tmp = path.join(DOWNLOADS, `gc-${require('node:crypto').randomBytes(12).toString('hex')}.gcpart`);
      fs.writeFileSync(tmp, '', { flag: 'wx' });
      outs.set(++next, tmp);
      return { n: next, room: FAKE === 'full' ? 1000 : 1e12, nameMax: 100 };
    }
    case 'write': if (FAKE === 'dies') process.exit(1); fs.appendFileSync(o, data); return {};
    case 'finish': {
      const to = path.join(DOWNLOADS, m.name);
      if (fs.existsSync(to)) return { taken: true };
      fs.renameSync(o, to);
      outs.delete(m.n);
      saved.set(m.n, to);
      return { marked: FAKE !== 'unmarked' };
    }
    case 'drop': if (FAKE === 'kept') return { kept: true }; if (o || saved.has(m.n)) fs.rmSync(o || saved.get(m.n), { force: true }); outs.delete(m.n); saved.delete(m.n); return { kept: false };
    case 'show': fs.writeFileSync(path.join(DOWNLOADS, '..', 'shown.txt'), saved.get(m.n)); return { shown: true };
    default: return no('invalid');
  }
}

if (FAKE === 'silent') { setInterval(() => {}, 1000); return; }
if (FAKE === 'not_safe' || FAKE === 'no_shell') { say({ event: 'error', code: FAKE, detail: 'Ebene 0' }); process.exit(3); }
if (process.argv[2] === 'launch') say({ event: 'launched', pid: process.pid, level: 8192, sameUser: true });
say({ event: 'ready', protocol: 1, pid: FAKE === 'other-pid' ? 1 : process.pid });

let buf = Buffer.alloc(0);
let write = null;
let busy = null;
process.stdin.on('data', (d) => {
  buf = Buffer.concat([buf, d]);
  while (buf.length >= 4 && buf.length >= 4 + buf.readUInt32LE(0)) {
    const n = buf.readUInt32LE(0);
    const kind = String.fromCharCode(buf[4]);
    const body = Buffer.from(buf.subarray(5, 4 + n));
    buf = buf.subarray(4 + n);
    let m;
    if (kind === 'D') { m = write; write = null; } else {
      m = JSON.parse(body.toString('utf8'));
      if (m.op === 'write') { write = m; continue; }
    }
    if (busy) { busy.push(() => answer(m, body)); continue; }
    answer(m, body);
  }
});
function answer(m, body) {
  let a;
  try { a = work(m, body); } catch (e) { a = { error: e.fake || 'local_denied' }; }
  if (a) say({ ...a, r: FAKE === 'wrong-number' && m.op === 'begin' ? 99999 : m.r });
}
process.stdin.on('end', () => { for (const o of outs.values()) fs.rmSync(o, { force: true }); process.exit(0); });
