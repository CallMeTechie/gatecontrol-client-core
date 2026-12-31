'use strict';

/**
 * GateControl – files of SSH sessions („Fernzugriff“): the side of this PC (no network, no UI)
 *
 *   windowsName(name)          a name of the device as a harmless name of Windows → { name, changed }
 *   collect(paths)             what the person chose, folders with what is in them → { items, skipped }
 *   openChosen(item)           a chosen file, opened and proven to be the one that was chosen
 *   new Saver({ dir }).begin() one download into „Downloads“: provisional name, mark „from the internet“, final name
 *
 * The app runs as administrator, the folders it reads and writes here belong to a person without these rights. So:
 * links below a chosen folder (symlinks, junctions, mounted volumes) are never followed but named, a file that was
 * swapped after it was chosen is not read, nothing is ever written over, and a „Downloads“ that leads into a folder of
 * Windows or of installed programs is refused.
 */

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const fault = (code, cause) => Object.assign(new Error(code), { code }, cause ? { cause } : {});

// ─── names ───

const NAME_MAX = 255; // UTF-16 units, NTFS
const PATH_MAX = 259; // with more the Explorer cannot open or delete a file
// what Windows forbids, what nobody sees and what turns the writing direction (photo<turn>gpj.exe)
const BAD_RE = /[<>:"/\\|?*]|[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\ufff9-\ufffb]/gu;
// device names count with every ending, also „CON .txt“
const DEVICE_RE = /^(?:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])[ ]*(?:\.|$)/i;
// the Explorer acts on these when it only shows the folder (icons and libraries of other computers), or opens another place
const SHELL_RE = /\.(?:lnk|url|scf|local|library-ms|searchconnector-ms|search-ms|settingcontent-ms|pif|\{[0-9a-f-]{36}\})$/i;

/** Cut to `max` units without halving a character. */
function cut(s, max) {
  if (s.length <= max) return s;
  let out = s.slice(0, Math.max(0, max));
  if (/[\ud800-\udbff]$/.test(out)) out = out.slice(0, -1);
  return out;
}

/** The ending with its dot („.gz“), or ''. A name that only begins with a dot has none. */
function endingOf(name) {
  const at = name.lastIndexOf('.');
  return at > 0 && name.length - at <= 21 && !name.slice(at).includes(' ') ? name.slice(at) : '';
}

/** Dots and spaces at the end: Windows would drop them, and the name would be another one. */
const closeEnd = (s) => {
  let n = s.length;
  while (n > 0 && (s[n - 1] === '.' || s[n - 1] === ' ')) n -= 1;
  return s.slice(0, n) + '_'.repeat(s.length - n);
};

/** `name` in at most `max` units, the ending stays; extra: goes before the ending („ (2)“). */
function fitName(name, max, extra = '') {
  const end = endingOf(name);
  const base = name.slice(0, name.length - end.length);
  const room = max - extra.length - end.length;
  if (base.length <= room) return base + extra + end;
  if (room < 1) return cut(base, Math.max(1, max - extra.length)) + extra;
  const short = cut(base, room);
  return (end || extra ? short : closeEnd(short)) + extra + end;
}

/** A name of the device → { name, changed }: always one single harmless name, never a path. */
function windowsName(raw) {
  const given = typeof raw === 'string' ? raw : '';
  let s = closeEnd(given.replace(BAD_RE, '_'));
  if (!s.trim()) s = '_';
  if (DEVICE_RE.test(s)) s = '_' + s;
  if (SHELL_RE.test(s) || /^desktop\.ini$/i.test(s)) s += '.download';
  s = fitName(s, NAME_MAX);
  return { name: s, changed: s !== given };
}

// ─── what the person chose ───

const ITEMS_MAX = 20000;
const DEPTH_MAX = 60; // the server takes 64

const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino;
const real = (p) => new Promise((ok, no) => { fs.realpath.native(p, (e, r) => (e ? no(e) : ok(r))); });

/**
 * Files and folders the person chose → { items, skipped }.
 * items: { path, name, size, folders: ['a', 'b'], dev, ino, mtimeNs }, an empty folder as { path: null, folders }.
 * skipped: { links: [name], denied: [name], other: [name], more }: named, neither followed nor sent; `more`: how many
 * beyond the ones listed. Too many entries: too_many, nothing is taken.
 */
async function collect(paths, { max = ITEMS_MAX, listed = 50 } = {}) {
  const items = [];
  const skipped = { links: [], denied: [], other: [], more: 0 };
  let seen = 0;
  const skip = (kind, folders, name) => {
    if (skipped.links.length + skipped.denied.length + skipped.other.length >= listed) skipped.more += 1;
    else skipped[kind].push([...folders, name].join('/'));
  };
  const take = (p, name, st, folders) => items.push({ path: p, name, size: Number(st.size), folders, dev: st.dev, ino: st.ino, mtimeNs: st.mtimeNs });

  async function walk(dir, folders) {
    const above = folders.slice(0, -1);
    const own = folders[folders.length - 1];
    let list;
    try {
      // still the folder that was listed, not a junction somebody put there meanwhile
      if (await real(dir) !== dir) { skip('links', above, own); return; }
      list = await fs.promises.readdir(dir);
    } catch { skip('denied', above, own); return; }
    if (!list.length) { items.push({ path: null, name: null, size: 0, folders }); return; }
    for (const name of list.sort()) {
      if (++seen > max) throw fault('too_many');
      const p = path.join(dir, name);
      let st;
      try { st = await fs.promises.lstat(p, { bigint: true }); } catch { skip('denied', folders, name); continue; }
      if (st.isSymbolicLink()) skip('links', folders, name); // on Windows also junctions and mounted volumes
      else if (st.isFile()) take(p, name, st, folders);
      else if (st.isDirectory() && folders.length < DEPTH_MAX) await walk(p, [...folders, name]);
      else skip('other', folders, name);
    }
  }

  for (const chosen of paths) {
    if (typeof chosen !== 'string' || !path.isAbsolute(chosen)) throw fault('invalid');
    if (++seen > max) throw fault('too_many');
    const name = path.basename(chosen) || chosen.replace(/[^A-Za-z0-9]/g, '') || 'PC';
    let at;
    let st;
    // what was chosen itself may be a link: that is what the person wanted. Below it none is followed
    try { at = await real(chosen); st = await fs.promises.lstat(at, { bigint: true }); } catch { skip('denied', [], name); continue; }
    if (st.isDirectory()) await walk(at, [name]);
    else if (st.isFile()) take(at, name, st, []);
    else skip('other', [], name);
  }
  return { items, skipped };
}

/** Is the open file the one that was chosen, unchanged, and does its path still lead to it without a link? */
async function stillChosen(handle, item) {
  const st = await handle.stat({ bigint: true });
  if (!st.isFile() || !sameFile(st, item) || Number(st.size) !== item.size || st.mtimeNs !== item.mtimeNs) return false;
  if (await real(item.path) !== item.path) return false;
  const there = await fs.promises.lstat(item.path, { bigint: true });
  return there.isFile() && sameFile(there, item);
}

/** A chosen file for reading → FileHandle. local_changed: it is another one by now, or was written to. */
async function openChosen(item) {
  let h;
  try {
    // never a pipe or a device: opening one could wait for ever
    if (!(await fs.promises.lstat(item.path)).isFile()) throw fault('local_changed');
    h = await fs.promises.open(item.path, 'r');
  } catch (e) { throw e.code === 'local_changed' ? e : fault(e.code === 'ENOENT' ? 'local_changed' : 'local_denied', e); }
  if (await stillChosen(h, item).catch(() => false)) return h;
  await h.close().catch(() => {});
  throw fault('local_changed');
}

// ─── downloads ───

const PART_RE = /^gc-[0-9a-f]{24}\.gcpart$/;
const PART_OLD_MS = 24 * 60 * 60 * 1000;
const ZONE = '[ZoneTransfer]\r\nZoneId=3\r\n'; // 3: internet. Neither address nor name of the server in it

const localCode = (e) => (e && (e.code === 'ENOSPC' || e.code === 'EDQUOT') ? 'local_space' : 'local_denied');
const asLocal = (e) => (e && (e.code === 'local_denied' || e.code === 'stopped') ? e : fault(localCode(e), e));

/** „From the internet“, as a browser marks it → was it possible (FAT has no place for it)? */
async function markInternet(file, platform = process.platform) {
  if (platform !== 'win32') return false;
  try { await fs.promises.writeFile(`${file}:Zone.Identifier`, ZONE); return true; } catch { return false; }
}

/** Does `dir` lie in a folder of Windows or of installed programs? Only an attack makes „Downloads“ lead there. */
function isSystemDir(dir, env = process.env) {
  const low = (p) => path.win32.normalize(p).replace(/^\\\\\?\\/, '').toLowerCase().replace(/\\+$/, '') + '\\';
  return ['SystemRoot', 'windir', 'ProgramFiles', 'ProgramFiles(x86)', 'ProgramW6432', 'ProgramData']
    .map((k) => env[k]).filter(Boolean).some((r) => low(dir).startsWith(low(r)));
}

/** A virus scanner may hold a new file for a moment. */
async function patiently(fn) {
  for (let i = 0; ; i++) {
    try { return await fn(); } catch (e) {
      if (i >= 6 || !['EPERM', 'EACCES', 'EBUSY'].includes(e.code)) throw e;
      await new Promise((r) => { setTimeout(r, 100 * 2 ** i); });
    }
  }
}

const unlinkSoon = (p) => patiently(() => fs.promises.unlink(p)).catch(() => {});

class Saver {
  /**
   * @param {object} o
   * @param {() => string} o.dir - „Downloads“ of the person signed in
   * @param {(file: string) => Promise<boolean>} [o.mark] - marks a file as from the internet
   * @param {string} [o.platform] / {object} [o.env] / {() => number} [o.now] - tests
   */
  constructor({ dir, mark = null, platform = process.platform, env = process.env, now = Date.now }) {
    Object.assign(this, { dir, platform, env, now });
    this.mark = mark || ((f) => markInternet(f, platform));
    this.live = new Set();
  }

  /** What an app that ended in the middle left behind: only our own provisional names, only old ones. */
  async _sweep(dir) {
    const list = await fs.promises.readdir(dir).catch(() => []);
    for (const n of list.filter((x) => PART_RE.test(x) && !this.live.has(x)).slice(0, 100)) {
      const p = path.join(dir, n);
      const st = await fs.promises.lstat(p).catch(() => null);
      if (st && st.isFile() && this.now() - st.mtimeMs > PART_OLD_MS) await fs.promises.unlink(p).catch(() => {});
    }
  }

  /**
   * A new file → { write(chunk), finish(name) → { path, name, changed, marked }, drop() }.
   * drop(): cancelled or broken off, nothing stays.
   */
  async begin() {
    let dir;
    try {
      const want = this.dir();
      await fs.promises.mkdir(want, { recursive: true });
      dir = await real(want);
    } catch (e) { throw asLocal(e); }
    if (this.platform === 'win32' && isSystemDir(dir, this.env)) throw fault('local_denied');
    await this._sweep(dir);
    const part = `gc-${crypto.randomBytes(12).toString('hex')}.gcpart`;
    const tmp = path.join(dir, part);
    let h = null;
    let over = false;
    let marked = false;
    const drop = async () => {
      if (over) return;
      over = true;
      if (h) await h.close().catch(() => {});
      await unlinkSoon(tmp);
      this.live.delete(part);
    };
    this.live.add(part);
    try {
      h = await fs.promises.open(tmp, 'wx', 0o600);
      if (await real(tmp) !== tmp) throw fault('local_denied');
      marked = await this.mark(tmp); // before the first byte: it never lies there unmarked
    } catch (e) {
      if (!h) { over = true; this.live.delete(part); }
      await drop();
      throw asLocal(e);
    }
    return {
      drop,
      write: async (chunk) => {
        if (over) throw fault('stopped');
        try { await h.writeFile(chunk); } catch (e) { throw asLocal(e); }
      },
      finish: async (raw) => {
        if (over) throw fault('stopped');
        try {
          await h.sync().catch(() => {});
          await h.close();
          h = null;
          const given = windowsName(raw);
          const max = Math.min(NAME_MAX, Math.max(20, PATH_MAX - dir.length - 1));
          const name = await this._name(dir, tmp, given.name, max);
          over = true;
          this.live.delete(part);
          return { path: path.join(dir, name), name, changed: given.changed || given.name.length > max, marked };
        } catch (e) { await drop(); throw asLocal(e); }
      },
    };
  }

  /**
   * tmp gets its name, or „name (2)“ … Renaming writes over on Windows, so the name is taken with an empty file first
   * („wx“ neither takes one that is there nor follows a link); only this file of ours is replaced.
   */
  async _name(dir, tmp, wanted, max) {
    for (let n = 1; n < 1000; n++) {
      const name = fitName(wanted, max, n === 1 ? '' : ` (${n})`);
      const p = path.join(dir, name);
      let mine;
      try { mine = await fs.promises.open(p, 'wx', 0o600); } catch (e) {
        // a folder of this name may say EPERM or EACCES
        if (await fs.promises.lstat(p).then(() => true, () => false)) continue;
        throw e;
      }
      await mine.close();
      try { await patiently(() => fs.promises.rename(tmp, p)); } catch (e) { await unlinkSoon(p); throw e; }
      return name;
    }
    throw fault('local_denied');
  }
}

module.exports = { windowsName, fitName, collect, openChosen, stillChosen, Saver, markInternet, isSystemDir, ITEMS_MAX, PART_RE, ZONE, fault };
