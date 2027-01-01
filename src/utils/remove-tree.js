'use strict';

const fs = require('fs');
const path = require('path');
const { systemDll } = require('./windows-paths');

/**
 * Removes a folder of the app, also where the person's other programs may write (%TEMP%), and nothing else: a link (also a
 * junction) goes itself, what it leads to is never touched. The app has more rights than those programs.
 *
 *   removeBelow(tempDir(), folder)      the same for something in such a folder
 *   removeTree('C:\\…\\Temp', ['gatecontrol-drive', 'vault'])   → true: it is gone (or was not there)
 *
 * The folder given first is taken as it is; everything below it is looked at on each level. On Windows every single thing is
 * opened without following links, and removed only when what was opened lies where it was looked for. So it does not matter
 * what is exchanged between looking and removing. Synchronous, throws nothing; false: something is in use or not ours to remove.
 */
const DEPTH = 20;
const STEP = 200;

let api;
function loadApi() {
  if (api) return api;
  const koffi = require('koffi');
  const k = koffi.load(systemDll('kernel32.dll'));
  const open = k.func('intptr_t __stdcall CreateFileW(const char16_t *name, uint32_t access, uint32_t share, void *sa, uint32_t how, uint32_t flags, void *template)');
  const close = k.func('bool __stdcall CloseHandle(intptr_t h)');
  const finalPath = k.func('uint32_t __stdcall GetFinalPathNameByHandleW(intptr_t h, void *buf, uint32_t len, uint32_t flags)');
  const set = k.func('bool __stdcall SetFileInformationByHandle(intptr_t h, int what, void *info, uint32_t size)');
  api = {
    remove(file) {
      // DELETE | FILE_READ_ATTRIBUTES; shared with everybody; OPEN_EXISTING; BACKUP_SEMANTICS (folders) | OPEN_REPARSE_POINT
      const h = open(path.win32.toNamespacedPath(file), 0x10080, 7, null, 3, 0x02200000, null);
      if (Number(h) === -1 || Number(h) === 0) return false;
      try {
        const buf = Buffer.alloc(65536);
        const n = finalPath(h, buf, buf.length / 2, 0);
        if (n === 0 || n >= buf.length / 2) return false;
        const at = buf.toString('utf16le', 0, n * 2).replace(/^\\\\\?\\UNC\\/i, '\\\\').replace(/^\\\\\?\\/, '');
        if (at.toLowerCase() !== file.toLowerCase()) return false;
        // FileDispositionInfoEx: DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE (Windows 10 1809, NTFS); else the old way
        const ex = Buffer.alloc(4);
        ex.writeUInt32LE(0x13);
        return set(h, 21, ex, 4) || set(h, 4, Buffer.from([1]), 1);
      } finally { close(h); }
    },
  };
  return api;
}

function removeOne(file, folder) {
  try {
    if (process.platform === 'win32') return loadApi().remove(file);
    if (folder) fs.rmdirSync(file); else fs.unlinkSync(file);
    return true;
  } catch { return false; }
}

const look = (file) => { try { return fs.lstatSync(file); } catch (err) { return err.code === 'ENOENT' ? null : undefined; } };

/**
 * @param {string} base - is there, and is not looked at itself
 * @param {string[]} names - the way from there to what goes
 * @returns {boolean}
 */
function removeTree(base, names) {
  if (!names.length || names.some((n) => !n || n === '.' || n === '..' || /[\\/\0]/.test(n))) return false;
  let root;
  try { root = fs.realpathSync.native(base); } catch (err) { return err.code === 'ENOENT'; }
  const real = (st) => st.isDirectory() && !st.isSymbolicLink();

  let at = root;
  for (const name of names.slice(0, -1)) {
    at = path.join(at, name);
    const st = look(at);
    if (!st) return st === null;
    if (!real(st)) return removeOne(at, false);
  }
  const walk = (file, depth) => {
    const st = look(file);
    if (!st) return st === null;
    if (!real(st)) return removeOne(file, false);
    if (depth >= DEPTH) return false;
    let list;
    try { list = fs.readdirSync(file); } catch { return false; }
    let all = true;
    for (const name of list) if (!walk(path.join(file, name), depth + 1)) all = false;
    return all && removeOne(file, true);
  };
  return walk(path.join(at, names.at(-1)), 0);
}

/** The same for something in the app's own folder `top`, whose parent is taken as it is: removeBelow(tempDir(), file). */
function removeBelow(top, file = top) {
  const inside = path.relative(top, file);
  return removeTree(path.dirname(top), [path.basename(top), ...(inside ? inside.split(path.sep) : [])]);
}

/**
 * The same for a folder with many files: the app can do other things in between. Synchronous for the first STEP files.
 * `ended`: stop, somebody else removes the rest.
 */
async function removeMany(top, { ended = () => false } = {}) {
  const files = [];
  const list = (dir, depth) => {
    let entries = [];
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { /* there is none */ }
    for (const e of entries) {
      if (e.isDirectory() && depth < DEPTH) list(path.join(dir, e.name), depth + 1); else files.push(path.join(dir, e.name));
    }
  };
  list(top, 1);
  for (let i = 0; i < files.length; i++) {
    if (i > 0 && i % STEP === 0) await new Promise((r) => { setImmediate(r); });
    if (ended()) return false;
    removeBelow(top, files[i]);
  }
  return removeBelow(top);
}

module.exports = { removeTree, removeBelow, removeMany };
