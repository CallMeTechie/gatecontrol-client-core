'use strict';

/**
 * GateControl – a folder of the app that only administrators can change (everybody may read it)
 *
 *   adminDir('GateControl Pro Update')   C:\Program Files\GateControl Pro Update, made with its rights when it is not there
 *   personDir('GateControl Pro Tresor')  a folder in such a folder that only the person signed in may read (and administrators);
 *                                        { make: false }: null when there is none yet
 *   openedDir('GateControl Pro Dateien', temp)   `temp`, or such a folder when the app runs as another Windows user
 *   onlyAdmins(dir)                      is that so for a folder somebody else has made?
 *   hold(file)                           → release(): until then nobody can write to the file, replace or delete it
 *
 * In „Program Files“ only administrators can make a folder. The rights are given with the call that makes it, there is no
 * moment without them. One that is there already is used only when its owner and rights are as we make them and it is no
 * link; else another name is taken.
 */

const fs = require('fs');
const path = require('path');
const { programFolders, systemDll } = require('./windows-paths');

const W = path.win32;
const READ = '0x1200a9';
// protected from the rights of the folder above; SYSTEM and administrators everything, users read, and an owner no more
// than that (else whoever owns a file may change its rights)
const RIGHTS = `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;${READ};;;BU)(A;OICI;${READ};;;OW)`;
const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9 -]{0,60}$/;

function loadApi(k = null) {
  const koffi = k || require('koffi');
  const kernel = koffi.load(systemDll('kernel32.dll'));
  const adv = koffi.load(systemDll('advapi32.dll'));
  const toSd = adv.func('bool __stdcall ConvertStringSecurityDescriptorToSecurityDescriptorW(const char16_t *text, uint32_t rev, _Out_ void **sd, _Out_ uint32_t *size)');
  const toText = adv.func('bool __stdcall ConvertSecurityDescriptorToStringSecurityDescriptorW(void *sd, uint32_t rev, uint32_t info, _Out_ void **text, _Out_ uint32_t *len)');
  const getInfo = adv.func('uint32_t __stdcall GetNamedSecurityInfoW(const char16_t *name, int type, uint32_t info, void *owner, void *group, void *dacl, void *sacl, _Out_ void **sd)');
  const SA = koffi.struct({ nLength: 'uint32_t', lpSecurityDescriptor: 'void *', bInheritHandle: 'int' });
  const makeDir = kernel.func('__stdcall', 'CreateDirectoryW', 'bool', ['const char16_t *', koffi.pointer(SA)]);
  const lastError = kernel.func('uint32_t __stdcall GetLastError()');
  const free = kernel.func('void * __stdcall LocalFree(void *p)');
  const openFile = kernel.func('intptr_t __stdcall CreateFileW(const char16_t *name, uint32_t access, uint32_t share, void *sa, uint32_t how, uint32_t flags, void *template)');
  const close = kernel.func('bool __stdcall CloseHandle(intptr_t h)');
  return {
    /** → 0 | the error of Windows (183: it is there) */
    makeDir(dir, rights) {
      const sd = [null];
      if (!toSd(rights, 1, sd, [0])) throw new Error('rights not understood');
      try { return makeDir(dir, { nLength: koffi.sizeof(SA), lpSecurityDescriptor: sd[0], bInheritHandle: 0 }) ? 0 : lastError() || 1; } finally { free(sd[0]); }
    },
    /** Owner, group and rights as text (SDDL) */
    rights(dir) {
      const sd = [null];
      if (getInfo(dir, 1, 7, null, null, null, null, sd) !== 0) return null;
      const s = [null];
      try { return toText(sd[0], 1, 7, s, [0]) ? koffi.decode(s[0], 'char16_t', -1) : null; } finally { if (s[0]) free(s[0]); free(sd[0]); }
    },
    /** Open for reading; others may read as well, nothing else → release() | the error of Windows */
    hold(file) {
      const h = openFile(file, 0x80000000, 1, null, 3, 0, null);
      if (Number(h) === -1 || Number(h) === 0) return lastError() || 1;
      return () => { close(h); };
    },
  };
}

/** Are these the rights we give, or stricter ones? */
function isOurs(sddl) {
  const m = /^O:(BA|SY)G:[^:]*?D:([A-Z]*)((?:\([^)]*\))*)(?:S:.*)?$/.exec(String(sddl || ''));
  if (!m || !m[2].startsWith('P')) return false;
  const aces = m[3].match(/\([^)]*\)/g) || [];
  return aces.length > 0 && aces.every((a) => {
    const [type, , rights, , , who] = a.slice(1, -1).split(';');
    return type === 'A' && (who === 'SY' || who === 'BA' || rights === READ);
  });
}

/** Is this a folder (no link) that only administrators can change? */
function onlyAdmins(dir, { api = null, io = fs } = {}) {
  const st = io.lstatSync(dir);
  return st.isDirectory() && !st.isSymbolicLink() && isOurs((api || loadApi()).rights(dir));
}

const cache = new Map();

/** → the folder; throws when there is none only administrators can change. Not Windows (development, tests): null. */
function adminDir(name, { platform = process.platform, api = null, programs = null, io = fs } = {}) {
  if (platform !== 'win32') return null;
  if (!NAME_RE.test(name)) throw new TypeError('adminDir: name');
  if (!api && cache.has(name)) return cache.get(name);
  const a = api || loadApi();
  const root = (programs || programFolders())[0];
  if (!root) throw new Error('„Program Files“ unknown');
  let why = '';
  for (let i = 1; i <= 5; i++) {
    const dir = W.join(root, i === 1 ? name : `${name} ${i}`);
    const err = a.makeDir(dir, RIGHTS);
    if (err !== 0 && err !== 183) { why = `error ${err}`; break; }
    let st = null;
    try { st = io.lstatSync(dir); } catch { /* gone again */ }
    if (st && st.isDirectory() && !st.isSymbolicLink() && isOurs(a.rights(dir))) {
      if (!api) cache.set(name, dir);
      return dir;
    }
    why = 'rights are not ours';
  }
  throw new Error(`no folder for „${name}“ (${why})`);
}

/** Is there a folder of this name already, whoever made it? */
function exists(name, { programs = null, io = fs } = {}) {
  const root = (programs || programFolders())[0];
  for (let i = 1; root && i <= 5; i++) {
    try { io.lstatSync(W.join(root, i === 1 ? name : `${name} ${i}`)); return true; } catch { /* not this one */ }
  }
  return false;
}

const SID_RE = /^S-1(-\d+){2,15}$/;
/** As RIGHTS, and instead of everybody only this account may read; files and folders made in it later get the same. */
const rightsFor = (sid) => `O:BAG:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;${READ};;;${sid})(A;OICI;${READ};;;OW)`;

/**
 * → <adminDir(name)>\\<SID of the person signed in>. Each person has an own one: the app may run for several at a time. Throws
 * when it cannot be had; not Windows: null.
 */
function personDir(name, { make = true, platform = process.platform, sid = null, api = null, io = fs, ...more } = {}) {
  if (platform !== 'win32') return null;
  if (!make && !exists(name, { io, ...more })) return null;
  const who = sid || require('./user-folders').sessionSid();
  if (!SID_RE.test(String(who))) throw new Error('the person signed in is not known');
  const dir = W.join(adminDir(name, { platform, api, io, ...more }), who);
  const err = (api || loadApi()).makeDir(dir, rightsFor(who));
  const st = err === 0 || err === 183 ? io.lstatSync(dir) : null;
  if (!st || !st.isDirectory() || st.isSymbolicLink()) throw new Error(`no folder for the person in „${name}“ (error ${err})`);
  return dir;
}

/**
 * Where copies lie that the person opens from the app: the temp folder `temp`, as ever. When the app runs as another Windows
 * user (the password of another account at the question of Windows), the person could not read them there: then a folder of
 * their own as personDir(name). When that cannot be had it stays the temp folder, and opening says that it did not work.
 */
function openedDir(name, temp, { runAs = () => require('./session-user').runAs(), log = null, ...more } = {}) {
  let other = false;
  try { other = runAs().differs === true; } catch { /* not known */ }
  if (!other) return temp;
  try { return personDir(name, more) || temp; } catch (err) { log?.warn(`Folder for opened files: ${err.message}`); return temp; }
}

const IN_USE = [32, 33]; // ERROR_SHARING_VIOLATION, ERROR_LOCK_VIOLATION

/** → release(). Throws when the file cannot be held; code EBUSY: somebody has it open for writing, or lets nobody else in. */
function hold(file, { platform = process.platform, api = null } = {}) {
  if (platform !== 'win32') return () => {};
  const release = (api || loadApi()).hold(file);
  if (typeof release !== 'function') throw Object.assign(new Error(IN_USE.includes(release) ? 'file is in use' : `error ${release}`), { code: IN_USE.includes(release) ? 'EBUSY' : 'EHOLD' });
  return release;
}

module.exports = { adminDir, personDir, openedDir, hold, isOurs, onlyAdmins, RIGHTS };
