'use strict';

/**
 * "Im Ordner anzeigen" on Windows: select `file` in its folder, through the Explorer of the signed-in person.
 *
 * The apps run with requireAdministrator. Electron's shell.showItemInFolder() asks the running Explorer over COM and
 * reports nothing back; from the elevated process that can silently do nothing. So:
 *
 *   1. `SHOpenFolderAndSelectItems` (shell32, through koffi): opens the folder in the running Explorer and selects the
 *      very file, also when that folder was not open yet. It starts no window of its own. Only when this process is NOT
 *      elevated: in an elevated process the call would reach the person's Explorer (lower integrity) — it can return
 *      S_OK while nothing happens there, so there is nothing to fall back from, and parsing the path can load the
 *      person's shell extensions into this elevated process. Both are avoided by using it only without elevation.
 *   2. If that is not available or does nothing (`hr` < 0, no koffi): `explorer.exe /select,"<file>"`. It hands the
 *      folder to the running Explorer, but a folder that was not open yet is sometimes shown without a selection.
 *   3. If even that cannot be started: Electron's showItemInFolder().
 *
 *   const shell = explorerShell(require('electron').shell, { log });
 *   shell.showItemInFolder(file)   // the three steps above on Windows
 *   shell.openPath(dir)            // everything else as before
 */

const path = require('path');

const COINIT_APARTMENTTHREADED = 0x2;
const TOKEN_QUERY = 0x8;
const TokenElevation = 20;

let _select;
let _elevated; // isElevated() once // makeSelect() once (null when it cannot be loaded)

/**
 * shell32's SHOpenFolderAndSelectItems through koffi → `(winPath) => boolean` (true: the Explorer selected it), or null.
 * @param {object} [koffi] - the koffi module (tests); the real one by default
 */
function makeSelect(koffi = null) {
  try {
    const k = koffi || require('koffi');
    const ole = k.load('ole32.dll');
    const shell32 = k.load('shell32.dll');
    const coInit = ole.func('long __stdcall CoInitializeEx(void *pvReserved, uint32_t dwCoInit)');
    const fromPath = shell32.func('void* __stdcall ILCreateFromPathW(const char16_t *pszPath)');
    const openSelect = shell32.func('long __stdcall SHOpenFolderAndSelectItems(const void *pidlFolder, uint32_t cidl, const void *apidl, uint32_t dwFlags)');
    const ilFree = shell32.func('void __stdcall ILFree(void *pidl)');
    return (winPath) => {
      // the shell needs COM on this thread; an already initialised thread answers RPC_E_CHANGED_MODE, which is fine
      try { coInit(null, COINIT_APARTMENTTHREADED); } catch { /* already initialised */ }
      const pidl = fromPath(winPath);
      if (!pidl) return false;
      try {
        return openSelect(pidl, 0, null, 0) >= 0; // HRESULT ≥ 0: S_OK
      } finally {
        ilFree(pidl);
      }
    };
  } catch {
    return null;
  }
}

/**
 * Is this process running with administrator rights? koffi (advapi32) → true | false, or null when it cannot be told.
 * @param {object} [koffi] - the koffi module (tests)
 */
function isElevated(koffi = null) {
  try {
    const k = koffi || require('koffi');
    const kernel = k.load('kernel32.dll');
    const adv = k.load('advapi32.dll');
    const getProc = kernel.func('void* __stdcall GetCurrentProcess()');
    const openTok = adv.func('bool __stdcall OpenProcessToken(void *ProcessHandle, uint32_t DesiredAccess, _Out_ void **TokenHandle)');
    const getInfo = adv.func('bool __stdcall GetTokenInformation(void *TokenHandle, int TokenInformationClass, _Out_ void *TokenInformation, uint32_t TokenInformationLength, _Out_ uint32_t *ReturnLength)');
    const close = kernel.func('bool __stdcall CloseHandle(void *hObject)');
    const tok = [null];
    if (!openTok(getProc(), TOKEN_QUERY, tok) || !tok[0]) return null;
    try {
      const out = [0];
      const len = [0];
      if (!getInfo(tok[0], TokenElevation, out, 4, len)) return null; // TOKEN_ELEVATION: DWORD TokenIsElevated
      return out[0] !== 0;
    } finally {
      close(tok[0]);
    }
  } catch {
    return null;
  }
}

/**
 * Shows `file` selected in its folder → true when it was handed on.
 * @param {object} shell - Electron's shell (showItemInFolder as the last fallback)
 * @param {string} file - absolute path
 * @param {object} [o]
 * @param {string} [o.platform=process.platform]
 * @param {Function|null} [o.select] - SHOpenFolderAndSelectItems (tests); the loaded one by default
 * @param {boolean|null} [o.elevated] - is this process elevated? (tests); detected by default
 * @param {object} [o.koffi] - koffi for makeSelect (tests)
 * @param {Function} [o.spawn] - child_process.spawn (tests)
 * @param {object} [o.log]
 */
function revealItem(shell, file, { platform = process.platform, select, elevated, koffi = null, spawn = null, log = null } = {}) {
  if (typeof file !== 'string' || !file) return false;
  const fallback = () => {
    if (shell && typeof shell.showItemInFolder === 'function') shell.showItemInFolder(file);
  };
  if (platform !== 'win32' || !path.win32.isAbsolute(file)) {
    fallback();
    return true;
  }
  const target = path.win32.normalize(file);

  // 1. SHOpenFolderAndSelectItems — only in a process that is not elevated (see the note at the top)
  const elev = elevated !== undefined ? elevated : (_elevated !== undefined ? _elevated : (_elevated = isElevated(koffi)));
  if (elev === false) {
    const sel = select !== undefined ? select : (_select !== undefined ? _select : (_select = makeSelect(koffi)));
    try {
      if (sel && sel(target)) return true;
    } catch (err) {
      if (log) log.warn(`SHOpenFolderAndSelectItems failed (${(err && err.message) || err}) – explorer.exe /select instead`);
    }
  }

  // 2. explorer.exe /select (a path cannot contain a quotation mark; Node sets its own only around spaces)
  if (!target.includes('"')) {
    try {
      const run = spawn || require('child_process').spawn;
      const child = run('explorer.exe', [`/select,"${target}"`], { detached: true, stdio: 'ignore', windowsHide: false, windowsVerbatimArguments: true });
      if (child && typeof child.on === 'function') {
        child.on('error', (err) => {
          if (log) log.warn(`explorer.exe could not be started (${err.code || err.message}) – showItemInFolder instead`);
          fallback();
        });
      }
      if (child && typeof child.unref === 'function') child.unref();
      return true;
    } catch (err) {
      if (log) log.warn(`explorer.exe could not be started (${err.code || err.message}) – showItemInFolder instead`);
    }
  }
  fallback();
  return true;
}

/**
 * Electron's shell with showItemInFolder() through revealItem(); every other
 * member is Electron's own (bound to it).
 */
function explorerShell(shell, opts = {}) {
  if (!shell) return shell;
  const reveal = (file) => { revealItem(shell, file, opts); };
  return new Proxy(shell, {
    get(target, prop) {
      if (prop === 'showItemInFolder') return reveal;
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
}

module.exports = { revealItem, explorerShell, makeSelect, isElevated };
