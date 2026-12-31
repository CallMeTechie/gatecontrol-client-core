'use strict';

/**
 * GateControl – where Windows' own programs and folders are, asked from Windows itself
 *
 *   systemExe('netsh')   C:\Windows\System32\netsh.exe (powershell and explorer in their own folders); elsewhere the name
 *   systemDir()          C:\Windows\System32; elsewhere null
 *   systemDll('mpr.dll') C:\Windows\System32\mpr.dll; elsewhere the name
 *   programFolders()     ['C:\Program Files', 'C:\Program Files (x86)']; elsewhere []
 *   programData()        C:\ProgramData; elsewhere null
 *   isInstalled()        this exe lies below „Program Files“ (else it is the portable app); elsewhere true
 *   powershellEnv(more)  the environment for powershell.exe, without what makes .NET or PowerShell load other files
 *   PS_MODULES           beginning of a script: modules only from Windows itself
 *
 * Not from the environment (SystemRoot, ProgramFiles, PATH …): a variable can be set for one user, and then it is no
 * longer sure what a bare „netsh“ starts.
 */

const fs = require('fs');
const path = require('path');

const W = path.win32;
const PROGRAM_DATA = '{62AB5D82-FDC1-4DC3-A9DD-070D1D495D97}';
const PS_MODULES = '$env:PSModulePath = "$PSHOME\\Modules"; ';
const FOLDERS = ['{6D809377-6AF0-444B-8957-A3773F02200E}', '{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}']; // ProgramFilesX64, ProgramFilesX86
/** Not directly in System32. */
const ELSEWHERE = { powershell: ['System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe'], explorer: ['explorer.exe'] };

/** '{6D809377-…}' → the 16 bytes of a GUID */
function guid(s) {
  const h = s.replace(/[{}-]/g, '');
  const b = Buffer.from(h, 'hex');
  b.subarray(0, 4).reverse();
  b.subarray(4, 6).reverse();
  b.subarray(6, 8).reverse();
  return b;
}

function loadApi(k = null) {
  const koffi = k || require('koffi');
  // kernel32 is in every process already, Windows never looks for it in a folder
  const kernel = koffi.load('kernel32.dll');
  const ask = kernel.func('uint32_t __stdcall GetSystemWindowsDirectoryW(void *buf, uint32_t size)');
  const windowsDir = () => {
    const b = Buffer.alloc(1040);
    const n = ask(b, 520);
    return n > 0 && n < 520 ? b.subarray(0, n * 2).toString('utf16le') : null;
  };
  const windows = windowsDir();
  if (!windows) throw new Error('folder of Windows unknown');
  const shell = koffi.load(W.join(windows, 'System32', 'shell32.dll'));
  const ole = koffi.load(W.join(windows, 'System32', 'ole32.dll'));
  const known = shell.func('int32_t __stdcall SHGetKnownFolderPath(const uint8_t *id, uint32_t flags, void *token, _Out_ void **path)');
  const free = ole.func('void __stdcall CoTaskMemFree(void *p)');
  return {
    windowsDir,
    knownFolder(id) {
      const p = [null];
      try { return known(guid(id), 0, null, p) === 0 && p[0] ? koffi.decode(p[0], 'char16_t', -1) : null; } finally { if (p[0]) free(p[0]); }
    },
  };
}

let shared; // { windows, programs }
function ask(api) {
  if (!api && shared) return shared;
  const a = api || loadApi();
  const windows = a.windowsDir();
  if (!windows || !W.isAbsolute(windows)) throw new Error('folder of Windows unknown');
  const got = { windows, programs: [...new Set(FOLDERS.map((f) => a.knownFolder(f)).filter((d) => d && W.isAbsolute(d)))], data: a.knownFolder(PROGRAM_DATA) };
  if (!api) shared = got;
  return got;
}

/** A program of Windows by its name, with or without „.exe“. */
function systemExe(name, { platform = process.platform, api = null } = {}) {
  if (platform !== 'win32') return name;
  const base = name.replace(/\.exe$/i, '').toLowerCase();
  if (!/^[a-z0-9]+$/.test(base)) throw new TypeError(`no program of Windows: ${name}`);
  const { windows } = ask(api);
  return W.join(windows, ...(Object.hasOwn(ELSEWHERE, base) ? ELSEWHERE[base] : ['System32', `${base}.exe`]));
}

function programFolders({ platform = process.platform, api = null } = {}) {
  return platform === 'win32' ? [...ask(api).programs] : [];
}

function systemDir({ platform = process.platform, api = null } = {}) {
  return platform === 'win32' ? W.join(ask(api).windows, 'System32') : null;
}

/** A library of Windows by its name; a bare name would be looked for next to the exe and in PATH as well. */
function systemDll(name, o) {
  if (!/^[a-z0-9]+\.dll$/i.test(name)) throw new TypeError(`no library of Windows: ${name}`);
  const dir = systemDir(o);
  return dir ? W.join(dir, name) : name;
}

function programData({ platform = process.platform, api = null } = {}) {
  if (platform !== 'win32') return null;
  const { data } = ask(api);
  if (!data || !W.isAbsolute(data)) throw new Error('„ProgramData“ unknown');
  return data;
}

const realNative = (p) => { try { return fs.realpathSync.native(p); } catch { return null; } };
/** Is the file really (links followed) below „Program Files“? */
function inProgramFiles(file, { programs = programFolders(), realpath = realNative } = {}) {
  const at = realpath(file);
  return !!at && programs.some((p) => { const root = realpath(p); return !!root && at.toLowerCase().startsWith(W.join(root, '\\').toLowerCase()); });
}

function isInstalled({ platform = process.platform, exe = process.execPath, ...o } = {}) {
  if (platform !== 'win32') return true;
  try { return inProgramFiles(exe, o); } catch { return false; }
}

function powershellEnv(more = {}, env = process.env) {
  const keep = Object.entries(env).filter(([k]) => !/^(?:COR_|CORECLR_|COMPLUS_|DOTNET_|PSModulePath$)/i.test(k));
  return { ...Object.fromEntries(keep), ...more };
}

module.exports = { isInstalled, inProgramFiles, systemExe, systemDir, systemDll, programFolders, programData, powershellEnv, PS_MODULES, loadApi, guid };
