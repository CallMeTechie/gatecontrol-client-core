'use strict';

/**
 * Opens a file, a folder or a link the way the desktop of the person signed in does: the running Explorer is asked to do it
 * (its automation object, IShellDispatch2.ShellExecute).
 *
 *   await openOnDesktop(target)                     the program Windows has for it
 *   await openOnDesktop(program, { args: '…' })     a program with its arguments
 *   → nothing; throws { code }: no_desktop (no Explorer runs) | timeout | failed. There is no other way instead.
 *
 * The target is a value of its own, never part of a command line. That the program really started is not told; when it cannot,
 * the Explorer says so itself.
 *
 * Every call to Windows runs beside the main thread (koffi async), in the multithreaded apartment of the process: an Explorer
 * that does not answer holds up nothing here.
 */

const { systemDll, guid } = require('./windows-paths');

const LIMIT_MS = 10000;

const CLSID_ShellWindows = '{9BA05972-F6A8-11CF-A442-00A0C90A8F39}';
const IID_IShellWindows = '{85CB6900-4D95-11CF-960C-0080C7F4EE85}';
const IID_IServiceProvider = '{6D5140C1-7436-11CE-8034-00AA006009FA}';
const SID_STopLevelBrowser = '{4C96BE40-915C-11CF-99D3-00AA004AE837}';
const IID_IShellBrowser = '{000214E2-0000-0000-C000-000000000046}';
const IID_IDispatch = '{00020400-0000-0000-C000-000000000046}';
const IID_IShellFolderViewDual = '{E7A1AF80-4D96-11CF-960C-0080C7F4EE85}';
const IID_IShellDispatch2 = '{A4C6892C-3BA9-11D2-9DEA-00C04FB16162}';

const CLSCTX_LOCAL_SERVER = 4;
const SWC_DESKTOP = 8;
const SWFO_NEEDDISPATCH = 1;
const SW_SHOWNORMAL = 1;

const fault = (code, detail) => Object.assign(new Error(detail || code), { code });

// VARIANT (24 bytes on 64 bit, handed over by its address)
const empty = () => Buffer.alloc(24);
const int = (n) => { const v = Buffer.alloc(24); v.writeUInt16LE(3, 0); v.writeInt32LE(n, 8); return v; };
const text = (bstr) => { const v = Buffer.alloc(24); v.writeUInt16LE(8, 0); v.writeBigUInt64LE(BigInt(bstr), 8); return v; };

let win;
function load() {
  if (win) return win;
  const koffi = require('koffi');
  const ole = koffi.load(systemDll('ole32.dll'));
  const aut = koffi.load(systemDll('oleaut32.dll'));
  const user = koffi.load(systemDll('user32.dll'));
  const cookie = [null];
  if (ole.func('int32_t __stdcall CoIncrementMTAUsage(_Out_ void **cookie)')(cookie) !== 0) throw fault('failed', 'COM');
  const async = (fn) => (...args) => new Promise((resolve, reject) => { fn.async(...args, (err, r) => (err ? reject(err) : resolve(r))); });
  const method = (name, args) => koffi.proto(`int32_t __stdcall ${name}(void *self${args ? `, ${args}` : ''})`);
  const P = {
    query: method('GcQueryInterface', 'void *iid, _Out_ void **out'),
    release: koffi.proto('uint32_t __stdcall GcRelease(void *self)'),
    find: method('GcFindWindowSW', 'void *loc, void *root, int cls, _Out_ int32_t *hwnd, int options, _Out_ void **out'),
    service: method('GcQueryService', 'void *sid, void *iid, _Out_ void **out'),
    get: method('GcGet', '_Out_ void **out'),
    item: method('GcGetItemObject', 'uint32_t item, void *iid, _Out_ void **out'),
    execute: method('GcShellExecute', 'void *file, void *args, void *dir, void *operation, void *show'),
  };
  win = {
    create: async(ole.func('int32_t __stdcall CoCreateInstance(void *clsid, void *outer, uint32_t context, void *iid, _Out_ void **out)')),
    /** The method at place `n` of the object's table, called beside the main thread */
    call(object, n, proto, ...args) {
      const table = koffi.decode(object, 'void *');
      return async(koffi.decode(koffi.decode(table, n * 8, 'void *'), proto))(object, ...args);
    },
    alloc: aut.func('void * __stdcall SysAllocString(const char16_t *text)'),
    free: aut.func('void __stdcall SysFreeString(void *bstr)'),
    foreground: user.func('bool __stdcall AllowSetForegroundWindow(uint32_t pid)'),
    P,
  };
  return win;
}

async function execute(target, args) {
  const w = load();
  const held = [];
  const strings = [];
  const take = async (what, run) => {
    const out = [null];
    const hr = await run(out);
    if (out[0]) held.push(out[0]);
    if (hr < 0 || !out[0]) throw fault('failed', `${what}: 0x${(hr >>> 0).toString(16)}`);
    return out[0];
  };
  const as = (object, iid) => take('QueryInterface', (out) => w.call(object, 0, w.P.query, guid(iid), out));
  const string = (s) => { const b = w.alloc(s); if (!b) throw fault('failed', 'memory'); strings.push(b); return b; };
  try {
    const windows = await take('ShellWindows', (out) => w.create(guid(CLSID_ShellWindows), null, CLSCTX_LOCAL_SERVER, guid(IID_IShellWindows), out));
    let desktop;
    try { desktop = await take('desktop', (out) => w.call(windows, 15, w.P.find, int(0), empty(), SWC_DESKTOP, [0], SWFO_NEEDDISPATCH, out)); } catch (err) { throw fault('no_desktop', err.message); }
    const services = await as(desktop, IID_IServiceProvider);
    const browser = await take('QueryService', (out) => w.call(services, 3, w.P.service, guid(SID_STopLevelBrowser), guid(IID_IShellBrowser), out));
    const view = await take('QueryActiveShellView', (out) => w.call(browser, 15, w.P.get, out));
    const background = await take('GetItemObject', (out) => w.call(view, 15, w.P.item, 0, guid(IID_IDispatch), out));
    const application = await take('Application', async (out) => w.call(await as(background, IID_IShellFolderViewDual), 7, w.P.get, out));
    const shell = await as(application, IID_IShellDispatch2);
    w.foreground(0xffffffff); // the program may come to the front
    const hr = await w.call(shell, 31, w.P.execute, string(target), args ? text(string(args)) : empty(), empty(), empty(), int(SW_SHOWNORMAL));
    if (hr < 0) throw fault('failed', `ShellExecute: 0x${(hr >>> 0).toString(16)}`);
  } finally {
    for (const s of strings) w.free(s);
    for (const object of held.reverse()) await w.call(object, 2, w.P.release).catch(() => {});
  }
}

/** @param {string} target @param {{ args?: string, limitMs?: number, run?: Function }} [o] - run: tests */
async function openOnDesktop(target, { args = null, limitMs = LIMIT_MS, run = execute } = {}) {
  if (typeof target !== 'string' || !target || target.includes('\0') || (args && args.includes('\0'))) throw fault('failed', 'target');
  let timer;
  const late = new Promise((_resolve, reject) => { timer = setTimeout(() => reject(fault('timeout', 'the Explorer does not answer')), limitMs); });
  const going = Promise.resolve().then(() => run(target, args));
  going.catch(() => {}); // after the limit nobody waits for it any more
  try { await Promise.race([going, late]); } catch (err) { throw err.code && typeof err.code === 'string' ? err : fault('failed', err.message); } finally { clearTimeout(timer); }
}

module.exports = { openOnDesktop };
