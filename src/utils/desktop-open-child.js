'use strict';

/**
 * The part of desktop-open.js that talks to the Explorer, in a process of its own: one order, one answer, then it is ended from
 * outside. An Explorer that does not answer holds up only this process.
 *
 *   in:  { target, args }      out: { given: true } when the Explorer gets it, then { ok: true } | { code, detail }
 */

const { systemDll, guid } = require('./windows-paths');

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

function load() {
  const koffi = require('koffi');
  const ole = koffi.load(systemDll('ole32.dll'));
  const aut = koffi.load(systemDll('oleaut32.dll'));
  const user = koffi.load(systemDll('user32.dll'));
  const hr = ole.func('int32_t __stdcall CoInitializeEx(void *reserved, uint32_t how)')(null, 2); // COINIT_APARTMENTTHREADED
  if (hr < 0) throw fault('failed', `COM: 0x${(hr >>> 0).toString(16)}`);
  const method = (name, args) => koffi.proto(`int32_t __stdcall ${name}(void *self${args ? `, ${args}` : ''})`);
  return {
    create: ole.func('int32_t __stdcall CoCreateInstance(void *clsid, void *outer, uint32_t context, void *iid, _Out_ void **out)'),
    /** The method at place `n` of the object's table */
    call(object, n, proto, ...args) {
      const table = koffi.decode(object, 'void *');
      return koffi.decode(koffi.decode(table, n * 8, 'void *'), proto)(object, ...args);
    },
    alloc: aut.func('void * __stdcall SysAllocString(const char16_t *text)'),
    foreground: user.func('bool __stdcall AllowSetForegroundWindow(uint32_t pid)'),
    P: {
      query: method('GcQueryInterface', 'void *iid, _Out_ void **out'),
      find: method('GcFindWindowSW', 'void *loc, void *root, int cls, _Out_ int32_t *hwnd, int options, _Out_ void **out'),
      service: method('GcQueryService', 'void *sid, void *iid, _Out_ void **out'),
      get: method('GcGet', '_Out_ void **out'),
      item: method('GcGetItemObject', 'uint32_t item, void *iid, _Out_ void **out'),
      execute: method('GcShellExecute', 'void *file, void *args, void *dir, void *operation, void *show'),
    },
  };
}

/** Nothing is given back to Windows here: the process ends right after its answer. */
/** → give(): the Explorer gets the order; it answers when its own questions to the person are answered */
function prepare(target, args) {
  const w = load();
  const take = (what, run) => {
    const out = [null];
    const hr = run(out);
    if (hr < 0 || !out[0]) throw fault('failed', `${what}: 0x${(hr >>> 0).toString(16)}`);
    return out[0];
  };
  const as = (object, iid) => take('QueryInterface', (out) => w.call(object, 0, w.P.query, guid(iid), out));
  const string = (s) => { const b = w.alloc(s); if (!b) throw fault('failed', 'memory'); return b; };

  const windows = take('ShellWindows', (out) => w.create(guid(CLSID_ShellWindows), null, CLSCTX_LOCAL_SERVER, guid(IID_IShellWindows), out));
  // an Explorer that has just started (again) is not listed at once
  let desktop = null;
  for (let n = 0; !desktop; n++) {
    if (n > 0) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 300);
    try { desktop = take('desktop', (out) => w.call(windows, 15, w.P.find, int(0), empty(), SWC_DESKTOP, [0], SWFO_NEEDDISPATCH, out)); } catch (err) { if (n >= 10) throw fault('no_desktop', err.message); }
  }
  const browser = take('QueryService', (out) => w.call(as(desktop, IID_IServiceProvider), 3, w.P.service, guid(SID_STopLevelBrowser), guid(IID_IShellBrowser), out));
  const view = take('QueryActiveShellView', (out) => w.call(browser, 15, w.P.get, out));
  const background = take('GetItemObject', (out) => w.call(view, 15, w.P.item, 0, guid(IID_IDispatch), out));
  const application = take('Application', (out) => w.call(as(background, IID_IShellFolderViewDual), 7, w.P.get, out));
  const shell = as(application, IID_IShellDispatch2);
  w.foreground(0xffffffff); // the program may come to the front
  const values = [string(target), args ? text(string(args)) : empty(), empty(), empty(), int(SW_SHOWNORMAL)];
  return () => {
    const hr = w.call(shell, 31, w.P.execute, ...values);
    if (hr < 0) throw fault('failed', `ShellExecute: 0x${(hr >>> 0).toString(16)}`);
  };
}

const port = process.parentPort || null; // Electron's utilityProcess; else child_process.fork
const answer = (m) => { if (port) port.postMessage(m); else if (process.send) process.send(m); };
const order = async (m) => {
  try {
    const give = prepare(m.target, m.args);
    answer({ given: true });
    // on its way before the call, which may hold this process up until the person has answered
    await new Promise((r) => { setTimeout(r, 30); });
    give();
    answer({ ok: true });
  } catch (err) { answer({ code: typeof err.code === 'string' ? err.code : 'failed', detail: err.message }); }
};
if (port) port.on('message', (e) => order(e.data)); else if (process.send) process.on('message', order);
