'use strict';

/**
 * GateControl – one question to the service for the VPN (vpn-service/PROTOCOL.md)
 *
 *   const ask = createAsk();
 *   await ask({ order: 'status' })               → its answer, an object
 *   await ask({ order: 'connect' }, { waitMs })  the same; waitMs: this long it may take, 10 s by default
 *
 * Throws an Error with a code: gone (no service there) · stranger (whoever answers is not the service) · busy · timeout ·
 * closed (it ended the connection) · unsupported (not Windows). Every question has a connection of its own.
 *
 * Before anything is sent: the process at the other end is the one Windows names for the service, and the service runs as
 * LocalSystem. It may find out who asks (SECURITY_IDENTIFICATION), but not act as this process.
 */

const { systemDll } = require('../utils/windows-paths');

const PIPE = '\\\\.\\pipe\\ProtectedPrefix\\Administrators\\GateControl.Vpn';
const SERVICE = 'GateControlVpn';
const WAIT_MS = 10000;
const LOOK_MS = 20;
const LONGEST = 64 * 1024;

const ERROR_FILE_NOT_FOUND = 2;
const ERROR_PIPE_BUSY = 231;

const fail = (code, more = '') => Object.assign(new Error(`Service for the VPN: ${code}${more ? ` (${more})` : ''}`), { code });

/** What of Windows is needed */
function loadApi() {
  const koffi = require('koffi');
  const kernel = koffi.load(systemDll('kernel32.dll'));
  const adv = koffi.load(systemDll('advapi32.dll'));
  const open = kernel.func('intptr_t __stdcall CreateFileW(const char16_t *name, uint32_t access, uint32_t share, void *sa, uint32_t how, uint32_t flags, void *template)');
  const close = kernel.func('bool __stdcall CloseHandle(intptr_t h)');
  const error = kernel.func('uint32_t __stdcall GetLastError()');
  const pid = kernel.func('bool __stdcall GetNamedPipeServerProcessId(intptr_t h, _Out_ uint32_t *pid)');
  const peek = kernel.func('bool __stdcall PeekNamedPipe(intptr_t h, void *buf, uint32_t size, void *read, _Out_ uint32_t *available, void *left)');
  const read = kernel.func('bool __stdcall ReadFile(intptr_t h, void *buf, uint32_t size, _Out_ uint32_t *n, void *overlapped)');
  const write = kernel.func('bool __stdcall WriteFile(intptr_t h, void *buf, uint32_t size, _Out_ uint32_t *n, void *overlapped)');
  const manager = adv.func('intptr_t __stdcall OpenSCManagerW(void *machine, void *database, uint32_t access)');
  const service = adv.func('intptr_t __stdcall OpenServiceW(intptr_t manager, const char16_t *name, uint32_t access)');
  const status = adv.func('bool __stdcall QueryServiceStatusEx(intptr_t s, int level, void *buf, uint32_t size, _Out_ uint32_t *needed)');
  const config = adv.func('bool __stdcall QueryServiceConfigW(intptr_t s, void *buf, uint32_t size, _Out_ uint32_t *needed)');
  const closeService = adv.func('bool __stdcall CloseServiceHandle(intptr_t h)');
  const CONFIG = koffi.struct({
    type: 'uint32_t', start: 'uint32_t', error: 'uint32_t', file: 'const char16_t *', group: 'const char16_t *', tag: 'uint32_t',
    needs: 'void *', account: 'const char16_t *', shown: 'const char16_t *',
  });
  return {
    /** → { h } | { error } */
    open(name) {
      // read and write; SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION
      const h = Number(open(name, 0xc0000000, 0, null, 3, 0x00110000, null));
      return h > 0 ? { h } : { error: error() };
    },
    close,
    serverPid(h) { const p = [0]; return pid(h, p) ? p[0] : 0; },
    /** How many bytes are there; -1: the other end is gone */
    available(h) { const n = [0]; return peek(h, null, 0, null, n, null) ? n[0] : -1; },
    read(h, size) { const b = Buffer.alloc(size); const n = [0]; return read(h, b, size, n, null) ? b.subarray(0, n[0]) : null; },
    write(h, bytes) { const n = [0]; return write(h, bytes, bytes.length, n, null) && n[0] === bytes.length; },
    /** → { pid, account } | null */
    service(name) {
      const m = manager(null, null, 1);
      if (!Number(m)) return null;
      const s = service(m, name, 5); // SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS
      try {
        if (!Number(s)) return null;
        const now = Buffer.alloc(36);
        const buf = Buffer.alloc(8192);
        if (!status(s, 0, now, now.length, [0]) || !config(s, buf, buf.length, [0])) return null;
        return { pid: now.readUInt32LE(28), account: koffi.decode(buf, CONFIG).account };
      } finally { if (Number(s)) closeService(s); closeService(m); }
    },
  };
}

let made = null;

function createAsk({ api = null, sleep = (ms) => new Promise((r) => { setTimeout(r, ms); }), now = Date.now } = {}) {
  return async function ask(order, { waitMs = WAIT_MS } = {}) {
    if (!api && process.platform !== 'win32') throw fail('unsupported');
    const w = api || (made = made || loadApi());
    const end = now() + waitMs;
    let h;
    for (;;) {
      const r = w.open(PIPE);
      if (r.h) { h = r.h; break; }
      if (r.error !== ERROR_PIPE_BUSY) throw fail('gone', r.error === ERROR_FILE_NOT_FOUND ? '' : r.error);
      if (now() >= end) throw fail('busy');
      await sleep(LOOK_MS);
    }
    try {
      const service = w.service(SERVICE);
      const pid = w.serverPid(h);
      if (!service || !pid || service.pid !== pid || String(service.account).toLowerCase() !== 'localsystem') throw fail('stranger');
      let got = Buffer.alloc(0);
      const line = async () => {
        for (;;) {
          const i = got.indexOf(10);
          if (i >= 0) {
            const text = got.subarray(0, i).toString('utf8');
            got = got.subarray(i + 1);
            let a = null;
            try { a = JSON.parse(text); } catch { /* below */ }
            if (!a || typeof a.ok !== 'boolean') throw fail('closed', 'no answer');
            return a;
          }
          const n = w.available(h);
          if (n < 0 || got.length > LONGEST) throw fail('closed');
          if (n > 0) {
            const more = w.read(h, Math.min(n, LONGEST));
            if (!more) throw fail('closed');
            got = Buffer.concat([got, more]);
          } else {
            if (now() >= end) throw fail('timeout');
            await sleep(LOOK_MS);
          }
        }
      };
      const say = (o) => { if (!w.write(h, Buffer.from(`${JSON.stringify(o)}\n`, 'utf8'))) throw fail('closed'); };
      say({ hello: 1 });
      const hello = await line();
      if (!hello.ok) return hello;
      say(order);
      return await line();
    } finally { w.close(h); }
  };
}

module.exports = { createAsk, PIPE, SERVICE };
