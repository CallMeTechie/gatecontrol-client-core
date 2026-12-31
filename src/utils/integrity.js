'use strict';

/**
 * Can files be dragged from the Explorer into this app? Windows takes messages of a program only for one of the same or
 * a lower integrity level (UIPI). The app runs as administrator (high), the Explorer usually does not (medium): then
 * nothing arrives. It works when both have the same level, for example with User Account Control switched off.
 *
 *   dropWorks()  → true | false; false also when it cannot be found out (no promise that is not kept)
 *
 * The levels are read from the tokens of both processes through koffi. Nothing is changed: opening the window for the
 * messages (ChangeWindowMessageFilterEx) would let every program hand invented paths to an app with administrator
 * rights.
 */

const PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
const TOKEN_QUERY = 0x0008;
const TOKEN_INTEGRITY_LEVEL = 25;

/** user32, kernel32, advapi32 → { explorerPid(), levelOf(pid) } */
function loadApi(k = null) {
  const koffi = k || require('koffi');
  const user = koffi.load('user32.dll');
  const kernel = koffi.load('kernel32.dll');
  const adv = koffi.load('advapi32.dll');
  const shellWindow = user.func('intptr_t __stdcall GetShellWindow()');
  const windowPid = user.func('uint32_t __stdcall GetWindowThreadProcessId(intptr_t hWnd, _Out_ uint32_t *pid)');
  const openProcess = kernel.func('intptr_t __stdcall OpenProcess(uint32_t access, bool inherit, uint32_t pid)');
  const close = kernel.func('bool __stdcall CloseHandle(intptr_t h)');
  const openToken = adv.func('bool __stdcall OpenProcessToken(intptr_t process, uint32_t access, _Out_ intptr_t *token)');
  const tokenInfo = adv.func('bool __stdcall GetTokenInformation(intptr_t token, int cls, void *info, uint32_t size, _Out_ uint32_t *needed)');
  return {
    explorerPid() {
      const w = shellWindow();
      if (!w) return null;
      const pid = [0];
      windowPid(w, pid);
      return pid[0] || null;
    },
    levelOf(pid) {
      const p = openProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
      if (!p) return null;
      try {
        const token = [0];
        if (!openToken(p, TOKEN_QUERY, token)) return null;
        try {
          const buf = Buffer.alloc(256);
          const n = [0];
          if (!tokenInfo(token[0], TOKEN_INTEGRITY_LEVEL, buf, buf.length, n)) return null;
          return levelIn(buf.subarray(0, Math.min(n[0], buf.length)));
        } finally { close(token[0]); }
      } finally { close(p); }
    },
  };
}

/**
 * TOKEN_MANDATORY_LABEL of a 64-bit process: pointer (8), attributes (4), padding (4), then the SID it points to,
 * S-1-16-<level>: revision, count 1, authority 16, one number.
 */
function levelIn(buf) {
  const sid = buf.subarray(16);
  if (sid.length < 12 || sid[0] !== 1 || sid[1] !== 1 || sid.readUIntBE(2, 6) !== 16) return null;
  return sid.readUInt32LE(8);
}

function dropWorks({ platform = process.platform, pid = process.pid, api = null, log = null } = {}) {
  if (platform !== 'win32') return true;
  try {
    const a = api || loadApi();
    const other = a.explorerPid();
    const mine = a.levelOf(pid);
    const theirs = other ? a.levelOf(other) : null;
    return Number.isInteger(mine) && Number.isInteger(theirs) && theirs >= mine;
  } catch (err) {
    if (log) log.warn(`Drag and drop: level of the Explorer unknown (${err.message})`);
    return false;
  }
}

module.exports = { dropWorks, levelIn, loadApi };
