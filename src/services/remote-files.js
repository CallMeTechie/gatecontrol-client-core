'use strict';

/**
 * GateControl – files of SSH sessions („Fernzugriff“) for the Windows client (Core service, contract „Dateien für die
 * GateControl-Apps“; the flows are those of the server's page public/js/remote-files.js)
 *
 * No UI. The plugin hands a ticket: beside a terminal (RemoteTerm, connect with files: true) or alone (POST
 * devices/<id>/files). Its ref goes with every request in the header X-GC-Remote-Ref, never in an address:
 *   POST /api/v1/client/remote/files/do             one operation, JSON
 *   PUT  /api/v1/client/remote/files/upload/<id>    one part of an upload
 *   GET  /api/v1/client/remote/files/download/<nr>  one file or ZIP, the number is good once
 *
 *   ticket(deviceId, { confirm })     → area (its own ticket)
 *   attach({ ref, … })                → area (the ticket of a terminal)
 *   act(area, { op, … })              → the server's answer; refused: Error with code and at | left | wait
 *   send(area, { item (of UserFiles) | bytes, upload, part, root }, onProgress, signal)   all parts, goes on after a break
 *   finish(area, { upload, stamp, root })                                  the upload gets its name
 *   save(area, { dir, id | download, name, root }, onProgress, signal)     → { id, name, changed, marked } in „Downloads“
 *   picture(area, { dir, id, root }, onProgress, signal)                   → Buffer (at most 30 MB)
 *   close(area) · closeAll()
 *
 * Errors carry `over: true` when the area is at its end (withdrawn, signed out, too old). A ref, a password, a name, a
 * path and what is in a file are never logged. The sudo password (op root_on) is passed on once and kept nowhere.
 */

const crypto = require('crypto');
const http = require('http');
const https = require('https');
const axios = require('axios');
const MessengerApi = require('./messenger-api');

const PLUGIN = '/api/v1/client/plugins/gatecontrol-remote/api/';
const BASE = '/api/v1/client/remote/files';
const REF_HEADER = 'X-GC-Remote-Ref';
const REF_RE = /^[A-Za-z0-9_-]{43}$/;
const KEY_RE = /^[A-Za-z0-9_-]{1,64}$/;
const CODE_RE = /^[a-z_]{2,40}$/;

const MiB = 1024 * 1024;
const PART_MAX = 8 * MiB;
const BODY_MAX = 1000 * 1000; // the server takes 1 MB
const ANSWER_MAX = 64 * MiB; // a folder has up to 20,000 entries
const TEXT_MAX = MiB;
const PICTURE_MAX = 30 * MiB;
const ACT_MS = 180000; // a slow folder may take two minutes
const STILL_MS = 330000; // the server gives a part up after 5 minutes
const AREAS_MAX = 24;
const SAVE_MAX = 21 * 1024 * MiB; // without a length: a ZIP has at most 20 GB, what comes beyond is no answer of ours

const OPS = new Set(['start', 'root_on', 'root_off', 'bye', 'list', 'find', 'find_go', 'find_stop', 'rights', 'chmod', 'mkdir', 'folders',
  'rename', 'remove', 'paste', 'paste_go', 'paste_stop', 'has_bin', 'bin', 'bin_do', 'download', 'zip', 'text', 'upload', 'upload_finish', 'upload_cancel']);
/** The area cannot go on: what the app shows is „ended“, except for the two a person can do something about. */
const OVER = new Set(['ended', 'device_disabled', 'account_disabled']);
/** Worth sending the same part again. */
const AGAIN = new Set(['offline', 'timeout', 'closed', 'protocol', 'unreachable', 'source', 'busy']);

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

class RemoteFilesError extends Error {
  constructor(code, more = {}) {
    super(code);
    this.name = 'RemoteFilesError';
    this.code = code;
    for (const k of ['at', 'left', 'wait']) if (Number.isSafeInteger(more[k])) this[k] = more[k];
    if (OVER.has(code)) this.over = true;
  }
}
const fault = (code, more) => new RemoteFilesError(code, more);
/** Why nothing goes on in an area: it is at its end, or the person stopped it. */
const halted = (a) => fault(a.over || 'stopped');

/** What a refusal means (contract §4, §10, §11). body: its JSON or null. */
function refusal(status, body) {
  const b = body && typeof body === 'object' ? body : {};
  const code = typeof b.error === 'string' && CODE_RE.test(b.error) ? b.error : null;
  if (code === 'device_disabled' || code === 'account_disabled') return fault(code);
  // an older server does not know the address at all; the app may not use it; signed out
  if ((status === 404 && b.ok !== false) || status === 401) return fault('ended');
  if (status === 403 && (b.ok !== false || !code || ['token_required', 'scope_required', 'no_user', 'household_not_allowed'].includes(code))) return fault('ended');
  if (b.ok === false && code) return fault(code, b);
  if (status === 429) return fault('busy');
  if (status === 413) return fault('payload_too_large');
  return fault(status >= 500 ? 'offline' : 'failed'); // a proxy
}

/** Next part of an upload: small first, larger while it takes less than 5 s, half after a break or more than 20 s. */
function nextPart(last, ms, max) {
  if (last == null) return Math.min(max, MiB);
  if (ms < 5000) return Math.min(max, last * 2);
  return ms > 20000 ? Math.max(Math.min(max, 128 * 1024), Math.floor(last / 2)) : last;
}
/** Milliseconds before try n (0, 1, …), null: give up, after about 5 minutes. */
const backoff = (n) => (n < 14 ? Math.min(30000, 1000 * 2 ** n) : null);

const filesOf = (f) => (f && typeof f === 'object' && (f.mode === 'view' || f.mode === 'control') ? { mode: f.mode, sudo: f.sudo === true } : null);
const cleanName = (v) => (typeof v === 'string' ? v.replace(/[\u0000-\u001f\u007f-\u009f]/g, '').trim().slice(0, 100) : '');

class RemoteFiles {
  /**
   * @param {object} o
   * @param {object} o.apiClient - ApiClient / ApiClientPro (address and headers are re-read on every call)
   * @param {object} [o.userFiles] - UserFiles (./user-files.js): begin() for downloads. Without it nothing is saved
   * @param {object} [o.log]
   * @param {object} [o.http] - MessengerApi-compatible transport of the plugin (tests)
   * @param {Function} [o.setTimer] / [o.clearTimer] - the waits (tests)
   * @param {() => number} [o.now]
   */
  constructor({ apiClient, userFiles = null, log, http = null, setTimer = setTimeout, clearTimer = clearTimeout, now = Date.now }) {
    this.apiClient = apiClient;
    this.log = log || noopLog();
    this.http = http || new MessengerApi({ apiClient, log: this.log });
    this.userFiles = userFiles;
    this._set = setTimer;
    this._clear = clearTimer;
    this.now = now;
    this.areas = new Map(); // id → { ref, deviceId, deviceName, files, halt, over }
  }

  // ─── areas ───

  /** A ticket for files alone. Refusals of the plugin come as { code }: confirm_required, no_right, files_off … */
  async ticket(deviceId, { confirm = false } = {}) {
    if (!Number.isSafeInteger(deviceId) || deviceId <= 0) throw fault('invalid');
    if (this.areas.size >= AREAS_MAX) throw fault('limit');
    const server = this._server();
    let r;
    try { r = await this.http._call('POST', `${PLUGIN}devices/${deviceId}/files`, { body: confirm === true ? { confirm: true } : {} }); } catch (e) {
      const code = e && typeof e.code === 'string' && CODE_RE.test(e.code) ? e.code : 'failed';
      throw fault(code === 'network' ? 'offline' : code);
    }
    if (this._server() !== server) throw fault('ended');
    const t = r && r.session;
    if (!t || t.engine !== 'files' || !filesOf(t.files)) throw fault('invalid_answer');
    return this.attach({ ref: t.ref, deviceId, deviceName: t.device && t.device.name, files: t.files, server });
  }

  /**
   * The area behind a ticket → its local id. The ref stays in here. server: whose ticket it is (RemoteTerm.filesTicket
   * names it); the app is set up with another one: „ended“.
   */
  attach({ ref, deviceId = null, deviceName = '', files, server = this._server() }) {
    if (server !== this._server()) throw fault('ended');
    const f = filesOf(files);
    if (!f || typeof ref !== 'string' || !REF_RE.test(ref)) throw fault('invalid_answer');
    const id = 'files_' + crypto.randomBytes(9).toString('base64url');
    this.areas.set(id, { ref, deviceId, deviceName: cleanName(deviceName), files: f, halt: new AbortController(), over: null, server });
    return id;
  }

  /** Whose server and sign-in: a ref goes nowhere else, also when the app is set up anew meanwhile. */
  _server() { const a = this.apiClient || {}; return `${a.serverUrl || ''}\n${a.apiKey || ''}`; }

  info(id) {
    const a = this.areas.get(id);
    return a ? { id, deviceId: a.deviceId, deviceName: a.deviceName, files: { ...a.files } } : null;
  }

  /** Tab or window closed: every transfer ends, the server closes the connection to the device (nobody waits for it). */
  close(id) {
    const a = this.areas.get(id);
    if (!a) return;
    this.areas.delete(id);
    a.halt.abort();
    if (a.over) return;
    this._request(a, 'POST', '/do', { json: { op: 'bye' }, ms: 5000, last: true }).catch(() => {});
  }

  closeAll() { for (const id of [...this.areas.keys()]) this.close(id); }

  _area(id) {
    const a = this.areas.get(id);
    if (!a) throw fault('ended');
    return a;
  }

  // ─── requests ───

  /**
   * One request. → the JSON of the answer, or with stream: the answer itself.
   * An axios client of its own: the one of the app writes every address it is refused at into the log, and follows
   * redirects, which would hand the ref to somebody else.
   */
  async _request(a, method, path, { json, bytes, params, ms = ACT_MS, stream = false, onSent = null, signal = null, last = false } = {}) {
    const api = this.apiClient;
    if (!api || !api.serverUrl || typeof api.buildHeaders !== 'function') throw fault('offline');
    if (a.server !== this._server()) throw fault('ended');
    const halt = new AbortController();
    const from = [last ? null : a.halt.signal, signal].filter(Boolean);
    const stop = () => halt.abort();
    if (from.some((s) => s.aborted)) throw halted(a);
    for (const s of from) s.addEventListener('abort', stop);
    // nothing moved for `ms`: given up
    let late = false;
    let timer = null;
    const moved = () => { this._clear(timer); timer = this._set(() => { late = true; halt.abort(); }, ms); if (timer && timer.unref) timer.unref(); };
    const done = () => { this._clear(timer); for (const s of from) s.removeEventListener('abort', stop); };
    moved();
    let res;
    try {
      res = await axios.request({
        method, baseURL: String(api.serverUrl).replace(/\/+$/, ''), url: BASE + path, params,
        data: bytes || (json === undefined ? undefined : JSON.stringify(json)),
        headers: { ...api.buildHeaders(), [REF_HEADER]: a.ref, Accept: stream ? '*/*' : 'application/json',
          ...(stream ? { 'Accept-Encoding': 'identity' } : {}),
          ...(bytes ? { 'Content-Type': 'application/octet-stream', 'Content-Length': bytes.length } : json === undefined ? {} : { 'Content-Type': 'application/json' }) },
        responseType: stream ? 'stream' : 'text', decompress: !stream, transformResponse: [(d) => d],
        maxRedirects: 0, maxBodyLength: Infinity, maxContentLength: stream ? Infinity : ANSWER_MAX, timeout: 0,
        validateStatus: () => true, signal: halt.signal,
        // a download has its connection for itself: broken off it takes no other request with it
        ...(stream ? { httpAgent: new http.Agent({ keepAlive: false }), httpsAgent: new https.Agent({ keepAlive: false }) } : {}),
        ...(onSent ? { onUploadProgress: (e) => { moved(); onSent(e.loaded); } } : {}),
      });
    } catch {
      done();
      // the original error holds the request with its headers and maybe a password: it goes nowhere
      throw late ? fault('timeout') : halt.signal.aborted ? halted(a) : fault('offline');
    }
    if (stream && res.status === 200) return { res, moved, done, late: () => late, halted: () => halt.signal.aborted };
    let body = null;
    try { body = JSON.parse(stream ? await textOf(res.data) : res.data); } catch { /* a proxy */ }
    done();
    if (res.status === 200 && body && body.ok === true) return body;
    throw res.status === 200 ? fault('offline') : refusal(res.status, body);
  }

  /** What the server says about the area itself: at its end nothing goes on. */
  _heard(id, e) {
    const a = this.areas.get(id);
    if (e && e.over && a && !a.halt.signal.aborted) {
      a.over = e.code;
      a.halt.abort();
      this.log.info(`Remote files: ended (${e.code})`);
    }
    return e;
  }

  /** One operation of the page. Never sent twice: what it did is not known after a break. */
  async act(id, body) {
    const a = this._area(id);
    if (!body || typeof body !== 'object' || Array.isArray(body) || !OPS.has(body.op)) throw fault('invalid');
    if (Buffer.byteLength(JSON.stringify(body)) > BODY_MAX) throw fault('payload_too_large');
    try { return await this._request(a, 'POST', '/do', { json: body }); } catch (e) { throw this._heard(id, e); }
  }

  _wait(ms, a, signal) {
    return new Promise((ok, no) => {
      const from = [a.halt.signal, signal].filter(Boolean);
      const end = (fn) => { this._clear(t); for (const s of from) s.removeEventListener('abort', off); fn(); };
      const off = () => end(() => no(halted(a)));
      const t = this._set(() => end(ok), ms);
      for (const s of from) { if (s.aborted) { off(); return; } s.addEventListener('abort', off); }
    });
  }

  /**
   * `p` of the files helper, unless it is stopped first. The helper does one thing after the other and may be busy with a
   * slow folder: nobody waits for that. What comes too late goes to late(value).
   */
  _or(a, signal, p, late = () => {}) {
    return new Promise((ok, no) => {
      const from = [a.halt.signal, signal].filter(Boolean);
      const off = () => { for (const s of from) s.removeEventListener('abort', stop); };
      const stop = () => { off(); no(halted(a)); p.then(late, () => {}); };
      if (from.some((s) => s.aborted)) { stop(); return; }
      for (const s of from) s.addEventListener('abort', stop);
      p.then((v) => { off(); ok(v); }, (e) => { off(); no(e); });
    });
  }

  // ─── uploads ───

  /**
   * All parts of an upload in turn. item: a chosen file (UserFiles.choose), or bytes: the text of the editor.
   * onProgress(sent, again): again true while it waits after a break.
   */
  async send(id, { item = null, bytes = null, upload, part = PART_MAX, root = false }, onProgress = () => {}, signal = null) {
    const a = this._area(id);
    if (!KEY_RE.test(String(upload)) || (!item && !(bytes instanceof Uint8Array))) throw fault('invalid');
    const max = Number.isSafeInteger(part) && part > 0 ? Math.min(part, PART_MAX) : PART_MAX;
    const size = item ? item.size : bytes.length;
    if (!size) return;
    const h = item ? await this._or(a, signal, item.open(), (x) => x.close().catch(() => {})) : null;
    const buf = h ? null : Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const read = (at, n) => (h ? this._or(a, signal, h.read(at, n)) : buf.subarray(at, at + n));
    let same = null;
    try {
      let at = 0;
      let tries = 0;
      let piece = nextPart(null, 0, max);
      while (at < size) {
        const n = Math.min(piece, size - at);
        const data = await read(at, n);
        const from = at;
        const began = this.now();
        try {
          const r = await this._request(a, 'PUT', `/upload/${upload}`, { bytes: data, params: { at, ...(root ? { as: 'root' } : {}) }, ms: STILL_MS, signal,
            onSent: (x) => onProgress(Math.min(size, from + x), false) });
          if (!Number.isSafeInteger(r.at) || r.at <= at || r.at > size) throw fault('protocol');
          at = r.at;
          tries = 0;
          piece = nextPart(piece, this.now() - began, max);
          onProgress(at, false);
        } catch (e) {
          piece = nextPart(piece, Infinity, max);
          // the answer was lost: the server knows better where it stands. The same place again would turn in circles
          if (e.code === 'offset' && e.at !== undefined && e.at !== at && e.at >= 0 && e.at <= size && tries < 14) { at = e.at; tries += 1; continue; }
          const ms = AGAIN.has(e.code) ? backoff(tries++) : null;
          if (ms == null) throw e;
          onProgress(at, true);
          await this._wait(ms, a, signal);
        }
      }
      // written to while it was read: what arrived is neither the old file nor the new one
      if (h) { same = await this._or(a, signal, h.close()); if (!same) throw fault('local_changed'); }
    } catch (e) { throw this._heard(id, e); } finally { if (h && same === null) h.close().catch(() => {}); }
  }

  /**
   * The upload gets its name. The answer may be lost on the way: asked again. „not_found“ then means that most likely
   * it is there: `unsure`, the person looks.
   */
  async finish(id, { upload, stamp = undefined, root = false }, signal = null) {
    const a = this._area(id);
    if (!KEY_RE.test(String(upload))) throw fault('invalid');
    let lost = false;
    for (let n = 0; ; n++) {
      try {
        return await this._request(a, 'POST', '/do', { json: { op: 'upload_finish', upload, stamp, as: root ? 'root' : undefined }, signal });
      } catch (e) {
        if (lost && e.code === 'not_found') throw fault('unsure');
        const no = ['offline', 'timeout', 'closed', 'busy'].includes(e.code);
        if (no && e.code !== 'busy') lost = true;
        if (!no || n >= 6) throw this._heard(id, no && lost ? fault('unsure') : e);
        await this._wait(backoff(n), a, signal);
      }
    }
  }

  // ─── downloads ───

  /** The content behind a number, piece by piece to take(chunk). → bytes */
  async _fetch(a, download, root, take, onProgress, signal, { max = Infinity, claim = () => {} } = {}) {
    if (!KEY_RE.test(String(download))) throw fault('invalid');
    const s = await this._request(a, 'GET', `/download/${download}`, { params: root ? { as: 'root' } : undefined, stream: true, ms: STILL_MS, signal });
    const body = s.res.data;
    const said = /^\d{1,16}$/.test(String(s.res.headers['content-length'])) ? Number(s.res.headers['content-length']) : null;
    let n = 0;
    try {
      if (said !== null && said > max) throw fault('too_large');
      if (said !== null) claim(said);
      const end = said === null ? Math.min(max, SAVE_MAX) : said;
      // one after the other: a slow disk holds the server back instead of filling the memory
      for await (const chunk of body) {
        s.moved();
        n += chunk.length;
        if (n > end) throw fault('too_large');
        await take(chunk);
        onProgress(n, said);
      }
      if (said !== null && n !== said) throw fault('short');
      if (body.complete === false) throw fault('short');
      return n;
    } catch (e) {
      body.destroy();
      if (e instanceof RemoteFilesError || String(e.code).startsWith('local_')) throw e;
      throw s.late() ? fault('timeout') : s.halted() ? halted(a) : fault('short');
    } finally { s.done(); }
  }

  /** A number for one file. „busy“ (two transfers of this person at a time) waits. */
  async _number(id, a, { dir, id: entry, root, view }, signal) {
    for (let n = 0; ; n++) {
      try { return (await this._request(a, 'POST', '/do', { json: { op: 'download', dir, id: entry, view: view || undefined, as: root ? 'root' : undefined }, signal })).download; } catch (e) {
        if (!['busy', 'offline', 'closed', 'timeout'].includes(e.code) || n >= 5) throw e;
        await this._wait(backoff(n), a, signal);
      }
    }
  }

  /**
   * One file (dir, id) or what is ready under a number (download: a ZIP) into „Downloads“, under a provisional name until
   * all of it is there. A file that breaks off begins anew, twice; for a ZIP the person decides. onKept(name): it was
   * finished in the moment of the stop and changed since, so it stays; also after the refusal.
   */
  async save(id, { dir, id: entry, download = null, name, root = false }, onProgress = () => {}, signal = null, onKept = () => {}) {
    const a = this._area(id);
    try {
      for (let n = 0; ; n++) {
        let out = null;
        try {
          if (!this.userFiles) throw fault('local_helper');
          const nr = download || await this._number(id, a, { dir, id: entry, root }, signal);
          out = await this._or(a, signal, this.userFiles.begin(), (o) => o.drop());
          await this._fetch(a, nr, root, (c) => this._or(a, signal, out.write(c)), onProgress, signal, { claim: out.claim });
          if (a.halt.signal.aborted || (signal && signal.aborted)) throw halted(a);
          const r = await this._or(a, signal, out.finish(name));
          this.log.info('Remote files: one download saved');
          return r;
        } catch (e) {
          // stopped: not waited for; it is behind what the helper does now, also behind a finish
          const gone = out && out.drop().then((kept) => { if (kept) onKept(kept); });
          if (!a.halt.signal.aborted && !(signal && signal.aborted)) await gone;
          if (download || n >= 2 || !['short', 'offline', 'timeout', 'closed', 'busy'].includes(e.code)) throw e;
          onProgress(0, null);
          await this._wait(backoff(n + 1), a, signal);
        }
      }
    } catch (e) { throw this._heard(id, e); }
  }

  /** A picture to show: into the memory, never on the disk. What it is says the page by its bytes. */
  async picture(id, { dir, id: entry, root = false }, onProgress = () => {}, signal = null) {
    const a = this._area(id);
    const parts = [];
    try {
      const nr = await this._number(id, a, { dir, id: entry, root, view: true }, signal);
      await this._fetch(a, nr, root, (c) => { parts.push(c); }, onProgress, signal, { max: PICTURE_MAX });
      return Buffer.concat(parts);
    } catch (e) { throw this._heard(id, e); }
  }
}

/** The JSON of a refusal that came as a stream, at most 16 KB. */
async function textOf(stream) {
  const all = [];
  let n = 0;
  for await (const c of stream) { n += c.length; if (n > 16384) break; all.push(c); }
  return Buffer.concat(all).toString('utf8');
}

RemoteFiles.RemoteFilesError = RemoteFilesError;
RemoteFiles.filesOf = filesOf;
RemoteFiles.refusal = refusal;
RemoteFiles.nextPart = nextPart;
RemoteFiles.backoff = backoff;
RemoteFiles.OPS = OPS;
RemoteFiles.TEXT_MAX = TEXT_MAX;
RemoteFiles.REF_HEADER = REF_HEADER;
RemoteFiles.BASE = BASE;

module.exports = RemoteFiles;
