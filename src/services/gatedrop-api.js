'use strict';

/**
 * GateControl – GateDrop API (Core service)
 *
 * REST calls of the plugin `gatecontrol-gatedrop` (contract B) over the
 * device token of the existing ApiClient. This is the only file that knows
 * the plugin's paths; answers are cleaned by utils/gatedrop.js, so contract
 * changes stay here:
 *
 *   GET    /api/v1/client/plugins                                   is the plugin there?
 *   GET    …/gatecontrol-gatedrop/api/targets                       people, own and others' open devices, NAS, links
 *   GET    …/api/device                                             who may send to this PC (GateDrop 1.2.0)
 *   PUT    …/api/device { receiveFrom: 'self' | 'everyone' }
 *   PUT    …/api/presence { lan, port, listening }                  LAN addresses of this PC
 *   POST   …/api/sends { items, text?, link?, note?, to }           → { id, deliveries, link?, direct }
 *   POST   …/api/sends/<id>/items { items: [{ index, mediaId }] }   files a failed direct transfer left local
 *   POST   …/api/transfers/<id>/result { ok, bytes?, error? }       → { fallback: null|server|upload, missing? }
 *   GET    …/api/transfers/<id>                                     ticket of a transfer (listener), its status
 *   GET    …/api/inbox?kind=received|sent|links
 *   GET    …/api/sends/<id>
 *   GET    …/api/pending                                            sends waiting for this device (GateDrop 1.1.0)
 *   GET    …/api/items/<mediaId>                                    → { item, url }; the bytes from `url`
 *   GET    …/gatecontrol-gatedrop/media/<mediaId>                   download (streamed, the apps' media route)
 *   POST   …/api/sends/<id>/opened                                  also the receipt: drops the send from `pending`
 *   DELETE …/api/links/<token>
 *   PUT    …/gatecontrol-gatedrop/media                             raw upload (streamed)
 *          ?uploadId=&offset= + Content-Range                       resumable parts (> 50 MB, core ≥ 1.193)
 *   GET    …/gatecontrol-gatedrop/media/uploads/<id>                → { offset, total, mime } of a resumable upload
 *
 * Failures are thrown as MessengerApi's error class { status, code,
 * message } (same mapping as the chats: plugin `code`, `http_<status>`,
 * 'network', 'timeout'), exported here as GateDropApi.GateDropError.
 */

const fs = require('fs');
const crypto = require('crypto');
const { Transform } = require('stream');
const { pipeline } = require('stream/promises');
const MessengerApi = require('./messenger-api');
const SC = require('../utils/scan');
const gd = require('../utils/gatedrop');

const { MessengerError: GateDropError, toMessengerError } = MessengerApi;

const UPLOAD_IDLE_MS = 5 * 60 * 1000;     // socket idle limit of uploads / downloads
const DOWNLOAD_IDLE_MS = 2 * 60 * 1000;
const RESUME_ATTEMPTS = 5;
const PART_SIZE = 8 * 1024 * 1024;     // resumable parts: multiples of 64 KiB (core 1.193)

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

/** Counts bytes going through (progress) without copying. */
function counter(onBytes) {
  return new Transform({
    transform(chunk, _e, cb) {
      try { onBytes(chunk.length); } catch { /* UI */ }
      cb(null, chunk);
    },
  });
}

class GateDropApi {
  /**
   * @param {object} opts
   * @param {object} opts.apiClient - ApiClient / ApiClientPro (its axios `client`, re-read on every call)
   * @param {object} [opts.log]
   * @param {object} [opts.http] - MessengerApi-compatible transport (tests)
   * @param {() => Promise<void>} [opts.sleep]
   * @param {number} [opts.resumableFrom] - uploads above this size are resumable (50 MB)
   * @param {number} [opts.partSize] - resumable part size (8 MiB, a multiple of 64 KiB)
   * @param {string} [opts.mediaPath] - the plugin's media route (another plugin's, e.g. Drive, reuses the
   *   upload / download code here: same core media routes, same resumable protocol)
   * @param {number} [opts.maxFileBytes] - largest file the plugin takes (GateDrop: 2 GB)
   * @param {string} [opts.label] - name in log lines
   */
  constructor({
    apiClient, log, http = null, sleep = null, resumableFrom = gd.RESUMABLE_FROM, partSize = PART_SIZE,
    mediaPath = gd.MEDIA_PATH, maxFileBytes = gd.MAX_FILE_BYTES, label = 'GateDrop',
  } = {}) {
    this.log = log || noopLog();
    this.http = http || new MessengerApi({ apiClient, log: this.log });
    this.sleep = sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.resumableFrom = resumableFrom;
    this.partSize = partSize; // multiple of 64 KiB
    this.resumable = null; // null = try, false = the server refused the resumable parameters
    this.mediaPath = mediaPath;
    this.maxFileBytes = maxFileBytes;
    this.label = label;
    this._running = new Set(); // downloads on their way: { end() }
  }

  scope() {
    return typeof this.http.scope === 'function' ? this.http.scope() : '';
  }

  _client() {
    return this.http._client();
  }

  /** JSON call below …/gatecontrol-gatedrop/api/. */
  api(method, p, opts) {
    return this.http._call(method, gd.API_BASE + p, opts);
  }

  _id(v) {
    const id = gd.idOf(v);
    if (!id) throw new GateDropError('invalid id', { code: 'invalid' });
    return encodeURIComponent(id);
  }

  // ── Availability ─────────────────────────────────────────

  /** GET /api/v1/client/plugins → the plugin's entry ({ id, version, … }) or null. Throws on errors. */
  async plugin() {
    const data = await this.http._call('GET', gd.PLUGINS_PATH);
    const list = Array.isArray(data.plugins) ? data.plugins : [];
    return list.find((x) => x && x.id === gd.PLUGIN_ID) || null;
  }

  // ── JSON API ─────────────────────────────────────────────

  async targets() { return gd.normalizeTargets(await this.api('GET', 'targets')); }

  /**
   * GET device (GateDrop 1.2.0) → { id, receiveFrom: 'self' | 'everyone' }.
   * Throws like every call (an older plugin: 404; a token without app installation: 409 no_device).
   */
  async getDevice() {
    const d = gd.normalizeDeviceAccess(await this.api('GET', 'device'));
    if (!d) throw new GateDropError('bad device answer', { code: 'bad_response' });
    return d;
  }

  /** PUT device { receiveFrom } → { id, receiveFrom } */
  async putDevice(receiveFrom) {
    if (!gd.RECEIVE_FROM.includes(receiveFrom)) throw new GateDropError('invalid mode', { code: 'invalid' });
    const d = gd.normalizeDeviceAccess(await this.api('PUT', 'device', { body: { receiveFrom } }));
    if (!d) throw new GateDropError('bad device answer', { code: 'bad_response' });
    return d;
  }

  async presence({ lan, port, listening }) {
    return this.api('PUT', 'presence', { body: { lan: lan.map((a) => ({ ip: a.ip, prefix: a.prefix })), port, listening: listening === true } });
  }

  async createSend(body) { return gd.normalizeSendResult(await this.api('POST', 'sends', { body, timeout: 60000 })); }

  /** POST sends/<id>/items { items: [{ index, mediaId }] } — the files a failed direct transfer left local. */
  async addItems(sendId, items) {
    const list = (Array.isArray(items) ? items : []).filter((it) => it && Number.isSafeInteger(it.index) && it.index >= 0 && gd.isMediaId(it.mediaId))
      .map((it) => ({ index: it.index, mediaId: it.mediaId }));
    if (!list.length) throw new GateDropError('no items', { code: 'invalid' });
    const r = await this.api('POST', `sends/${this._id(sendId)}/items`, { body: { items: list }, timeout: 60000 });
    return { send: gd.normalizeSend(r && r.send) };
  }

  async transferResult(transferId, { ok, bytes, error } = {}) {
    if (!gd.isTransferId(transferId)) throw new GateDropError('invalid transfer', { code: 'invalid' });
    const body = { ok: ok === true };
    if (Number.isSafeInteger(bytes) && bytes >= 0) body.bytes = bytes;
    // the plugin takes error codes [a-z0-9_.-]{1,64}
    if (!body.ok && error) body.error = String(error).toLowerCase().replace(/[^a-z0-9_.-]+/g, '_').slice(0, 64) || 'failed';
    const r = await this.api('POST', `transfers/${transferId}/result`, { body });
    // fallback: null (delivered / nothing to do) | 'server' (the server delivers) | 'upload' (+ missing item indexes)
    const fallback = r && (r.fallback === 'upload' || r.fallback === 'server') ? r.fallback : null;
    const missing = r && Array.isArray(r.missing) ? r.missing.filter((i) => Number.isSafeInteger(i) && i >= 0 && i < gd.MAX_ITEMS) : null;
    // delivery: where it stands now (GateDrop 1.5 with `pickedAt`) — { status, via, error, pickedAt? } or null
    return { fallback, missing, delivery: gd.resultDeliveryOf(r && r.delivery) };
  }

  /**
   * GET transfers/<id> → { transfer: { id, sendId, side, mode, status, from, candidates, key, ticket, expiresAt, items } }
   * → the same shape as the silent push (utils/gatedrop transferOf), or null.
   */
  async transfer(transferId) {
    if (!gd.isTransferId(transferId)) throw new GateDropError('invalid transfer', { code: 'invalid' });
    return gd.transferOf(await this.api('GET', `transfers/${transferId}`), transferId);
  }

  /**
   * GET transfers/<id> → { status, side, peer } (utils/gatedrop transferStatusOf), also for an
   * ended transfer: a device waiting for the other end learns that it gave up.
   */
  async transferStatus(transferId) {
    if (!gd.isTransferId(transferId)) throw new GateDropError('invalid transfer', { code: 'invalid' });
    return gd.transferStatusOf(await this.api('GET', `transfers/${transferId}`));
  }

  async inbox(kind) {
    const k = gd.INBOX_KINDS.includes(kind) ? kind : 'received';
    return gd.normalizeInbox(await this.api('GET', 'inbox', { params: { kind: k } }), k);
  }

  async send(id) {
    const r = await this.api('GET', `sends/${this._id(id)}`);
    return gd.normalizeSend(r && r.send && typeof r.send === 'object' ? r.send : r);
  }

  /**
   * GET pending (GateDrop 1.1.0) → the sends waiting for this device, oldest
   * first (send views as GET sends/<id>). null: an older plugin without the
   * route (404); []: the token belongs to no GateDrop device (409 no_device).
   */
  async pending() {
    try {
      return gd.normalizePending(await this.api('GET', 'pending'));
    } catch (err) {
      if (err && err.status === 404) return null;
      if (err && err.status === 409 && err.code === 'no_device') return [];
      throw err;
    }
  }

  async opened(id) { return this.api('POST', `sends/${this._id(id)}/opened`, { body: {} }); }

  async endLink(token) {
    if (!gd.isLinkToken(token)) throw new GateDropError('invalid link', { code: 'invalid' });
    return this.api('DELETE', `links/${token}`);
  }

  // ── Media ────────────────────────────────────────────────

  /**
   * Upload a file from disk (streamed) → { mediaId, mime, bytes }.
   * Files above 50 MB go up resumable (core 1.193): parts of 8 MiB
   *   PUT media?uploadId=<id>&offset=<n>, Content-Range: bytes n-end/total
   *   → 200 { complete: false, offset } … { complete: true, mediaId, mime, bytes }
   *   → 409 { code: offset_mismatch | upload_mismatch | busy, offset } → go on at offset
   * and a broken part continues where the server stands (GET media/uploads/<id>
   * → { offset, total, mime }); up to 5 failures in a row.
   * @param {{ path: string, size: number, mime: string }} file
   * @param {{ onProgress?: (sent: number, total: number) => void, throttle?: () => import('stream').Transform, signal?: AbortSignal }} [opts]
   *   throttle: a pass-through stream per request that keeps a bandwidth limit (utils/throttle.js)
   *   signal: stops the upload (the request in flight, no further part, no retry) → GateDropError code 'cancelled'
   */
  async upload(file, { onProgress, throttle = null, signal = null } = {}) {
    const size = file && file.size;
    if (!file || typeof file.path !== 'string' || !Number.isSafeInteger(size) || size <= 0) throw new GateDropError('empty file', { code: 'length_required' });
    if (size > this.maxFileBytes) throw new GateDropError('file too large', { code: 'too_large' });
    const mime = typeof file.mime === 'string' && file.mime ? file.mime : 'application/octet-stream';
    const progress = typeof onProgress === 'function' ? onProgress : () => {};
    const stopped = () => !!(signal && signal.aborted);
    const stop = () => { if (stopped()) throw new GateDropError('upload cancelled', { code: 'cancelled' }); };
    stop();
    if (size <= this.resumableFrom || this.resumable === false) {
      const r = await this._put(file.path, { mime, size, start: 0, end: size, progress, throttle, signal }).catch((err) => { stop(); throw err; });
      return this._media(r, mime, size);
    }

    const uploadId = crypto.randomBytes(18).toString('base64url'); // 24 chars of [A-Za-z0-9_-]
    let offset = 0;
    let failures = 0;
    while (offset < size) {
      stop();
      const end = Math.min(size, offset + this.partSize);
      let r;
      try {
        r = await this._put(file.path, { mime, size, start: offset, end, progress, uploadId, throttle, signal });
      } catch (err) {
        stop();
        if (!err.transient || ++failures >= RESUME_ATTEMPTS) throw err;
        await this.sleep(Math.min(30000, 1000 * 2 ** (failures - 1)));
        const at = await this.uploadOffset(uploadId).catch(() => null);
        if (at !== null && at <= size) offset = at;
        this.log.info(`${this.label} upload continues at ${offset} of ${size} bytes`);
        continue;
      }
      const d = r.data || {};
      if (r.status === 409) {
        const at = gd.nonNegInt(d.offset);
        if (d.code === 'busy' || at === null) {
          if (++failures >= RESUME_ATTEMPTS) throw new GateDropError('upload busy', { status: 409, code: d.code || 'busy' });
          await this.sleep(Math.min(30000, 1000 * 2 ** (failures - 1)));
          const st = await this.uploadOffset(uploadId).catch(() => null);
          if (st !== null) offset = st;
        } else {
          offset = at;
        }
        continue;
      }
      failures = 0;
      if (d.complete === true || (gd.isMediaId(d.mediaId) && d.complete !== false)) {
        if (offset === 0 && end < size && d.complete !== true) {
          // A server without resumable uploads took the first part as a file: whole file in one.
          this.resumable = false;
          const whole = await this._put(file.path, { mime, size, start: 0, end: size, progress, throttle, signal });
          return this._media(whole, mime, size);
        }
        return this._media(r, mime, size);
      }
      const next = gd.nonNegInt(d.offset);
      offset = next !== null && next > offset ? next : end;
    }
    // Every byte went up, but the server never answered `complete`.
    throw new GateDropError('upload not completed', { code: 'bad_response' });
  }

  _media(res, mime, size) {
    const d = (res && res.data) || {};
    if (!gd.isMediaId(d.mediaId)) throw new GateDropError('bad upload answer', { status: res && res.status, code: 'bad_response' });
    // the host's virus scan of the file (resumable: the answer of the last part) — when the host scans
    const scan = SC.normalizeScan(d.scan);
    return { mediaId: d.mediaId, mime: typeof d.mime === 'string' ? d.mime : mime, bytes: Number(d.bytes) || size, ...(scan ? { scan } : {}) };
  }

  /** One PUT of bytes [start, end) → axios response (200, or 409 for resumable parts). */
  async _put(filePath, { mime, size, start, end, progress, uploadId = null, throttle = null, signal = null }) {
    const client = this._client();
    const params = {};
    const headers = { 'Content-Type': mime, 'Content-Length': String(end - start) };
    if (uploadId) {
      params.uploadId = uploadId;
      params.offset = start;
      headers['Content-Range'] = `bytes ${start}-${end - 1}/${size}`;
    }
    let sent = start;
    const src = fs.createReadStream(filePath, { start, end: end - 1 });
    const limit = typeof throttle === 'function' ? throttle() : null;
    const body = (limit ? src.pipe(limit) : src).pipe(counter((n) => { sent += n; progress(sent, size); }));
    src.on('error', (e) => body.destroy(e));
    if (limit) limit.on('error', (e) => body.destroy(e));
    try {
      const res = await client.request({
        method: 'PUT',
        url: this.mediaPath,
        params,
        data: body,
        headers,
        timeout: UPLOAD_IDLE_MS,
        maxBodyLength: Infinity,
        maxContentLength: 1024 * 1024,
        maxRedirects: 0, // no redirect buffering of a 2 GB body
        transformRequest: [(d) => d],
        validateStatus: (st) => (st >= 200 && st < 300) || (!!uploadId && st === 409),
        ...(signal ? { signal } : {}),
      });
      return res;
    } catch (err) {
      src.destroy();
      throw toMessengerError(err);
    }
  }

  /** Bytes the server already holds of a resumable upload (GET media/uploads/<id>), or null. */
  async uploadOffset(uploadId) {
    try {
      const r = await this.http._call('GET', `${this.mediaPath}/uploads/${encodeURIComponent(uploadId)}`);
      return gd.nonNegInt(r.offset);
    } catch (err) {
      if (err.status === 404) return 0;
      return null;
    }
  }

  /**
   * Download a received file into `dest` (writable stream): GET items/<mediaId>
   * → { item, url } (url: the apps' media route …/gatecontrol-gatedrop/media/<id>),
   * then the bytes from `url`. Only a path of that media route is followed;
   * anything else (or no answer of the items route) → …/media/<mediaId>.
   * @returns {Promise<{ bytes: number, mime: string|null, item: object|null }>}
   */
  async download(mediaId, dest, { onProgress, maxBytes = gd.MAX_FILE_BYTES } = {}) {
    if (!gd.isMediaId(mediaId)) throw new GateDropError('invalid media id', { code: 'invalid' });
    let url = `${gd.MEDIA_PATH}/${mediaId}`;
    let item = null;
    try {
      const r = await this.api('GET', `items/${mediaId}`);
      item = r && r.item && typeof r.item === 'object' ? gd.normalizeItems([r.item])[0] || null : null;
      // GateDrop 1.4: blocked by the host's virus scan (later, too) — its refusal, not "gone"
      if (item && SC.isBlocked(item.scan)) throw new GateDropError('blocked by the virus scan', { status: 423, code: SC.refusalOf(item.scan), body: { scan: item.scan } });
      if (item && !item.available) throw new GateDropError('file not on the server', { status: 410, code: 'gone' });
      const u = r && typeof r.url === 'string' ? r.url : '';
      if (u.startsWith(`${gd.MEDIA_PATH}/`) && /^[A-Za-z0-9/_.-]+(?:\?[A-Za-z0-9=&_.%-]*)?$/.test(u) && !u.includes('..')) url = u;
    } catch (err) {
      if (err.code === 'gone' || err.status === 403 || err.status === 410 || SC.isRefusal(err.code)) throw err;
      this.log.debug(`GateDrop items/${mediaId}: ${err.code || err.message} – media route`);
    }
    const r = await this._stream(url, dest, { onProgress, maxBytes });
    return { ...r, item };
  }

  /**
   * Stream a file of this plugin's media route (`url` below it) into `dest`
   * (writable stream) → { bytes, mime }; cut-off or oversize downloads throw
   * with `streamed: true`.
   */
  streamTo(url, dest, { onProgress, maxBytes = this.maxFileBytes, throttle = null } = {}) {
    if (typeof url !== 'string' || !url.startsWith(`${this.mediaPath}/`) || url.includes('..')) {
      return Promise.reject(new GateDropError('invalid media path', { code: 'invalid' }));
    }
    return this._stream(url, dest, { onProgress, maxBytes, throttle });
  }

  /** Another server or token: downloads on their way end (code 'server_changed') → how many. */
  endDownloads() {
    const all = [...this._running];
    for (const r of all) r.end();
    return all.length;
  }

  async _stream(url, dest, o) {
    const ctrl = new AbortController();
    const run = { ended: false, end: () => { run.ended = true; ctrl.abort(); } };
    this._running.add(run);
    try {
      return await this._load(url, dest, o, run, ctrl.signal);
    } catch (err) {
      throw run.ended ? Object.assign(new GateDropError('another server or token is set up', { code: 'server_changed' }), { streamed: true }) : err;
    } finally {
      this._running.delete(run);
    }
  }

  async _load(url, dest, { onProgress, maxBytes, throttle = null }, run, signal) {
    const client = this._client();
    let res;
    try {
      res = await client.request({
        method: 'GET', url, responseType: 'stream', timeout: DOWNLOAD_IDLE_MS, maxRedirects: 3,
        maxContentLength: maxBytes, headers: { Accept: '*/*' }, signal,
      });
      const { end } = run;
      run.end = () => { end(); res.data.destroy(new Error('ended')); };
    } catch (err) {
      throw toMessengerError(await MessengerApi.bufferErrorBody(err));
    }
    const total = gd.nonNegInt(res.headers && res.headers['content-length']);
    if (total !== null && total > maxBytes) {
      res.data.destroy();
      throw new GateDropError('file too large', { code: 'too_large' });
    }
    let got = 0;
    const tap = counter((n) => {
      got += n;
      if (got > maxBytes) throw new GateDropError('file too large', { code: 'too_large' });
      if (typeof onProgress === 'function') onProgress(got, total);
    });
    try {
      const limit = typeof throttle === 'function' ? throttle() : null;
      if (limit) await pipeline(res.data, limit, tap, dest);
      else await pipeline(res.data, tap, dest);
    } catch (err) {
      const e = err instanceof GateDropError ? err : toMessengerError(err);
      e.streamed = true;
      throw e;
    }
    if (total !== null && got !== total) {
      const e = new GateDropError('download cut off', { code: 'network' });
      e.streamed = true;
      throw e;
    }
    const ct = res.headers && res.headers['content-type'];
    return { bytes: got, mime: typeof ct === 'string' ? ct.split(';')[0].trim() : null };
  }
}

GateDropApi.GateDropError = GateDropError;

module.exports = GateDropApi;
