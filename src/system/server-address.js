'use strict';

/**
 * GateControl – the address of the VPN server, for the tunnel and the kill switch
 *
 *   const server = new ServerAddress({ log });
 *   await server.all(host)        → ['203.0.113.10', …]   every address the server may have: those the name server says now, and
 *                                  the one it last answered at. For the kill switch, which lets these through
 *   await server.choose(host)     → one of them, for the next connect; another one each time until the server has answered
 *   await server.answered()       it has, at the one chosen last (handshake)
 *   server.onAnswered = (ip) => …  told so
 *   server.onlyOld                the name server did not answer: only addresses from before are known
 *
 * Only an address the server has answered at is kept, also over a restart (server-address.json), and only another such one
 * takes its place: the name server of a foreign network may say anything. So the kill switch can block before there is a
 * network. Addresses that cannot be a server are left out; private ones are fine, it may stand at home.
 */

const dns = require('dns').promises;
const fs = require('fs').promises;
const path = require('path');
const { IPV4_RE } = require('../utils/validation');

const LIMIT_MS = 3000; // with an address at hand nobody waits longer for a name server that is blocked
const MOST = 4;
const SAME_CONNECT_MS = 15000; // the kill switch has just asked: the tunnel takes what was let through
const FILE_NAME = 'server-address.json';

function defaultFile() {
  try {
    const { app } = require('electron');
    return app && typeof app.getPath === 'function' ? path.join(app.getPath('userData'), FILE_NAME) : null;
  } catch { return null; } // not under Electron (tests)
}

/** Not 0.x, 127.x, multicast (224–239), reserved and broadcast (240–255). */
function possible(ip) {
  if (typeof ip !== 'string' || !IPV4_RE.test(ip)) return false;
  const parts = ip.split('.').map(Number);
  return parts.every((n) => n <= 255) && parts[0] !== 0 && parts[0] !== 127 && parts[0] < 224;
}

class ServerAddress {
  /** @param {{ log: object, lookup?: Function, file?: string|null, limitMs?: number }} o - lookup: like dns.promises.lookup; file: null keeps nothing;
   *   hurry: never wait longer than limitMs, also with no address at hand */
  constructor({ log, lookup = (host, opts) => dns.lookup(host, opts), file, limitMs = LIMIT_MS, hurry = false }) {
    Object.assign(this, { log, lookup, file, limitMs, hurry });
    this.onAnswered = null;  // (ip) => void
    this._good = undefined;  // { host, ip } the server has answered at; null: none yet
    this._said = null;       // { host, ips } what the name server said last, in this run
    this._tried = new Set(); // chosen since the server answered last
    this._chosen = null;     // { host, ip }
    this._asked = null;      // { host, at, err } the last question of the kill switch
    this.onlyOld = false;
  }

  async all(host, { recent = false } = {}) {
    const good = await this._load(host);
    const before = this._said && this._said.host === host ? this._said.ips : [];
    const known = [...before, ...(good ? [good] : [])];
    const last = recent ? this._asked : null;
    this._asked = null; // for one connect only
    let err = null;
    if (known.length > 0 && last && last.host === host && Date.now() - last.at < SAME_CONNECT_MS) err = last.err;
    else {
      try { await this._ask(host, this.hurry || known.length > 0); } catch (e) { err = e; }
      if (!recent) this._asked = { host, at: Date.now(), err };
    }
    this.onlyOld = !!err;
    const said = err ? before : this._said.ips;
    const ips = [...new Set([...said, ...(good ? [good] : [])])];
    if (ips.length === 0) throw err || Object.assign(new Error('The name of the VPN server leads to no possible address'), { reason: 'bad_config' });
    if (err) this.log.warn(`The name of the VPN server cannot be resolved now (${err.code || err.message}), the address from before counts`);
    return ips;
  }

  async choose(host) {
    const ips = await this.all(host, { recent: true });
    const good = await this._load(host);
    // the newest first, then at once the one it has answered at
    const order = [ips[0], ...(good ? [good] : []), ...ips];
    if (order.every((ip) => this._tried.has(ip))) this._tried.clear();
    const ip = order.find((one) => !this._tried.has(one));
    this._tried.add(ip);
    this._chosen = { host, ip };
    return ip;
  }

  async answered() {
    const now = this._chosen;
    if (!now) return;
    this._chosen = null;
    this._tried.clear();
    const same = this._good && this._good.host === now.host && this._good.ip === now.ip;
    this._good = now;
    this.onAnswered?.(now.ip);
    const file = this._file();
    if (same || !file) return;
    try { await fs.writeFile(file, JSON.stringify(now)); } catch (err) { this.log.debug(`The address of the VPN server could not be kept: ${err.code || err.message}`); }
  }

  async _ask(host, inHurry) {
    let timer;
    const asked = Promise.resolve().then(() => this.lookup(host, { family: 4, all: true }));
    asked.catch(() => {}); // nobody may be waiting for it any more
    try {
      const res = await (inHurry ? Promise.race([asked, new Promise((_resolve, reject) => { timer = setTimeout(() => reject(new Error('no answer')), this.limitMs); })]) : asked);
      const ips = (Array.isArray(res) ? res : [res]).map((r) => (typeof r === 'string' ? r : r && r.address)).filter(possible);
      this._said = { host, ips: [...new Set(ips)].slice(0, MOST) };
    } finally { clearTimeout(timer); }
  }

  _file() {
    if (this.file === undefined) this.file = defaultFile();
    return this.file;
  }

  async _load(host) {
    if (this._good === undefined) {
      let good = null;
      try {
        const { host: of, ip } = JSON.parse(await fs.readFile(this._file(), 'utf8'));
        if (typeof of === 'string' && possible(ip)) good = { host: of, ip };
      } catch { /* none yet */ }
      if (this._good === undefined) this._good = good;
    }
    return this._good && this._good.host === host ? this._good.ip : null;
  }
}

ServerAddress.possible = possible;

module.exports = ServerAddress;
