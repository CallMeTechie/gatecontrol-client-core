'use strict';

/**
 * GateControl – the addresses of the VPN server, for the tunnel and the kill switch
 *
 *   const addresses = new ServerAddress({ log });
 *   await addresses.of('vpn.example.com')    → ['203.0.113.10', …]   IPv4, asked anew each time
 *
 * Without a network, or while the kill switch blocks the name server, there is no answer. Then the last ones that were found
 * count; they are kept over a restart, so that the kill switch can block before the network is there. With none yet it throws.
 */

const dns = require('dns').promises;
const fs = require('fs').promises;
const path = require('path');
const { IPV4_RE } = require('../utils/validation');

const LIMIT_MS = 3000; // with an address at hand nobody waits longer for a name server that is blocked
const FILE_NAME = 'server-address.json';

function defaultFile() {
  try {
    const { app } = require('electron');
    return app && typeof app.getPath === 'function' ? path.join(app.getPath('userData'), FILE_NAME) : null;
  } catch { return null; } // not under Electron (tests)
}

const valid = (ips) => Array.isArray(ips) && ips.length > 0 && ips.length <= 32 && ips.every((ip) => typeof ip === 'string' && IPV4_RE.test(ip) && ip !== '0.0.0.0' && ip !== '255.255.255.255');

class ServerAddress {
  /** @param {{ log: object, lookup?: Function, file?: string|null, limitMs?: number }} o - lookup: like dns.promises.lookup; file: null keeps nothing */
  constructor({ log, lookup = (host, opts) => dns.lookup(host, opts), file, limitMs = LIMIT_MS }) {
    Object.assign(this, { log, lookup, file, limitMs });
    this._last = undefined; // { host, ips } | null: one server is enough
  }

  async of(host) {
    const last = await this._load();
    const known = last && last.host === host ? last.ips : null;
    let timer;
    try {
      const asked = this._ask(host);
      if (!known) return await asked;
      asked.catch(() => {}); // nobody may be waiting for it any more
      return await Promise.race([asked, new Promise((_resolve, reject) => { timer = setTimeout(() => reject(new Error('no answer')), this.limitMs); })]);
    } catch (err) {
      if (!known) throw err;
      this.log.warn(`The name of the VPN server cannot be resolved now (${err.code || err.message}), the address from before counts`);
      return known;
    } finally { clearTimeout(timer); }
  }

  async _ask(host) {
    const res = await this.lookup(host, { family: 4, all: true });
    const ips = (Array.isArray(res) ? res : [res]).map((r) => (typeof r === 'string' ? r : r.address));
    if (valid(ips)) await this._keep({ host, ips });
    return ips;
  }

  async _load() {
    if (this._last !== undefined) return this._last;
    if (this.file === undefined) this.file = defaultFile();
    let last = null;
    try {
      const { host, ips } = JSON.parse(await fs.readFile(this.file, 'utf8'));
      if (typeof host === 'string' && valid(ips)) last = { host, ips };
    } catch { /* none yet */ }
    if (this._last === undefined) this._last = last;
    return this._last;
  }

  async _keep(now) {
    const same = JSON.stringify(now) === JSON.stringify(this._last);
    this._last = now;
    if (same || !this.file) return;
    try { await fs.writeFile(this.file, JSON.stringify(now)); } catch (err) { this.log.debug(`The address of the VPN server could not be kept: ${err.code || err.message}`); }
  }
}

module.exports = ServerAddress;
