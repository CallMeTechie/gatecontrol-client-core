'use strict';

/**
 * GateControl – who runs the VPN of this PC: the app, or the service for it (vpn-service/). Never both.
 *
 *   const lead = new VpnLead({ log });
 *   await lead.take('tunnel')     → 'app': this process may switch now, and nobody else until leave(); 'service': the service does;
 *                                   'other': another app of this PC is at it; 'unknown': it cannot be read
 *   lead.leave('tunnel')          nothing of ours stands any more
 *   await lead.handOver(clean)    → as take(); with 'app' it has worked: clean() first takes everything away, then the service leads.
 *                                   Meanwhile take() answers 'other'; who is still at it after clean() stops it (reason 'left')
 *   lead.value()                  → 'app' | 'service' | null   what is written down, without asking for more
 *
 * It is written down in the folder of the service, which only administrators can change (lead.json); whoever switches keeps
 * lead.lock open for itself alone, and Windows lets go of it when a process ends, however it ends. Without the folder there is
 * no service, and the app leads as ever. A folder somebody else has made counts as none.
 */

const fs = require('fs');
const path = require('path');
const { onlyAdmins } = require('../utils/admin-dir');
const { programData } = require('../utils/windows-paths');

const FOLDER = 'GateControlVpnService';
const ALONE = 0x10000000; // UV_FS_O_EXLOCK: on Windows nobody else can open it
const WAIT_MS = 10000;    // the service lets go within a moment; a virus scanner may have it open, too
const AGAIN_MS = 200;
const HANDING = 'hand over';

class VpnLead {
  /** @param {object} o - log; tests: folder() → path | null, open(file) → descriptor, io, waitMs */
  constructor({ log = null, folder = null, open = null, io = fs, waitMs = WAIT_MS } = {}) {
    Object.assign(this, { log, io, waitMs });
    this._folder = folder || (() => {
      if (process.platform !== 'win32') return null;
      let dir;
      try { dir = path.join(programData(), FOLDER); } catch { return null; } // where the service would be is not known: as without one
      return fs.existsSync(dir) && onlyAdmins(dir) ? dir : null;
    });
    this._open = open || ((file) => fs.openSync(file, fs.constants.O_RDWR | fs.constants.O_CREAT | ALONE));
    this._held = null;
    this._users = new Set();
    this._taking = null;
    this._handing = false;
  }

  value() {
    const dir = this._folder();
    return dir ? this._read(dir) : 'app';
  }

  _read(dir) {
    let text;
    try { text = this.io.readFileSync(path.join(dir, 'lead.json'), 'utf8'); } catch (err) { return err.code === 'ENOENT' ? 'app' : null; }
    try { return JSON.parse(text).leads === 'service' ? 'service' : 'app'; } catch { return 'app'; } // as the service reads it
  }

  async take(user) {
    if (this._handing) return 'other'; // what it still has up stays noted
    return this._takeFor(user);
  }

  async _takeFor(user) {
    this._users.add(user);
    this._taking = this._taking || this._take().finally(() => { this._taking = null; });
    let who = 'unknown';
    try { who = await this._taking; } catch (err) { this.log?.warn(`Who runs the VPN cannot be told: ${err.code || err.message}`); }
    if (who === 'app' && this._handing && user !== HANDING) who = 'other';
    if (who !== 'app') this.leave(user);
    return who;
  }

  async _take() {
    if (this._held !== null) return 'app';
    const end = Date.now() + this.waitMs;
    for (;;) {
      const dir = this._folder();
      if (!dir) return 'app';
      const who = this._read(dir);
      if (who === 'service') return who;
      if (who === 'app') {
        let fd = null;
        try { fd = this._open(path.join(dir, 'lead.lock')); } catch (err) { if (!['EBUSY', 'EPERM', 'EACCES'].includes(err.code)) throw err; }
        if (fd !== null) {
          // until now somebody else could change it
          if (this._read(dir) === 'app') { this._held = fd; return 'app'; }
          this.io.closeSync(fd);
        }
      }
      if (Date.now() >= end) return who === 'app' ? 'other' : 'unknown';
      await new Promise((r) => { setTimeout(r, AGAIN_MS); });
    }
  }

  leave(user) {
    this._users.delete(user);
    if (this._users.size > 0 || this._held === null) return;
    const fd = this._held;
    this._held = null;
    this.io.closeSync(fd);
  }

  async handOver(clean) {
    const dir = this._folder();
    if (!dir) return 'unknown'; // no service to take it
    if (this._handing) return 'other';
    this._handing = true;
    try {
      const who = await this._takeFor(HANDING);
      if (who !== 'app') return who;
      if (this._held === null) return 'unknown';
      await clean(); // throws: nothing has changed, the app leads on
      const still = [...this._users].filter((u) => u !== HANDING);
      if (still.length) throw Object.assign(new Error(`still in use: ${still.join(', ')}`), { reason: 'left' });
      // whole or not at all: whoever reads it finds the one or the other
      const file = path.join(dir, 'lead.json');
      const fd = this.io.openSync(`${file}.new`, 'w');
      try { this.io.writeFileSync(fd, '{"leads":"service"}'); this.io.fsyncSync(fd); } finally { this.io.closeSync(fd); }
      this.io.renameSync(`${file}.new`, file);
      this._users.clear(); // ours is gone, whoever asks next hears it
      return 'app';
    } finally { this._handing = false; this.leave(HANDING); }
  }
}

module.exports = VpnLead;
