'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

/**
 * The decrypted copies of vault files that were opened with a program of Windows (Drive, Notizen): each in a folder of its own
 * below `dir`. They go after a while, when the vaults lock, when the app ends, and what an earlier run left at the start.
 *
 *   const copies = new OpenedCopies({ dir: () => path.join(tempDir(), 'vault') });
 *   copies.folder()             a new folder's path, not made yet
 *   copies.keep(folder, of)     opened: it goes after keepMs, later while a program holds it; `of`: the vault it belongs to
 *   copies.remove(of)           those of this vault, at once
 *   copies.removeAll()          everything below `dir`, at once: nothing is left to do when the app ends or the PC goes to sleep
 *   copies.stop()               the same, and nothing is tried again
 *
 * None of them waits for a program that holds a copy, and none throws.
 */
class OpenedCopies {
  /** @param {{ dir: () => string, keepMs?: number, retryMs?: number }} o */
  constructor({ dir, keepMs = 60 * 1000, retryMs = 30 * 1000 }) {
    Object.assign(this, { dir, keepMs, retryMs });
    this._kept = new Map(); // folder → { of, timer }
  }

  get size() { return this._kept.size; }

  folder() { return path.join(this.dir(), crypto.randomBytes(8).toString('hex')); }

  keep(folder, of = null, delay = this.keepMs) {
    this._forget(folder);
    const timer = setTimeout(() => this._remove(folder, of), delay);
    timer.unref?.();
    this._kept.set(folder, { of, timer });
  }

  remove(of) {
    for (const [folder, kept] of [...this._kept]) if (kept.of === of) this._remove(folder, of);
  }

  removeAll() {
    let names = [];
    try { names = fs.readdirSync(this.dir()); } catch { /* none was opened yet */ }
    const before = new Map(this._kept);
    for (const folder of before.keys()) this._forget(folder);
    for (const name of names) {
      const folder = path.join(this.dir(), name);
      this._remove(folder, before.get(folder)?.of ?? null);
    }
  }

  stop() {
    this.removeAll();
    for (const folder of [...this._kept.keys()]) this._forget(folder);
  }

  _forget(folder) {
    clearTimeout(this._kept.get(folder)?.timer);
    this._kept.delete(folder);
  }

  _remove(folder, of) {
    this._forget(folder);
    try {
      for (const name of fs.readdirSync(folder)) fs.unlinkSync(path.join(folder, name));
      fs.rmdirSync(folder);
    } catch (err) {
      if (err.code !== 'ENOENT') this.keep(folder, of, this.retryMs); // a program holds it
    }
  }
}

module.exports = { OpenedCopies };
