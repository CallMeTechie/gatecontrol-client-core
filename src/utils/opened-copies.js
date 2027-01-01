'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { removeTree } = require('./remove-tree');

/**
 * The decrypted copies of vault files that were opened with a program of Windows (Drive, Notizen): each in a folder of its own.
 * They go after a while, when the vaults lock, when the app ends, and what an earlier run left at the start.
 *
 *   const copies = new OpenedCopies({ place: vaultPlace({ vaultDir, tempDir }, 'vault') });
 *   copies.folder()             a new folder's path, not made yet; throws when there is no safe place
 *   copies.keep(folder, of)     opened: it goes after keepMs, later while a program holds it; `of`: the vault it belongs to
 *   copies.drop(folder, of)     this one, at once
 *   copies.remove(of)           those of this vault, at once
 *   copies.removeAll()          everything there, at once: nothing is left to do when the app ends or the PC goes to sleep
 *   copies.stop()               the same, and nothing is tried again
 *
 * Except for folder() none of them throws, and none waits for a program that holds a copy.
 */
class OpenedCopies {
  /** @param {{ place: (o: { make: boolean }) => string[]|null, keepMs?: number, retryMs?: number }} o */
  constructor({ place, keepMs = 60 * 1000, retryMs = 30 * 1000 }) {
    Object.assign(this, { place, keepMs, retryMs });
    this._kept = new Map(); // folder → { of, timer }
  }

  get size() { return this._kept.size; }

  folder() { return path.join(...this.place({ make: true }), crypto.randomBytes(8).toString('hex')); }

  keep(folder, of = null, delay = this.keepMs) {
    this._forget(folder);
    const timer = setTimeout(() => this.drop(folder, of), delay);
    timer.unref?.();
    this._kept.set(folder, { of, timer });
  }

  remove(of) {
    for (const [folder, kept] of [...this._kept]) if (kept.of === of) this.drop(folder, of);
  }

  removeAll() {
    const before = new Map(this._kept);
    for (const folder of before.keys()) this._forget(folder);
    const place = this._place();
    if (!place || removeTree(place[0], place.slice(1))) return;
    let names = [];
    try { names = fs.readdirSync(path.join(...place)); } catch { /* gone or not readable: the next start */ }
    for (const name of names) {
      const folder = path.join(...place, name);
      this.keep(folder, before.get(folder)?.of ?? null, this.retryMs);
    }
  }

  stop() {
    this.removeAll();
    for (const folder of [...this._kept.keys()]) this._forget(folder);
  }

  _place() { try { return this.place({ make: false }); } catch { return null; } }

  _forget(folder) {
    clearTimeout(this._kept.get(folder)?.timer);
    this._kept.delete(folder);
  }

  drop(folder, of = null) {
    this._forget(folder);
    const place = this._place();
    if (place && !removeTree(place[0], [...place.slice(1), path.basename(folder)])) this.keep(folder, of, this.retryMs);
  }
}

/**
 * Where vault files may lie for a moment → ({ make }) → [a folder that is there, name, …] for removeTree; null: there is none yet.
 * `vaultDir`: the folder nobody but the app can change (utils/admin-dir.js personDir); without one (not Windows, tests) the
 * temp folder.
 */
function vaultPlace({ vaultDir = null, tempDir }, name) {
  return ({ make = true } = {}) => {
    if (!vaultDir) { const t = tempDir(); return [path.dirname(t), path.basename(t), name]; }
    const dir = vaultDir({ make });
    return dir ? [dir, name] : null;
  };
}

/** Where opened files lie now and lay before (`oldTempDirs`: the temp folder itself, when they are elsewhere now), each once. */
function tempDirs({ tempDir, oldTempDirs = null }) {
  return [...new Set([tempDir(), ...(oldTempDirs ? oldTempDirs() : [])])];
}

/** What versions before had in the temp folder, when it has another place now. */
function removeOld({ vaultDir = null, tempDir, oldTempDirs = null }, names) {
  if (!vaultDir) return;
  for (const t of tempDirs({ tempDir, oldTempDirs })) for (const name of names) removeTree(path.dirname(t), [path.basename(t), name]);
}

module.exports = { OpenedCopies, vaultPlace, tempDirs, removeOld };
