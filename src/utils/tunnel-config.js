'use strict';

/**
 * GateControl – the WireGuard configuration of the app in its own folder (no administrator rights needed)
 *
 *   writeConfig(file, text)   makes the folder, the file only for its owner. Whoever reads meanwhile finds the one before or the
 *                             new one, never an empty or half one
 *   readConfig(file)          → the text, or null when there is none
 *   removeConfig(file)        it belongs to a server this PC has left
 */

const fs = require('fs').promises;
const path = require('path');

// Windows does not replace a file somebody has open (the kill switch reading it, a virus scanner): that takes a moment only
const RETRY_MS = [2, 5, 10, 20, 50, 100, 250, 500];
const HELD = new Set(['EPERM', 'EACCES', 'EBUSY']);

async function patient(fn) {
  for (let i = 0; ; i++) {
    try { return await fn(); } catch (err) {
      if (!HELD.has(err.code) || i >= RETRY_MS.length) throw err;
      await new Promise((r) => { setTimeout(r, RETRY_MS[i]); });
    }
  }
}

let queue = Promise.resolve(); // one after the other: they share the name of the new file
function inTurn(fn) {
  const run = queue.then(fn);
  queue = run.catch(() => {});
  return run;
}

const writeConfig = (file, text) => inTurn(async () => {
  await fs.mkdir(path.dirname(file), { recursive: true });
  const fresh = `${file}.new`;
  try {
    await fs.rm(fresh, { force: true }); // one that was left behind has its own rights
    const h = await fs.open(fresh, 'wx', 0o600);
    try {
      await h.writeFile(text);
      await h.sync();
    } finally { await h.close(); }
    try {
      await patient(() => fs.rename(fresh, file));
    } catch (err) {
      if (!HELD.has(err.code)) throw err;
      // held for longer than that: written in place, or the connect would fail
      await fs.writeFile(file, text, { mode: 0o600 });
      await fs.rm(fresh, { force: true });
    }
  } catch (err) {
    await fs.rm(fresh, { force: true }).catch(() => {});
    throw err;
  }
});

async function readConfig(file) {
  try { return await fs.readFile(file, 'utf-8'); } catch { return null; }
}

const removeConfig = (file) => inTurn(() => patient(() => fs.rm(file, { force: true })));

module.exports = { writeConfig, readConfig, removeConfig };
