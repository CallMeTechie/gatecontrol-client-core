'use strict';

/**
 * GateControl – the WireGuard configuration of the app in its own folder (no administrator rights needed)
 *
 *   writeConfig(file, text)   makes the folder, the file only for its owner. The new one takes the place of the one before in
 *                             one step
 *   readConfig(file)          → the text, or null when there is none. Waits for a write under way: always a whole one
 *   removeConfig(file)        it belongs to a server this PC has left
 *
 * Everything in the app reads it here. Another program sees a whole one too, unless it holds the file open for seconds: Windows
 * does not replace an open file, so after that the new text is written in place, and such a program may find a part of it.
 */

const fs = require('fs').promises;
const path = require('path');

const RETRY_MS = [2, 5, 10, 20, 50, 100, 250, 500, 1000, 2000]; // another program (a virus scanner) has the file open
const HELD = new Set(['EPERM', 'EACCES', 'EBUSY']);

async function patient(fn) {
  for (let i = 0; ; i++) {
    try { return await fn(); } catch (err) {
      if (!HELD.has(err.code) || i >= RETRY_MS.length) throw err;
      await new Promise((r) => { setTimeout(r, RETRY_MS[i]); });
    }
  }
}

let queue = Promise.resolve(); // one after the other, reading too: the app must not hold the file against itself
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
      // still held: in place, or the connect would fail
      await fs.writeFile(file, text, { mode: 0o600 });
      await fs.rm(fresh, { force: true });
    }
  } catch (err) {
    await fs.rm(fresh, { force: true }).catch(() => {});
    throw err;
  }
});

const readConfig = (file) => inTurn(() => fs.readFile(file, 'utf-8').catch(() => null));

const removeConfig = (file) => inTurn(async () => {
  await fs.rm(`${file}.new`, { force: true }).catch(() => {}); // left behind by a write that was cut off
  await patient(() => fs.rm(file, { force: true }));
});

module.exports = { writeConfig, readConfig, removeConfig };
