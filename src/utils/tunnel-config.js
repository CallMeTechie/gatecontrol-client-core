'use strict';

/**
 * GateControl – the WireGuard configuration of the app in its own folder (no administrator rights needed)
 *
 *   writeConfig(file, text)   makes the folder, the file only for its owner
 *   readConfig(file)          → the text, or null when there is none
 */

const fs = require('fs').promises;
const path = require('path');

async function writeConfig(file, text) {
  await fs.mkdir(path.dirname(file), { recursive: true });
  await fs.writeFile(file, text, { mode: 0o600 });
}

async function readConfig(file) {
  try { return await fs.readFile(file, 'utf-8'); } catch { return null; }
}

module.exports = { writeConfig, readConfig };
