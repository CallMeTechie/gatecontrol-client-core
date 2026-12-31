'use strict';

// "Im Ordner anzeigen" on real Windows (CI job): the command line explorer.exe gets has the path in quotation marks, also
// for a name with a comma and no space (Node would set none). `cmd /c echo` stands for explorer.exe and prints its command
// line as it came: the runner's desktop shows no Explorer windows. Skipped elsewhere.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { revealItem } = require('../src/utils/reveal');

describe('revealItem on Windows', { skip: process.platform !== 'win32' }, () => {
  for (const name of ['a,b.txt', 'mit Leerzeichen, und Komma.txt', 'einfach.txt']) {
    it(`the path of „${name}“ in quotation marks`, async () => {
      const file = `C:\\Ordner,mit Komma\\${name}`;
      const out = await new Promise((resolve, reject) => {
        revealItem(null, file, {
          spawn: (cmd, args, opts) => {
            assert.equal(cmd, 'explorer.exe');
            const child = spawn('cmd.exe', ['/d', '/c', 'echo', ...args], { ...opts, detached: false, windowsHide: true, stdio: ['ignore', 'pipe', 'inherit'] });
            child.unref = () => {}; // revealItem lets the Explorer go; this one is waited for
            const parts = [];
            child.stdout.on('data', (d) => parts.push(d));
            child.on('error', reject).on('close', () => resolve(Buffer.concat(parts).toString('utf8').trim()));
            return child;
          },
        });
      });
      assert.equal(out, `/select,"${file}"`);
    });
  }
});
