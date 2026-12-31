'use strict';

// "Im Ordner anzeigen" on real Windows (CI job): the Explorer opens the folder of the file and selects the very file,
// also with a comma in its name. Skipped elsewhere.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { revealItem } = require('../src/utils/reveal');

/** The Explorer windows that show `dir` → names selected in them; `close` closes them. */
function selectedIn(dir, close = false) {
  const script = `
    foreach ($w in @((New-Object -ComObject Shell.Application).Windows())) {
      try { $p = $w.Document.Folder.Self.Path } catch { continue }
      if ($p -ne $env:GC_DIR) { continue }
      if ($env:GC_CLOSE) { $w.Quit() } else { foreach ($i in $w.Document.SelectedItems()) { Split-Path $i.Path -Leaf } }
    }`;
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { env: { ...process.env, GC_DIR: dir, GC_CLOSE: close ? '1' : '' }, encoding: 'utf8', timeout: 60000 });
  return out.split(/\r?\n/).filter(Boolean);
}

describe('revealItem on Windows', { skip: process.platform !== 'win32' }, () => {
  for (const name of ['a,b.txt', 'mit Leerzeichen, und Komma.txt', 'einfach.txt']) {
    it(`selects „${name}“`, async () => {
      const dir = fs.realpathSync.native(fs.mkdtempSync(path.join(os.tmpdir(), 'gc,reveal-')));
      try {
        for (const n of ['a', 'a.txt', 'b.txt', name]) fs.writeFileSync(path.join(dir, n), '');
        revealItem(null, path.join(dir, name));
        let got = [];
        for (const end = Date.now() + 60000; !got.length && Date.now() < end;) {
          await new Promise((r) => { setTimeout(r, 1000); });
          got = selectedIn(dir);
        }
        assert.deepEqual(got, [name]);
      } finally {
        selectedIn(dir, true);
        fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
      }
    });
  }
});
