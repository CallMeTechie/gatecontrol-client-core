'use strict';

// "Im Ordner anzeigen" on real Windows (CI job): the Explorer opens the very folder, and once it is open selects the very
// file. The limit of `/select` seen on the runner: the first call for a folder that is not open yet opens it, but does not
// always select the file. The command line has the path in quotation marks, also for a name with a comma and no space (Node
// would set none; `cmd /c echo` stands for explorer.exe there and prints what came). Skipped elsewhere.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const { revealItem } = require('../src/utils/reveal');
const { systemExe } = require('../src/utils/windows-paths');

const NAMES = ['einfach.txt', 'a,b.txt', 'mit Leerzeichen, und Komma.txt'];

/** The open Explorer windows: 'selected' → paths selected in them, 'folders' → their folders, 'close' → those of `dir` close. */
function explorer(what, dir = '') {
  const script = `$ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    foreach ($w in @((New-Object -ComObject Shell.Application).Windows())) {
      if ($env:GC_WHAT -eq 'folders') { [Console]::WriteLine($w.Document.Folder.Self.Path) }
      elseif ($env:GC_WHAT -eq 'close') { if ($w.Document.Folder.Self.Path -eq $env:GC_DIR) { $w.Quit() } }
      else { foreach ($i in @($w.Document.SelectedItems())) { [Console]::WriteLine($i.Path) } }
    }`;
  // the job's shell is PowerShell 7: with its PSModulePath, Windows PowerShell does not find its own modules
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { env: { ...env, GC_WHAT: what, GC_DIR: dir }, encoding: 'utf8', timeout: 60000 });
  return out.split(/\r?\n/).filter(Boolean);
}

/** Asks the Explorer once a second until `ok` holds, 45 s at most → the last answer. */
async function wait(what, ok) {
  let got = [];
  for (const end = Date.now() + 45000; !ok(got) && Date.now() < end;) {
    await new Promise((r) => { setTimeout(r, 1000); });
    got = explorer(what);
  }
  return got;
}

describe('revealItem on Windows', { skip: process.platform !== 'win32' }, () => {
  let dir;
  before(() => {
    dir = fs.realpathSync.native(fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'gc,reveal-')));
    for (const n of ['a', 'a.txt', 'b.txt', ...NAMES]) fs.writeFileSync(path.join(dir, n), '');
  });
  after(() => {
    try { explorer('close', dir); } catch { /* a window left open does no harm */ }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });

  it('the first call opens the folder of the file', async () => {
    revealItem(null, path.join(dir, NAMES[0]));
    const open = await wait('folders', (f) => f.includes(dir));
    assert.ok(open.includes(dir), `open: ${JSON.stringify(open)}`);
  });

  for (const name of NAMES) {
    it(`the folder is open: the Explorer selects „${name}“`, async () => {
      const file = path.join(dir, name);
      revealItem(null, file);
      const got = await wait('selected', (f) => f.includes(file));
      assert.ok(got.includes(file), `selected: ${JSON.stringify(got)}`);
    });

    it(`the path of „${name}“ in quotation marks`, async () => {
      const file = `C:\\Ordner,mit Komma\\${name}`;
      const out = await new Promise((resolve, reject) => {
        revealItem(null, file, {
          spawn: (cmd, args, opts) => {
            assert.equal(cmd, systemExe('explorer.exe'));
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
