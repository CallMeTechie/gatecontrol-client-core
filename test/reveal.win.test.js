'use strict';

// "Im Ordner anzeigen" on real Windows (CI job): through SHOpenFolderAndSelectItems (utils/reveal.js) the Explorer
// selects the very file in its folder, including a folder that was not open before — reliably, unlike the older
// explorer.exe /select (which a just-opened folder sometimes ignored). The session's very first shell interaction may
// still not select, so one throwaway open warms it up first. And the command line of the explorer.exe fallback has the
// path in quotation marks, also for a name with a comma and no space. Skipped elsewhere.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const { revealItem } = require('../src/utils/reveal');

const NAMES = ['einfach.txt', 'a,b.txt', 'mit Leerzeichen, und Komma.txt'];

/** The open Explorer windows: 'selected' → paths selected in them, 'close' → those of `dir` close. */
function explorer(what, dir = '') {
  const script = `$ErrorActionPreference = 'Stop'
    [Console]::OutputEncoding = [Text.Encoding]::UTF8
    foreach ($w in @((New-Object -ComObject Shell.Application).Windows())) {
      if ($env:GC_WHAT -eq 'close') { if ($w.Document.Folder.Self.Path -eq $env:GC_DIR) { $w.Quit() } }
      else { foreach ($i in @($w.Document.SelectedItems())) { [Console]::WriteLine($i.Path) } }
    }`;
  // the job's shell is PowerShell 7: with its PSModulePath, Windows PowerShell does not find its own modules
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => k.toLowerCase() !== 'psmodulepath'));
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script], { env: { ...env, GC_WHAT: what, GC_DIR: dir }, encoding: 'utf8', timeout: 60000 });
  return out.split(/\r?\n/).filter(Boolean);
}

/** Asks the Explorer once a second until `ok` holds, 45 s at most → the last answer. */
async function wait(ok) {
  let got = [];
  for (const end = Date.now() + 45000; !ok(got) && Date.now() < end;) {
    await new Promise((r) => { setTimeout(r, 1000); });
    got = explorer('selected');
  }
  return got;
}

describe('revealItem on Windows', { skip: process.platform !== 'win32' }, () => {
  let dir;
  let warm;
  before(async () => {
    dir = fs.realpathSync.native(fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'gc,reveal-')));
    for (const n of ['a', 'a.txt', 'b.txt', ...NAMES]) fs.writeFileSync(path.join(dir, n), '');
    // The session's very first shell interaction can come up without a selection (seen on the runner); one throwaway
    // open first, so each test below measures the call, not the cold start of the shell.
    warm = fs.realpathSync.native(fs.mkdtempSync(path.join(process.env.RUNNER_TEMP || os.tmpdir(), 'gc-warm-')));
    fs.writeFileSync(path.join(warm, 'w.txt'), '');
    revealItem(null, path.join(warm, 'w.txt'), { elevated: false });
    await wait((f) => f.includes(path.join(warm, 'w.txt')));
    try { explorer('close', warm); } catch { /* egal */ }
  });
  after(() => {
    try { explorer('close', warm); explorer('close', dir); } catch { /* a window left open does no harm */ }
    for (const d of [warm, dir]) if (d) fs.rmSync(d, { recursive: true, force: true, maxRetries: 5 });
  });

  for (const name of NAMES) {
    // the folder was never open before this (a fresh temp folder): the very first call must already select
    it(`the Explorer selects „${name}“ in a folder that was not open before`, async () => {
      const file = path.join(dir, name);
      // the runner's node is not elevated; the in-process shell call is used
      assert.equal(revealItem(null, file, { elevated: false }), true);
      const got = await wait((f) => f.includes(file));
      assert.ok(got.includes(file), `selected: ${JSON.stringify(got)}`);
      try { explorer('close', dir); } catch { /* next name opens it again */ }
    });

    it(`the explorer.exe fallback puts the path of „${name}“ in quotation marks`, async () => {
      const file = `C:\\Ordner,mit Komma\\${name}`;
      const out = await new Promise((resolve, reject) => {
        // select: null forces the explorer.exe path; cmd /c echo stands for explorer.exe and prints its command line
        revealItem(null, file, {
          select: null,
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
