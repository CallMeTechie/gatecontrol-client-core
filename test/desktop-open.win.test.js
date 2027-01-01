'use strict';

// utils/desktop-open.js on real Windows (CI job "Desktop"): a type and a link of our own say what they were opened with. The
// program gets the very name, and runs as the desktop of the person does. GC_ORDINARY=1: after fixtures/like-a-pc.ps1.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { explorerShell } = require('../src/utils/reveal');
const { openOnDesktop, runOnDesktop } = require('../src/utils/desktop-open');
const { systemExe, powershellEnv } = require('../src/utils/windows-paths');

const id = `gcopen${crypto.randomBytes(3).toString('hex')}`;
const reg = (...a) => execFileSync(systemExe('reg'), a, { stdio: 'ignore' });
const CLASSES = 'HKLM\\SOFTWARE\\Classes';

describe('openOnDesktop', { skip: process.platform === 'win32' && process.env.GC_DESKTOP_REAL === '1' ? false : 'Windows, GC_DESKTOP_REAL=1' }, () => {
  const dir = path.join('C:\\Users\\Public', id);
  const shell = explorerShell({ openPath: () => { throw new Error('not this one'); } }, {});
  const said = async (target) => {
    for (const end = Date.now() + 45000; Date.now() < end;) {
      const all = fs.readdirSync(dir).filter((f) => f.endsWith('.json')).map((f) => { try { return JSON.parse(fs.readFileSync(path.join(dir, f), 'utf8').replace(/^\ufeff/, '')); } catch { return null; } });
      const mine = all.find((x) => x && x.target === target);
      if (mine) return mine;
      await new Promise((r) => { setTimeout(r, 300); });
    }
    return null;
  };
  const as = (one) => { assert.ok(one, 'it was opened, with the very name'); if (process.env.GC_ORDINARY === '1') assert.ok(one.admin === false, 'not as expected'); };

  const desktop = () => execFileSync(systemExe('powershell'), ['-NoProfile', '-NonInteractive', '-Command', `Add-Type -Namespace Gc -Name Desk -MemberDefinition '[DllImport("user32.dll")] public static extern IntPtr GetShellWindow(); [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr w, out uint p);'; $p = 0; [void][Gc.Desk]::GetWindowThreadProcessId([Gc.Desk]::GetShellWindow(), [ref]$p); $p`], { encoding: 'utf8', env: powershellEnv() }).trim();
  let first;

  before(async () => {
    first = desktop();
    // like-a-pc.ps1 has started it; when the Explorer has ended by itself since, nobody starts it again there: once, as at a sign-in
    if (first === '0' && process.env.GC_ORDINARY === '1') {
      console.log('the Explorer has ended by itself: started again');
      execFileSync('pwsh', ['-NoProfile', '-File', path.join(__dirname, 'fixtures', 'as-person.ps1')], { timeout: 60000, env: { ...process.env, GC_FILE: path.join(process.env.SystemRoot, 'explorer.exe'), GC_ARGS: '' } });
      for (const end = Date.now() + 60000; first === '0' && Date.now() < end;) { await new Promise((r) => { setTimeout(r, 2000); }); first = desktop(); }
    }
    assert.notEqual(first, '0', 'there is a desktop');
    // the one of like-a-pc.ps1 has started a moment ago: until it answers, 90 s at most
    const start = Date.now();
    for (;;) {
      try { await openOnDesktop(systemExe('whoami')); break; } catch (err) { if (err.code !== 'no_desktop' || Date.now() - start > 90000) throw err; }
    }
    console.log(`the desktop answers after ${Math.round((Date.now() - start) / 1000)} s`);
    fs.mkdirSync(dir);
    fs.writeFileSync(path.join(dir, 'say.ps1'), "\ufeffparam($t)\n$a = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)\n@{ target = $t; admin = $a } | ConvertTo-Json | Set-Content -Encoding utf8 (Join-Path $PSScriptRoot \"$([guid]::NewGuid()).json\")\n");
    const cmd = `"${systemExe('powershell')}" -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "${dir}\\say.ps1" "%1"`;
    reg('add', `${CLASSES}\\.${id}`, '/ve', '/d', `${id}file`, '/f');
    reg('add', `${CLASSES}\\${id}file\\shell\\open\\command`, '/ve', '/d', cmd, '/f');
    reg('add', `${CLASSES}\\${id}`, '/v', 'URL Protocol', '/d', '', '/f');
    reg('add', `${CLASSES}\\${id}\\shell\\open\\command`, '/ve', '/d', cmd, '/f');
  });
  after(() => {
    for (const k of [`.${id}`, `${id}file`, id]) { try { reg('delete', `${CLASSES}\\${k}`, '/f'); } catch { /* not made */ } }
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 5 });
  });

  it('files, also with names that mean something elsewhere', async () => {
    for (const name of ['einfach', 'a, b & c (1) %25 %TEMP% ä', "x'; $(1) ^ !a!", '文件 🙂']) {
      const file = path.join(dir, `${name}.${id}`);
      fs.writeFileSync(file, 'x');
      const start = Date.now();
      assert.equal(await shell.openPath(file), '');
      assert.ok(Date.now() - start < 8000);
      as(await said(file));
    }
  });

  it('a link', async () => {
    await openOnDesktop(`${id}:a?b=c&d=%20x`);
    as(await said(`${id}:a?b=c&d=%20x`));
  });

  it('a program with arguments, as for „show in folder“', async () => {
    for (const arg of ['a, b', "it's --x /y %TEMP% & c\\"]) {
      await runOnDesktop(systemExe('powershell'), ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', `${dir}\\say.ps1`, arg]);
      as(await said(arg));
    }
  });

  it('the desktop is still the one of the beginning', () => assert.equal(desktop(), first));
});
