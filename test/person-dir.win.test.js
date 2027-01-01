'use strict';

// utils/admin-dir.js personDir on real Windows with two people without administrator rights (CI job, elevated runner,
// GC_PERSON_REAL=1: it makes two local accounts): one reads what lies there and changes nothing, the other sees nothing.

const { it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { personDir } = require('../src/utils/admin-dir');
const { powershellEnv, systemExe } = require('../src/utils/windows-paths');
const { removeTree } = require('../src/utils/remove-tree');

const skip = process.platform !== 'win32' ? 'Windows only' : process.env.GC_PERSON_REAL !== '1' ? 'set GC_PERSON_REAL=1 (makes two accounts)' : false;
const ps = (script, env = {}) => execFileSync(systemExe('powershell'), ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'; ${script}`], { encoding: 'utf8', env: powershellEnv(env) }).trim();

it('the person reads and opens a copy, and cannot change, add or exchange anything; somebody else gets nothing', { skip }, () => {
  const id = crypto.randomBytes(3).toString('hex');
  const name = `GateControl Test ${id}`;
  const password = `${crypto.randomBytes(12).toString('hex')}aA1!`;
  const people = [`gcp${id}`, `gco${id}`];
  const share = path.join('C:\\Users\\Public', `gc-${id}`);
  let dir = null;
  fs.mkdirSync(share);
  try {
    const sids = people.map((p) => ps("New-LocalUser -Name $env:GC_P -Password (ConvertTo-SecureString $env:GC_W -AsPlainText -Force) | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member $env:GC_P; (Get-LocalUser $env:GC_P).SID.Value", { GC_P: p, GC_W: password }));
    dir = personDir(name, { sid: sids[0] });
    const copy = path.join(dir, 'vault', 'a b');
    fs.mkdirSync(copy, { recursive: true });
    fs.writeFileSync(path.join(copy, 'Beleg.txt'), 'GEHEIM');
    const script = path.join(share, 'try.cmd');
    fs.writeFileSync(script, [
      '@echo off', `set D=${copy}`, `set R=${share}\\%USERNAME%.txt`,
      'type "%D%\\Beleg.txt" > "%R%" 2>nul', 'echo.>> "%R%"',
      ...[['write', 'echo x> "%D%\\Beleg.txt"'], ['add', 'echo x> "%D%\\new.txt"'], ['delete', 'del /f /q "%D%\\Beleg.txt"'], ['folder', 'move "%D%" "%D%2"'], ['root', `move "${dir}" "${dir}2"`], ['top', `mkdir "${path.dirname(dir)}\\x"`]]
        .map(([what, line]) => `echo ${what}>> "%R%.log" & cmd /c "${line}" >> "%R%.log" 2>&1`),
      'echo done>> "%R%"', ''].join('\r\n'));
    // what worked is seen here, not by the answers of cmd: for somebody who may not look a file „is not there“
    const all = () => fs.readdirSync(path.dirname(dir), { recursive: true }).sort();
    const before = all();
    console.log(before.join(' | '));
    for (const d of [path.dirname(dir), dir, path.join(dir, 'vault'), copy, path.join(copy, 'Beleg.txt')]) console.log(execFileSync(systemExe('icacls'), [d], { encoding: 'utf8' }));
    const answers = people.map((p) => {
      ps("$c=[pscredential]::new($env:GC_P,(ConvertTo-SecureString $env:GC_W -AsPlainText -Force)); Start-Process cmd.exe -ArgumentList '/c', $env:GC_S -Credential $c -WorkingDirectory C:\\Users\\Public -WindowStyle Hidden", { GC_P: p, GC_W: password, GC_S: script });
      // not -Wait: it fails when the process has ended already
      const said = () => { try { return fs.readFileSync(path.join(share, `${p}.txt`), 'utf8'); } catch { return ''; } };
      for (let i = 0; i < 60 && !/^done/m.test(said()); i++) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
      console.log(fs.readFileSync(path.join(share, `${p}.txt.log`), 'utf8'));
      assert.deepEqual(all(), before, p);
      assert.equal(fs.readFileSync(path.join(copy, 'Beleg.txt'), 'utf8'), 'GEHEIM', p);
      return said().split(/\r?\n/).filter(Boolean);
    });
    console.log(JSON.stringify(answers));
    assert.deepEqual(answers, [['GEHEIM', 'done'], ['done']]);
    assert.equal(fs.readFileSync(path.join(copy, 'Beleg.txt'), 'utf8'), 'GEHEIM');
    assert.equal(removeTree(dir, ['vault']), true);
    assert.deepEqual(fs.readdirSync(dir), []);
  } finally {
    if (dir) fs.rmSync(path.dirname(dir), { recursive: true, force: true });
    fs.rmSync(share, { recursive: true, force: true });
    for (const p of people) { try { ps('Remove-LocalUser $env:GC_P', { GC_P: p }); } catch { /* not made */ } }
  }
});
