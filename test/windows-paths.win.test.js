'use strict';

// utils/windows-paths.js and utils/admin-dir.js on real Windows (CI job, elevated runner). Skipped elsewhere.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const path = require('node:path');
const { systemExe, systemDir, programFolders, programData, powershellEnv, PS_MODULES } = require('../src/utils/windows-paths');
const { adminDir, hold } = require('../src/utils/admin-dir');

describe('paths of Windows and the folder for administrators', { skip: process.platform !== 'win32' }, () => {
  const name = `GateControl Test ${process.pid}`;
  let dir = null;
  after(() => { if (dir) fs.rmSync(dir, { recursive: true, force: true }); });

  it('the programs are there', () => {
    for (const p of ['netsh', 'reg', 'schtasks', 'ipconfig', 'powershell', 'explorer', 'tasklist', 'route']) assert.ok(fs.statSync(systemExe(p)).isFile(), systemExe(p));
    assert.ok(programFolders().length >= 1);
    for (const d of [systemDir(), programData()]) assert.ok(fs.statSync(d).isDirectory(), d);
    const ps = execFileSync(systemExe('powershell'), ['-NoProfile', '-NonInteractive', '-Command', `${PS_MODULES}(Get-Command Get-NetRoute).ModuleName; $env:PSModulePath`], { encoding: 'utf8', env: powershellEnv() });
    assert.match(ps, /^NetTCPIP\r?\nC:\\Windows\\System32\\WindowsPowerShell\\v1\.0\\Modules\s*$/i);
    assert.match(execFileSync(systemExe('reg'), ['query', 'HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion', '/v', 'CurrentBuild'], { encoding: 'utf8' }), /CurrentBuild/);
  });

  it('variables of the process do not change the answers', () => {
    const w = path.join(__dirname, '..', 'src', 'utils', 'windows-paths.js');
    const js = `const p = require(${JSON.stringify(w)}); console.log(JSON.stringify([p.systemExe('netsh'), p.programFolders(), p.programData()]))`;
    const env = { ...process.env, windir: 'C:\\Temp', ProgramFiles: 'C:\\Temp', ProgramW6432: 'C:\\Temp', ProgramData: 'C:\\Temp', ALLUSERSPROFILE: 'C:\\Temp', PATH: 'C:\\Temp' };
    assert.deepEqual(JSON.parse(execFileSync(process.execPath, ['-e', js], { encoding: 'utf8', env })), [systemExe('netsh'), programFolders(), programData()]);
  });

  it('a variable the person sets for the account reaches new processes (why Windows is asked)', (t) => {
    const reg = (...a) => execFileSync(systemExe('reg'), a, { encoding: 'utf8' });
    const has = spawnSync(systemExe('reg'), ['query', 'HKCU\\Environment', '/v', 'ProgramData']).status === 0;
    if (has) { t.skip('set already'); return; }
    reg('add', 'HKCU\\Environment', '/v', 'ProgramData', '/t', 'REG_SZ', '/d', 'C:\\Temp', '/f');
    try {
      // the environment Windows builds for a new process of this account
      const koffi = require('koffi');
      const open = koffi.load('advapi32.dll').func('bool __stdcall OpenProcessToken(intptr_t p, uint32_t access, _Out_ intptr_t *t)');
      const make = koffi.load('userenv.dll').func('bool __stdcall CreateEnvironmentBlock(_Out_ void **env, intptr_t t, bool inherit)');
      const token = [0];
      const block = [null];
      assert.ok(open(-1, 0xa, token));
      assert.ok(make(block, token[0], false));
      const all = [];
      for (let at = 0; ;) {
        const s = koffi.decode(block[0], at, 'char16_t', -1);
        if (!s) break;
        all.push(s);
        at += (s.length + 1) * 2;
      }
      t.diagnostic(`WINDOWS-PATHS-RESULT ${all.find((s) => /^ProgramData=/i.test(s))}`);
    } finally { reg('delete', 'HKCU\\Environment', '/v', 'ProgramData', '/f'); }
  });

  it('made, found again, its rights go to what lies in it', () => {
    dir = adminDir(name);
    assert.equal(path.dirname(dir), programFolders()[0]);
    const api = require('../src/utils/admin-dir');
    assert.equal(api.adminDir(name), dir);
    fs.writeFileSync(path.join(dir, 'a.txt'), 'a');
    const acl = execFileSync(systemExe('icacls'), [path.join(dir, 'a.txt')], { encoding: 'utf8' });
    assert.ok(!/\((F|M|W)\)/.test(acl.split(/\r?\n/).filter((l) => /Users|S-1-5-32-545/.test(l)).join()), acl);
  });

  it('a held file is read and started, not changed or replaced', () => {
    const exe = path.join(dir, 'x.exe');
    fs.copyFileSync(systemExe('whoami'), exe);
    const release = hold(exe);
    assert.equal(spawnSync(exe).status, 0);
    assert.ok(fs.readFileSync(exe).length > 0);
    assert.throws(() => fs.writeFileSync(exe, 'x'));
    assert.throws(() => fs.unlinkSync(exe));
    assert.throws(() => fs.renameSync(exe, exe + '2'));
    release();
    fs.unlinkSync(exe);
  });
});
