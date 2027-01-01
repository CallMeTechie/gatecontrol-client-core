'use strict';

// utils/windows-paths.js (Windows' own programs and folders, asked from Windows) and utils/admin-dir.js (a folder only
// administrators can change) with a stand-in for the Windows functions; with the real ones: windows-paths.win.test.js.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const { systemExe, systemDir, systemDll, programFolders, programData, powershellEnv, isInstalled, guid } = require('../src/utils/windows-paths');
const { adminDir, personDir, openedDir, hold, isOurs, RIGHTS } = require('../src/utils/admin-dir');

const api = { windowsDir: () => 'D:\\Windows', knownFolder: (id) => (id.startsWith('{6D80') ? 'D:\\Program Files' : 'D:\\Program Files (x86)') };
const win = { platform: 'win32', api };

describe('programs of Windows', () => {
  it('full paths; nothing of the environment', () => {
    const before = { ...process.env };
    Object.assign(process.env, { SystemRoot: 'C:\\Users\\a', windir: 'C:\\Users\\a', ProgramFiles: 'C:\\Users\\a' });
    try {
      assert.equal(systemExe('netsh', win), 'D:\\Windows\\System32\\netsh.exe');
      assert.equal(systemExe('reg.exe', win), 'D:\\Windows\\System32\\reg.exe');
      assert.equal(systemExe('powershell.exe', win), 'D:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe');
      assert.equal(systemExe('explorer.exe', win), 'D:\\Windows\\explorer.exe');
      assert.deepEqual(programFolders(win), ['D:\\Program Files', 'D:\\Program Files (x86)']);
    } finally { for (const k of ['SystemRoot', 'windir', 'ProgramFiles']) { if (before[k] === undefined) delete process.env[k]; else process.env[k] = before[k]; } }
    for (const bad of ['..\\x', 'a b', 'C:\\x.exe', '']) assert.throws(() => systemExe(bad, win), TypeError);
    assert.throws(() => systemExe('netsh', { platform: 'win32', api: { ...api, windowsDir: () => null } }));
    assert.equal(systemExe('netsh', { platform: 'linux' }), 'netsh');
    assert.deepEqual(programFolders({ platform: 'linux' }), []);
  });

  it('the environment for PowerShell; the other folders', () => {
    assert.deepEqual(powershellEnv({ GC_X: '1' }, { Path: 'p', PSModulePath: 'x', psmodulepath: 'x', COR_PROFILER: 'x', COR_ENABLE_PROFILING: '1', COMPlus_X: 'x', DOTNET_STARTUP_HOOKS: 'x', TEMP: 't' }), { Path: 'p', TEMP: 't', GC_X: '1' });
    assert.equal(programData({ platform: 'win32', api: { ...api, knownFolder: () => 'D:\\ProgramData' } }), 'D:\\ProgramData');
    assert.throws(() => programData({ platform: 'win32', api: { ...api, knownFolder: () => null } }));
    assert.equal(systemDir(win), 'D:\\Windows\\System32');
    assert.equal(systemDll('wlanapi.dll', win), 'D:\\Windows\\System32\\wlanapi.dll');
    assert.equal(systemDll('wlanapi.dll', { platform: 'linux' }), 'wlanapi.dll');
    assert.throws(() => systemDll('..\\x.dll', win), TypeError);
    assert.equal(programData({ platform: 'linux' }), null);
    assert.equal(systemDir({ platform: 'linux' }), null);
  });

  it('installed or portable: by the place of the exe, links followed', () => {
    const at = (exe, more = {}) => isInstalled({ platform: 'win32', exe, programs: ['C:\\Program Files'], realpath: (p) => p, ...more });
    assert.equal(at('c:\\program files\\GateControl\\a.exe'), true);
    for (const p of ['C:\\Users\\a\\AppData\\Local\\Temp\\x\\a.exe', 'C:\\Program Files2\\a.exe']) assert.equal(at(p), false, p);
    assert.equal(at('C:\\Program Files\\l\\a.exe', { realpath: (p) => p.replace('C:\\Program Files\\l', 'D:\\x') }), false);
    assert.equal(at('C:\\Program Files\\a.exe', { realpath: () => null }), false);
    assert.equal(isInstalled({ platform: 'linux' }), true);
  });

  it('GUID bytes', () => assert.equal(guid('{6D809377-6AF0-444B-8957-A3773F02200E}').toString('hex'), '7793806df06a4b448957a3773f02200e'));

  it('no program of Windows is started, no library loaded by its bare name', () => {
    const fs = require('node:fs');
    const path = require('node:path');
    const src = path.join(__dirname, '..', 'src');
    const CALL = /\b(?:\w*exec\w*|\w*spawn\w*|run\w*|_run\w*|launch\w*)\(\s*(?:\w+,\s*)?(['"`])([^'"`]+)\1/gi;
    const NAMES = /(['"`])(?:netsh|reg|powershell|pwsh|schtasks|ipconfig|explorer|cmdkey|mstsc|tasklist|taskkill|icacls|certutil|rundll32|cmd|wmic|sc|net)\.exe\1/gi;
    const found = (s) => [...s.matchAll(CALL)].filter((m) => /^[\w.-]+$/.test(m[2])).map((m) => m[2])
      .concat([...s.replace(/systemExe\([^)]*\)/g, '').matchAll(NAMES)].map((m) => m[0]));
    assert.equal(found("await execFileAsync('netsh', args); this.run('reg', []); spawn('explorer.exe', []); runCmd(\"cmdkey.exe\", [])").length, 6);
    const bad = [];
    for (const f of fs.readdirSync(src, { recursive: true })) {
      if (!String(f).endsWith('.js')) continue;
      for (const m of fs.readFileSync(path.join(src, String(f)), 'utf8').matchAll(/\bload\w*\(\s*(['"`])([\w.-]+\.dll)\1/gi)) if (m[2] !== 'kernel32.dll') bad.push(`${f}: ${m[2]}`);
      if (path.basename(String(f)) === 'windows-paths.js') continue;
      const code = fs.readFileSync(path.join(src, String(f)), 'utf8').replace(/^\s*(?:\*|\/\/|\/\*).*$/gm, '');
      for (const x of found(code)) bad.push(`${f}: ${x}`);
    }
    assert.deepEqual(bad, []);
  });
});

describe('a folder only administrators can change', () => {
  const dirs = (there = {}) => {
    const made = [];
    return {
      made,
      o: {
        platform: 'win32', programs: ['D:\\Program Files'],
        api: { makeDir: (d, r) => { made.push(d); if (there[d]) return 183; there[d] = { sddl: r }; return 0; }, rights: (d) => there[d].sddl, hold: () => null },
        io: { lstatSync: (d) => ({ isDirectory: () => true, isSymbolicLink: () => !!there[d].link }) },
      },
    };
  };
  const A = 'D:\\Program Files\\GateControl Pro Update';

  it('made with its rights, used again', () => {
    const { o, made } = dirs();
    assert.equal(adminDir('GateControl Pro Update', o), A);
    assert.equal(adminDir('GateControl Pro Update', o), A);
    assert.deepEqual(made, [A, A]);
  });

  it('one that is there with other rights, another owner or as a link: not used, another name', () => {
    for (const other of [{ sddl: 'O:BAG:BAD:AI(A;OICI;FA;;;BA)' }, { sddl: RIGHTS.replace('O:BA', 'O:S-1-5-21-1-2-3-1001') }, { sddl: RIGHTS + '(A;;0x1301bf;;;BU)' }, { sddl: RIGHTS, link: true }, { sddl: null }]) {
      const { o } = dirs({ [A]: other });
      assert.equal(adminDir('GateControl Pro Update', o), `${A} 2`, JSON.stringify(other));
    }
    const all = Object.fromEntries([A, 2, 3, 4, 5].map((x) => [x === A ? A : `${A} ${x}`, { sddl: 'O:BAG:BAD:(A;;FA;;;WD)' }]));
    assert.throws(() => adminDir('GateControl Pro Update', dirs(all).o), /rights are not ours/);
    assert.throws(() => adminDir('GateControl Pro Update', { ...dirs().o, api: { makeDir: () => 5 } }), /error 5/);
    assert.throws(() => adminDir('..\\x', dirs().o), TypeError);
    assert.equal(adminDir('x', { platform: 'linux' }), null);
  });

  it('one in it for the person signed in; none is made just to look', () => {
    const V = 'D:\\Program Files\\GateControl Pro Tresor';
    const sid = 'S-1-5-21-1-2-3-1001';
    const there = {};
    const { o, made } = dirs(there);
    o.io = { lstatSync: (d) => { if (!there[d]) throw new Error('ENOENT'); return { isDirectory: () => true, isSymbolicLink: () => !!there[d].link }; } };
    assert.equal(personDir('GateControl Pro Tresor', { ...o, sid, make: false }), null);
    assert.deepEqual(made, []);
    for (let n = 0; n < 2; n++) assert.equal(personDir('GateControl Pro Tresor', { ...o, sid }), `${V}\\${sid}`);
    assert.equal(personDir('GateControl Pro Tresor', { ...o, sid, make: false }), `${V}\\${sid}`);
    assert.equal(there[V].sddl, RIGHTS);
    assert.equal(there[`${V}\\${sid}`].sddl, RIGHTS.replace(';BU)', `;${sid})`), 'read by this person, not by everybody');
    for (const bad of ['S-1-1-0;;)', '..', 'BU']) assert.throws(() => personDir('GateControl Pro Tresor', { ...o, sid: bad }), /not known/);
    there[`${V}\\${sid}`].link = true;
    assert.throws(() => personDir('GateControl Pro Tresor', { ...o, sid }), /no folder for the person/);
    assert.equal(personDir('x', { platform: 'linux' }), null);
  });

  it('opened copies: the temp folder; another one only when the app runs as another Windows user', () => {
    const sid = 'S-1-5-21-1-2-3-1001';
    const there = {};
    const { o, made } = dirs(there);
    assert.equal(openedDir('GateControl Pro Dateien', 'T:\\', { ...o, sid, runAs: () => ({ differs: false }) }), 'T:\\');
    assert.equal(openedDir('GateControl Pro Dateien', 'T:\\', { ...o, sid, runAs: () => { throw new Error('x'); } }), 'T:\\');
    assert.deepEqual(made, []);
    assert.equal(openedDir('GateControl Pro Dateien', 'T:\\', { ...o, sid, runAs: () => ({ differs: true }) }), `D:\\Program Files\\GateControl Pro Dateien\\${sid}`);
    assert.equal(openedDir('GateControl Pro Dateien', 'T:\\', { ...o, sid, api: { makeDir: () => 5 }, runAs: () => ({ differs: true }) }), 'T:\\');
  });

  it('what counts as ours', () => {
    assert.equal(isOurs(RIGHTS), true);
    assert.equal(isOurs(RIGHTS.replace('D:P', 'D:PAI')), true);
    for (const s of [RIGHTS.replace('D:P', 'D:AI'), RIGHTS.replace('0x1200a9;;;BU', 'FA;;;BU'), 'O:BAG:BAD:P', 'O:BAG:BAD:PNO_ACCESS_CONTROL', '', null, RIGHTS + '(D;;FA;;;SY)x']) assert.equal(isOurs(s), false, String(s));
  });

  it('a file that is held; one that cannot be', () => {
    let n = 0;
    hold('x', { platform: 'win32', api: { hold: () => () => { n++; } } })();
    assert.equal(n, 1);
    for (const [error, code] of [[32, 'EBUSY'], [33, 'EBUSY'], [2, 'EHOLD'], [5, 'EHOLD']]) assert.throws(() => hold('x', { platform: 'win32', api: { hold: () => error } }), { code });
    hold('x', { platform: 'linux' })();
  });
});
