'use strict';

// gc-vpn-setup.exe (vpn-service/) on real Windows, elevated (job vpn-service): sets the service up, updates it, goes back one version
// and removes it. GC_VPN_BIN: a folder below „Program Files“ with brings-1 and brings-2, the same service in two versions.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const BIN = process.env.GC_VPN_BIN;
const SERVICE = 'GateControlVpn';
const PLACE = path.join(process.env.ProgramFiles || '', 'GateControl VPN');
const FOLDER = path.join(process.env.ProgramData || '', 'GateControlVpnService');
const LINK = path.join(process.env.ProgramData || '', 'Microsoft', 'Windows', 'Start Menu', 'Programs', 'GateControl – Internetsperre aufheben.lnk');

const sc = (...args) => spawnSync('sc.exe', args, { encoding: 'utf8' }).stdout;
function setup(n, what, dir = path.join(BIN, `brings-${n}`)) {
  const r = spawnSync(path.join(dir, 'gc-vpn-setup.exe'), [what], { encoding: 'utf8', timeout: 120000 });
  const a = JSON.parse(r.stdout);
  assert.equal(r.status, a.ok ? 0 : 1);
  return a;
}
const running = () => /STATE\s+:\s+\d+\s+RUNNING/.test(sc('query', SERVICE));
const program = () => /BINARY_PATH_NAME\s*:\s*(.*)/.exec(sc('qc', SERVICE))?.[1].trim();
const ours = (n) => `"${path.join(PLACE, String(n), 'gc-vpn-service.exe')}"`;
const versions = () => fs.readdirSync(PLACE).sort();

describe('setting up the service', { skip: BIN ? false : 'GC_VPN_BIN is not set' }, () => {
  after(() => { spawnSync(path.join(BIN, 'brings-2', 'gc-vpn-setup.exe'), ['remove']); });

  it('only from „Program Files“, and only what it knows', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-setup-'));
    fs.cpSync(path.join(BIN, 'brings-1'), dir, { recursive: true });
    assert.deepEqual(setup(1, 'install', dir), { ok: false, code: 'from', error: 5 });
    fs.rmSync(dir, { recursive: true });
    assert.equal(setup(1, 'x').code, 'what');
    assert.deepEqual([setup(1, 'state'), setup(1, 'update'), setup(1, 'remove')], [{ ok: true, installed: null, brings: 1 }, { ok: true, done: 'none' }, { ok: true, done: 'none' }]);
    assert.ok(!fs.existsSync(PLACE));
  });

  it('for the first time: it starts with Windows, as the system, and is started again', () => {
    assert.deepEqual(setup(1, 'install'), { ok: true, done: 'new' });
    assert.ok(running());
    assert.equal(program(), ours(1));
    assert.match(sc('qc', SERVICE), /AUTO_START[\s\S]*LocalSystem/);
    assert.match(sc('qsidtype', SERVICE), /UNRESTRICTED/);
    assert.match(sc('qfailure', SERVICE), /RESTART[\s\S]*RESTART[\s\S]*RESTART/);
    assert.match(sc('qfailureflag', SERVICE), /TRUE/i);
    assert.deepEqual([versions(), fs.existsSync(LINK)], [['1'], true]);
    assert.doesNotMatch(spawnSync('icacls', [path.join(PLACE, '1', 'gc-vpn-service.exe')], { encoding: 'utf8' }).stdout, /(?:Users|INTERACTIVE|Everyone)[^\n]*\([^)]*[FMW]\)/);
    assert.deepEqual([setup(1, 'install'), setup(1, 'state')], [{ ok: true, done: 'same' }, { ok: true, installed: 1, brings: 1 }]);
  });

  it('a new one that does not answer: the one before runs again', () => {
    const exe = path.join(BIN, 'brings-2', 'gc-vpn-service.exe');
    const good = fs.readFileSync(exe);
    fs.copyFileSync(path.join(BIN, 'gc-vpn-probe.exe'), exe);
    try {
      const a = setup(2, 'update');
      console.log(JSON.stringify(a));
      assert.deepEqual([a.ok, a.code], [false, 'rolled_back']);
      assert.deepEqual([program(), running(), versions()], [ours(1), true, ['1']]);
    } finally { fs.writeFileSync(exe, good); }
  });

  it('a new one, and then an older one', () => {
    fs.writeFileSync(path.join(FOLDER, 'mine.txt'), 'x');
    assert.deepEqual(setup(2, 'update'), { ok: true, done: 'new' });
    assert.deepEqual([program(), running(), versions(), fs.existsSync(path.join(FOLDER, 'mine.txt'))], [ours(2), true, ['1', '2'], true]);
    assert.deepEqual(setup(1, 'install'), { ok: true, done: 'same' });
    assert.equal(program(), ours(2));
  });

  it('removed: nothing is left', () => {
    assert.deepEqual(setup(1, 'remove'), { ok: true, done: 'removed' });
    assert.match(sc('query', SERVICE), /1060/);
    assert.deepEqual([PLACE, FOLDER, LINK].map((f) => fs.existsSync(f)), [false, false, false]);
  });
});
