'use strict';

// The VPN service (vpn-service/) as a real Windows service, with an ordinary account beside the administrator of the runner.
// GC_VPN_BIN: a folder below „Program Files“ with gc-vpn-service.exe and gc-vpn-probe.exe (job vpn-service).

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

const BIN = process.env.GC_VPN_BIN;
const SERVICE = 'GateControlVpn';
const PERSON = 'gcvpnperson';
const GUEST = 'gcvpnguest';
const password = `${crypto.randomBytes(12).toString('hex')}aA1!`;
const probe = BIN && path.join(BIN, 'gc-vpn-probe.exe');
const FOLDER = path.join(process.env.ProgramData || '', 'GateControlVpnService');
const sleep = (ms) => new Promise((r) => { setTimeout(r, ms); });

const sc = (...args) => spawnSync('sc.exe', args, { encoding: 'utf8' });
const env = { ...process.env, GC_PW: password };
delete env.PSModulePath; // of PowerShell 7
const powershell = (script, more = {}) => {
  const r = spawnSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'; ${script}`], { encoding: 'utf8', env: { ...env, ...more } });
  assert.equal(r.status, 0, r.stderr);
  return r.stdout.trim();
};
const lines = (out) => out.trim().split(/\r?\n/).filter(Boolean).map((l) => JSON.parse(l));

/** As the administrator of the runner. */
function admin(...args) {
  const r = spawnSync(probe, args, { encoding: 'utf8', timeout: 60000 });
  assert.equal(r.status, 0, r.stderr);
  return lines(r.stdout);
}

/** As the ordinary account, in the same session: → what it says. */
const asPerson = (...args) => as(PERSON, args);
function as(name, args) {
  const quoted = args.map((a) => `"${a.replace(/"/g, '\\"')}"`).join(' ');
  return new Promise((resolve, reject) => {
    const c = spawn('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference='Stop'
$i = New-Object Diagnostics.ProcessStartInfo $env:GC_EXE, $env:GC_ARGS
$i.UserName = '${name}'; $i.Domain = $env:COMPUTERNAME; $i.Password = ConvertTo-SecureString $env:GC_PW -AsPlainText -Force
$i.UseShellExecute = $false; $i.RedirectStandardOutput = $true; $i.RedirectStandardError = $true; $i.WorkingDirectory = $env:SystemRoot
$p = [Diagnostics.Process]::Start($i); $o = $p.StandardOutput.ReadToEnd(); $e = $p.StandardError.ReadToEnd(); $p.WaitForExit()
[Console]::Out.Write($o); [Console]::Error.Write($e); exit $p.ExitCode`], { env: { ...env, GC_EXE: probe, GC_ARGS: quoted } });
    let out = '';
    let err = '';
    c.stdout.on('data', (d) => { out += d; });
    c.stderr.on('data', (d) => { err += d; });
    c.on('error', reject);
    c.on('close', (code) => (code === 0 ? resolve(lines(out)) : reject(new Error(`${code}: ${err}`))));
  });
}

const state = () => /STATE\s+:\s+\d+\s+(\w+)/.exec(sc('query', SERVICE).stdout)?.[1];
async function until(want) {
  for (let i = 0; i < 100; i++) { if (state() === want) return; await sleep(200); }
  assert.fail(`${state()} instead of ${want}`);
}
async function stop() { sc('stop', SERVICE); await until('STOPPED'); }
async function start() { const r = sc('start', SERVICE); assert.equal(r.status, 0, r.stdout); await until('RUNNING'); }
const order = (o, more = {}) => JSON.stringify({ order: o, ...more });
const hello = { ok: true, version: 1 };
const refused = (code) => ({ ok: false, code });

describe('the VPN service', { skip: BIN ? false : 'GC_VPN_BIN is not set' }, () => {
  before(async () => {
    for (const name of [PERSON, GUEST]) powershell(`New-LocalUser -Name '${name}' -Password (ConvertTo-SecureString $env:GC_PW -AsPlainText -Force) | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member '${name}'`);
    powershell(`Add-LocalGroupMember -SID 'S-1-5-32-546' -Member '${GUEST}'`);
    const r = sc('create', SERVICE, 'binPath=', `"${path.join(BIN, 'gc-vpn-service.exe')}"`, 'start=', 'demand', 'obj=', 'LocalSystem');
    assert.equal(r.status, 0, r.stdout);
    // somebody was there first
    assert.deepEqual(await asPerson('plant', FOLDER), [0]);
    await start();
  });
  after(() => { sc('stop', SERVICE); sc('delete', SERVICE); for (const name of [PERSON, GUEST]) powershell(`Remove-LocalUser -Name '${name}'`); });

  it('answers the administrator and an ordinary account', async () => {
    for (const who of [admin, asPerson]) {
      const [first, status, ...rest] = await who('ask', order('status'), order('connect'), order('disconnect'), order('killswitch', { on: true }));
      assert.deepEqual(first, hello);
      assert.deepEqual(status, { ok: true, vpn: { state: 'not_set_up' }, rules: { always_on: false, kill_switch: false, admin_only: false }, recent: [] });
      assert.deepEqual(rest, Array(3).fill(refused('not_set_up')));
    }
  });

  it('keeps what it knows in a folder of its own, never in one somebody else has made', async () => {
    const aside = `${FOLDER}.fremd-0`;
    const planted = '{"server":"https://somebody.example.com"}';
    assert.equal(fs.readFileSync(path.join(aside, 'state.json'), 'utf8'), planted);
    assert.deepEqual(fs.readdirSync(FOLDER), []);
    fs.writeFileSync(path.join(FOLDER, 'state.json'), '{}');
    assert.deepEqual(await asPerson('meddle', FOLDER), [Array(6).fill(5)]);
    const problem = () => admin('ask', order('status'))[1].vpn;
    const again = async () => { await stop(); await start(); return problem(); };

    // the folder is ours: the next start takes it as it is
    assert.deepEqual(await again(), { state: 'not_set_up' });
    assert.ok(!fs.existsSync(`${FOLDER}.fremd-1`));
    // what is broken stays and is said
    fs.writeFileSync(path.join(FOLDER, 'state.json'), '{"server":');
    assert.deepEqual(await again(), { state: 'not_set_up', problem: 'store' });
    assert.equal(fs.readFileSync(path.join(FOLDER, 'state.json'), 'utf8'), '{"server":');

    // one more account may look in: not ours any more. A junction is none either.
    powershell(`icacls $env:GC_DIR /grant '${PERSON}:(R)' | Out-Null`, { GC_DIR: FOLDER });
    assert.deepEqual(await again(), { state: 'not_set_up' });
    await stop();
    fs.rmSync(FOLDER, { recursive: true });
    fs.symlinkSync(aside, FOLDER, 'junction');
    await start();
    assert.deepEqual(problem(), { state: 'not_set_up' });
    assert.equal(fs.lstatSync(FOLDER).isSymbolicLink(), false);
    assert.equal(fs.readFileSync(path.join(aside, 'state.json'), 'utf8'), planted);
    // a file in its place as well
    await stop();
    fs.rmSync(FOLDER, { recursive: true });
    fs.writeFileSync(FOLDER, 'x');
    assert.deepEqual([(await start(), problem()), fs.statSync(FOLDER).isDirectory()], [{ state: 'not_set_up' }, true]);
  });

  it('takes nothing that is not exactly a message', () => {
    assert.deepEqual(admin('ask', '{"order":"connect","order":"status"}', '{"order":"run"}', 'x', order('status')).slice(1, 4), Array(3).fill(refused('invalid')));
    for (const [line, code] of [[order('status'), 'invalid'], ['{"hello":0}', 'version'], ['{"hello":2}', 'version']]) {
      const [a, b] = admin('say', line, order('status'));
      assert.deepEqual([a, b.closed], [{ ...refused(code), versions: [1, 1] }, true]);
    }
    assert.deepEqual(admin('big', '16385'), [refused('too_long')]);
    const [ms] = admin('half');
    assert.ok(ms > 1500 && ms < 6000, `half a line: closed after ${ms} ms`);
  });

  it('is not for guests and not for programs in a container', async () => {
    assert.deepEqual([await asPerson('open'), await as(GUEST, ['open'])], [[0], [5]]);
    assert.deepEqual([admin('open'), admin('container')], [[0], [5]]);
  });

  it('the state can be asked for again and again, and switching off is never refused by a count', async () => {
    const states = await asPerson('ask', ...Array(28).fill(order('status')));
    for (let i = 0; i < 3; i++) assert.equal((await asPerson('ask', ...Array(28).fill(order('status')))).at(-1).ok, true);
    assert.ok(states.slice(1).every((s) => s.ok));
    assert.deepEqual((await asPerson('ask', ...Array(40).fill('x'))).at(-1).closed, true);
    const off = admin('ask', ...Array(35).fill(order('disconnect')));
    assert.deepEqual(off.slice(1), Array(35).fill(refused('not_set_up')));
    const [, last] = await asPerson('ask', order('disconnect'));
    assert.deepEqual(last, refused('not_set_up'), 'also after too many messages');
  });

  it('is not for network logons, programs of a low level, a session nobody uses; nobody else makes the pipe', async () => {
    assert.deepEqual(admin('low'), [{ medium: 0 }, { low: 5 }]);
    const r = spawnSync(probe, ['network'], { encoding: 'utf8', input: `${PERSON}\n${password}\n` });
    assert.deepEqual([r.status, r.stdout.trim()], [0, '5'], r.stderr);
    assert.deepEqual(await asPerson('create'), [5]);

    // the system itself, in session 0
    const out = path.join(BIN, 'system.txt');
    const cmd = path.join(BIN, 'system.cmd');
    fs.writeFileSync(cmd, `@"${probe}" ask {\\"order\\":\\"status\\"} {\\"order\\":\\"connect\\"} > "${out}.new"\r\n@move "${out}.new" "${out}"\r\n`);
    powershell(`Register-ScheduledTask -TaskName gcvpnsystem -User 'S-1-5-18' -Action (New-ScheduledTaskAction -Execute $env:GC_CMD) | Out-Null; Start-ScheduledTask -TaskName gcvpnsystem`, { GC_CMD: cmd });
    for (let i = 0; i < 150 && !fs.existsSync(out); i++) await sleep(200);
    powershell('Unregister-ScheduledTask -TaskName gcvpnsystem -Confirm:$false');
    const [, status, connect] = lines(fs.readFileSync(out, 'utf8'));
    assert.deepEqual([status.ok, connect], [true, refused('session')]);
  });

  it('one account does not keep the others out', async () => {
    await stop();
    await start();
    const held = asPerson('hold', '16', '8000');
    await sleep(4000);
    const began = Date.now();
    assert.equal(admin('ask', order('status'))[1].ok, true);
    assert.ok(Date.now() - began < 5000, `${Date.now() - began} ms`);
    const [{ opened, open }] = await held;
    assert.ok(opened > 5 && open <= 5, `${opened} opened, ${open} stay open`);

    const many = await asPerson('ask', ...Array(40).fill('x')); // short: Windows takes 1024 characters for another account
    assert.deepEqual(many.slice(0, 31), [hello, ...Array(30).fill(refused('invalid'))], 'refused ones count too');
    assert.deepEqual([many[31], many[32].closed], [refused('too_many'), true]);
    assert.equal(admin('ask', order('status'))[1].ok, true);
  });

  it('an account whose connections are all in use can still switch off, and nothing else', async () => {
    await stop();
    await start();
    const busy = asPerson('busy', '4', '9000');
    await sleep(4000);
    for (let i = 0; i < 2; i++) assert.deepEqual(await asPerson('ask', order('disconnect')), [hello, refused('not_set_up')]);
    assert.deepEqual(await asPerson('ask', order('status')), [hello, refused('too_many')]);
    assert.equal(admin('ask', order('status'))[1].ok, true);
    assert.deepEqual(await busy, [4]);
  });

  it('runs without the pipe when its name is taken, and takes it as soon as it is free', async () => {
    await stop();
    assert.deepEqual(await asPerson('create'), [5], 'an ordinary account cannot take it, also without the service');
    const other = spawn(probe, ['occupy', '12000'], { stdio: ['ignore', 'pipe', 'inherit'] });
    const gone = new Promise((r) => { other.on('close', r); });
    await new Promise((r) => { other.stdout.once('data', r); });
    await start();
    await sleep(2000);
    assert.equal(state(), 'RUNNING');
    const r = spawnSync(probe, ['ask', order('status')], { encoding: 'utf8', timeout: 30000 });
    assert.ok(r.status !== 0 && /nicht der Dienst/.test(r.stderr), 'the app does not talk to somebody else');
    await gone;
    await sleep(6000);
    assert.equal(admin('ask', order('status'))[1].ok, true);
    const said = powershell(`(Get-EventLog -LogName Application -Source ${SERVICE} -Newest 5 | ForEach-Object { $_.ReplacementStrings }) -join '|'`);
    assert.match(said, /ist eingerichtet\|.*\(pipe 5\)/);
  });

  it('ends at once, also with connections', async () => {
    const held = asPerson('hold', '4', '3000');
    await sleep(2000);
    const began = Date.now();
    await stop();
    assert.ok(Date.now() - began < 3000, `${Date.now() - began} ms`);
    await held;
  });
});
