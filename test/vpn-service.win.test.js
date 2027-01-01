'use strict';

// The VPN service (vpn-service/) as a real Windows service, with an ordinary account beside the administrator of the runner.
// GC_VPN_BIN: a folder below „Program Files“ with gc-vpn-service.exe and gc-vpn-probe.exe (job vpn-service).

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

// the app asks Windows for the place of reg.exe (koffi, not installed in this job)
require('../src/utils/windows-paths').systemExe = (name) => path.join(process.env.SystemRoot, 'System32', `${name}.exe`);
const { getMachineFingerprint } = require('../src/utils/machine-id');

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

/** The same without holding up this process: for orders the service asks a server in this process about. */
const adminAsync = (...args) => new Promise((resolve, reject) => {
  const c = spawn(probe, args, { stdio: ['ignore', 'pipe', 'inherit'] });
  let out = '';
  c.stdout.on('data', (d) => { out += d; });
  c.on('error', reject);
  c.on('close', (code) => (code === 0 ? resolve(lines(out)) : reject(new Error(`${code}`))));
});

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
      assert.deepEqual(status, { ok: true, vpn: { state: 'not_set_up', problem: 'moved' }, rules: { always_on: false, kill_switch: false, admin_only: false }, recent: [] });
      assert.deepEqual(rest, Array(3).fill(refused('not_set_up')));
    }
  });

  it('keeps what it knows in a folder of its own, never in one somebody else has made', async () => {
    const planted = '{"server":"https://somebody.example.com"}';
    const asides = () => fs.readdirSync(path.dirname(FOLDER)).filter((n) => n.startsWith('GateControlVpnService.fremd-')).map((n) => path.join(path.dirname(FOLDER), n));
    const stored = () => JSON.parse(fs.readFileSync(path.join(FOLDER, 'state.json'), 'utf8'));
    const [aside, ...more] = asides();
    assert.deepEqual([more, fs.readFileSync(path.join(aside, 'state.json'), 'utf8')], [[], planted]);
    assert.deepEqual([fs.readdirSync(FOLDER), stored()], [['state.json'], { moved: true }]);
    assert.deepEqual(await asPerson('meddle', FOLDER), [Array(6).fill(5)]);
    const now = () => admin('ask', order('status'))[1].vpn;
    const again = async () => { await stop(); await start(); return now(); };
    const MOVED = { state: 'not_set_up', problem: 'moved' };

    // the folder is ours: the next start takes it as it is
    assert.deepEqual([await again(), asides().length], [MOVED, 1]);
    fs.writeFileSync(path.join(FOLDER, 'state.json'), '{}');
    assert.deepEqual(await again(), { state: 'not_set_up' });
    // what is broken stays and is said
    fs.writeFileSync(path.join(FOLDER, 'state.json'), '{"server":');
    assert.deepEqual(await again(), { state: 'not_set_up', problem: 'store' });
    assert.equal(fs.readFileSync(path.join(FOLDER, 'state.json'), 'utf8'), '{"server":');

    // one more account may look in: not ours any more. A junction is none either, nor a file.
    powershell(`icacls $env:GC_DIR /grant '${PERSON}:(R)' | Out-Null`, { GC_DIR: FOLDER });
    assert.deepEqual([await again(), asides().length], [MOVED, 2]);
    await stop();
    fs.rmSync(FOLDER, { recursive: true });
    fs.symlinkSync(aside, FOLDER, 'junction');
    await start();
    assert.deepEqual([now(), fs.lstatSync(FOLDER).isSymbolicLink()], [MOVED, false]);
    assert.equal(fs.readFileSync(path.join(aside, 'state.json'), 'utf8'), planted);
    await stop();
    fs.rmSync(FOLDER, { recursive: true });
    fs.writeFileSync(FOLDER, 'x');
    await start();
    assert.deepEqual([now(), stored()], [MOVED, { moved: true }]);
  });

  it('is set up by an administrator, asks the server itself, and keeps what it knows', async () => {
    const HOST = 'gcvpn.test';
    const hosts = path.join(process.env.SystemRoot, 'System32', 'drivers', 'etc', 'hosts');
    const before = fs.readFileSync(hosts, 'utf8');
    const made = path.join(BIN, 'made');
    fs.mkdirSync(made);
    // one certificate this PC trusts, for the name; one it does not
    powershell(`foreach ($n in 'good','bad') {
      $c = New-SelfSignedCertificate -DnsName '${HOST}' -CertStoreLocation Cert:\\LocalMachine\\My -NotAfter (Get-Date).AddDays(2)
      $p = ConvertTo-SecureString $env:GC_PW -AsPlainText -Force
      Export-PfxCertificate -Cert $c -FilePath (Join-Path $env:GC_DIR "$n.pfx") -Password $p | Out-Null
      if ($n -eq 'good') {
        Export-Certificate -Cert $c -FilePath (Join-Path $env:GC_DIR 'good.cer') | Out-Null
        Import-Certificate -FilePath (Join-Path $env:GC_DIR 'good.cer') -CertStoreLocation Cert:\\LocalMachine\\Root | Out-Null
        Set-Content (Join-Path $env:GC_DIR 'thumb') $c.Thumbprint -NoNewline
      }
      Remove-Item "Cert:\\LocalMachine\\My\\$($c.Thumbprint)"
    }`, { GC_DIR: made });
    fs.writeFileSync(hosts, `${before}\r\n127.0.0.1 ${HOST}\r\n`);

    const wg = (n, key) => `[Interface]\nPrivateKey = ${key}\nAddress = 10.8.0.${n}/32\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = ${Buffer.alloc(32, 9).toString('base64')}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n`;
    const [mine, other] = [1, 2].map((n) => Buffer.alloc(32, n).toString('base64'));
    const srv = { asked: [], key: mine, n: 2, policy: { killSwitch: 'required', autoConnect: 'user' }, answer: null };
    const serve = (pfx) => new Promise((resolve) => {
      const s = https.createServer({ pfx: fs.readFileSync(path.join(made, pfx)), passphrase: password }, (req, res) => {
        srv.asked.push({ method: req.method, url: req.url, headers: req.headers });
        if (srv.answer) { srv.answer(req, res); return; }
        const [p, q = ''] = req.url.split('?');
        const json = (body, head = {}) => { res.writeHead(200, { 'content-type': 'application/json', ...head }); res.end(JSON.stringify(body)); };
        if (p === '/api/v1/client/policy') {
          const etag = `"${crypto.createHash('sha1').update(JSON.stringify(srv.policy)).digest('hex')}"`;
          if (req.headers['if-none-match'] === etag) { res.writeHead(304); res.end(); return; }
          json({ ok: true, version: 'x', policy: srv.policy }, { etag });
        } else if (p === '/api/v1/client/config' || p === '/api/v1/client/config/check') {
          const config = wg(srv.n, srv.key);
          const hash = crypto.createHash('sha256').update(config).digest('hex');
          json(q === `hash=${hash}` ? { ok: true, updated: false } : { ok: true, updated: true, config, hash });
        } else { res.writeHead(404); res.end(); }
      });
      s.listen(0, '127.0.0.1', () => resolve(s));
    });
    const good = await serve('good.pfx');
    const bad = await serve('bad.pfx');
    const at = (s) => `https://${HOST}:${s.address().port}`;
    const key = (c) => `gcs_${c.repeat(64)}`;
    const setup = (server, k) => order('setup', { server, key: key(k) });
    const one = (r) => r.at(-1);
    const stored = () => JSON.parse(fs.readFileSync(path.join(FOLDER, 'state.json'), 'utf8'));
    const ok = { ok: true };
    const again = async (content = null) => {
      await stop();
      fs.rmSync(FOLDER, { recursive: true, force: true });
      await start();
      if (content === null) return;
      fs.writeFileSync(path.join(FOLDER, 'state.json'), content);
      await stop();
      await start();
    };
    try {
      await again();
      assert.deepEqual(one(await asPerson('ask', setup(at(good), 'a'))), refused('admin_needed'));
      assert.deepEqual(one(await adminAsync('ask', setup(`http://${HOST}`, 'a'))), refused('invalid'));
      assert.deepEqual(one(await adminAsync('ask', setup(at(bad), 'a'))), refused('certificate'), 'nobody this PC trusts');
      assert.deepEqual(one(await adminAsync('ask', setup(at(good).replace(HOST, '127.0.0.1'), 'a'))), refused('certificate'), 'the name has to match');
      assert.deepEqual(srv.asked, [], 'the key has gone nowhere');
      // what is no answer: refused, led elsewhere, without an end
      srv.answer = (req, res) => { res.writeHead(401); res.end(); };
      assert.deepEqual(one(await adminAsync('ask', setup(at(good), 'a'))), refused('refused'));
      srv.answer = (req, res) => { res.writeHead(302, { location: `${at(good)}/elsewhere` }); res.end(); };
      assert.deepEqual(one(await adminAsync('ask', setup(at(good), 'a'))), refused('unreachable'));
      assert.ok(!srv.asked.some((a) => a.url === '/elsewhere'));
      srv.answer = (req, res) => { res.writeHead(200); const t = setInterval(() => res.write(Buffer.alloc(65536, 32)), 1); res.on('close', () => clearInterval(t)); };
      assert.deepEqual(one(await adminAsync('ask', setup(at(good), 'a'))), refused('unreachable'));
      // headers that never end: the limit is for the whole question, not for each step
      srv.answer = (req) => { const t = setInterval(() => req.socket.write(' '), 3000); req.socket.write('HTTP/1.1 200 OK\r\nx: '); req.socket.on('close', () => clearInterval(t)); };
      const asked = Date.now();
      assert.deepEqual(one(await adminAsync('ask', setup(at(good), 'a'))), refused('unreachable'));
      const took = Date.now() - asked;
      console.log(`headers without an end: over after ${took} ms`);
      assert.ok(took < 40000, `${took} ms`);
      srv.answer = null;
      assert.deepEqual((await adminAsync('ask', order('status')))[1].vpn, { state: 'not_set_up' });

      // a broken file waits for an administrator, and then goes beside
      await again('{"server":');
      assert.deepEqual(one(await asPerson('ask', order('look'))), refused('store'));
      srv.asked = [];
      assert.deepEqual(one(await adminAsync('ask', setup(at(good), 'a'))), ok);
      assert.equal(fs.readdirSync(FOLDER).filter((n) => n.startsWith('state.broken-')).length, 1);
      assert.deepEqual(srv.asked.map((a) => [a.method, a.url, a.headers['x-api-token'], a.headers['x-machine-fingerprint']]),
        ['/api/v1/client/config', '/api/v1/client/policy'].map((u) => ['GET', u, key('a'), getMachineFingerprint()]), 'the same mark of the PC as the app');
      const [, now] = await asPerson('ask', order('status'));
      assert.deepEqual([now.vpn, now.rules], [{ state: 'ready' }, { always_on: false, kill_switch: true, admin_only: false }]);
      assert.ok(!JSON.stringify(now).includes(HOST), 'not where it asks');
      assert.deepEqual(await asPerson('meddle', FOLDER), [Array(6).fill(5)]);
      assert.deepEqual(one(await adminAsync('ask', order('connect'))), refused('no_tunnel'));

      // an ordinary account: a new key of the same device, and a look
      assert.deepEqual(one(await asPerson('ask', order('renew', { key: key('b') }))), ok);
      assert.equal(stored().key, key('b'));
      srv.key = other;
      assert.deepEqual(one(await asPerson('ask', order('renew', { key: key('c') }))), refused('other_device'));
      assert.deepEqual([stored().key, stored().candidates], [key('b'), undefined]);
      srv.key = mine;
      Object.assign(srv, { n: 7, policy: { killSwitch: 'user', autoConnect: 'always_on' } });
      assert.deepEqual(one(await asPerson('ask', order('look'))), ok);
      assert.match(stored().config, /10\.8\.0\.7/);
      assert.deepEqual(one(await adminAsync('ask', order('disconnect'))), refused('policy'));

      // a start: known at once, then it asks by itself; the server away changes nothing
      srv.asked = [];
      await stop();
      await start();
      for (let i = 0; i < 100 && srv.asked.length < 2; i++) await sleep(100);
      assert.ok(srv.asked.length >= 2, 'asks by itself');
      good.close();
      good.closeAllConnections();
      assert.deepEqual(one(await asPerson('ask', order('look'))), refused('unreachable'));
      const [, gone] = await adminAsync('ask', order('status'));
      assert.deepEqual([gone.vpn, gone.rules.always_on], [{ state: 'ready', problem: 'unreachable' }, true]);

      // a server that does not answer does not hold up the state or the end
      const mute = net.createServer((s) => { s.on('error', () => {}); }); // the service goes away in the middle of it
      await new Promise((r) => { mute.listen(0, '127.0.0.1', r); });
      const waiting = spawn(probe, ['ask', setup(at(mute), 'd')], { stdio: 'ignore' });
      await sleep(1500);
      assert.equal((await adminAsync('ask', order('status')))[1].ok, true);
      const began = Date.now();
      await stop();
      assert.ok(Date.now() - began < 8000, `${Date.now() - began} ms`);
      waiting.kill();
      mute.close();
    } finally {
      console.log(powershell(`(Get-EventLog -LogName Application -Source ${SERVICE} -Newest 12 | ForEach-Object { $_.ReplacementStrings }) -join ' | '`));
      fs.writeFileSync(hosts, before);
      for (const s of [good, bad]) { s.close(); s.closeAllConnections(); }
      powershell('Remove-Item "Cert:\\LocalMachine\\Root\\$(Get-Content (Join-Path $env:GC_DIR thumb))"', { GC_DIR: made });
      if (state() === 'RUNNING') await stop();
      fs.rmSync(FOLDER, { recursive: true, force: true });
      await start();
    }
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
