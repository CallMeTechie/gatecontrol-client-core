'use strict';

// The VPN service (vpn-service/) as a real Windows service, with an ordinary account beside the administrator of the runner.
// GC_VPN_BIN: a folder below „Program Files“ with gc-vpn-service.exe and gc-vpn-probe.exe (job vpn-service).

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const fs = require('node:fs');
const https = require('node:https');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { spawn, spawnSync } = require('node:child_process');

// the app asks Windows for the place of reg.exe
require('../src/utils/windows-paths').systemExe = (name) => path.join(process.env.SystemRoot, 'System32', `${name}.exe`);
const { getMachineFingerprint } = require('../src/utils/machine-id');
const VpnLead = require('../src/system/vpn-lead');
const { createAsk } = require('../src/system/vpn-pipe');
const { createByService } = require('../src/system/vpn-by-service');

const BIN = process.env.GC_VPN_BIN;
const SERVICE = 'GateControlVpn';
const PERSON = 'gcvpnperson';
const GUEST = 'gcvpnguest';
const HOST = 'gcvpn.test';
const VPN = 'vpn.gcvpn.test';
const FAR = 'far.gcvpn.test';
const TWO = 'two.gcvpn.test';
const GONE = '192.0.2.78'; // nobody answers there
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
async function begin() { const r = sc('start', SERVICE); assert.equal(r.status, 0, r.stdout); await until('RUNNING'); }
const LEAD = path.join(FOLDER, 'lead.json');
/** Started, and it runs the VPN: in a new folder that is not written down yet, and it looks every 5 seconds. */
async function start() {
  await begin();
  if (fs.existsSync(LEAD)) return;
  fs.writeFileSync(LEAD, '{"leads":"service"}');
  await sleep(5500);
}
const order = (o, more = {}) => JSON.stringify({ order: o, ...more });
const hello = { ok: true, version: 1 };
const refused = (code) => ({ ok: false, code });

/** An address of this PC that is not the loopback: a VPN server is never this PC itself. */
// Asked for once, before there is a tunnel: afterwards the first one may be the address of the tunnel itself
const firstAddress = () => Object.values(os.networkInterfaces()).flat().find((a) => a.family === 'IPv4' && !a.internal)?.address;
const OWN = firstAddress();

/** A GateControl server at https://gcvpn.test, with a certificate this PC trusts (good) and one it does not (bad). `body` gets both. */
async function withServer(body) {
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
  /** Where the server TWO is now; Windows reads its file again by itself */
  const two = async (...addresses) => {
    fs.writeFileSync(hosts, [before, `127.0.0.1 ${HOST}`, `${OWN} ${VPN}`, `198.51.100.77 ${FAR}`, `2001:db8:77::7 ${FAR}`, ...addresses.map((a) => `${a} ${TWO}`), ''].join('\r\n'));
    const named = async () => (await dns.lookup(TWO, { all: true, family: 4, verbatim: true }).catch(() => [])).map((a) => a.address);
    for (let i = 0; i < 50 && String((await named()).sort()) !== String([...addresses].sort()); i++) await sleep(200);
    return named();
  };
  await two(GONE);

  const srv = { asked: [], policy: { killSwitch: 'required', autoConnect: 'user' }, answer: null, config: null };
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
        const config = srv.config();
        const hash = crypto.createHash('sha256').update(config).digest('hex');
        json(q === `hash=${hash}` ? { ok: true, updated: false } : { ok: true, updated: true, config, hash });
      } else { res.writeHead(404); res.end(); }
    });
    s.listen(0, '127.0.0.1', () => resolve(s));
  });
  const good = await serve('good.pfx');
  const bad = await serve('bad.pfx');
  const at = (s) => `https://${HOST}:${s.address().port}`;
  try {
    await body({ srv, good, bad, at, two });
  } finally {
    console.log(powershell(`(Get-EventLog -LogName Application -Source ${SERVICE} -Newest 12 | ForEach-Object { $_.ReplacementStrings }) -join ' | '`));
    fs.writeFileSync(hosts, before);
    for (const s of [good, bad]) { s.close(); s.closeAllConnections(); }
    powershell('Remove-Item "Cert:\\LocalMachine\\Root\\$(Get-Content (Join-Path $env:GC_DIR thumb))"', { GC_DIR: made });
    fs.rmSync(made, { recursive: true });
    if (state() === 'RUNNING') await stop();
    fs.rmSync(FOLDER, { recursive: true, force: true });
    await start();
  }
}

/** The other end of a tunnel, on this machine: → its port and a configuration for it. Ends with `peer.kill()`. */
async function otherEnd() {
  const raw = (k) => Buffer.from(k.export({ format: 'der', type: k.type === 'public' ? 'spki' : 'pkcs8' }).subarray(-32));
  const pair = () => { const k = crypto.generateKeyPairSync('x25519'); return { secret: raw(k.privateKey), open: raw(k.publicKey) }; };
  const [far, mine, psk] = [pair(), pair(), crypto.randomBytes(32)];
  const peerExe = path.join(BIN, 'wg-peer.exe');
  const built = spawnSync('go', ['build', '-o', peerExe, '.'], { cwd: path.join(__dirname, 'fixtures', 'wg-peer'), encoding: 'utf8' });
  assert.equal(built.status, 0, built.stderr);
  const peer = spawn(peerExe, { stdio: ['pipe', 'pipe', 'inherit'] });
  const port = await new Promise((resolve, reject) => {
    peer.once('exit', (c) => reject(new Error(`the other end is over: ${c}`)));
    peer.stdout.once('data', (d) => resolve(JSON.parse(String(d)).port));
    peer.stdin.write(`${JSON.stringify({ privateKey: far.secret.toString('hex'), clientPublicKey: mine.open.toString('hex'), presharedKey: psk.toString('hex'), address: '10.98.7.1', clientAddress: '10.98.7.2' })}\n`);
  });
  const wg = ({ allowed = '10.98.7.0/24', name = VPN, endpoint = `${name}:${port}` } = {}) => ['[Interface]', `PrivateKey = ${mine.secret.toString('base64')}`, 'Address = 10.98.7.2/32', 'DNS = 10.98.7.1', 'MTU = 1380', '',
    '[Peer]', `PublicKey = ${far.open.toString('base64')}`, `PresharedKey = ${psk.toString('base64')}`, `AllowedIPs = ${allowed}`, `Endpoint = ${endpoint}`, ''].join('\n');
  return { peer, peerExe, wg };
}

describe('the VPN service', { skip: BIN ? false : 'GC_VPN_BIN is not set' }, () => {
  /** A process of its own that opens everything when the test hangs or is gone */
  const guard = (pid) => spawn(process.execPath, [path.join(__dirname, 'fixtures', 'vpn-watchdog.js'), String(pid), probe, String(12 * 60 * 1000)], { detached: true, stdio: ['ignore', 'inherit', 'inherit'] });
  let watchdog = null;
  before(async () => {
    watchdog = guard(process.pid);
    for (const name of [PERSON, GUEST]) powershell(`New-LocalUser -Name '${name}' -Password (ConvertTo-SecureString $env:GC_PW -AsPlainText -Force) | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member '${name}'`);
    powershell(`Add-LocalGroupMember -SID 'S-1-5-32-546' -Member '${GUEST}'`);
    const r = sc('create', SERVICE, 'binPath=', `"${path.join(BIN, 'gc-vpn-service.exe')}"`, 'start=', 'demand', 'obj=', 'LocalSystem');
    assert.equal(r.status, 0, r.stdout);
    assert.equal(sc('sidtype', SERVICE, 'unrestricted').status, 0);
    // somebody was there first
    assert.deepEqual(await asPerson('plant', FOLDER), [0]);
    await start();
  });
  after(() => { watchdog?.kill(); spawnSync(probe, ['rescue']); sc('stop', SERVICE); sc('delete', SERVICE); for (const name of [PERSON, GUEST]) powershell(`Remove-LocalUser -Name '${name}'`); });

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
    assert.deepEqual([fs.readdirSync(FOLDER), stored()], [['lead.json', 'lead.lock', 'state.json'], { moved: true }]);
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

  it('is set up by an administrator, asks the server itself, and keeps what it knows', () => withServer(async ({ srv, good, bad, at }) => {
    const wg = (n, key) => `[Interface]\nPrivateKey = ${key}\nAddress = 10.8.0.${n}/32\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = ${Buffer.alloc(32, 9).toString('base64')}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n`;
    const [mine, other] = [1, 2].map((n) => Buffer.alloc(32, n).toString('base64'));
    Object.assign(srv, { key: mine, n: 2, config: () => wg(srv.n, srv.key) });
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
    let now;
    for (let i = 0; i < 20; i++) { [, now] = await asPerson('ask', order('status')); if (now.vpn.blocked) break; await sleep(100); }
    assert.deepEqual([now.vpn, now.rules], [{ state: 'off', blocked: true }, { always_on: false, kill_switch: true, admin_only: false }]);
    assert.ok(!JSON.stringify(now).includes(HOST), 'not where it asks');
    assert.deepEqual(await asPerson('meddle', FOLDER), [Array(6).fill(5)]);
    assert.deepEqual(one(await adminAsync('ask', order('killswitch', { on: false }))), refused('policy'));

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
    // the switches of the whole PC: an administrator only, and not against the server
    assert.deepEqual(one(await asPerson('ask', order('set', { boot: false }))), refused('admin_needed'));
    assert.deepEqual(one(await adminAsync('ask', order('set', { boot: false }))), refused('policy'));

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
    assert.deepEqual([gone.vpn, gone.rules.always_on], [{ state: 'connecting', waits: gone.vpn.waits, problem: 'unreachable', boot: 'required' }, true]);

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
  }));

  it('holds the tunnel: connects, comes back after a start, and leaves nothing behind', () => withServer(async ({ srv, good, at, two }) => {
    const { peer, peerExe, wg } = await otherEnd();
    Object.assign(srv, { config: () => wg(), policy: { killSwitch: 'user', autoConnect: 'user' } });
    const one = async (...o) => (await asPerson('ask', order(...o))).at(-1);
    const vpn = async () => (await one('status')).vpn;
    const wait = async (want) => { let v; for (let i = 0; i < 100; i++) { v = await vpn(); if (v.state === want) return; await sleep(200); } assert.fail(`${JSON.stringify(v)} instead of ${want}`); };
    const json = (script) => JSON.parse(powershell(`${script} | ConvertTo-Json -Compress`) || 'null');
    const adapter = () => powershell("(Get-NetAdapter -Name gatecontrol0 -ErrorAction SilentlyContinue).Status");
    const data = crypto.randomBytes(2 * 1024 * 1024);
    const echo = async () => {
      const r = await fetch('http://10.98.7.1:8080/', { method: 'POST', body: data, signal: AbortSignal.timeout(20000) });
      return Buffer.from(await r.arrayBuffer()).equals(data);
    };
    const dll = path.join(BIN, 'wireguard.dll');
    const beside = () => powershell("(Get-NetRoute -DestinationPrefix 192.0.2.77/32 -ErrorAction SilentlyContinue | ForEach-Object { $_.NextHop }) -join ','");
    try {
      await stop();
      fs.rmSync(FOLDER, { recursive: true, force: true });
      await start();
      assert.deepEqual((await adminAsync('ask', order('setup', { server: at(good), key: `gcs_${'a'.repeat(64)}` }))).at(-1), { ok: true });
      assert.deepEqual(await one('connect'), refused('driver'), 'without its file');
      assert.deepEqual(await vpn(), { state: 'connecting', waits: 'driver' });
      fs.copyFileSync(path.join(__dirname, '..', 'resources', 'bin', 'wireguard.dll'), dll);
      await wait('connected');
      assert.equal(await echo(), true);
      let now = await vpn();
      for (let i = 0; i < 20 && now.received < data.length; i++) { await sleep(300); now = await vpn(); } // read every few seconds
      assert.ok(now.sent > data.length && now.received > data.length, JSON.stringify(now));
      assert.deepEqual(json("Get-NetIPInterface -InterfaceAlias gatecontrol0 -AddressFamily IPv4 | Select-Object NlMtu"), { NlMtu: 1380 });
      assert.deepEqual(json("Get-DnsClientServerAddress -InterfaceAlias gatecontrol0 -AddressFamily IPv4 | Select-Object ServerAddresses").ServerAddresses, ['10.98.7.1']);

      // a start is no disconnect; a disconnect lasts over a start
      await stop();
      assert.equal(adapter(), '', 'gone with the service');
      await start();
      await wait('connected');
      assert.equal(await echo(), true);
      assert.equal((await one('disconnect')).ok, true);
      assert.deepEqual([await vpn(), adapter()], [{ state: 'off' }, '']);
      await stop();
      await start();
      await sleep(2000);
      assert.deepEqual(await vpn(), { state: 'off' });
      const began = Date.now();
      assert.equal((await one('connect')).ok, true);
      console.log(`connect again: ${Date.now() - began} ms`);
      assert.equal(await echo(), true);

      // "connect when Windows starts" switched off: a crash is no start of Windows. The volatile key stands for it: gone with a restart of the PC.
      const switches = async (o) => assert.deepEqual((await adminAsync('ask', order('set', o))).at(-1), { ok: true });
      const mark = 'HKLM\\SOFTWARE\\GateControlVpnService';
      await switches({ boot: false, admin_only: true });
      assert.deepEqual(await one('disconnect'), refused('admin_needed'));
      spawnSync('taskkill', ['/f', '/im', 'gc-vpn-service.exe']);
      await until('STOPPED');
      await start();
      await wait('connected');
      await stop();
      assert.equal(spawnSync('reg', ['delete', mark, '/f']).status, 0);
      await start();
      await sleep(2000);
      assert.deepEqual([await vpn(), adapter()], [{ state: 'off', boot: 'off' }, '']);
      await switches({ boot: true, admin_only: false });
      assert.equal((await one('connect')).ok, true);
      await stop();
      assert.equal(spawnSync('reg', ['delete', mark, '/f']).status, 0);
      await start();
      await wait('connected');

      // only some targets, although the configuration allows everything: routes for these, and never one for the server itself
      const through = () => powershell("(Get-NetRoute -InterfaceAlias gatecontrol0 -AddressFamily IPv4 -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq '0.0.0.0' -and $_.Protocol -eq 'NetMgmt' } | ForEach-Object { $_.DestinationPrefix } | Sort-Object) -join ' '");
      assert.deepEqual((await asPerson('ask', order('set', { targets: '192.0.2.0/28' }))).at(-1), refused('admin_needed'));
      await switches({ targets: `192.0.2.0/28\n${FAR}\n${VPN}` });
      srv.config = () => wg({ allowed: '0.0.0.0/0' });
      assert.equal((await one('look')).ok, true);
      await sleep(500);
      await wait('connected');
      for (let i = 0; i < 30 && !through().includes('198.51.100.77/32'); i++) await sleep(300);
      assert.equal(through(), '10.98.7.0/24 10.98.7.1/32 192.0.2.0/28 198.51.100.77/32');
      assert.equal(await echo(), true);
      // this VPN has no IPv6: such an address of a target ends in the tunnel, it does not go out beside it
      const six = () => powershell("(Get-NetRoute -InterfaceAlias gatecontrol0 -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object { $_.Protocol -eq 'NetMgmt' } | ForEach-Object { $_.DestinationPrefix }) -join ' '");
      for (let i = 0; i < 20 && !six(); i++) await sleep(300);
      assert.equal(six(), '2001:db8:77::7/128');
      // also on a PC that has IPv6: such an address on the adapter of this machine, and a way out for everything
      const way = powershell(`$i = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).ifIndex
        New-NetIPAddress -InterfaceIndex $i -IPAddress 2001:db8:1::5 -PrefixLength 64 -PolicyStore ActiveStore | Out-Null
        try {
          New-NetRoute -InterfaceIndex $i -DestinationPrefix ::/0 -NextHop 2001:db8:1::1 -PolicyStore ActiveStore | Out-Null
          for ($n = 0; $n -lt 50 -and (Get-NetIPAddress -IPAddress 2001:db8:1::5).AddressState -ne 'Preferred'; $n++) { Start-Sleep -Milliseconds 200 }
          $of = { param($to) (Find-NetRoute -RemoteIPAddress $to | Select-Object -Last 1).InterfaceIndex }
          $mine = (Get-NetAdapter -Name gatecontrol0).ifIndex
          '{0} {1}' -f ((& $of '2001:db8:99::1') -eq $i), ((& $of '2001:db8:77::7') -eq $mine)
        } finally {
          Get-NetRoute -InterfaceIndex $i -DestinationPrefix ::/0 -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -eq '2001:db8:1::1' } | Remove-NetRoute -Confirm:$false
          Remove-NetIPAddress -IPAddress 2001:db8:1::5 -Confirm:$false
        }`);
      assert.equal(way, 'True True', 'anything else out of this machine, the target into the tunnel');

      // the server moves to the address of a target: the route that was there for it goes
      console.log(`this PC: ${OWN}; the first address while the tunnel stands: ${firstAddress()}; server: ${GONE}, then ${OWN}`);
      assert.deepEqual(await two(GONE), [GONE]);
      await switches({ targets: `192.0.2.0/28\n${OWN}` });
      srv.config = () => wg({ allowed: '0.0.0.0/0', name: TWO });
      assert.equal((await one('look')).ok, true);
      const seen = [];
      const sees = async (done) => {
        for (let i = 0; i < 60; i++) {
          const now = [through(), (await vpn()).state];
          if (String(now) !== String(seen.at(-1))) seen.push(now);
          if (done(...now)) return true;
          await sleep(200);
        }
        return false;
      };
      const there = await sees((r, state) => r.includes(`${OWN}/32`) && state === 'connecting');
      await two(OWN);
      const moved = await sees((r, state) => !r.includes(`${OWN}/32`) && state === 'connected');
      console.log(`routes while the server moves: ${JSON.stringify(seen)}`);
      assert.deepEqual([there, moved], [true, true]);
      assert.equal(through(), '10.98.7.0/24 10.98.7.1/32 192.0.2.0/28');
      assert.equal(await echo(), true);
      srv.config = () => wg();
      assert.equal((await one('look')).ok, true);
      await switches({ targets: '' });
      // the tunnel is made anew, and until that is done the state is still the one before
      for (let i = 0; i < 30 && through() !== '10.98.7.0/24'; i++) await sleep(300);
      assert.equal(through(), '10.98.7.0/24');
      await wait('connected');

      // everything through the tunnel, to a server that does not answer: the way to it stays beside the tunnel
      const router = powershell("(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).NextHop");
      srv.config = () => wg({ allowed: '0.0.0.0/0', endpoint: '192.0.2.77:51820' });
      assert.equal((await one('look')).ok, true);
      for (let i = 0; i < 50 && !beside(); i++) await sleep(100);
      assert.equal(beside(), router);
      // the process ends without a word, and the route stays; the next one clears it away
      spawnSync('taskkill', ['/f', '/im', 'gc-vpn-service.exe']);
      await until('STOPPED');
      for (let i = 0; i < 30 && adapter(); i++) await sleep(200); // Windows takes it away by itself, a moment later
      assert.deepEqual([adapter(), beside()], ['', router]);
      await start();
      await wait('connecting');
      await sleep(1500);
      assert.equal((await one('disconnect')).ok, true);
      assert.deepEqual([await vpn(), adapter(), beside()], [{ state: 'off' }, '', '']);
      // somebody else's route to the server, set on purpose: used, and never taken away
      powershell(`New-NetRoute -DestinationPrefix 192.0.2.77/32 -NextHop ${router} -InterfaceIndex (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).InterfaceIndex -PolicyStore ActiveStore | Out-Null`);
      try {
        assert.equal(beside(), router);
        const connecting = one('connect');
        await wait('connecting');
        await sleep(3000);
        assert.equal(beside(), router);
        assert.equal((await one('disconnect')).ok, true);
        assert.deepEqual(await connecting, refused('ended'));
        assert.deepEqual([adapter(), beside()], ['', router]);
        await stop();
        await start();
        assert.equal(beside(), router);
      } finally { powershell('Remove-NetRoute -DestinationPrefix 192.0.2.77/32 -Confirm:$false'); }
    } finally {
      peer.kill();
      if (state() === 'RUNNING') await stop();
      fs.rmSync(dll, { force: true });
      fs.rmSync(peerExe, { force: true });
    }
  }));

  it('the app or the service, never both: handed over, given back, after a crash, and next to an older app', () => withServer(async ({ srv, good, at }) => {
    const { peer, peerExe, wg } = await otherEnd();
    Object.assign(srv, { config: () => wg(), policy: { killSwitch: 'user', autoConnect: 'user' } });
    const one = async (...o) => (await adminAsync('ask', order(...o))).at(-1);
    const vpn = async () => (await one('status')).vpn;
    const wait = async (want) => { let v; for (let i = 0; i < 100; i++) { v = await vpn(); if (want(v)) return v; await sleep(200); } assert.fail(JSON.stringify(v)); };
    const adapters = () => Number(powershell("@(Get-NetAdapter -IncludeHidden | Where-Object { $_.InterfaceDescription -like 'GateControl*' }).Count"));
    const none = async () => { for (let i = 0; i < 50 && adapters() > 0; i++) await sleep(200); assert.equal(adapters(), 0); };
    const dll = path.join(BIN, 'wireguard.dll');
    const app = new VpnLead({ folder: () => FOLDER, waitMs: 1000 });
    const ok = { ok: true };
    let old = null;
    try {
      fs.copyFileSync(path.join(__dirname, '..', 'resources', 'bin', 'wireguard.dll'), dll);
      await stop();
      fs.rmSync(FOLDER, { recursive: true, force: true });
      await begin();
      assert.deepEqual(await one('setup', { server: at(good), key: `gcs_${'a'.repeat(64)}` }), ok);
      // nobody has handed it over: the app runs the VPN
      await wait((v) => v.leads === 'app');
      assert.deepEqual([await one('connect'), await one('killswitch', { on: true }), (await one('disconnect')).ok], [refused('app'), refused('app'), true]);
      assert.equal(await app.take('tunnel'), 'app');

      // it is written down, but the app still has it: the service waits. Then the app ends without a word.
      app.leave('tunnel');
      const script = `const V = require(${JSON.stringify(path.join(__dirname, '..', 'src', 'system', 'vpn-lead'))});
        const l = new V({ folder: () => ${JSON.stringify(FOLDER)} });
        l.take('tunnel').then((w) => { require('fs').writeFileSync(${JSON.stringify(LEAD)}, '{"leads":"service"}'); console.log(w); setInterval(() => {}, 1000); });`;
      const crashing = spawn(process.execPath, ['-e', script], { stdio: ['ignore', 'pipe', 'inherit'] });
      assert.equal(String(await new Promise((r) => { crashing.stdout.once('data', r); })).trim(), 'app');
      assert.deepEqual(await one('connect'), refused('app'));
      const connecting = one('connect');
      crashing.kill();
      assert.equal((await connecting).ok, true);
      assert.deepEqual([adapters(), await app.take('tunnel')], [1, 'service']);

      // the service crashes: it goes on
      assert.equal((await one('killswitch', { on: true })).ok, true);
      spawnSync('taskkill', ['/f', '/im', 'gc-vpn-service.exe']);
      await until('STOPPED');
      assert.equal(await app.take('tunnel'), 'service', 'not the app because of that');
      await start();
      await wait((v) => v.state === 'connected' && v.blocked);

      // given back, by an administrator only: nothing of the service stands any more
      assert.deepEqual((await asPerson('ask', order('hand_back'))).at(-1), refused('admin_needed'));
      assert.equal((await one('hand_back')).ok, true);
      const back = await vpn();
      assert.deepEqual([back.state, back.blocked, back.leads], ['off', undefined, 'app']);
      await none();
      assert.equal(await app.take('tunnel'), 'app');

      // handed over; breaking off changes nothing, nor does it work with something of the app still up
      await assert.rejects(app.handOver(async () => {}), { reason: 'left' });
      await assert.rejects(app.handOver(async () => { throw new Error('x'); }), /x/);
      assert.deepEqual([app.value(), await one('connect')], ['app', refused('app')]);
      app.leave('tunnel');
      assert.equal(await app.handOver(async () => {}), 'app');
      assert.equal((await one('connect')).ok, true);
      assert.equal((await wait((v) => v.blocked)).leads, undefined);

      // as the app does it: who leads, from the real folder with its rights; the orders through the pipe
      assert.equal(new VpnLead().value(), 'service');
      const ask = createAsk();
      const by = createByService({ ask });
      assert.deepEqual(await by.tunnel.state(), { ok: true, up: true, onlyOldAddress: false, keeps: true });
      const { stats } = await by.tunnel.stats();
      assert.ok(stats.connected && stats.rxBytes > 0 && stats.txBytes > 0, JSON.stringify(stats));
      assert.deepEqual(await by.tunnel.disconnect(), ok);
      assert.deepEqual([(await by.tunnel.stats()).stats, await by.killSwitch.disable()], [null, { ok: true, enabled: false, why: 'with_tunnel' }]);
      assert.deepEqual(await by.killSwitch.want({ on: false }), { ok: true, enabled: false, why: null });
      const began = Date.now();
      assert.deepEqual(await by.tunnel.connect(), ok);
      console.log(`connect through the pipe: ${Date.now() - began} ms`);
      assert.deepEqual([(await by.tunnel.stats()).stats.connected, await by.killSwitch.enable()], [true, { ok: true, enabled: true, why: null }]);
      assert.deepEqual(await ask({ order: 'nothing' }), refused('invalid'));

      // an older app knows nothing of this and puts up its own: the service gives way, also with what it blocks
      old = spawn(probe, ['adapter'], { stdio: ['pipe', 'pipe', 'inherit'] });
      assert.equal(String(await new Promise((r) => { old.stdout.once('data', r); })).trim(), '"up"');
      const gone = await wait((v) => v.leads === 'app');
      assert.deepEqual([gone.state, gone.blocked, app.value(), adapters()], ['off', undefined, 'app', 1]);
      // told to take it all the same, it does not stay
      assert.equal(await app.handOver(async () => {}), 'app');
      assert.deepEqual(await one('connect'), refused('app'));
      for (let i = 0; i < 100 && app.value() !== 'app'; i++) await sleep(200);
      assert.deepEqual([app.value(), adapters()], ['app', 1]);
      old.stdin.end();
      await none();
      assert.equal(await app.handOver(async () => {}), 'app');
      const last = await one('connect');
      assert.equal(last.ok, true, JSON.stringify(last));
    } finally {
      old?.kill();
      peer.kill();
      app.leave('tunnel');
      spawnSync(probe, ['rescue']);
      if (state() === 'RUNNING') await stop();
      fs.rmSync(dll, { force: true });
      fs.rmSync(peerExe, { force: true });
    }
  }));

  it('kill switch: nothing but the tunnel gets out, as long as it is wanted or prescribed', () => withServer(async ({ srv, good, at }) => {
    const { peer, peerExe, wg } = await otherEnd();
    const outside = (await dns.lookup('github.com', { family: 4 })).address;
    /** A connection out of this machine: 'open', or why not. */
    const reach = () => new Promise((resolve) => {
      const s = net.connect({ host: outside, port: 443 });
      s.setTimeout(4000, () => { s.destroy(); resolve('timeout'); });
      s.once('connect', () => { s.destroy(); resolve('open'); }).once('error', (e) => resolve(e.code));
    });
    const firewall = () => powershell('Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | ConvertTo-Json -Compress; (Get-NetFirewallRule).Count');
    /** Are there filters of ours for the time before Windows starts its own? */
    const atBoot = () => { spawnSync('netsh', ['wfp', 'show', 'boottimepolicy', `file=${path.join(BIN, 'boot.xml')}`]); const all = fs.readFileSync(path.join(BIN, 'boot.xml'), 'latin1').replace(/\0/g, ''); return /GateControl VPN|6b0f5a0e-2f0c-4c61/i.test(all); };
    const echo = async () => (await fetch('http://10.98.7.1:8080/', { method: 'POST', body: 'x', signal: AbortSignal.timeout(20000) })).text();
    const one = async (...o) => (await asPerson('ask', order(...o))).at(-1);
    const vpn = async () => { const { sent, received, ...v } = (await one('status')).vpn; return v; }; // eslint-disable-line no-unused-vars
    const dll = path.join(BIN, 'wireguard.dll');
    Object.assign(srv, { config: () => wg(), policy: { killSwitch: 'user', autoConnect: 'user' } });
    const was = firewall();
    try {
      await stop();
      fs.rmSync(FOLDER, { recursive: true, force: true });
      fs.copyFileSync(path.join(__dirname, '..', 'resources', 'bin', 'wireguard.dll'), dll);
      await start();
      assert.deepEqual((await adminAsync('ask', order('setup', { server: at(good), key: `gcs_${'a'.repeat(64)}` }))).at(-1), { ok: true });
      assert.equal((await one('killswitch', { on: true })).ok, true);
      assert.deepEqual([await vpn(), await reach()], [{ state: 'off', kill_switch: true }, 'open'], 'nobody is connected: nobody is shut out');

      assert.equal((await one('connect')).ok, true);
      assert.deepEqual(await vpn(), { state: 'connected', kill_switch: true, blocked: true });
      assert.deepEqual([await reach(), await echo()], ['EACCES', 'x']);
      assert.equal((await one('look')).ok, true, 'the service reaches its server');
      // a new configuration: the tunnel goes and comes, and nothing slips out in between
      let going = true;
      const seen = new Map();
      const watching = Array.from({ length: 4 }, async () => { while (going) { const r = await reach(); seen.set(r, (seen.get(r) || 0) + 1); await sleep(5); } });
      for (const more of ['', ', 10.98.8.0/24', '']) {
        srv.config = () => wg({ allowed: `10.98.7.0/24${more}` });
        assert.equal((await one('look')).ok, true);
        await sleep(300);
        for (let i = 0; i < 60 && (await vpn()).state !== 'connected'; i++) await sleep(100);
      }
      going = false;
      await Promise.all(watching);
      console.log(`while the tunnel was made anew: ${JSON.stringify([...seen])}`);
      assert.deepEqual([...seen.keys()], ['EACCES']);
      // without the service: shut all the same, and it goes on where it was
      spawnSync('taskkill', ['/f', '/im', 'gc-vpn-service.exe']);
      await until('STOPPED');
      assert.equal(await reach(), 'EACCES');
      await start();
      for (let i = 0; i < 60 && (await vpn()).state !== 'connected'; i++) await sleep(250);
      assert.deepEqual([await vpn(), await reach(), await echo()], [{ state: 'connected', kill_switch: true, blocked: true }, 'EACCES', 'x']);
      assert.equal((await one('disconnect')).ok, true);
      assert.deepEqual([await vpn(), await reach()], [{ state: 'off', kill_switch: true }, 'open']);

      // prescribed: also without the tunnel, and nobody switches it off
      srv.policy = { killSwitch: 'required', autoConnect: 'user' };
      assert.equal((await one('look')).ok, true);
      for (let i = 0; i < 20 && !(await vpn()).blocked; i++) await sleep(100);
      assert.deepEqual([await reach(), await one('killswitch', { on: false })], ['EACCES', refused('policy')]);

      // what it knows cannot be read: it stays shut, over the start as well. The emergency exit opens all the same.
      const file = path.join(FOLDER, 'state.json');
      const kept = fs.readFileSync(file);
      await stop();
      fs.writeFileSync(file, '{');
      await start();
      for (let i = 0; i < 20 && !(await vpn()).blocked; i++) await sleep(100);
      assert.deepEqual([await vpn(), await reach()], [{ state: 'not_set_up', problem: 'store', blocked: true }, 'EACCES']);
      assert.deepEqual(admin('rescue'), [{ open: true, runs: true }]);
      await until('RUNNING');
      await sleep(1500);
      assert.deepEqual([await vpn(), await reach()], [{ state: 'not_set_up', problem: 'store' }, 'open']);
      await stop();
      fs.writeFileSync(file, kept);
      const memory = path.join(FOLDER, 'tunnel.json');
      fs.writeFileSync(memory, JSON.stringify({ ...JSON.parse(fs.readFileSync(memory, 'utf8')), suspended: undefined }));
      await start();
      for (let i = 0; i < 20 && !(await vpn()).blocked; i++) await sleep(100);
      assert.equal(await reach(), 'EACCES');

      // the emergency exit, and back with the next connection
      assert.deepEqual(admin('rescue'), [{ open: true, runs: true }]);
      await until('RUNNING');
      assert.deepEqual([await vpn(), await reach(), atBoot()], [{ state: 'off', kill_switch: true, suspended: true }, 'open', false]);
      // it stays open over the next start, until the VPN stands
      await stop();
      await start();
      await sleep(1500);
      assert.deepEqual([await vpn(), await reach()], [{ state: 'off', kill_switch: true, suspended: true }, 'open']);
      assert.equal((await one('connect')).ok, true);
      for (let i = 0; i < 20 && !(await vpn()).blocked; i++) await sleep(100);
      assert.deepEqual([await vpn(), await reach(), await echo(), atBoot()], [{ state: 'connected', kill_switch: true, blocked: true }, 'EACCES', 'x', true]);

      // for Windows they belong to the service: without it, or when it does not start by itself, they are not put back at the next
      // start of the PC (FWPM_PROVIDER0.serviceName). That start itself cannot be made here: nobody may stop BFE, not even an administrator.
      spawnSync('netsh', ['wfp', 'show', 'state', `file=${path.join(BIN, 'state.xml')}`]);
      const all = fs.readFileSync(path.join(BIN, 'state.xml'), 'latin1').replace(/\0/g, '');
      const first = all.indexOf('<name>GateControl VPN</name>', all.indexOf('<providers'));
      const ours = first < 0 ? '(no provider of ours)' : all.slice(first, first + 800);
      assert.match(ours, /^<name>GateControl VPN<\/name>(?:(?!<name>)[^])*?<serviceName>GateControlVpn<\/serviceName>/);

      // somebody else may look into its folder: it takes another one, where nothing is written down yet. It stays shut, and the service's.
      await stop();
      powershell(`icacls $env:GC_DIR /grant '${PERSON}:(R)' | Out-Null`, { GC_DIR: FOLDER });
      await begin();
      for (let i = 0; i < 20 && !(await vpn()).blocked; i++) await sleep(100);
      assert.deepEqual([await vpn(), await reach(), fs.readFileSync(LEAD, 'utf8')], [{ state: 'not_set_up', problem: 'moved', blocked: true }, 'EACCES', '{"leads":"service"}']);

      // a test broken off just now: what watches over it opens everything
      const gone = spawn(process.execPath, ['-e', ''], { stdio: 'ignore' });
      await new Promise((r) => { gone.once('exit', r); });
      const code = await new Promise((r) => { guard(gone.pid).once('exit', r); });
      assert.deepEqual([code, await reach()], [1, 'open']);
    } finally {
      console.log(JSON.stringify(admin('rescue')));
      peer.kill();
      if (state() === 'RUNNING') await stop();
      fs.rmSync(dll, { force: true });
      fs.rmSync(peerExe, { force: true });
    }
    assert.deepEqual([await reach(), firewall()], ['open', was], 'the Windows firewall is as it was');
  }));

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
