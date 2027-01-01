'use strict';

// The trial of the service for the VPN (vpn-service/, not shipped) on a real Windows: only with GC_VPN_SERVICE=1, elevated.
// It registers the service, makes an account without administrator rights, and needs Go for the other end of the tunnel
// (test/fixtures/wg-peer, on this machine). While the kill switch is on, this machine has no network, each time for seconds.
//
// The tests say what has to be so. What is only to be found out is printed as „RESULT …“.

const { describe, it, before, beforeEach, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const dns = require('node:dns').promises;
const fs = require('node:fs');
const http = require('node:http');
const net = require('node:net');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, spawn, spawnSync } = require('node:child_process');

const skip = process.platform !== 'win32' ? 'Windows only' : process.env.GC_VPN_SERVICE !== '1' ? 'set GC_VPN_SERVICE=1 (elevated)' : false;
const SERVICE = 'GcVpnVersuch';
const PIPE = '\\\\.\\pipe\\ProtectedPrefix\\Administrators\\GateControl VPN Versuch';
const HOME = 'C:\\Program Files\\GateControl VPN Versuch';
const EXE = path.join(HOME, 'gc-vpn-service.exe');
const CLIENT = path.join(HOME, 'gc-vpn-client.exe');
const DLL = path.join(HOME, 'wireguard.dll');
const DATA = path.join(HOME, 'data');
const PERSON = 'gcvpnperson';
const ACCESS_DENIED = 5;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (b64) => Buffer.from(b64, 'base64').toString('hex');
const result = (name, value) => console.log(`RESULT ${name}: ${typeof value === 'string' ? value : JSON.stringify(value)}`);
const run = (file, args, opts = {}) => execFileSync(file, args, { encoding: 'utf8', ...opts });
const sc = (...args) => spawnSync('sc.exe', args, { encoding: 'utf8' });
const powershell = (script, env = {}) => run('pwsh', ['-NoProfile', '-NonInteractive', '-Command', `$ErrorActionPreference = 'Stop'; ${script}`], { env: { ...process.env, ...env } });

function keyPair() {
  const { d, x } = crypto.generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  return { privateKey: Buffer.from(d, 'base64url').toString('base64'), publicKey: Buffer.from(x, 'base64url').toString('base64') };
}

/** One order through the pipe, with the rights of the runner (administrator). */
const order = (o) => JSON.parse(run(CLIENT, ['order', typeof o === 'string' ? o : JSON.stringify(o)]));

function echo(host, bytes = 64 * 1024, timeout = 20000) {
  const body = crypto.randomBytes(bytes);
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port: 8080, method: 'POST', agent: false, signal: AbortSignal.timeout(timeout) }, (res) => {
      const parts = [];
      res.on('data', (d) => parts.push(d)).on('end', () => resolve(Buffer.concat(parts).equals(body))).on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
}

async function echoes(host, withinMs = 20000) {
  const t = Date.now();
  for (;;) {
    try { return await echo(host, 1024, 3000); } catch (err) { if (Date.now() - t > withinMs) return err.code || err.name; await sleep(300); }
  }
}

describe('service for the VPN (trial)', { skip }, () => {
  let tmp;
  let peerProc;
  let peerExe;
  let tunnelAddress;
  let peerSaid = '';
  let outside;
  const password = `${crypto.randomBytes(12).toString('hex')}aA1!`;

  /** A connection out of this machine: 'open', or why not. */
  const reach = (host = outside, port = 443) => new Promise((resolve) => {
    const s = net.connect({ host, port });
    s.setTimeout(4000, () => { s.destroy(); resolve('timeout'); });
    s.once('connect', () => { s.destroy(); resolve('open'); }).once('error', (e) => resolve(e.code));
  });

  /** A program as the person: its output. `args` as one command line. */
  function asPerson(exe, args) {
    const out = path.join(tmp, `out-${crypto.randomUUID()}`);
    powershell(
      `$c = [pscredential]::new('${PERSON}', (ConvertTo-SecureString $env:GC_PW -AsPlainText -Force))
       $p = Start-Process -FilePath $env:GC_EXE -ArgumentList $env:GC_ARGS -Credential $c -WorkingDirectory "$env:SystemRoot\\System32" -LoadUserProfile -WindowStyle Hidden -PassThru -RedirectStandardOutput $env:GC_OUT -RedirectStandardError "$env:GC_OUT.err"
       if (-not $p.WaitForExit(60000)) { $p.Kill(); throw 'the process of the person did not end' }`,
      { GC_PW: password, GC_EXE: exe, GC_ARGS: args, GC_OUT: out },
    );
    const err = fs.readFileSync(`${out}.err`, 'utf8').trim();
    if (err) console.log(`[person] ${err}`);
    return fs.readFileSync(out, 'utf8').trim();
  }
  const orderAsPerson = (o) => JSON.parse(asPerson(CLIENT, `order "${JSON.stringify(o).replaceAll('"', '\\"')}"`));

  const query = () => {
    const out = sc('queryex', SERVICE).stdout || '';
    return { state: Number(/STATE\s*:\s*(\d)/.exec(out)?.[1] || 0), pid: Number(/PID\s*:\s*(\d+)/.exec(out)?.[1] || 0), exit: Number(/WIN32_EXIT_CODE\s*:\s*(\d+)/.exec(out)?.[1] || 0) };
  };
  async function until(state, ms = 60000) {
    const t = Date.now();
    for (;;) {
      const q = query();
      if (q.state === state) return q;
      if (Date.now() - t > ms) throw new Error(`service: ${JSON.stringify(q)} instead of ${state}`);
      await sleep(200);
    }
  }
  /** → null, or why it does not run */
  async function start() {
    const r = sc('start', SERVICE);
    if (r.status !== 0) return `start ${r.status}`;
    for (let i = 0; i < 300; i++) {
      const q = query();
      if (q.state === 4) return null;
      if (q.state === 1) return `ended ${q.exit} ${/SERVICE_EXIT_CODE\s*:\s*(\d+)/.exec(sc('queryex', SERVICE).stdout)?.[1]}`;
      await sleep(200);
    }
    return 'does not start';
  }
  async function stop() {
    if (query().state === 1 || query().state === 0) return;
    sc('stop', SERVICE);
    await until(1);
  }
  const clean = () => {
    run(EXE, ['--unblock']);
    fs.rmSync(path.join(DATA, 'state.json'), { force: true });
  };
  async function withoutDriver() {
    for (let i = 0; i < 10 && run(CLIENT, ['driver', DLL]).trim() !== '0'; i++) { run(CLIENT, ['delete-driver', DLL]); await sleep(500); }
    assert.equal(run(CLIENT, ['driver', DLL]).trim(), '0', 'no driver loaded');
  }
  /** Everything the service is for, once: where it stops, or 'ok'. */
  async function cycle() {
    await newPeer();
    const why = await start();
    if (why) return why;
    const say = (what, a) => `${what}: ${a.step} ${a.code}${a.log?.length ? ` [${a.log.slice(-4).join(' | ')}]` : ''}`;
    try {
      const c = order({ order: 'connect' });
      if (!c.ok) return say('connect', c);
      const e = await echoes(tunnelAddress);
      if (e !== true) return `tunnel: ${e}`;
      const k = order({ order: 'killswitch', on: true });
      if (!k.ok) return say('killswitch', k);
      const blocked = await reach();
      const through = await echoes(tunnelAddress);
      const off = order({ order: 'killswitch', on: false });
      if (!off.ok) return say('killswitch off', off);
      if (blocked === 'open' || through !== true) return `killswitch: outside ${blocked}, tunnel ${through}`;
      const d = order({ order: 'disconnect' });
      return d.ok ? 'ok' : say('disconnect', d);
    } catch (err) {
      return `pipe: ${String(err.message).slice(0, 200)}`;
    } finally {
      await stop();
      clean();
    }
  }

  /** Another other end with new keys, and the configuration for it in the folder of the service. */
  async function newPeer({ verbose = false } = {}) {
    const [server, client] = [keyPair(), keyPair()];
    const psk = crypto.randomBytes(32).toString('base64');
    tunnelAddress = '10.98.7.1';
    peerProc?.kill();
    const proc = spawn(peerExe, [], { env: { ...process.env, GC_WG_PEER_VERBOSE: verbose ? '1' : '' }, stdio: ['pipe', 'pipe', 'inherit'] });
    peerProc = proc;
    const port = await new Promise((resolve, reject) => {
      let out = '';
      proc.once('error', reject).once('exit', (code) => reject(new Error(`peer ended: ${code}`)));
      proc.stdout.on('data', (d) => {
        if (verbose) peerSaid += d;
        if (verbose) process.stdout.write(String(d).replace(/^/gm, `${new Date().toISOString().slice(11, 23)} `));
        out += d;
        const m = /\{"port":(\d+)\}/.exec(out);
        if (m) resolve(Number(m[1]));
      });
      proc.stdin.write(`${JSON.stringify({ privateKey: hex(server.privateKey), clientPublicKey: hex(client.publicKey), presharedKey: hex(psk), address: tunnelAddress, clientAddress: '10.98.7.2' })}\n`);
    });
    fs.writeFileSync(path.join(DATA, 'tunnel.conf'), [
      '[Interface]', `PrivateKey = ${client.privateKey}`, 'Address = 10.98.7.2/24', `DNS = ${tunnelAddress}`, '',
      '[Peer]', `PublicKey = ${server.publicKey}`, `PresharedKey = ${psk}`, 'AllowedIPs = 10.98.7.0/24', `Endpoint = 127.0.0.1:${port}`, 'PersistentKeepalive = 25', '',
    ].join('\n'));
  }

  before(async () => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-vpn-'));
    outside = (await dns.lookup('github.com', { family: 4 })).address;
    assert.equal(await reach(), 'open', 'this machine has a network');
    peerExe = path.join(tmp, 'wg-peer.exe');
    run('go', ['build', '-o', peerExe, '.'], { cwd: path.join(__dirname, 'fixtures', 'wg-peer') });

    fs.mkdirSync(DATA, { recursive: true });
    for (const f of ['gc-vpn-service.exe', 'gc-vpn-client.exe']) fs.copyFileSync(path.join(process.env.GC_VPN_BIN, f), path.join(HOME, f));
    fs.copyFileSync(path.join(__dirname, '..', 'resources', 'bin', 'wireguard.dll'), DLL);
    run('icacls', [DATA, '/inheritance:r', '/grant', '*S-1-5-18:(OI)(CI)F', '*S-1-5-32-544:(OI)(CI)F']);

    await newPeer();

    powershell(`New-LocalUser -Name '${PERSON}' -Password (ConvertTo-SecureString $env:GC_PW -AsPlainText -Force) | Out-Null; Add-LocalGroupMember -SID 'S-1-5-32-545' -Member '${PERSON}'`, { GC_PW: password });
    const c = sc('create', SERVICE, 'binPath=', `"${EXE}"`, 'start=', 'demand', 'obj=', 'LocalSystem');
    assert.equal(c.status, 0, c.stdout);
    await withoutDriver();
  });

  beforeEach(async () => {
    await stop();
    clean();
    await newPeer();
  });

  after(async () => {
    if (!tmp) return;
    try { await stop(); } catch (e) { console.log(e.message); }
    if (fs.existsSync(EXE)) spawnSync(EXE, ['--unblock'], { stdio: 'inherit' });
    sc('delete', SERVICE);
    peerProc?.kill();
    spawnSync('net', ['user', PERSON, '/delete']);
  });

  it('connects, carries data, disconnects; the first time with the driver', async () => {
    assert.equal(await start(), null);
    assert.equal(order({ order: 'status' }).tunnel, false);
    const t = Date.now();
    const c = order({ order: 'connect' });
    result('connect with the driver, ms', Date.now() - t);
    assert.ok(c.ok, JSON.stringify(c));
    assert.equal(await echo(tunnelAddress, 4 * 1024 * 1024), true);
    const s = order({ order: 'status' });
    assert.ok(s.handshake && s.tx > 4e6 && s.rx > 4e6, JSON.stringify(s));
    assert.equal(order({ order: 'disconnect' }).tunnel, false);
    const again = Date.now();
    assert.ok(order({ order: 'connect' }).ok);
    result('connect again, ms', Date.now() - again);
    assert.equal(await echoes(tunnelAddress), true);
  });

  it('kill switch: nothing but the tunnel gets out, off again as before', async () => {
    const firewall = () => powershell('Get-NetFirewallProfile | Select-Object Name, Enabled, DefaultInboundAction, DefaultOutboundAction | ConvertTo-Json -Compress; (Get-NetFirewallRule).Count');
    const was = firewall();
    assert.equal(await start(), null);
    assert.ok(order({ order: 'connect' }).ok);
    try {
      assert.ok(order({ order: 'killswitch', on: true }).ok);
      assert.equal(await reach(), 'EACCES');
      assert.equal(await echoes(tunnelAddress), true, 'the tunnel works');
      order({ order: 'disconnect' });
      assert.equal(await reach(), 'EACCES', 'also without the tunnel');
      assert.ok(order({ order: 'connect' }).ok, 'and it can be made again');
      assert.equal(await echoes(tunnelAddress), true);
    } finally {
      assert.ok(order({ order: 'killswitch', on: false }).ok);
    }
    assert.equal(await reach(), 'open');
    assert.equal(firewall(), was, 'settings and rules of the Windows firewall are untouched');
  });

  it('kill switch: the home network stays as it was', async () => {
    // the router of this machine, and this machine at its own address in that network
    const router = powershell('(Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).NextHop').trim();
    assert.match(router, /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/, 'this machine is in a private network');
    const before = await reach(router, 9);
    assert.notEqual(before, 'EACCES');
    assert.equal(await start(), null);
    try {
      assert.ok(order({ order: 'killswitch', on: true }).ok);
      result('router before, blocked', [before, await reach(router, 9)]);
      assert.equal(await reach(router, 9), before, 'the router answers, or is silent, as before');
      assert.equal(await reach(), 'EACCES', 'the internet is blocked');
      const v6 = await reach('2001:db8::1');
      result('an address of IPv6', v6);
      assert.notEqual(v6, 'open');
    } finally {
      assert.ok(order({ order: 'killswitch', on: false }).ok);
    }
  });

  it('crash: stays blocked, the service comes back with tunnel and kill switch', async () => {
    assert.equal(sc('failure', SERVICE, 'reset=', '60', 'actions=', 'restart/1000/restart/1000/restart/1000').status, 0);
    assert.equal(await start(), null);
    order({ order: 'connect' });
    assert.ok(order({ order: 'killswitch', on: true }).ok);
    try {
      const { pid } = query();
      const t = Date.now();
      run('taskkill', ['/F', '/PID', String(pid)]);
      const seen = [];
      for (;;) {
        seen.push(await reach());
        const q = query();
        if (q.state === 4 && q.pid !== pid) break;
        assert.ok(Date.now() - t < 60000, 'the service is back');
        await sleep(100);
      }
      seen.push(await reach());
      assert.deepEqual([...new Set(seen)], ['EACCES'], 'never open');
      assert.equal(await echoes(tunnelAddress), true, 'the tunnel is back');
      result('after a crash: tunnel back, ms', Date.now() - t);
      const s = order({ order: 'status' });
      assert.ok(s.tunnel && s.killswitch, JSON.stringify(s));
      // the service ends and is gone: still blocked, until the way out lifts it without the service
      await stop();
      assert.equal(await reach(), 'EACCES', 'the service was stopped');
      run(EXE, ['--unblock']);
      assert.equal(await reach(), 'open', '--unblock');
    } finally {
      clean();
    }
    sc('failure', SERVICE, 'reset=', '0', 'actions=', '');
  });

  it('the other end of the test after a tunnel that ended without a word', async () => {
    await newPeer({ verbose: true }); // its log says what it does with the packets
    assert.equal(await start(), null);
    assert.ok(order({ order: 'connect' }).ok);
    assert.equal(await echoes(tunnelAddress), true);
    await stop();
    await sleep(25000);
    assert.equal(await start(), null);
    const again = order({ order: 'status' });
    assert.ok(again.tunnel, 'remembered');
    result('same other end, 25 s later', await echoes(tunnelAddress));
    const s = order({ order: 'status' });
    result('… sent, received, handshake', [s.tx, s.rx, s.handshake]);
    await stop();
    await newPeer();
    assert.equal(await start(), null);
    assert.equal(await echoes(tunnelAddress), true, 'a new one');
  });

  it('orders: only the known ones, no more than fits, nobody holds the pipe for long', async () => {
    assert.equal(await start(), null);
    for (const bad of ['{}', 'x', '{"order":"run"}', '{"order":"status","path":"C:\\\\x"}', '{"order":"connect","config":"[Interface]"}', '{"order":"killswitch","on":1}']) {
      assert.deepEqual(order(bad), { ok: false, refused: 'invalid' }, bad);
    }
    for (const n of ['1025', '4096', '5000000']) {
      const a = JSON.parse(run(CLIENT, ['big', n]));
      // a very long one: the service answers and closes while the other side still writes
      assert.ok(a.refused === 'too_long' || a.error, `${n}: ${JSON.stringify(a)}`);
      result(`order of ${n} bytes`, a);
    }
    const holder = spawn(CLIENT, ['hold', '4', '15'], { stdio: ['ignore', 'pipe', 'inherit'] });
    await new Promise((r) => { holder.stdout.once('data', (d) => { result('silent connections held', String(d).trim()); r(); }); });
    const t = Date.now();
    assert.ok('ok' in order({ order: 'status' }), 'answers although somebody holds every instance');
    result('answer while somebody holds every instance, ms', Date.now() - t);
    assert.ok(Date.now() - t < 9000);
    holder.kill();
    const answers = Array.from({ length: 32 }, () => order({ order: 'disconnect' }));
    assert.ok(answers.some((a) => a.refused === 'too_many'), 'a limit for each minute');
    assert.ok(!('refused' in order({ order: 'status' })));
    assert.ok(!('refused' in orderAsPerson({ order: 'disconnect' })), 'the limit is for each account');
    await stop();
  });

  it('an account without administrator rights: may give orders, nothing else', async () => {
    assert.equal(await start(), null);
    assert.ok(orderAsPerson({ order: 'connect' }).ok);
    assert.equal(await echoes(tunnelAddress), true);
    assert.ok(orderAsPerson({ order: 'killswitch', on: true }).ok);
    try {
      const a = JSON.parse(asPerson(CLIENT, `attempts "${HOME}"`));
      result('attempts of the person', a);
      assert.equal(a.service_pid, null, 'it can check who the service is');
      delete a.service_pid;
      for (const [what, code] of Object.entries(a)) assert.equal(code, ACCESS_DENIED, what);
      assert.equal(await reach(), 'EACCES', 'the kill switch is still on');
    } finally {
      assert.ok(orderAsPerson({ order: 'killswitch', on: false }).ok);
    }
    const n = JSON.parse(run(CLIENT, ['network'], { input: `${PERSON}\n${password}\n` }));
    assert.equal(n.error, ACCESS_DENIED, `signed in from the network: ${JSON.stringify(n)}`);
    await stop();
  });

  // ── Before step 3 is built: what its design relies on ──

  it('kill switch: the other end only for the tunnel, the server only for the service', async () => {
    const server = `${outside}:443`;
    const byHand = () => Number(run(EXE, ['--reach', server]).trim());
    const port = () => Number(/^Endpoint = 127\.0\.0\.1:(\d+)$/m.exec(fs.readFileSync(path.join(DATA, 'tunnel.conf'), 'utf8'))[1]);
    /** A datagram of the same file, started by hand, to the other end → [its error, did it arrive (the other end says so)] */
    const datagram = async () => {
      const seenBefore = peerSaid.length;
      const code = Number(run(EXE, ['--udp', `127.0.0.1:${port()}`]).trim());
      await sleep(1000);
      return [code, /unknown type/.test(peerSaid.slice(seenBefore))];
    };
    assert.equal(sc('sidtype', SERVICE, 'unrestricted').status, 0);
    fs.writeFileSync(path.join(DATA, 'server'), server);
    // The other end is on this machine, so what the machine says to itself is not allowed as a whole here (else every program
    // would reach it). How is the driver of the tunnel recognised? n: not at all, a: program „System“, u: account SYSTEM, s: the service (the socket is its own)
    const trial = (how, peer = true) => fs.writeFileSync(path.join(DATA, 'trial'), `${how}${peer ? peerExe : ''}`);
    const seen = {};
    try {
      trial('n');
      assert.equal(await start(), null);
      assert.equal(order({ order: 'reach' }).reach, 0, 'the service, before');
      assert.equal(byHand(), 0, 'the same file by hand, before');
      await newPeer({ verbose: true });
      assert.deepEqual(await datagram(), [0, true], 'a datagram, before');
      for (const [how, peer] of [['n', true], ['a', true], ['u', true], ['s', true], ['s', false]]) {
        await stop();
        clean();
        await newPeer({ verbose: true });
        trial(how, peer);
        assert.equal(await start(), null);
        const k = order({ order: 'killswitch', on: true });
        assert.ok(k.ok, JSON.stringify(k));
        // blocked first, then connected: the handshake itself has to get out
        const c = order({ order: 'connect' });
        assert.ok(c.ok, JSON.stringify(c));
        seen[`${how}${peer ? '' : ', the other end not allowed'}`] = [await echoes(tunnelAddress, 12000), ...(await datagram())];
      }
      result('the driver recognised by: [tunnel, error of another program to the same port, did it arrive]', seen);
      const r = order({ order: 'reach' });
      result('the service to the server', r.reach);
      assert.equal(r.reach, 0);
      assert.equal(await reach(), 'EACCES', 'another program to the server');
      const hand = byHand();
      result('the file of the service, started by hand', hand);
      assert.equal(hand, 10013);
      const person = Number(asPerson(EXE, `--reach ${server}`));
      result('… by the person', person);
      assert.equal(person, 10013);
      assert.ok(seen.s[0] === true && seen.s[2] === false, 'the other end only for the service and its driver');
    } finally {
      order({ order: 'killswitch', on: false });
      for (const f of ['server', 'trial']) fs.rmSync(path.join(DATA, f), { force: true });
      await stop();
    }
  });

  it('the name of the pipe: not for a normal account, also while the service is not there', async () => {
    await stop();
    const a = JSON.parse(asPerson(CLIENT, `attempts "${HOME}"`));
    result('the person makes the pipe first', a.second_pipe);
    assert.equal(a.second_pipe, ACCESS_DENIED);
    assert.equal(await start(), null);
    assert.ok('ok' in orderAsPerson({ order: 'status' }), 'and may use it');
  });

  it('the folder: one of somebody else is never taken over', async () => {
    const dir = path.join(process.env.ProgramData, `GateControlVersuch${crypto.randomBytes(4).toString('hex')}`);
    const cmd = path.join(process.env.SystemRoot, 'System32', 'cmd.exe');
    const prepare = () => run(EXE, ['--folder', dir]).trim();
    const canWrite = () => { asPerson(cmd, `/d /c "echo x> "${path.join(dir, 'x.txt')}" & exit 0"`); return fs.existsSync(path.join(dir, 'x.txt')); };
    const rights = () => powershell('(Get-Acl -LiteralPath $env:GC_DIR).Sddl', { GC_DIR: dir }).trim();
    try {
      asPerson(cmd, `/d /c "mkdir "${dir}" & exit 0"`);
      assert.ok(fs.existsSync(dir), 'the person made it');
      assert.equal(canWrite(), true);
      assert.equal(prepare(), '1', 'put aside');
      result('rights of the folder', rights());
      assert.equal(fs.existsSync(path.join(dir, 'x.txt')), false, 'an empty one');
      assert.equal(canWrite(), false);
      asPerson(cmd, `/d /c "rmdir /s /q "${dir}" & ren "${dir}" weg & exit 0"`);
      assert.ok(fs.existsSync(dir), 'the person can neither remove nor rename it');
      assert.equal(prepare(), '0', 'the own one stays');
      // a link instead of a folder
      fs.rmSync(dir, { recursive: true });
      asPerson(cmd, `/d /c "mklink /j "${dir}" "%TEMP%" & exit 0"`);
      assert.ok(fs.lstatSync(dir).isSymbolicLink(), 'the person made a link');
      assert.equal(prepare(), '1');
      assert.equal(fs.lstatSync(dir).isSymbolicLink(), false);
    } finally {
      for (const f of fs.readdirSync(path.dirname(dir)).filter((n) => n.startsWith(path.basename(dir)))) {
        const full = path.join(path.dirname(dir), f);
        if (fs.lstatSync(full).isSymbolicLink()) fs.rmdirSync(full); else fs.rmSync(full, { recursive: true, force: true });
      }
    }
  });

  it('what of today’s app works without administrator rights', async () => {
    assert.equal(await start(), null);
    const script = path.join(__dirname, 'fixtures', 'vpn-service-person.js');
    result('administrator', run(process.execPath, [script, PIPE]).trim());
    result('person', asPerson(process.execPath, `"${script}" "${PIPE}"`));
    await stop();
    clean();
  });

  it('which privileges the service needs', async () => {
    const all = ['AssignPrimaryToken', 'Audit', 'Backup', 'CreateGlobal', 'CreatePagefile', 'CreatePermanent', 'CreateSymbolicLink', 'Debug', 'Impersonate', 'IncreaseBasePriority', 'IncreaseQuota',
      'IncreaseWorkingSet', 'LoadDriver', 'LockMemory', 'ManageVolume', 'ProfileSingleProcess', 'Restore', 'Security', 'Shutdown', 'SystemEnvironment', 'SystemProfile', 'Systemtime', 'TakeOwnership',
      'Tcb', 'TimeZone', 'Undock'].map((n) => `Se${n}Privilege`);
    const keep = async (names) => {
      const r = sc('privs', SERVICE, ['SeChangeNotifyPrivilege', ...names].join('/'));
      assert.equal(r.status, 0, r.stdout);
      await withoutDriver();
      assert.equal(await start(), null);
      const has = order({ order: 'status' }).privileges.sort();
      await stop();
      assert.deepEqual(has, ['SeChangeNotifyPrivilege', ...names].sort(), 'the token has just these');
      return cycle();
    };
    assert.equal(await keep(all), 'ok', 'with all of them');
    let need = all;
    const none = await keep([]);
    result('none but SeChangeNotifyPrivilege', none);
    if (none === 'ok') need = [];
    else {
      for (const name of all) {
        const without = need.filter((n) => n !== name);
        const r = await keep(without);
        if (r === 'ok') need = without; else result(`without ${name}`, r);
      }
      assert.equal(await keep(need), 'ok');
    }
    result('privileges needed', need);
    // with the driver already there
    assert.equal(sc('privs', SERVICE, 'SeChangeNotifyPrivilege').status, 0);
    result('none, driver already loaded', await cycle());
    assert.equal(sc('privs', SERVICE, ['SeChangeNotifyPrivilege', ...need].join('/')).status, 0);
  });

  it('does a weaker account do?', async () => {
    const virtual = `NT SERVICE\\${SERVICE}`;
    const group = (sid, verb) => powershell(`${verb}-LocalGroupMember -SID '${sid}' -Member '${virtual}'`);
    const variants = [
      ['LocalSystem, SID restricted', 'LocalSystem', 'restricted'],
      ['NetworkService', 'NT AUTHORITY\\NetworkService'],
      ['LocalService', 'NT AUTHORITY\\LocalService'],
      ['own account', virtual],
      ['own account, Network Configuration Operators', virtual, 'unrestricted', 'S-1-5-32-556'],
      ['own account, Administrators', virtual, 'unrestricted', 'S-1-5-32-544'],
    ];
    for (const [name, account, sidType = 'unrestricted', member] of variants) {
      sc('delete', SERVICE);
      let c;
      for (let i = 0; i < 20; i++) {
        c = sc('create', SERVICE, 'binPath=', `"${EXE}"`, 'start=', 'demand', 'obj=', 'LocalSystem');
        if (c.status === 0) break;
        await sleep(500);
      }
      assert.equal(c.status, 0, `${name}: ${c.stdout}`);
      const as = (who) => { const r = sc('config', SERVICE, 'obj=', who, ...(who.startsWith('NT AUTHORITY') ? ['password=', ''] : [])); assert.equal(r.status, 0, r.stdout); };
      sc('sidtype', SERVICE, sidType);
      as(account);
      run('icacls', [DATA, '/grant', `${virtual}:(OI)(CI)M`]);
      if (member) group(member, 'Add');
      try {
        await withoutDriver();
        result(`${name}, first time`, await cycle());
        // the installer has put the driver there: once as LocalSystem, then this account
        as('LocalSystem');
        sc('sidtype', SERVICE, 'unrestricted');
        assert.equal(await cycle(), 'ok');
        as(account);
        sc('sidtype', SERVICE, sidType);
        result(`${name}, driver already installed`, await cycle());
      } finally {
        if (member) group(member, 'Remove');
      }
    }
  });
});
