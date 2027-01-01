'use strict';

// The bundled wireguard.dll on the real Windows (CI job "Medien (Windows: VPN-Route, SMB)", elevated runner): it
// installs a driver and creates adapters, so it runs only with GC_WG_TUNNEL=1. Needs Go for the other end
// (test/fixtures/wg-peer: wireguard-go in user space, on this machine) and GC_WG_OLD_RESOURCES, a folder with the
// bin/wireguard.dll of WireGuardNT 1.0.
//
//   1. A tunnel through WireGuardNative.connect(): handshake with preshared key, data both ways, disconnect.
//      The same through src/system, as the apps do it.
//   2. The update from 1.0: the driver of the new DLL takes over — with the old adapter closed (the app was updated)
//      and with it open (the other edition is connected with the old DLL; its tunnel has to come back).

const { describe, it, before, after, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const os = require('node:os');
const path = require('node:path');
const { execFileSync, fork, spawn } = require('node:child_process');

const { createSystem } = require('../src/system');
const TunnelControl = require('../src/services/tunnel-control');
const { waitForHandshake } = require('../src/utils/tunnel-logic');

const NEW = path.join(__dirname, '..', 'resources');
const OLD = process.env.GC_WG_OLD_RESOURCES;
const skip = process.platform !== 'win32' ? 'Windows only' : process.env.GC_WG_TUNNEL !== '1' ? 'set GC_WG_TUNNEL=1 (elevated: driver and adapters)' : false;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const hex = (b64) => Buffer.from(b64, 'base64').toString('hex');

function keyPair() {
  const { d, x } = crypto.generateKeyPairSync('x25519').privateKey.export({ format: 'jwk' });
  return { privateKey: Buffer.from(d, 'base64url').toString('base64'), publicKey: Buffer.from(x, 'base64url').toString('base64') };
}

/** POST of `body` to the echo behind the tunnel; resolves with the answer. */
function echo(host, body, timeout = 20000) {
  return new Promise((resolve, reject) => {
    const req = http.request({ host, port: 8080, method: 'POST', agent: false, signal: AbortSignal.timeout(timeout) }, (res) => {
      const parts = [];
      res.on('data', (d) => parts.push(d)).on('end', () => resolve(Buffer.concat(parts))).on('error', reject);
    });
    req.on('error', reject);
    req.end(body);
  });
}

describe('wireguard.dll on Windows: a tunnel, and the driver after an update', { skip }, () => {
  const cleanup = [];
  let tmp;
  let peerExe;

  before(() => {
    assert.ok(OLD && fs.existsSync(path.join(OLD, 'bin', 'wireguard.dll')), 'GC_WG_OLD_RESOURCES with bin/wireguard.dll of 1.0');
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-wg-'));
    peerExe = path.join(tmp, 'wg-peer.exe');
    execFileSync('go', ['build', '-o', peerExe, '.'], { cwd: path.join(__dirname, 'fixtures', 'wg-peer'), stdio: 'inherit' });
  });
  afterEach(async () => { for (const fn of cleanup.splice(0).reverse()) await fn(); });
  after(() => { if (tmp) fs.rmSync(tmp, { recursive: true, force: true }); });

  /** The other end in the network 10.98.<net>.0/24 (.1) and the client's configuration for it (.2). */
  async function peer(net) {
    const server = keyPair();
    const client = keyPair();
    const psk = crypto.randomBytes(32).toString('base64');
    const address = `10.98.${net}.1`;
    const clientAddress = `10.98.${net}.2`;
    const proc = spawn(peerExe, [], { stdio: ['pipe', 'pipe', 'inherit'] });
    cleanup.push(() => new Promise((r) => { if (proc.exitCode !== null) return r(); proc.once('exit', r); proc.kill(); }));
    const port = await new Promise((resolve, reject) => {
      let out = '';
      proc.once('error', reject).once('exit', (code) => reject(new Error(`peer ended: ${code}`)));
      proc.stdout.on('data', (d) => { out += d; if (out.includes('\n')) resolve(JSON.parse(out).port); });
      proc.stdin.write(`${JSON.stringify({ privateKey: hex(server.privateKey), clientPublicKey: hex(client.publicKey), presharedKey: hex(psk), address, clientAddress })}\n`);
    });
    const configPath = path.join(tmp, `net${net}.conf`);
    fs.writeFileSync(configPath, [
      '[Interface]', `PrivateKey = ${client.privateKey}`, `Address = ${clientAddress}/24`, `DNS = ${address}`, '',
      '[Peer]', `PublicKey = ${server.publicKey}`, `PresharedKey = ${psk}`, `AllowedIPs = 10.98.${net}.0/24`,
      `Endpoint = 127.0.0.1:${port}`, 'PersistentKeepalive = 25', '',
    ].join('\n'));
    return { address, configPath };
  }

  /** A process with the DLL of `resources`; ask(cmd, args) runs one command there. */
  async function app(resources, name) {
    const child = fork(path.join(__dirname, 'fixtures', 'wg-adapter-process.js'), [resources, name]);
    const logs = [];
    const open = new Map();
    let next = 0;
    let started;
    const ready = new Promise((resolve) => { started = resolve; });
    child.on('message', (m) => {
      if (m.ready) started();
      else if (m.log) { logs.push(m.log); console.log(`[${name}] ${m.log}`); }
      else { const p = open.get(m.id); open.delete(m.id); if (m.error) p.reject(new Error(m.error)); else p.resolve(m.result); }
    });
    const ended = new Promise((resolve) => { child.once('exit', (code) => { for (const p of open.values()) p.reject(new Error(`${name} ended: ${code}`)); started(); resolve(); }); });
    const ask = (cmd, args = {}) => new Promise((resolve, reject) => { const id = ++next; open.set(id, { resolve, reject }); child.send({ id, cmd, ...args }); });
    const end = async () => { if (child.connected) child.disconnect(); await ended; };
    cleanup.push(end);
    await ready;
    return { ask, logs, end };
  }

  /** Data both ways, unchanged. */
  async function transfers(address, bytes = 4 * 1024 * 1024) {
    const body = crypto.randomBytes(bytes);
    const t = Date.now();
    const back = await echo(address, body);
    assert.ok(back.equals(body), 'the answer is what was sent');
    return Date.now() - t;
  }

  /** Until a transfer works again (a new handshake after the driver was replaced); ms, or throws. */
  async function recovers(address, withinMs) {
    const t = Date.now();
    for (;;) {
      try { await transfers(address, 1024); return Date.now() - t; } catch (err) { if (Date.now() - t > withinMs) throw err; await sleep(500); }
    }
  }

  async function withoutDriver() {
    const a = await app(NEW, 'gcwgclean');
    for (let i = 0; i < 10 && !(await a.ask('deleteDriver')); i++) await sleep(1000);
    assert.equal(await a.ask('driver'), '0.0', 'no driver loaded');
    await a.end();
  }

  /** 1.0 as it is on the machine of somebody who had the app before: its driver installed, its tunnel up. */
  async function connectedWithOld() {
    await withoutDriver();
    const p = await peer(1);
    const old = await app(OLD, 'gcwgold');
    const c = await old.ask('connect', { configPath: p.configPath });
    assert.equal(c.handshake, true, 'handshake with 1.0');
    assert.equal(await old.ask('driver'), '1.0');
    await transfers(p.address);
    return { p, old, createMs: c.createMs };
  }

  it('connects with a preshared key, carries data both ways and disconnects', async () => {
    await withoutDriver();
    const p = await peer(2);
    const a = await app(NEW, 'gcwgnew');
    const c = await a.ask('connect', { configPath: p.configPath });
    assert.equal(c.handshake, true, 'handshake');
    const ms = await transfers(p.address);
    const s = await a.ask('stats');
    const driver = await a.ask('driver');
    console.log(`driver ${driver}: adapter with driver installation ${c.createMs} ms, 4 MiB each way in ${ms} ms, rx ${s.rx}, tx ${s.tx}`);
    assert.ok(s.rx > 4 * 1024 * 1024 && s.tx > 4 * 1024 * 1024, 'the data went through the adapter');
    assert.equal(await a.ask('disconnect'), true);
    const again = await a.ask('connect', { configPath: p.configPath });
    assert.equal(again.handshake, true, 'handshake after a reconnect');
    await transfers(p.address);
    console.log(`reconnect, driver already there: adapter ${again.createMs} ms`);
  });

  it('through src/system, as the apps do it: connects, carries data, says nothing of the keys, disconnects', async () => {
    const p = await peer(2);
    const config = fs.readFileSync(p.configPath, 'utf8');
    const wg = new TunnelControl(createSystem({ edition: 'pro', resourcesPath: NEW, source: { config: () => config } }).tunnel);
    try {
      assert.equal(await wg.isConnected(), false);
      await wg.connect();
      assert.equal(await waitForHandshake(() => wg.getStats(), { timeoutMs: 10000 }), true, 'handshake');
      await transfers(p.address);
      const s = await wg.getStats();
      assert.ok(s.connected && s.rxBytes > 4 * 1024 * 1024 && s.txBytes > 4 * 1024 * 1024, JSON.stringify(s));
      assert.equal('peers' in s, false);
      assert.equal(await wg.isConnected(), true);
    } finally {
      await wg.disconnect();
    }
    assert.equal(await wg.isConnected(), false);
  });

  it('a configuration without PersistentKeepalive: the server is asked all the same', async () => {
    const p = await peer(2);
    const config = fs.readFileSync(p.configPath, 'utf8').replace(/^PersistentKeepalive.*$/m, '');
    const wg = new TunnelControl(createSystem({ edition: 'pro', resourcesPath: NEW, source: { config: () => config } }).tunnel);
    try {
      await wg.connect();
      assert.equal(await waitForHandshake(() => wg.getStats(), { timeoutMs: 10000 }), true, 'handshake');
    } finally {
      await wg.disconnect();
    }
  });

  it('a connect that fails, and one that is ended by disconnect: nothing is left, the next one works', async () => {
    const p = await peer(2);
    const good = fs.readFileSync(p.configPath, 'utf8');
    let config = good.replace(/^Address = .*$/m, 'Address = 10.98.2.999/24');
    const wg = new TunnelControl(createSystem({ edition: 'pro', resourcesPath: NEW, source: { config: () => config } }).tunnel);
    const adapter = () => Object.keys(os.networkInterfaces()).includes('gatecontrol0');
    try {
      await assert.rejects(wg.connect(), (e) => e.code === 'bad_config');
      assert.equal(await wg.isConnected(), false);
      assert.equal(adapter(), false, 'no adapter is left');

      config = good;
      const connecting = wg.connect();
      const ended = assert.rejects(connecting, (e) => e.code === 'aborted');
      await wg.disconnect();
      await ended;
      assert.equal(await wg.isConnected(), false);
      assert.equal(adapter(), false);

      await wg.connect();
      assert.equal(await waitForHandshake(() => wg.getStats(), { timeoutMs: 10000 }), true, 'handshake');
      await transfers(p.address, 1024);
    } finally {
      await wg.disconnect();
    }
  });

  it('update with the old adapter closed: the new driver replaces 1.0, the tunnel works', async () => {
    const { old, createMs } = await connectedWithOld();
    await old.ask('disconnect');
    await old.end();
    const p = await peer(2);
    const a = await app(NEW, 'gcwgnew');
    const c = await a.ask('connect', { configPath: p.configPath });
    const driver = await a.ask('driver');
    console.log(`old adapter closed: running driver ${driver}, adapter with the change of the driver ${c.createMs} ms (1.0 before: ${createMs} ms)`);
    assert.ok(a.logs.some((l) => l.includes('Removing existing driver 1.0')), 'the driver 1.0 was there and is removed');
    assert.equal(driver, '1.1');
    assert.equal(c.handshake, true, 'handshake');
    await transfers(p.address);
  });

  it('update with the old adapter open: the new driver replaces 1.0, both tunnels work', async () => {
    const { p: oldPeer, old } = await connectedWithOld();
    const p = await peer(2);
    const a = await app(NEW, 'gcwgnew');
    const c = await a.ask('connect', { configPath: p.configPath });
    const driver = await a.ask('driver');
    console.log(`old adapter open: running driver ${driver}, adapter with the change of the driver ${c.createMs} ms`);
    assert.ok(a.logs.some((l) => l.includes('Removing existing driver 1.0')), 'the driver 1.0 was there and is removed');
    assert.equal(driver, '1.1');
    assert.equal(c.handshake, true, 'handshake');
    await transfers(p.address);
    console.log(`tunnel of the old DLL after the change: up ${await old.ask('up')}, ${JSON.stringify(await old.ask('stats'))}`);
    const ms = await recovers(oldPeer.address, 40000);
    console.log(`tunnel of the old DLL carries data again after ${ms} ms`);
  });
});
