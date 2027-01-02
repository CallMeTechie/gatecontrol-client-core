'use strict';

// Who runs the VPN: the app or the service for it. The file that only one may hold is played here; the real one, with the real
// service: vpn-service.win.test.js.

const { describe, it, beforeEach, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const VpnLead = require('../src/system/vpn-lead');
const { clear } = require('../src/system/old-routes');
const { createSystem } = require('../src/system');

const quiet = { info() {}, warn(m) { if (process.env.DBG) console.log(m); }, error() {}, debug() {} };

describe('who runs the VPN', () => {
  let dir;
  let holder; // the descriptor that has lead.lock
  const file = () => path.join(dir, 'lead.json');
  const open = (f) => {
    if (holder !== null) throw Object.assign(new Error('busy'), { code: 'EBUSY' });
    holder = fs.openSync(f, 'a');
    return holder;
  };
  const io = { ...fs, closeSync: (fd) => { if (fd === holder) holder = null; fs.closeSync(fd); } };
  const make = (o = {}) => new VpnLead({ folder: () => dir, open, io, waitMs: 300, ...o });
  beforeEach(() => { dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-lead-')); holder = null; });
  afterEach(() => { fs.rmSync(dir, { recursive: true, force: true }); });

  it('without the folder of the service the app leads, as ever', async () => {
    const lead = make({ folder: () => null });
    assert.deepEqual([lead.value(), await lead.take('tunnel'), holder], ['app', 'app', null]);
    assert.equal(await lead.handOver(() => assert.fail('nobody is there to take it')), 'unknown');
  });

  it('as it is written down; what cannot be read is no answer', async () => {
    assert.equal(make().value(), 'app');
    for (const [text, who] of [['{"leads":"service"}', 'service'], ['{"leads":"app"}', 'app'], ['', 'app'], ['null', 'app'], ['{"leads":1}', 'app']]) {
      fs.writeFileSync(file(), text);
      assert.equal(make().value(), who, text);
    }
    const lead = make({ io: { ...io, readFileSync() { throw Object.assign(new Error('x'), { code: 'EIO' }); } } });
    assert.deepEqual([lead.value(), await lead.take('tunnel'), holder], [null, 'unknown', null]);
  });

  it('one process only, until nothing of it stands', async () => {
    const [one, two] = [make(), make()];
    assert.deepEqual(await Promise.all([one.take('tunnel'), one.take('killSwitch')]), ['app', 'app']);
    assert.equal(await two.take('tunnel'), 'other');
    one.leave('tunnel');
    assert.equal(await two.take('tunnel'), 'other');
    const waiting = two.take('tunnel');
    one.leave('killSwitch');
    assert.equal(await waiting, 'app', 'it waits a moment');
  });

  it('changed while it waited', async () => {
    holder = -1;
    const waiting = make().take('tunnel');
    fs.writeFileSync(file(), '{"leads":"service"}');
    assert.equal(await waiting, 'service');
  });

  it('hands over: first everything away, then it is written down; whatever breaks off, the app leads on', async () => {
    const lead = make();
    await lead.take('tunnel');
    await assert.rejects(lead.handOver(async () => { throw new Error('still there'); }), /still there/);
    assert.deepEqual([lead.value(), holder === null, fs.existsSync(file())], ['app', false, false], 'the tunnel is still ours');
    const broken = (what) => ({ ...io, [what]() { throw Object.assign(new Error(what), { code: 'ENOSPC' }); } });
    for (const what of ['openSync', 'writeFileSync', 'fsyncSync', 'renameSync']) {
      holder = null;
      const l = make({ io: broken(what) });
      await assert.rejects(l.handOver(async () => {}), { message: what });
      assert.deepEqual([make().value(), holder], ['app', null], what);
    }
    const last = make();
    await last.take('tunnel');
    let seen = null;
    assert.equal(await last.handOver(async () => { last.leave('tunnel'); seen = [last.value(), holder !== null]; }), 'app');
    assert.deepEqual([seen, last.value(), holder], [['app', true], 'service', null]);
    assert.equal(await last.take('tunnel'), 'service');
    assert.equal(await last.handOver(() => assert.fail('not ours any more')), 'service');
  });

  it('nobody begins while it is handed over, and who is still at it stops it', async () => {
    const lead = make();
    const early = lead.take('killSwitch'); // asked before, answered after: not any more
    const r = lead.handOver(async () => {
      assert.deepEqual([await early, await lead.take('tunnel'), await lead.handOver(() => assert.fail('twice'))], ['other', 'other', 'other']);
    });
    assert.deepEqual([await r, lead.value(), holder], ['app', 'service', null]);
    fs.rmSync(file());
    const next = make();
    await next.take('tunnel');
    await assert.rejects(next.handOver(async () => { assert.equal(await next.take('tunnel'), 'other'); }), { reason: 'left' });
    assert.deepEqual([next.value(), holder === null], ['app', false], 'what stands is still ours');
    assert.equal(await next.take('killSwitch'), 'app');
    next.leave('tunnel');
    next.leave('killSwitch');
    assert.equal(holder, null);
  });
});

describe('the app next to the service', () => {
  /** What the app would do, as a list */
  const make = (who) => {
    const did = [];
    const lead = { value: () => who.said || who.now, take: async (u) => { did.push(`take ${u}`); return who.now; }, leave: (u) => did.push(`leave ${u}`), handOver: async (clean) => { await clean(); who.now = 'service'; return 'app'; } };
    let up = false;
    const service = { async connect() { did.push('connect'); up = true; }, async disconnect() { did.push('disconnect'); up = who.stuck === true; }, async isConnected() { return up; } };
    const names = { run: async () => '' };
    return { did, system: createSystem({ edition: 'pro', log: quiet, source: { config: () => null }, parts: { lead, tunnel: { service }, names, killSwitch: { netsh: async (a) => { did.push(a.join(' ')); return { stdout: '' }; }, stateFile: null }, leading: { clearOldRoutes: async () => did.push('routes') } } }) };
  };

  for (const who of ['service', 'other', 'unknown']) {
    it(`${who}: nothing is switched`, async () => {
      const { did, system } = make({ now: who, said: 'app' }); // it has changed since it was looked at
      const a = await system.tunnel.connect();
      assert.deepEqual([a.ok, a.code], [false, who]);
      const b = await system.killSwitch.enable();
      assert.deepEqual([b.ok, b.code, b.enabled], [false, who, false]);
      assert.deepEqual(did.filter((d) => !/^(take|leave) /.test(d)), []);
    });
  }

  it('the lead is kept as long as the tunnel stands', async () => {
    const { did, system } = make({ now: 'app' });
    assert.deepEqual(await system.lead.state(), { ok: true, leads: 'app' });
    assert.equal((await system.tunnel.connect()).ok, true);
    assert.deepEqual(did, ['take tunnel', 'connect']);
    await system.tunnel.disconnect();
    assert.deepEqual(did.slice(2), ['disconnect', 'leave tunnel']);
  });

  it('disconnect ends a connect that still waits for the lead', async () => {
    const { did, system } = make({ now: 'app' });
    const connecting = system.tunnel.connect();
    await system.tunnel.disconnect();
    assert.equal((await connecting).code, 'aborted');
    assert.ok(!did.includes('connect'));
  });

  it('a tunnel that stays is no hand-over', async () => {
    const who = { now: 'app', stuck: true };
    const { system } = make(who);
    assert.deepEqual([(await system.lead.handOver()).code, who.now], ['left', 'app']);
  });
});

describe('the way to the server left behind', () => {
  const config = (e) => `[Interface]\nPrivateKey = x\n[Peer]\nEndpoint = ${e}\n`;
  const play = (routes) => {
    const ran = [];
    return { ran, start: async (exe, args) => { ran.push(`${exe} ${args.slice(-3).join(' ')}`); return { stdout: exe === 'powershell' ? routes : '' }; } };
  };

  it('only to the addresses of the server', async () => {
    const { ran, start } = play('12\r\n12\r\n7\r\n');
    assert.equal(await clear(quiet, config('vpn.example.com:51820'), { all: async () => ['203.0.113.10'] }, { start }), 2);
    assert.match(ran[0], /DestinationPrefix 203\.0\.113\.10\/32 .*RouteMetric -eq 1/);
    assert.deepEqual(ran.slice(1), ['netsh route 203.0.113.10/32 interface=12', 'netsh route 203.0.113.10/32 interface=7']);
  });

  it('nothing without a server, and an error holds up nothing', async () => {
    const { ran, start } = play('');
    for (const c of [null, '', config('x y:1'), '[Peer]']) assert.equal(await clear(quiet, c, {}, { start }), 0);
    assert.deepEqual(ran, []);
    assert.equal(await clear(quiet, config('vpn.example.com:1'), { all: async () => { throw new Error('x'); } }, { start }), 0);
    assert.equal(await clear(quiet, config('203.0.113.10:1'), {}, { start: async () => { throw new Error('x'); } }), 0);
  });
});
