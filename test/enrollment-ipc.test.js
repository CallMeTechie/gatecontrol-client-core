'use strict';

// IPC flow of the setup code (server:setup / config:import-qr) with fake
// Electron context. The private config-hash validator is replaced by a stub
// so this test runs without registry access.

const { describe, it, beforeEach } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const ApiClient = require('../src/services/api-client');
const { registerBaseHandlers } = require('./fixtures/ipc');

function makeCtx(overrides = {}) {
  const handlers = {};
  const stored = {};
  const written = [];
  const calls = { register: 0, configure: [], dialogs: 0 };
  const ctx = {
    app: { getVersion: () => '1.0.0', setLoginItemSettings() {} },
    dialog: { showMessageBox: async () => { calls.dialogs++; return { response: overrides.dialogResponse ?? 0 }; } },
    getMainWindow: () => ({}),
    store: { set: (k, v) => { stored[k] = v; }, get: (k) => stored[k], store: stored },
    wgService: { writeConfig: async (file, content) => { written.push({ file, content }); } },
    apiClient: {
      clientVersion: '1.21.0', clientPlatform: 'windows',
      configure: (url, key) => calls.configure.push({ url, key }),
      setPeerId: () => {},
      register: async () => { calls.register++; return { peerId: 99 }; },
      ping: async () => ({ ok: true }),
    },
    updater: { configure() {} },
    log: { info() {}, warn() {}, error() {} },
    connectTunnel() {}, disconnectTunnel() {}, toggleKillSwitch() {}, installUpdate() {}, getTunnelState() {},
    wgConfigFile: overrides.file || 'wg.conf',
    ...(overrides.media ? { media: overrides.media } : {}),
  };
  if (overrides.media) {
    const configure = ctx.apiClient.configure;
    ctx.apiClient.configure = (...a) => { overrides.media.order.push('configure'); configure(...a); };
  }
  const ipcMain = { handle: (ch, fn) => { handlers[ch] = fn; }, on() {} };
  registerBaseHandlers(ipcMain, ctx);
  return { handlers, stored, written, calls, ctx };
}

const VALID_CONFIG = '[Interface]\nPrivateKey = x\n[Peer]\nPublicKey = y';

describe('another server: its configuration is not taken over', () => {
  const fs = require('node:fs');
  const path = require('node:path');
  const fsp = fs.promises;
  const KEY = { url: 'https://new.example.com', apiKey: 'gc_key' };

  async function withFile(fn) {
    const dir = await fsp.mkdtemp(path.join(require('node:os').tmpdir(), 'gc-server-'));
    const file = path.join(dir, 'wg.conf');
    await fsp.writeFile(file, 'OLD');
    try { await fn(file, () => fs.existsSync(file)); } finally { await fsp.rm(dir, { recursive: true }); }
  }

  const OLD = { 'server.url': 'https://old.example.com', 'server.apiKey': 'gc_old', 'server.peerId': '7' };

  it('the new server took this PC: the local one goes, before anything connects again', async () => {
    await withFile(async (file, there) => {
      const { handlers, stored, ctx } = makeCtx({ file });
      Object.assign(stored, OLD);
      let atRestart = null;
      ctx.onServerChanged = () => { atRestart = there(); };
      const again = {};
      registerBaseHandlers({ handle: (ch, f) => { again[ch] = f; }, on() {} }, ctx);
      assert.ok(handlers);
      assert.equal((await again['server:setup']({}, KEY)).success, true);
      await new Promise((r) => { setImmediate(r); });
      assert.deepEqual([there(), atRestart, stored['server.url'], stored['server.peerId']], [false, false, KEY.url, '99']);
    });
  });

  it('the services go on with the access of before until the new one counts, or the old one is back', async () => {
    for (const fails of [false, true]) {
      await withFile(async (file) => {
        const { handlers, stored, ctx } = makeCtx({ file });
        Object.assign(stored, OLD);
        const order = [];
        ctx.apiClient.hold = () => order.push('hold');
        ctx.apiClient.release = () => order.push('release');
        ctx.apiClient.configure = () => order.push('configure');
        ctx.apiClient.register = async () => { order.push('register'); if (fails) throw new Error('timeout'); return { peerId: 9 }; };
        await handlers['server:setup']({}, KEY);
        assert.deepEqual(order, ['hold', 'configure', 'register', ...(fails ? ['configure', 'release'] : ['release'])]);
      });
    }
  });

  it('it did not (no answer, wrong key, no device): all is as before', async () => {
    for (const step of ['ping', 'register']) {
      await withFile(async (file, there) => {
        const { handlers, stored, ctx, calls } = makeCtx({ file });
        Object.assign(stored, OLD);
        const updater = [];
        ctx.updater.configure = (...a) => updater.push(a);
        ctx.apiClient[step] = async () => { throw new Error('timeout'); };
        assert.deepEqual(await handlers['server:setup']({}, KEY), { success: false, error: 'timeout' });
        assert.equal(there(), true);
        assert.deepEqual(stored, OLD);
        assert.deepEqual(calls.configure.at(-1), { url: OLD['server.url'], key: 'gc_old' });
        assert.deepEqual(updater.at(-1), [OLD['server.url'], 'gc_old']);
      });
    }
  });

  it('the same server again, or the first one: it stays', async () => {
    for (const before of ['https://new.example.com', 'https://new.example.com/', undefined]) {
      await withFile(async (file, there) => {
        const { handlers, stored, ctx } = makeCtx({ file });
        if (before) stored['server.url'] = before;
        ctx.apiClient.ping = async () => { throw new Error('timeout'); };
        await handlers['server:setup']({}, KEY);
        assert.equal(there(), true, String(before));
      });
    }
  });

  it('a setup code without a configuration', async () => {
    const original = ApiClient.redeemSetupCode;
    ApiClient.redeemSetupCode = async () => ({ ok: true, token: 'gc_minted', peerId: 5, config: null });
    try {
      await withFile(async (file, there) => {
        const { handlers, stored } = makeCtx({ file });
        stored['server.url'] = 'https://old.example.com';
        assert.equal((await handlers['server:setup']({}, { url: KEY.url, apiKey: 'ab12 cd34 ef56 7890' })).success, true);
        assert.equal(there(), false);
      });
    } finally { ApiClient.redeemSetupCode = original; }
  });
});

describe('server:setup with a setup code', () => {
  let original;
  beforeEach(() => { original = ApiClient.redeemSetupCode; });

  it('redeems the code, stores token and peer and writes the config', async () => {
    ApiClient.redeemSetupCode = async (url, code) => {
      assert.equal(url, 'https://gate.example.com');
      assert.equal(code, 'AB12-CD34-EF56-7890');
      return { ok: true, token: 'gc_minted', peerId: 5, config: VALID_CONFIG };
    };
    try {
      const { handlers, stored, written, calls } = makeCtx();
      const res = await handlers['server:setup']({}, { url: 'https://gate.example.com', apiKey: 'ab12 cd34 ef56 7890' });
      assert.deepEqual(res, { success: true, peerId: 5, enrolled: true });
      assert.equal(stored['server.apiKey'], 'gc_minted');
      assert.equal(stored['server.url'], 'https://gate.example.com');
      assert.equal(stored['server.peerId'], '5');
      assert.equal(calls.register, 0, 'peer came with the code');
      assert.deepEqual(written, [{ file: 'wg.conf', content: VALID_CONFIG }]);
    } finally { ApiClient.redeemSetupCode = original; }
  });

  it('registers afterwards when the code is not bound to a peer', async () => {
    ApiClient.redeemSetupCode = async () => ({ ok: true, token: 'gc_minted', peerId: null, config: null });
    try {
      const { handlers, stored, calls } = makeCtx();
      const res = await handlers['server:setup']({}, { url: 'gate.example.com', apiKey: 'AB12-CD34-EF56-7890' });
      assert.equal(res.success, true);
      assert.equal(calls.register, 1);
      assert.equal(stored['server.peerId'], '99');
    } finally { ApiClient.redeemSetupCode = original; }
  });

  it('keeps the existing setup when the redeem fails', async () => {
    ApiClient.redeemSetupCode = async () => {
      const err = new Error('Request failed'); err.response = { status: 400, data: { ok: false, error: 'invalid_or_expired' } }; throw err;
    };
    try {
      const { handlers, stored } = makeCtx();
      stored['server.apiKey'] = 'gc_old';
      const res = await handlers['server:setup']({}, { url: 'https://gate.example.com', apiKey: 'AB12-CD34-EF56-7890' });
      assert.equal(res.success, false);
      assert.match(res.error, /ungültig|invalid/i);
      assert.equal(stored['server.apiKey'], 'gc_old');
    } finally { ApiClient.redeemSetupCode = original; }
  });

  it('refuses plain http servers', async () => {
    const { handlers } = makeCtx();
    const res = await handlers['server:setup']({}, { url: 'http://gate.example.com', apiKey: 'AB12-CD34-EF56-7890' });
    assert.equal(res.success, false);
  });

  it('a real API key still takes the classic path', async () => {
    const { handlers, stored, calls } = makeCtx();
    const res = await handlers['server:setup']({}, { url: 'https://gate.example.com', apiKey: 'gc_abc' });
    assert.equal(res.success, true);
    assert.equal(stored['server.apiKey'], 'gc_abc');
    assert.equal(calls.register, 1);
  });

  it('Medien: the server signed in before is noted before configure(), Medien forgotten after (both paths)', async () => {
    const media = () => {
      const m = { order: [], on() {}, serverChanging() { m.order.push('serverChanging'); }, async forgetAll() { m.order.push('forgetAll'); return { ok: true }; } };
      return m;
    };
    const flush = () => new Promise((r) => setImmediate(r));
    const a = media();
    const { handlers } = makeCtx({ media: a });
    assert.equal((await handlers['server:setup']({}, { url: 'https://gate.example.com', apiKey: 'gc_abc' })).success, true);
    await flush();
    assert.deepEqual(a.order, ['serverChanging', 'configure', 'forgetAll']);

    ApiClient.redeemSetupCode = async () => ({ ok: true, token: 'gc_minted', peerId: 5, config: null });
    try {
      const b = media();
      const { handlers: h2 } = makeCtx({ media: b });
      assert.equal((await h2['server:setup']({}, { url: 'https://gate.example.com', apiKey: 'AB12-CD34-EF56-7890' })).success, true);
      await flush();
      assert.deepEqual(b.order, ['serverChanging', 'configure', 'forgetAll']);
    } finally { ApiClient.redeemSetupCode = original; }
  });
});
