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
const withProbe = require('./fixtures/api-client-fake');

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
    apiClient: withProbe({
      clientVersion: '1.21.0', clientPlatform: 'windows',
      configure: (url, key) => calls.configure.push({ url, key }),
      setPeerId: () => {},
      register: async () => { calls.register++; return { peerId: 99 }; },
      ping: async () => ({ ok: true }),
    }),
    updater: { configure() {} },
    log: { info() {}, warn() {}, error() {} },
    connectTunnel() {}, disconnectTunnel() {}, toggleKillSwitch() {}, installUpdate() {}, getTunnelState() {},
    wgConfigFile: overrides.file || 'wg.conf',
    ...(overrides.media ? { media: overrides.media } : {}),
    ...(overrides.remote === undefined ? {} : { remoteSession: () => overrides.remote }),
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

  it('nothing changes, and nothing is stored, before the new server has taken this PC', async () => {
    await withFile(async (file, there) => {
      const { handlers, stored, ctx, calls } = makeCtx({ file });
      Object.assign(stored, OLD);
      const seen = [];
      const look = (at) => seen.push([at, stored['server.url'], calls.configure.length, there()]);
      ctx.apiClient.ping = async () => { look('ping'); return { ok: true }; };
      ctx.apiClient.register = async () => { look('register'); return { peerId: 9 }; };
      await handlers['server:setup']({}, KEY);
      look('done');
      assert.deepEqual(seen, [['ping', OLD['server.url'], 0, true], ['register', OLD['server.url'], 0, true], ['done', KEY.url, 1, false]]);
    });
  });

  it('two at once: one after the other, what is stored is what is used', async () => {
    for (const [first, second] of [[true, true], [true, false], [false, true], [false, false]]) {
      const { handlers, stored, ctx, calls } = makeCtx();
      Object.assign(stored, OLD);
      let running = 0;
      const fine = { 'https://b.example.com': first, 'https://c.example.com': second };
      ctx.apiClient.probe = (serverUrl, apiKey) => ({
        serverUrl, apiKey, ping: async () => ({ ok: true }),
        register: async () => {
          assert.equal(++running, 1);
          await new Promise((r) => { setTimeout(r, 10); });
          running--;
          if (!fine[serverUrl]) throw new Error('timeout');
          return { peerId: 9 };
        },
      });
      const r = await Promise.all(['b', 'c'].map((x) => handlers['server:setup']({}, { url: `https://${x}.example.com`, apiKey: `gc_${x}` })));
      assert.deepEqual(r.map((x) => x.success), [first, second]);
      const want = second ? 'https://c.example.com' : first ? 'https://b.example.com' : OLD['server.url'];
      assert.deepEqual([stored['server.url'], (calls.configure.at(-1) || { url: OLD['server.url'] }).url], [want, want]);
    }
  });

  it('the kill switch blocks: the new server may be asked meanwhile, and the way closes when it was not taken', async () => {
    for (const [works, connected] of [[true, false], [false, false], [false, true]]) {
      const made = makeCtx();
      Object.assign(made.stored, OLD);
      const order = [];
      made.ctx.killSwitch = { enabled: true, letTry: async (u) => { order.push(`open ${u}`); return true; }, endTry: async ({ taken }) => { order.push(taken ? 'taken' : 'close'); } };
      made.ctx.getTunnelState = () => ({ connected });
      made.ctx.apiClient.ping = async () => { order.push('ping'); if (!works) throw new Error('timeout'); return { ok: true }; };
      const handlers = {};
      registerBaseHandlers({ handle: (ch, f) => { handlers[ch] = f; }, on() {} }, made.ctx);
      const r = await handlers['server:setup']({}, KEY);
      assert.equal(r.success, works);
      assert.deepEqual(order, connected ? ['ping'] : [`open ${KEY.url}`, 'ping', works ? 'taken' : 'close']);
      if (!works) assert.equal(/Kill-Switch|kill switch/.test(r.error), !connected, r.error);
    }
  });

  it('it cannot be stored: the server of before stays', async () => {
    const { handlers, stored, ctx, calls } = makeCtx();
    Object.assign(stored, OLD);
    const { set } = ctx.store;
    for (const at of ['server.apiKey', 'server.peerId']) {
      let n = 0;
      ctx.store.set = (k, v) => { if (k === at && n++ === 0) throw new Error('disk full'); set(k, v); };
      assert.deepEqual(await handlers['server:setup']({}, KEY), { success: false, error: 'disk full' });
      assert.deepEqual([stored, calls.configure], [OLD, []], at);
    }
  });

  it('the settings file is held (steady-store.js): what is only kept to be written later is no new server', async () => {
    const { handlers, stored, ctx, calls } = makeCtx();
    Object.assign(stored, OLD);
    const { set } = ctx.store;
    ctx.store.sure = { set: (k, v) => { if (k === 'server.peerId') throw new Error('EPERM'); set(k, v); } };
    assert.deepEqual(await handlers['server:setup']({}, KEY), { success: false, error: 'EPERM' });
    assert.deepEqual([stored, calls.configure], [OLD, []]);
  });

  it('a spent code whose device cannot be registered yet: the server of before stays, the same code goes on', async () => {
    const original = ApiClient.redeemSetupCode;
    let redeems = 0;
    ApiClient.redeemSetupCode = async () => {
      if (++redeems > 1) throw Object.assign(new Error('x'), { code: 'invalid_code' });
      return { ok: true, token: 'gc_minted', peerId: null, config: null };
    };
    try {
      const { handlers, stored, ctx, calls } = makeCtx();
      const CODE = { url: KEY.url, apiKey: 'ab12 cd34 ef56 7890' };
      Object.assign(stored, OLD);
      const { register } = ctx.apiClient;
      ctx.apiClient.register = async () => { throw new Error('timeout'); };
      const r = await handlers['server:setup']({}, CODE);
      assert.equal(r.success, false);
      assert.match(r.error, /timeout/);
      assert.match(r.error, /demselben Code|same code/);
      assert.deepEqual([stored, calls.configure], [OLD, []]);
      ctx.apiClient.register = register;
      assert.equal((await handlers['server:setup']({}, CODE)).success, true);
      assert.deepEqual([stored['server.url'], stored['server.apiKey'], stored['server.peerId'], redeems], [KEY.url, 'gc_minted', '99', 1]);
      // used up now
      assert.equal((await handlers['server:setup']({}, CODE)).success, false);
      assert.equal(redeems, 2);
    } finally { ApiClient.redeemSetupCode = original; }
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
        assert.deepEqual([calls.configure, updater], [[], []]);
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

describe('the question before a setup QR of another server', () => {
  it('says how much is not sent yet: a number, nothing else', async () => {
    const id = require.resolve('jsqr');
    const before = require.cache[id];
    require.cache[id] = { id, filename: id, loaded: true, exports: () => ({ data: 'gatecontrol://enroll?url=https%3A%2F%2Fnew.example.com&code=ABCD-EF01-2345-6789' }) };
    try {
      const { setLocale } = require('../src/i18n');
      setLocale('de');
      for (const [chats, notes, drive, expected] of [[0, 0, 0, null], [1, 0, 0, /^1 Nachricht, Änderung oder Datei ist /], [2, 1, 3, /^6 Nachrichten, Änderungen oder Dateien sind /]]) {
        const made = makeCtx();
        let asked = null;
        made.ctx.dialog.showMessageBox = async (_, o) => { asked = o; return { response: 1 }; };
        const svc = (n) => ({ unsent: () => n, on() {}, status: () => ({}), setDialog() {} });
        Object.assign(made.ctx, { messenger: svc(chats), notes: svc(notes), drive: svc(drive) });
        const handlers = {};
        registerBaseHandlers({ handle: (ch, f) => { handlers[ch] = f; }, on() {} }, made.ctx);
        const r = await handlers['config:import-qr']({}, { data: [], width: 0, height: 0 });
        assert.equal(r.cancelled, true, JSON.stringify(r));
        const line = asked.detail.split('\n\n')[1];
        if (expected) assert.match(line, expected); else assert.equal(line, undefined);
      }
    } finally {
      if (before) require.cache[id] = before; else delete require.cache[id];
    }
  });
});

describe('somebody is connected to this PC while another server is set up', () => {
  const KEY = { url: 'https://new.example.com', apiKey: 'gc_key' };
  it('asked first, „Abbrechen“ is the default; without a session nothing is asked', async () => {
    for (const [remote, response, asks, registers] of [[true, 1, 1, 0], [true, 0, 1, 1], [false, 1, 0, 1]]) {
      const { handlers, calls, ctx } = makeCtx({ remote });
      const asked = [];
      ctx.dialog.showMessageBox = async (_, o) => { asked.push(o); return { response }; };
      const r = await handlers['server:setup']({}, KEY);
      assert.deepEqual([asked.length, calls.register, r.success === true, r.cancelled === true], [asks, registers, registers === 1, registers === 0]);
      if (asked[0]) assert.deepEqual([asked[0].defaultId, asked[0].cancelId], [1, 1]);
    }
  });

  it('the question of a setup QR code says it as well', async () => {
    const id = require.resolve('jsqr');
    const before = require.cache[id];
    require.cache[id] = { id, filename: id, loaded: true, exports: () => ({ data: 'gatecontrol://enroll?url=https%3A%2F%2Fnew.example.com&code=ABCD-EF01-2345-6789' }) };
    try {
      require('../src/i18n').setLocale('de');
      const { handlers, ctx } = makeCtx({ remote: true });
      let asked = null;
      ctx.dialog.showMessageBox = async (_, o) => { assert.equal(asked, null); asked = o; return { response: 1 }; };
      assert.equal((await handlers['config:import-qr']({}, { data: [], width: 0, height: 0 })).cancelled, true);
      assert.match(asked.detail.split('\n\n')[1], /^Gerade ist jemand mit diesem PC verbunden\. /);
      assert.equal(asked.defaultId, 1);
    } finally {
      if (before) require.cache[id] = before; else delete require.cache[id];
    }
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
