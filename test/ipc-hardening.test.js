'use strict';

// Hardening of the shared IPC handlers: client hooks (overrides/skip/getUpdater/
// ApiClientClass/extraWritableKeys), the shell:open-external scheme filter,
// logs:show, https enforcement for API-key setups and the pure URL helpers.
// The private config-hash validator is replaced by a stub (no registry access).

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const ApiClient = require('../src/services/api-client');
const { registerBaseHandlers } = require('./fixtures/ipc');
const { isSafeExternalUrl } = require('../src/utils/external-url');
const { toServerOrigin } = require('../src/utils/enrollment');
const withProbe = require('./fixtures/api-client-fake');

// ipcMain double that behaves like Electron: a second handle() on the same
// channel throws.
function strictIpc() {
  const handlers = {};
  return {
    handlers,
    handle(ch, fn) {
      if (handlers[ch]) throw new Error(`Attempted to register a second handler for '${ch}'`);
      handlers[ch] = fn;
    },
    on() {},
  };
}

function makeCtx(extra = {}) {
  const stored = {};
  const calls = { configure: [], register: 0, opened: [], shown: [], updaterConfigure: [] };
  const ctx = {
    app: { getVersion: () => '1.0.0', setLoginItemSettings() {} },
    dialog: { showMessageBox: async () => ({ response: 0 }), showOpenDialog: async () => ({ canceled: true }) },
    getMainWindow: () => ({}),
    store: { set: (k, v) => { stored[k] = v; }, get: (k) => stored[k], store: stored },
    wgService: { writeConfig: async () => {} },
    apiClient: withProbe({
      clientVersion: '1.0.0', clientPlatform: 'windows',
      configure: (url, key) => calls.configure.push({ url, key }),
      setPeerId() {},
      register: async () => { calls.register++; return { peerId: 7 }; },
      ping: async () => ({ ok: true }),
    }),
    log: {
      info() {}, warn() {}, error() {}, debug() {},
      transports: { file: { getFile: () => ({ path: 'C:\\logs\\main.log' }) } },
    },
    shell: {
      openExternal: async (u) => { calls.opened.push(u); },
      showItemInFolder: (p) => { calls.shown.push(p); },
    },
    connectTunnel() {}, disconnectTunnel() {}, toggleKillSwitch() {}, installUpdate() {}, getTunnelState: () => ({}),
    wgConfigFile: 'wg.conf',
    ...extra,
  };
  const ipc = strictIpc();
  const registered = registerBaseHandlers(ipc, ctx);
  return { handlers: ipc.handlers, stored, calls, registered, ctx };
}

describe('registerBaseHandlers hooks', () => {
  it('registers every channel once and returns the list', () => {
    const { handlers, registered } = makeCtx();
    assert.deepEqual([...registered].sort(), Object.keys(handlers).sort());
    assert.equal(new Set(registered).size, registered.length);
    assert.ok(handlers['logs:show']);
  });

  it('overrides replace core handlers and add client-only channels', async () => {
    const { handlers, registered } = makeCtx({
      overrides: { 'autostart:set': async () => 'pro', 'dns:check-system': async () => 'sys' },
    });
    assert.equal(await handlers['autostart:set']({}, true), 'pro');
    assert.equal(await handlers['dns:check-system']({}), 'sys');
    assert.equal(registered.filter((c) => c === 'autostart:set').length, 1);
  });

  it('skip leaves channels unregistered', () => {
    const { handlers } = makeCtx({ skip: ['dns:leak-test'] });
    assert.equal(handlers['dns:leak-test'], undefined);
  });

  it('update:policy returns the updater policy (null without updater)', async () => {
    let updater = null;
    const { handlers } = makeCtx({ getUpdater: () => updater });
    assert.equal(await handlers['update:policy'](), null);
    updater = { getUpdatePolicy: () => ({ channel: 'beta', mandatory: true }), configure() {} };
    assert.deepEqual(await handlers['update:policy'](), { channel: 'beta', mandatory: true });
  });

  it('getUpdater is read lazily (updater created after registration)', async () => {
    let updater = null;
    const { handlers } = makeCtx({ getUpdater: () => updater });
    assert.equal(await handlers['update:check'](), null);
    updater = { getUpdateInfo: () => ({ version: '9.9.9' }), configure() {} };
    assert.deepEqual(await handlers['update:check'](), { version: '9.9.9' });
  });

  it('a setup code configures the late-created updater and uses ApiClientClass', async () => {
    const seen = [];
    let updater = null;
    class ProClient extends ApiClient {}
    const original = ApiClient.redeemSetupCode;
    ApiClient.redeemSetupCode = async (url, code) => { seen.push({ url, code }); return { ok: true, token: 'gc_t', peerId: 3, config: '[Interface]' }; };
    try {
      const { handlers, stored } = makeCtx({ getUpdater: () => updater, ApiClientClass: ProClient });
      const confs = [];
      updater = { configure: (u, k) => confs.push({ u, k }), getUpdateInfo: () => null };
      const res = await handlers['server:setup']({}, { url: 'gate.example.com', apiKey: 'AB12-CD34-EF56-7890' });
      assert.equal(res.success, true);
      assert.deepEqual(seen, [{ url: 'https://gate.example.com', code: 'AB12-CD34-EF56-7890' }]);
      assert.deepEqual(confs, [{ u: 'https://gate.example.com', k: 'gc_t' }]);
      assert.equal(stored['tunnel.configPath'], 'wg.conf');
    } finally { ApiClient.redeemSetupCode = original; }
  });

  it('config:set honours the allowlist plus extraWritableKeys', async () => {
    const { handlers, stored } = makeCtx({ extraWritableKeys: ['rdp.panelPinned'] });
    await handlers['config:set']({}, 'server.apiKey', 'gc_evil');
    await handlers['config:set']({}, 'server.url', 'https://evil.example');
    await handlers['config:set']({}, 'app.theme', 'light');
    await handlers['config:set']({}, 'rdp.panelPinned', true);
    assert.equal(stored['server.apiKey'], undefined);
    assert.equal(stored['server.url'], undefined);
    assert.equal(stored['app.theme'], 'light');
    assert.equal(stored['rdp.panelPinned'], true);
  });
});

describe('tunnel:status', () => {
  it('blocking: what the kill switch says; unknown is left out, never „not blocking“', async () => {
    const ask = async (extra) => makeCtx(extra).handlers['tunnel:status']({});
    for (const enabled of [true, false]) assert.equal((await ask({ killSwitch: { enabled } })).blocking, enabled);
    assert.equal('blocking' in await ask({}), false);
  });
});

describe('shell:open-external', () => {
  it('opens http(s) links only', async () => {
    const { handlers, calls } = makeCtx();
    assert.equal(await handlers['shell:open-external']({}, 'https://svc.example.com/x'), true);
    assert.equal(await handlers['shell:open-external']({}, 'http://10.8.0.5:8080'), true);
    for (const bad of ['file:///C:/Windows/System32/calc.exe', 'FILE://x', 'smb://host/share',
      'ms-settings:network', 'javascript:alert(1)', 'calc.exe', '', null, 42, { href: 'https://x' }]) {
      assert.equal(await handlers['shell:open-external']({}, bad), false, String(bad));
    }
    assert.deepEqual(calls.opened, ['https://svc.example.com/x', 'http://10.8.0.5:8080']);
  });

  it('opens the location privacy page of Windows settings, and no other ms-settings: page', async () => {
    const { handlers, calls } = makeCtx();
    assert.equal(await handlers['shell:open-external']({}, 'ms-settings:privacy-location'), true);
    for (const bad of ['ms-settings:privacy-location?x=1', 'ms-settings:privacy-locationx', 'MS-SETTINGS:network',
      'ms-settings:privacy', 'ms-settings:', 'ms-settings:privacy-location/../network', 'ms-settings:privacy-location#x']) {
      assert.equal(await handlers['shell:open-external']({}, bad), false, bad);
    }
    assert.deepEqual(calls.opened, ['ms-settings:privacy-location']);
    // the notifications page (Windows refuses the app's toasts: switch them on there)
    assert.equal(await handlers['shell:open-external']({}, 'ms-settings:notifications'), true);
    assert.equal(await handlers['shell:open-external']({}, 'ms-settings:notifications?x'), false);
  });

  it('isSafeExternalUrl (server links) stays http(s) only', () => {
    const { isSafeExternalUrl, isAllowedSettingsUri } = require('../src/utils/external-url');
    assert.equal(isSafeExternalUrl('ms-settings:privacy-location'), false);
    assert.equal(isAllowedSettingsUri('ms-settings:privacy-location'), true);
    assert.equal(isAllowedSettingsUri(' ms-settings:privacy-location '), true);
    assert.equal(isAllowedSettingsUri('ms-settings:signinoptions'), true, 'Windows Hello setup (Vault)');
    assert.equal(isAllowedSettingsUri('ms-settings:signinoptions-launchfaceenrollment'), false);
    assert.equal(isAllowedSettingsUri(null), false);
  });
});

describe('logs:show', () => {
  it('reveals the log file in the folder, ignoring renderer input', async () => {
    const { handlers, calls } = makeCtx();
    assert.equal(await handlers['logs:show']({}, 'C:\\Windows\\evil.exe'), true);
    assert.deepEqual(calls.shown, ['C:\\logs\\main.log']);
  });
});

describe('logs:save ("Export")', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');

  it('saves the older and the current log into the file picked (Downloads by default) and shows it', async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-logsave-'));
    try {
      fs.writeFileSync(path.join(dir, 'main.old.log'), 'old\r\n');
      fs.writeFileSync(path.join(dir, 'main.log'), 'new\r\n');
      const out = path.join(dir, 'export.log');
      const asked = [];
      const { handlers, calls } = makeCtx({
        app: { getName: () => 'GateControl Pro Client', getVersion: () => '1.0.0', getPath: (k) => (k === 'downloads' ? 'D:\\Downloads' : null), setLoginItemSettings() {} },
        dialog: { showSaveDialog: async (_win, o) => { asked.push(o); return { canceled: false, filePath: out }; } },
        log: { info() {}, warn() {}, error() {}, debug() {}, transports: { file: { getFile: () => ({ path: path.join(dir, 'main.log') }) } } },
      });
      const r = await handlers['logs:save']({}, 'C:\\Windows\\evil.exe');
      assert.deepEqual(r, { ok: true, path: out });
      assert.equal(fs.readFileSync(out, 'utf8'), 'old\r\nnew\r\n');
      assert.match(asked[0].defaultPath, /^D:\\Downloads[\\/]GateControl-Pro-Client-Protokoll-\d{4}-\d{2}-\d{2}-\d{4}\.log$/);
      assert.deepEqual(calls.shown, [out]);
      // cancelled: nothing written, nothing shown
      const c = makeCtx({ dialog: { showSaveDialog: async () => ({ canceled: true }) }, app: { getPath: () => dir, getName: () => 'x' } });
      assert.deepEqual(await c.handlers['logs:save']({}), { ok: false, cancelled: true });
      assert.deepEqual(c.calls.shown, []);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe('logs:save as another Windows user', () => {
  it('the dialog starts in the Downloads of the person signed in (utils/user-folders.js)', async () => {
    const asked = [];
    const userFolders = { userPath: (k) => `C:\\Users\\Jürgen\\${k}`, dialogPath: () => undefined, info: () => ({}) };
    const { handlers } = makeCtx({
      userFolders,
      app: { getName: () => 'GateControl Pro Client', getVersion: () => '1.0.0', getPath: (k) => `C:\\Users\\Admin\\${k}`, setLoginItemSettings() {} },
      dialog: { showSaveDialog: async (_win, o) => { asked.push(o); return { canceled: true }; } },
    });
    assert.deepEqual(await handlers['logs:save']({}), { ok: false, cancelled: true });
    assert.match(asked[0].defaultPath, /^C:\\Users\\Jürgen\\downloads[\\/]GateControl-Pro-Client-Protokoll-/);
  });
});

describe('system:run-as', () => {
  it('answers who runs the app (another Windows user is only known on Windows)', async () => {
    const { handlers } = makeCtx({ app: { getPath: (k) => (k === 'downloads' ? '/home/x/Downloads' : null) } });
    const r = await handlers['system:run-as']({});
    assert.equal(typeof r.differs, 'boolean');
    assert.equal(r.downloads, '/home/x/Downloads');
    assert.equal(r.downloadsSource, 'app');
  });

  it('another Windows user: whose folders are used', async () => {
    const info = { processUser: 'Admin', sessionUser: 'Jürgen', differs: true, profile: 'C:\\Users\\Admin', sessionProfile: 'C:\\Users\\Jürgen', downloads: 'C:\\Users\\Jürgen\\Downloads', downloadsSource: 'registry', unreachable: null };
    const { handlers } = makeCtx({ userFolders: { userPath: () => null, dialogPath: () => undefined, info: () => info } });
    assert.deepEqual(await handlers['system:run-as']({}), info);
  });
});

describe('logs:get', () => {
  const fs = require('node:fs');
  const os = require('node:os');
  const path = require('node:path');

  function withLog(text) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-logs-'));
    const file = path.join(dir, 'main.log');
    fs.writeFileSync(file, text);
    const { handlers } = makeCtx({
      log: { info() {}, warn() {}, error() {}, debug() {}, transports: { file: { getFile: () => ({ path: file }) } } },
    });
    return { handlers, done: () => fs.rmSync(dir, { recursive: true, force: true }) };
  }

  // Windows: electron-log ends lines with "\r\n".
  const text = [
    '[2026-10-24 20:58:30.000] [info]  first',
    '[2026-10-24 20:58:31.000] [error] boom',
    'Error: boom',
    '    at x (y.js:1:1)',
    '[2026-10-24 20:58:32.553] [info]  Push connected (tunnel, control events)',
    '',
  ].join('\r\n');

  it("format 'entries': parsed, newest first, stack trace kept with its entry", async () => {
    const { handlers, done } = withLog(text);
    try {
      const entries = await handlers['logs:get']({}, { period: 'all', format: 'entries' });
      assert.deepEqual(entries.map((e) => [e.time, e.level, e.msg]), [
        ['20:58:32', 'info', 'Push connected (tunnel, control events)'],
        ['20:58:31', 'error', 'boom\nError: boom\n    at x (y.js:1:1)'],
        ['20:58:30', 'info', 'first'],
      ]);
    } finally { done(); }
  });

  it('text (older renderers): newest entry first, no carriage returns, entries not torn apart', async () => {
    const { handlers, done } = withLog(text);
    try {
      const out = await handlers['logs:get']({}, { period: 'all' });
      assert.equal(out, [
        '[2026-10-24 20:58:32.553] [info]  Push connected (tunnel, control events)',
        '[2026-10-24 20:58:31.000] [error] boom',
        'Error: boom',
        '    at x (y.js:1:1)',
        '[2026-10-24 20:58:30.000] [info]  first',
      ].join('\n'));
    } finally { done(); }
  });

  it('missing file → [] for entries', async () => {
    const { handlers } = makeCtx({
      log: { info() {}, warn() {}, error() {}, debug() {}, transports: { file: { getFile: () => ({ path: '/nonexistent/gc/main.log' }) } } },
    });
    assert.deepEqual(await handlers['logs:get']({}, { format: 'entries' }), []);
    assert.equal(typeof await handlers['logs:get']({}, {}), 'string');
  });
});

describe('https for API-key setups', () => {
  it('a setup that worked tells the app (onServerChanged), one that failed does not', async () => {
    let told = 0;
    const { handlers, ctx } = makeCtx({ onServerChanged: () => { told++; throw new Error('the app'); } });
    const setup = () => handlers['server:setup']({}, { url: 'gate.example.com', apiKey: 'gc_abc' });
    assert.equal((await setup()).success, true);
    await new Promise((r) => setImmediate(r));
    assert.equal(told, 1);
    ctx.apiClient.register = async () => { throw new Error('no'); };
    assert.equal((await setup()).success, false);
    await new Promise((r) => setImmediate(r));
    assert.equal(told, 1);
  });

  it('refuses http:// server URLs', async () => {
    const { handlers, stored, calls } = makeCtx();
    const res = await handlers['server:setup']({}, { url: 'http://gate.example.com', apiKey: 'gc_abc' });
    assert.equal(res.success, false);
    assert.equal(stored['server.apiKey'], undefined);
    assert.equal(calls.configure.length, 0);
  });

  it('defaults a bare host to https and stores the origin', async () => {
    const { handlers, stored } = makeCtx();
    const res = await handlers['server:setup']({}, { url: 'gate.example.com/', apiKey: ' gc_abc ' });
    assert.equal(res.success, true);
    assert.equal(stored['server.url'], 'https://gate.example.com');
    assert.equal(stored['server.apiKey'], 'gc_abc');
  });

  it('server:test refuses http:// before sending the key', async () => {
    const { handlers } = makeCtx();
    const res = await handlers['server:test']({}, { url: 'http://gate.example.com', apiKey: 'gc_abc' });
    assert.equal(res.success, false);
  });
});

describe('isSafeExternalUrl', () => {
  it('accepts http and https with a host', () => {
    assert.equal(isSafeExternalUrl('https://a.example'), true);
    assert.equal(isSafeExternalUrl('HTTP://a.example/p?q=1'), true);
  });
  it('rejects other schemes and junk', () => {
    for (const bad of ['file:///etc/passwd', 'https://', 'mailto:a@b', 'gatecontrol://enroll', 'x'.repeat(5000), undefined]) {
      assert.equal(isSafeExternalUrl(bad), false, String(bad).slice(0, 30));
    }
  });
});

describe('toServerOrigin', () => {
  it('normalises to an https origin', () => {
    assert.equal(toServerOrigin('gate.example.com'), 'https://gate.example.com');
    assert.equal(toServerOrigin('gate.example.com:8443'), 'https://gate.example.com:8443');
    assert.equal(toServerOrigin(' https://gate.example.com/ '), 'https://gate.example.com');
  });
  it('refuses non-https schemes', () => {
    assert.equal(toServerOrigin('http://gate.example.com'), null);
    assert.equal(toServerOrigin('ftp://gate.example.com'), null);
    assert.equal(toServerOrigin(''), null);
  });
});
