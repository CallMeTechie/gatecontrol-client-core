'use strict';

// Requests with the device's access stay at the address of the server (utils/same-origin.js): API, plugins, downloads, setup.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const https = require('node:https');
const net = require('node:net');
const tls = require('node:tls');
const Module = require('node:module');
const fs = require('node:fs');
const path = require('node:path');
const axios = require('axios');
const ApiClient = require('../src/services/api-client');
const MessengerApi = require('../src/services/messenger-api');
const resolve = Module._resolveFilename;
Module._resolveFilename = function found(request, ...rest) {
  return request === 'electron' ? require.resolve('./fixtures/electron-stub') : resolve.call(this, request, ...rest);
};
const Updater = require('../src/system/updater');
const { isRedirected, redirectTarget, sameServer } = require('../src/utils/same-origin');
const { makeSelfSigned } = require('./fixtures/self-signed');
const { API } = require('./fixtures/messenger-server');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const open = [];
afterEach(() => { for (const s of open.splice(0)) { s.closeAllConnections(); s.close(); } });

async function server(answer) {
  const seen = [];
  const s = http.createServer((req, res) => { seen.push(`${req.method} ${req.url}`); req.resume(); answer(req, res); });
  await new Promise((r) => { s.listen(0, '127.0.0.1', r); });
  open.push(s);
  return { url: `http://127.0.0.1:${s.address().port}`, seen };
}
const ok = (_req, res) => { res.setHeader('Content-Type', 'application/json'); res.end('{"ok":true}'); };

describe('same origin', () => {
  it('a redirect to another address ends every kind of request, one within it is followed', async () => {
    const other = await server(ok);
    const own = await server((req, res) => {
      if (/here/.test(req.url)) return ok(req, res);
      res.writeHead(req.method === 'GET' ? 302 : 307, { location: /stays/.test(req.url) ? '/here' : `${other.url}/there` });
      return res.end();
    });
    const api = new ApiClient(own.url, 'gc_token', log);
    const told = [];
    api.onRedirect = (to) => told.push(to);
    const plugins = new MessengerApi({ apiClient: api, log });
    const redirected = (e) => isRedirected(e) && e.code === 'redirected';
    await assert.rejects(api.ping(), redirected);
    await assert.rejects(api.register(), redirected);
    await assert.rejects(plugins.me(), (e) => redirected(e) && !e.transient);
    await assert.rejects(plugins.send(1, { kind: 'text', text: 'x' }), redirected);
    await assert.rejects(api.client.get('/file', { responseType: 'stream', maxRedirects: 3 }), redirected);
    await assert.rejects(ApiClient.redeemSetupCode(own.url, 'AAAA-BBBB-CCCC-DDDD'), isRedirected);
    const u = new Updater({ serverUrl: own.url, apiKey: 'gc_token', log, product: 'pro', publicKey: crypto.generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'pem' }) });
    await u.check();
    assert.ok(own.seen.some((x) => /update\/check/.test(x)));
    assert.deepEqual(other.seen, []);
    assert.deepEqual(told, [other.url], 'the app hears once where to');
    assert.deepEqual((await api.client.get('/stays')).data, { ok: true });
    // taken back after a while of its own answers, or with another server
    let now = Date.now();
    api.now = () => now;
    for (let i = 0; i < 5; i++) await api.client.get('/stays');
    assert.equal(api.redirectedTo, other.url);
    now += 61 * 1000;
    await api.client.get('/stays');
    assert.deepEqual([told, api.redirectedTo], [[other.url, null], null]);
    await assert.rejects(api.ping(), redirected);
    api.configure(own.url, 'gc_token');
    assert.deepEqual(told, [other.url, null, other.url, null]);
    const name = (n) => `https://${`${'a'.repeat(63)}.`.repeat(4).slice(0, n)}`;
    assert.deepEqual([redirectTarget({ to: name(250) }), redirectTarget({ to: name(254) })], [name(250), null]);
  });

  it('the same host from http to https is the one step that is fine', () => {
    for (const [from, to, fine] of [
      ['http://gate.test', 'https://gate.test/x', true], ['http://gate.test:80', 'https://gate.test:443/x', true], ['http://GATE.test/', 'https://gate.test/', true],
      ['https://gate.test', 'http://gate.test/', false], ['http://gate.test', 'https://gate.test:8443/', false], ['http://gate.test:8080', 'https://gate.test/', false],
      ['http://gate.test', 'https://www.gate.test/', false], ['http://gate.test', 'https://gate.test.evil/', false], ['http://gate.test', 'http://gate.test:81/', false],
      ['https://gate.test', 'https://gate.test/y', true], ['https://gate.test', 'x', false], ['x', 'x', false],
    ]) assert.equal(sameServer(from, to), fine, `${from} → ${to}`);
  });

  describe('an old http entry whose server takes only https', () => {
    const own = {};
    const kept = {};
    afterEach(() => { Object.assign(axios.defaults, kept); });
    /** gate.test at its standard ports, on free ports here. */
    async function gate({ cert = true, answer = ok } = {}) {
      Object.assign(kept, { httpAgent: axios.defaults.httpAgent, httpsAgent: axios.defaults.httpsAgent, proxy: axios.defaults.proxy });
      const pair = makeSelfSigned();
      own.plain = [];
      own.safe = [];
      const s80 = http.createServer((req, res) => { own.plain.push(`${req.method} ${req.url}`); req.resume(); res.writeHead(301, { location: `https://gate.test${req.url}` }); res.end(); });
      const s443 = https.createServer(pair, (req, res) => {
        let body = '';
        req.on('data', (c) => { body += c; });
        req.on('end', () => { own.safe.push([`${req.method} ${req.url}`, req.headers['x-api-token'], body]); answer(req, res); });
      });
      for (const s of [s80, s443]) { await new Promise((r) => { s.listen(0, '127.0.0.1', r); }); open.push(s); }
      const a80 = new http.Agent();
      a80.createConnection = () => net.connect(s80.address().port, '127.0.0.1');
      const a443 = new https.Agent();
      a443.createConnection = () => tls.connect({ port: s443.address().port, host: '127.0.0.1', servername: 'gate.test', ...(cert ? { ca: pair.cert, checkServerIdentity: () => undefined } : {}) });
      Object.assign(axios.defaults, { httpAgent: a80, httpsAgent: a443, proxy: false });
      const api = new ApiClient('http://gate.test', 'gc_token', log);
      const told = [];
      api.onHttps = (x) => told.push(x);
      return { api, told, plugins: new MessengerApi({ apiClient: api, log }) };
    }

    it('asks there first, then goes on over https with everything, also what sends something; for the services it is the same server', async () => {
      const { api, told, plugins } = await gate({ answer: (req, res) => { res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ ok: true, peerId: 5, config: 'x', hash: 'h' })); } });
      const scope = plugins.scope();
      const [r] = await Promise.all([api.register(), plugins.me()]);
      assert.equal(r.peerId, 5);
      assert.equal(await api.fetchConfig(), 'x');
      assert.deepEqual([own.plain, own.safe[0].slice(0, 2)], [['POST /api/v1/client/register', `GET ${API}me`], ['GET /api/v1/client/ping', 'gc_token']]);
      const sent = own.safe.find((x) => /^POST/.test(x[0]));
      assert.equal(JSON.parse(sent[2]).platform.length > 0, true, 'with its body');
      assert.deepEqual([api.serverUrl, plugins.scope(), told], ['https://gate.test', scope, [{ url: 'https://gate.test', before: 'http://gate.test' }]]);
      assert.equal(new MessengerApi({ apiClient: new ApiClient('https://gate.test', 'gc_token', log, null, { scopeUrl: told[0].before }) }).scope(), scope);
      api.configure('https://gate.test', 'gc_other');
      assert.equal(api.scopeUrl, null);
    });

    it('another server meanwhile: the answer of the one before is not taken for its own', async () => {
      const late = {};
      const waits = new Promise((r) => { late.go = r; });
      const { api, told } = await gate({ answer: async (req, res) => { await waits; res.setHeader('Content-Type', 'application/json'); res.end(JSON.stringify({ ok: true, peerId: 5, config: 'x', hash: 'h' })); } });
      const asked = [api.register(), api.fetchConfig.call(Object.assign(api, { peerId: 1 }))].map((p) => assert.rejects(p, /changed meanwhile/));
      await new Promise((r) => { setTimeout(r, 50); });
      api.configure('https://other.test', 'gc_other', 77);
      late.go();
      await Promise.all(asked);
      assert.deepEqual([api.serverUrl, api.peerId, api.configHash, api.scopeUrl, told], ['https://other.test', 77, null, null, []]);

      // while another server is only tried, the services keep their account; then it is the new one
      const again = (await gate()).api;
      await again.ping();
      const plugins = new MessengerApi({ apiClient: again, log });
      const scope = plugins.scope();
      const probe = again.probe('https://other.test', 'gc_other');
      assert.deepEqual([plugins.scope(), probe.serverUrl, probe.buildHeaders()['X-API-Token']], [scope, 'https://other.test', 'gc_other']);
      Object.assign(probe, { peerId: 9, configHash: 'n' });
      again.adopt(probe);
      assert.deepEqual([plugins.scope(), again.peerId, again.configHash, again.scopeUrl], ['https://other.test\ngc_other', 9, 'n', null]);
    });

    it('not without a valid certificate, nor when something else answers there', async () => {
      for (const o of [{ cert: false }, { answer: (_q, res) => { res.statusCode = 401; res.end(); } }, { answer: (_q, res) => { res.end('hello'); } }]) {
        const { api, told } = await gate(o);
        await assert.rejects(api.ping(), (e) => e.code === 'redirected');
        await assert.rejects(api.register(), (e) => e.code === 'redirected');
        assert.deepEqual([api.serverUrl, told, own.safe.filter((x) => !/ping$/.test(x[0]))], ['http://gate.test', [], []]);
      }
    });
  });

  it('every request with the access of this PC says so, or follows no redirects', () => {
    const src = path.join(__dirname, '..', 'src');
    const files = fs.readdirSync(src, { recursive: true }).map((f) => String(f).replaceAll('\\\\', '/')).filter((f) => f.endsWith('.js'));
    for (const f of files) {
      const code = fs.readFileSync(path.join(src, f), 'utf8');
      for (const m of code.matchAll(/axios\.(?:get|post|put|create|request)\(/g)) {
        const call = code.slice(m.index, m.index + 900);
        if (/X-API-Token|buildHeaders|enroll|downloadUrl/.test(call)) assert.match(call, /sameOrigin\(|stayAt\(|maxRedirects: 0/, `${f}: ${call.slice(0, 80)}`);
      }
    }
  });
});
