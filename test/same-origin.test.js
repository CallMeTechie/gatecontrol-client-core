'use strict';

// Requests with the device's access stay at the address of the server (utils/same-origin.js): API, plugins, downloads, setup.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const Module = require('node:module');
const fs = require('node:fs');
const path = require('node:path');
const ApiClient = require('../src/services/api-client');
const MessengerApi = require('../src/services/messenger-api');
const resolve = Module._resolveFilename;
Module._resolveFilename = function found(request, ...rest) {
  return request === 'electron' ? require.resolve('./fixtures/electron-stub') : resolve.call(this, request, ...rest);
};
const Updater = require('../src/system/updater');
const { isRedirected } = require('../src/utils/same-origin');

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
    assert.deepEqual((await api.client.get('/stays')).data, { ok: true });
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
