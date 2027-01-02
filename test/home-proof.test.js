'use strict';

// The number for the gateway in the home network (services/home-proof.js), against a real HTTPS server.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const https = require('node:https');
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { normalizeProof, sendProof } = require('../src/services/home-proof');

const NONCE = 'n'.repeat(43);
let srv, pin, base, got, answer, dir;
before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-proof-'));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1', '-nodes', '-keyout', path.join(dir, 'k'), '-out', path.join(dir, 'c'), '-days', '2', '-subj', '/CN=GateControl Gateway'], { stdio: 'ignore' });
  const cert = fs.readFileSync(path.join(dir, 'c'), 'utf8');
  pin = crypto.createHash('sha256').update(new crypto.X509Certificate(cert).raw).digest('hex');
  srv = https.createServer({ key: fs.readFileSync(path.join(dir, 'k')), cert }, (req, res) => {
    let b = '';
    req.on('data', (c) => { b += c; }).on('end', () => { got.push([req.method, req.url, req.headers['x-gatecontrol-proof'], req.headers.origin, b]); if (!answer) return; res.writeHead(answer[0], { 'Content-Type': 'application/json' }); res.end(answer[1]); });
  });
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  base = `https://127.0.0.1:${srv.address().port}/home-proof`;
});
after(() => { srv.closeAllConnections(); srv.close(); fs.rmSync(dir, { recursive: true, force: true }); });
const send = (o = {}, opts) => { got = []; return sendProof({ nonce: NONCE, urls: [base], tlsSha256: pin, ...o }, opts); };

describe('home proof', () => {
  it('sends the number once, to the certificate the server named and to no other', async () => {
    answer = [200, '{"ok":true}'];
    assert.equal(await send(), 'ok');
    assert.deepEqual(got, [['POST', '/home-proof', '1', undefined, JSON.stringify({ nonce: NONCE })]]);
    assert.equal(await send({ tlsSha256: 'f'.repeat(64) }), 'failed');
    assert.deepEqual(got, [], 'not even the head of the request');
  });

  it('says what the gateway said; the next address only when one cannot be reached; no answer ends', async () => {
    for (const [a, r] of [[[409, '{"ok":false,"code":"unsure"}'], 'unsure'], [[409, '{"code":"behind_router"}'], 'behind_router'], [[403, '{"code":"<b>"}'], 'failed'], [[500, 'x'], 'failed'], [[302, ''], 'failed']]) {
      answer = a;
      assert.equal(await send({ urls: [base, base] }), r);
      assert.equal(got.length, 1);
    }
    answer = [200, '{}'];
    assert.equal(await send({ urls: ['https://127.0.0.1:1/home-proof', base] }), 'ok');
    answer = null;
    assert.equal(await send({}, { timeoutMs: 300 }), 'failed');
  });

  it('takes only private addresses, this one path and a whole number', () => {
    const raw = (o) => ({ nonce: NONCE, urls: ['https://192.168.1.5:8444/home-proof'], tlsSha256: 'a'.repeat(64), ...o });
    assert.deepEqual(normalizeProof(raw()), raw());
    for (const u of ['http://192.168.1.5:8444/home-proof', 'https://8.8.8.8:8444/home-proof', 'https://127.0.0.1:8444/home-proof', 'https://192.168.1.5:8444/x', 'https://192.168.1.5@8.8.8.8:8444/home-proof', 'https://192.168.1.5:99999/home-proof', 7]) assert.equal(normalizeProof(raw({ urls: [u] })), null, String(u));
    for (const o of [{ nonce: 'x' }, { nonce: null }, { tlsSha256: 'x' }, { urls: null }]) assert.equal(normalizeProof(raw(o)), null);
    assert.equal(normalizeProof(null), null);
  });
});
