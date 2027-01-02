'use strict';

/**
 * "At home, on this PC" (gateway docs/home-proof.md): a number that counts once goes to the gateway in the home network,
 * which sees for itself which device it came from. Only to a private address the server named, only over a connection
 * with exactly the certificate the server named (PinnedAgent: nothing is sent before it was compared). The number is
 * never logged.
 */

const https = require('https');
const { PinnedAgent } = require('./home-cache');
const { isPrivateV4, normalizeFingerprint } = require('../utils/home-cache');

const TIMEOUT_MS = 6000;
const URL_RE = /^https:\/\/([0-9.]{7,15}):([0-9]{2,5})\/home-proof$/;
// what the gateway says; anything else is 'failed'
const CODES = ['behind_router', 'unsure', 'unknown', 'too_many'];

/** POST pages/home-prove → { nonce, urls, tlsSha256 } or null. */
function normalizeProof(raw) {
  const r = raw && typeof raw === 'object' ? raw : {};
  const urls = (Array.isArray(r.urls) ? r.urls.slice(0, 8) : []).filter((u) => { const m = typeof u === 'string' ? URL_RE.exec(u) : null; return !!m && isPrivateV4(m[1]) && Number(m[2]) <= 65535; });
  const tlsSha256 = normalizeFingerprint(r.tlsSha256);
  return urls.length && tlsSha256 && typeof r.nonce === 'string' && /^[A-Za-z0-9_-]{43}$/.test(r.nonce) ? { nonce: r.nonce, urls, tlsSha256 } : null;
}

function post(url, p, timeoutMs) {
  return new Promise((resolve) => {
    const agent = new PinnedAgent({ pin: p.tlsSha256, connectTimeoutMs: timeoutMs });
    const body = JSON.stringify({ nonce: p.nonce });
    let timer = null;
    const done = (v) => { clearTimeout(timer); agent.destroy(); resolve(v); };
    const req = https.request(url, { method: 'POST', agent, headers: { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body), 'X-GateControl-Proof': '1' } }, (res) => {
      let text = '';
      res.setEncoding('utf8');
      res.on('data', (c) => { if (text.length < 1024) text += c; });
      res.on('error', () => done(null));
      res.on('end', () => {
        let code = null;
        try { code = JSON.parse(text).code; } catch { /* no JSON */ }
        done(res.statusCode === 200 ? 'ok' : CODES.includes(code) ? code : 'failed');
      });
    });
    timer = setTimeout(() => req.destroy(new Error('timeout')), timeoutMs);
    req.on('error', () => done(null));
    req.end(body);
  });
}

/** → 'ok' | 'behind_router' | 'unsure' | 'unknown' | 'too_many' | 'failed'. The next address only when one could not be reached. */
async function sendProof(proof, { timeoutMs = TIMEOUT_MS } = {}) {
  for (const url of proof.urls) {
    const r = await post(url, proof, timeoutMs);
    if (r) return r;
  }
  return 'failed';
}

module.exports = { normalizeProof, sendProof };
