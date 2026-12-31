'use strict';

// Runs in an account without administrator rights (test/vpn-service.win.test.js): what of today's app works there?
// And: does net.connect() of Node reach the pipe of the service?

const net = require('node:net');
const { scanWifi } = require('../../src/services/wifi-scan');
const { createWindowsHello, createConsentVerifier } = require('../../src/services/windows-hello');

const answer = async (f) => { try { return await f(); } catch (e) { return { error: e.code || e.message, win32: e.win32 }; } };

(async () => {
  const out = {
    wifi: await answer(async () => ({ networks: (await scanWifi()).length })),
    hello: await answer(() => createWindowsHello().available()),
    consent: await answer(() => createConsentVerifier().available()),
    pipe: await answer(() => new Promise((resolve, reject) => {
      const s = net.connect(process.argv[2], () => s.write('{"order":"status"}\n'));
      s.setTimeout(8000, () => { s.destroy(); reject(new Error('timeout')); });
      s.once('data', (d) => { s.destroy(); resolve({ ok: JSON.parse(d).ok }); }).once('error', reject);
    })),
  };
  console.log(JSON.stringify(out));
  process.exit(0);
})();
