'use strict';

// One "app" of test/wireguard-tunnel.win.test.js: a process of its own with its own wireguard.dll, as Pro and Community
// or the app before and after an update. argv: the resources folder (bin/wireguard.dll) and the name of the adapter.
// Every message { id, cmd, … } is answered with { id, result } or { id, error }; the messages of the DLL come as { log }.

const koffi = require('koffi');
const WireGuardNative = require('../../src/services/wireguard-native');
const { waitForHandshake } = require('../../src/utils/tunnel-logic');

const [resourcesPath, tunnelName] = process.argv.slice(2);
const say = (level) => (...m) => process.send({ log: `${level}: ${m.join(' ')}` });
const wg = new WireGuardNative({ info() {}, debug() {}, warn: say('warn'), error: say('error') }, { resourcesPath });
wg.tunnelName = tunnelName;

const Logger = koffi.proto('void __stdcall WgLogger(int level, uint64_t timestamp, const char16_t *message)');
const logger = koffi.register((_level, _time, message) => { process.send({ log: message }); }, koffi.pointer(Logger));
wg.lib.func('void __stdcall WireGuardSetLogger(void*)')(logger);
const runningVersion = wg.lib.func('uint32_t __stdcall WireGuardGetRunningDriverVersion()');
const deleteDriver = wg.lib.func('bool __stdcall WireGuardDeleteDriver()');

// how long the creation alone takes: in the app this call blocks the main process
let createMs = null;
const create = wg._createAdapter;
wg._createAdapter = (...args) => {
  const t = process.hrtime.bigint();
  try { return create(...args); } finally { createMs = Number((process.hrtime.bigint() - t) / 1000000n); }
};

const commands = {
  driver() { const v = runningVersion(); return `${v >>> 16}.${v & 0xffff}`; },
  deleteDriver() { return deleteDriver(); },
  async connect({ configPath }) {
    await wg.connect(configPath);
    return { createMs, handshake: await waitForHandshake(() => wg.getStats(), { timeoutMs: 10000 }) };
  },
  up() { return wg.isConnected(); },
  async stats() { const s = await wg.getStats(); return s && { rx: s.rxBytes, tx: s.txBytes, handshake: s.handshakeTimestamp, endpoint: s.endpoint }; },
  async disconnect() { await wg.disconnect(); return true; },
};

process.on('message', async ({ id, cmd, ...args }) => {
  try { process.send({ id, result: await commands[cmd](args) }); } catch (err) { process.send({ id, error: err.message }); }
});
process.on('disconnect', () => process.exit(0));
process.send({ ready: true });
