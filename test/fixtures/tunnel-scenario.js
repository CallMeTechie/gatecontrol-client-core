'use strict';

// Everything the tunnel tells Windows – the calls of wireguard.dll and the programs, in their order – for a full tunnel, a
// split tunnel, a reconnect and failures. test/tunnel-system.test.js runs it through src/system and compares with
// tunnel-calls.json. That file was written by running this scenario with the class as it was before src/system; change it
// only when the calls are meant to change.
//
// install() replaces koffi, child_process.execFile and dns for the process: call it before the module is loaded.

const Module = require('node:module');
const childProcess = require('node:child_process');
const dns = require('node:dns');
const util = require('node:util');

const log = [];
const fails = new Set(); // names of calls of the DLL that fail
const hex = (b) => Buffer.from(b).toString('hex');
const text = (b) => Buffer.from(b).toString('utf16le').replace(/\0$/, '');

const koffi = {
  load: (file) => {
    if (fails.has('load')) throw new Error('not found');
    log.push(`load ${file.replace(/\\/g, '/').split('/').slice(-2).join('/')}`);
    return {
      func(signature) {
        const name = /(WireGuard\w+)\(/.exec(signature)[1];
        return (...args) => {
          if (name === 'WireGuardGetAdapterState') { args[1].writeInt32LE(1); return true; }
          if (name === 'WireGuardGetConfiguration') {
            const b = Buffer.alloc(80 + 136);
            b.fill(7, 38, 70); // the own public key
            b.writeUInt32LE(1, 72);
            b.fill(8, 88, 120);
            b.fill(9, 120, 152); // the preshared key
            Buffer.from([2, 0, 0xca, 0x6c, 203, 0, 113, 10]).copy(b, 156);
            b.writeBigUInt64LE(1000n, 184);
            b.writeBigUInt64LE(2000n, 192);
            b.writeBigUInt64LE((BigInt(Math.floor(Date.now() / 1000)) + 11644473600n) * 10000000n, 200);
            b.copy(args[1]);
            args[2].writeUInt32LE(b.length);
            return true;
          }
          const shown = name === 'WireGuardCreateAdapter' ? [text(args[0]), text(args[1]), args[2]] : name === 'WireGuardSetConfiguration' ? [hex(args[1]), args[2]] : args.slice(1);
          log.push([name, ...shown].join(' ').trim());
          if (fails.has(name)) return name === 'WireGuardCreateAdapter' ? null : false;
          return name === 'WireGuardCreateAdapter' ? { adapter: true } : true;
        };
      },
    };
  },
  pointer: () => null,
  opaque: () => null,
};

async function run(file, args) {
  const last = String(args[args.length - 1]);
  log.push(`${file} ${args.join(' ')}`);
  // „no answer“: every program runs into the time limit, as Node reports it
  if (fails.has('no answer')) throw Object.assign(new Error('Command failed'), { killed: true, signal: 'SIGTERM' });
  return { stdout: /Get-NetRoute/.test(last) ? '192.0.2.1|12\r\n' : '', stderr: '' };
}

function install() {
  const resolve = Module._resolveFilename;
  Module._resolveFilename = function (request, ...rest) {
    if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./config-hash-stub');
    return resolve.call(this, request, ...rest);
  };
  const load = Module._load;
  Module._load = function (request, ...rest) { return request === 'koffi' ? koffi : load.call(this, request, ...rest); };
  childProcess.execFile = Object.assign(() => { throw new Error('only the promise form'); }, { [util.promisify.custom]: run });
  dns.promises.lookup = async (host) => { log.push(`lookup ${host}`); return { address: '203.0.113.10', family: 4 }; };
  dns.promises.resolve4 = async (host) => { log.push(`resolve4 ${host}`); if (host === 'nicht.example.com') throw new Error('ENOTFOUND'); return ['198.51.100.1', '198.51.100.2']; };
}

const KEY = Buffer.alloc(32, 5).toString('base64');
const config = (endpoint, allowed, more = '') => `[Interface]\nPrivateKey = ${KEY}\nAddress = 10.8.0.5/24\n${more}\n[Peer]\nPublicKey = ${KEY}\nPresharedKey = ${KEY}\nEndpoint = ${endpoint}\nAllowedIPs = ${allowed}\nPersistentKeepalive = 25\n`;
const SPLIT = '# Büro\n10.20.0.0/16\n192.0.2.7\nintranet.example.com\nnicht.example.com\nkein name\n';

/** @param {(now: { config: string, split: string|null }) => { connect, disconnect, stats }} make - a new app */
async function scenario(make) {
  const all = {};
  const take = (name) => { all[name] = log.splice(0); };
  const now = { config: null, split: null };
  const app = make(now);
  const attempt = (f) => f().catch((e) => { log.push(`! ${e.message.replace(/: .*[\\/].*/, '')}`); });

  now.config = config('vpn.example.com:51820', '0.0.0.0/0, ::/0', 'DNS = 10.8.0.1, 10.8.0.2\n');
  await attempt(() => app.connect());
  take('full tunnel');
  await attempt(() => app.connect());
  take('connect again');
  await app.disconnect();
  take('disconnect');
  now.split = SPLIT;
  now.config = config('203.0.113.10:51820', '0.0.0.0/0');
  await attempt(() => app.connect());
  take('split tunnel');
  await app.disconnect();
  take('disconnect, split tunnel');
  now.split = null;
  now.config = config('203.0.113.10:51820', '10.8.0.0/24');
  await attempt(() => app.connect());
  take('only the VPN network');
  await app.disconnect();
  log.length = 0;
  for (const f of ['WireGuardCreateAdapter', 'WireGuardSetConfiguration', 'WireGuardSetAdapterState']) {
    fails.add(f);
    await attempt(() => app.connect());
    fails.delete(f);
    take(`${f} fails`);
  }
  now.config = '[Interface]\nAddress = 10.8.0.5/24\n';
  await attempt(() => app.connect());
  take('no key');
  await app.disconnect();
  take('disconnect, nothing there');
  return all;
}

module.exports = { install, scenario, config, log, fails };
