'use strict';

/**
 * GateControl – the way to the VPN server beside the tunnel, left behind by an app that ended without a word
 *
 *   await clear(log, config, addresses)   config: the text of the WireGuard configuration | null; addresses: ServerAddress
 *
 * The app sets it with netsh, and so it stays over a restart of the PC. Nobody has written down that it is the app's. What marks
 * it: exactly one address, the server's, metric 1, over a router. Once, when the service takes over: it sets its own, and
 * leaves alone what it finds. What cannot be removed stays, and the service uses it.
 */

const { execFile } = require('child_process');
const { promisify } = require('util');
const { systemExe, powershellEnv, PS_MODULES } = require('../utils/windows-paths');
const { IPV4_RE } = require('../utils/validation');

const LIMIT_MS = 30000;
const ENDPOINT_RE = /^\s*Endpoint\s*=\s*([^\s:]+):\d+\s*$/im;

const run = (exe, args) => promisify(execFile)(systemExe(exe), args, { windowsHide: true, env: powershellEnv(), timeout: LIMIT_MS });

async function clear(log, config, addresses, { start = run } = {}) {
  const host = (ENDPOINT_RE.exec(String(config || '')) || [])[1];
  if (!host) return 0;
  let gone = 0;
  try {
    const ips = (IPV4_RE.test(host) ? [host] : await addresses.all(host)).filter((ip) => IPV4_RE.test(ip));
    for (const ip of ips) {
      const { stdout } = await start('powershell', ['-NoProfile', '-NonInteractive', '-Command',
        `${PS_MODULES}Get-NetRoute -DestinationPrefix ${ip}/32 -ErrorAction SilentlyContinue | Where-Object { $_.RouteMetric -eq 1 -and $_.NextHop -ne '0.0.0.0' } | ForEach-Object { $_.InterfaceIndex }`]);
      for (const index of new Set(String(stdout).split(/\s+/).filter((n) => /^\d{1,10}$/.test(n)))) {
        await start('netsh', ['interface', 'ip', 'delete', 'route', `${ip}/32`, `interface=${index}`]);
        gone += 1;
      }
    }
    if (gone > 0) log.info(`Routes to the VPN server left by the app: ${gone} removed`);
  } catch (err) { log.warn(`Routes to the VPN server left by the app: ${err.code || err.message}`); }
  return gone;
}

module.exports = { clear };
