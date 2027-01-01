'use strict';

/**
 * GateControl – what needs administrator rights, behind one interface
 *
 * The apps and the other services ask here and never load the modules of this folder themselves
 * (test/system-boundary.test.js). Every order is asynchronous, takes and answers plain data (area.js), and names no path,
 * no command and no finished configuration.
 *
 *   const system = createSystem({ log, edition: 'pro', source });
 *
 *   system.lanRoute   the way to the NAS at home (Medien); lan-route.js
 *     state({ nas, lanAddress })    → { ok, tunnel, bindingHolds, hostRoute, free, bound }
 *     ensure({ nas, lanAddress })   → { ok, added, diagnosis }
 *     clear()                       → { ok }   every route set with ensure()
 *     codes: unsupported · invalid · no_lan_route · failed
 *
 *   system.gatedrop   the inbound rule of the Windows firewall for GateDrop; gatedrop-firewall.js
 *     ensure()                      → { ok, checked, issues: [{ code, detail }], repaired }   checks, repairs, checks again
 *     codes: failed
 *
 *   system.names      the names inside the VPN through its own name server (NRPT); dns-policy.js
 *     update({ force })             → { ok, zones: ['.zone'] }   the rules become what source.names() says; zones: with a rule now
 *     clear()                       → { ok }
 *     codes: off (the source has nothing) · failed
 *
 *   system.killSwitch   nothing but the tunnel and the home network gets out; killswitch.js
 *     enable()                      → { ok, enabled }
 *     disable()                     → { ok, enabled }   the firewall as it was before
 *     recover({ keep })             → { ok, enabled, result: 'none' | 'kept' | 'cleaned' }   what an earlier run left behind;
 *                                     keep: take it over instead (the setting is on and the tunnel is up)
 *     state()                       → { ok, enabled, active }   active: also left from an earlier run
 *     codes: off (no configuration) · bad_config · endpoint (its name cannot be resolved) · firewall; with `detail`, a text
 *     The app uses it through services/killswitch-control.js.
 *
 *   system.tunnel       the WireGuard tunnel: adapter, address, DNS, routes; wireguard-native.js
 *     connect()                     → { ok }   the configuration and the networks for the tunnel: from the source
 *     disconnect()                  → { ok }
 *     state()                       → { ok, up }
 *     stats()                       → { ok, stats: { connected, endpoint, handshake, handshakeTimestamp, rxBytes, txBytes } | null }
 *                                     no keys
 *     codes: off (no configuration) · bad_config · dll (not there) · adapter; with `detail`, a text
 *     The app uses it through services/tunnel-control.js.
 *
 * `source` is where an area gets what an order must not carry (addresses, names, configurations):
 *   names() → { internalDns, wgConfig } | null   (as utils/dns-rules.js rulesFor takes it; null: not connected)
 *   config() → the text of the WireGuard configuration | null
 *   split()  → networks and names for the tunnel, one in each line | null (what the configuration says)
 */

const { rulesFor } = require('../utils/dns-rules');
const { area } = require('./area');
const DnsPolicy = require('./dns-policy');
const GateDropFirewall = require('./gatedrop-firewall');
const LanRoute = require('./lan-route');

function lanRoute(log, parts) {
  const route = new LanRoute({ log, ...parts });
  const takes = { nas: 'text', lanAddress: 'text' };
  return area({
    log,
    name: 'lanRoute',
    orders: {
      state: {
        takes,
        codes: ['unsupported'],
        run({ nas, lanAddress }) {
          const { supported, error, ...d } = route.diagnose(nas, lanAddress);
          if (!supported) return { ok: false, code: 'unsupported' };
          return error ? { ok: false, code: error } : { ok: true, ...d };
        },
      },
      ensure: { takes, codes: ['unsupported', 'no_lan_route'], run: ({ nas, lanAddress }) => route.ensureHostRoute(nas, lanAddress) },
      clear: { run: async () => { await route.removeHostRoutes(); return { ok: true }; } },
    },
  });
}

function gatedrop(log, edition, exePath, parts) {
  const firewall = new GateDropFirewall({ log, edition, exePath, ...parts });
  return area({ log, name: 'gatedrop', orders: { ensure: { run: async () => ({ ok: true, ...(await firewall.ensure()) }) } } });
}

function names(log, source, parts) {
  const policy = new DnsPolicy(log, parts);
  return area({
    log,
    name: 'names',
    orders: {
      update: {
        takes: { force: 'flag' },
        codes: ['off'],
        async run({ force }) {
          const now = source.names ? await source.names() : null;
          return now ? { ok: true, zones: await policy.sync(rulesFor(now), { force }) } : { ok: false, code: 'off' };
        },
      },
      clear: { run: async () => { await policy.removeAll(); return { ok: true }; } },
    },
  });
}

const quiet = { info() {}, warn() {}, error() {}, debug() {} };

/** Made when it is first needed: most of who asks for an area does not ask for these. */
function later(make) {
  let made = null;
  return () => { made = made || make(); return made; };
}

function killSwitch(log, edition, source, parts) {
  const service = later(() => new (require('./killswitch'))(log || quiet, { edition, ...parts }));
  const codes = ['off', 'bad_config', 'endpoint', 'firewall'];
  const answer = (run) => async (ask) => {
    const ks = service();
    try {
      const more = await run(ks, ask);
      return { ok: true, enabled: ks.enabled, ...more };
    } catch (err) {
      return { ok: false, code: err.reason || 'firewall', detail: err.message, enabled: ks.enabled };
    }
  };
  return area({
    log,
    name: 'killSwitch',
    orders: {
      enable: { codes, run: answer((ks) => ks.enable(async () => (source.config ? source.config() : null))) },
      disable: { codes, run: answer((ks) => ks.disable()) },
      recover: { takes: { keep: 'flag' }, codes, run: answer(async (ks, { keep }) => ({ result: await ks.recoverStaleState({ keepActive: keep }) })) },
      state: { codes, run: answer(async (ks) => ({ active: await ks.isActive() })) },
    },
  });
}

function tunnel(log, resourcesPath, source) {
  const service = later(() => new (require('./wireguard-native'))(log || quiet, { resourcesPath }));
  const codes = ['off', 'bad_config', 'dll', 'adapter'];
  const answer = (run) => async () => {
    try {
      return { ok: true, ...(await run(service())) };
    } catch (err) {
      return { ok: false, code: err.reason || 'adapter', detail: err.message };
    }
  };
  const config = async () => (source.config ? source.config() : null);
  const split = async () => (source.split ? source.split() : null);
  return area({
    log,
    name: 'tunnel',
    orders: {
      connect: { codes, run: answer(async (wg) => { await wg.connect(config, await split()); }) },
      disconnect: { codes, run: answer(async (wg) => { await wg.disconnect(); }) },
      state: { codes, run: answer(async (wg) => ({ up: await wg.isConnected() })) },
      stats: {
        codes,
        run: answer(async (wg) => {
          const s = await wg.getStats();
          if (!s) return { stats: null };
          const { endpoint, handshake, handshakeTimestamp, rxBytes, txBytes } = s;
          return { stats: { connected: !!s.connected, endpoint, handshake, handshakeTimestamp, rxBytes, txBytes } };
        }),
      },
    },
  });
}

/**
 * @param {object} [o]
 * @param {object} [o.log]
 * @param {'pro'|'community'} [o.edition] - whose rules (services/editions.js)
 * @param {string} [o.exePath] - the exe the rules are for (the app's own)
 * @param {string} [o.resourcesPath] - the folder with bin/wireguard.dll
 * @param {object} [o.source] - see above
 * @param {object} [o.parts] - tests: what an area gets instead of Windows, e.g. { lanRoute: { api, run } }
 */
function createSystem({ log = null, edition = 'pro', exePath = process.execPath, resourcesPath, source = {}, parts = {} } = {}) {
  return Object.freeze({
    lanRoute: lanRoute(log, parts.lanRoute),
    gatedrop: gatedrop(log, edition, exePath, parts.gatedrop),
    names: names(log, source, parts.names),
    killSwitch: killSwitch(log, edition, source, parts.killSwitch),
    tunnel: tunnel(log, resourcesPath, source),
  });
}

module.exports = { createSystem };
