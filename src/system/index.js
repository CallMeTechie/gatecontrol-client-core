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
 * `source` is where an area gets what an order must not carry (addresses, names, configurations):
 *   names() → { internalDns, wgConfig } | null   (as utils/dns-rules.js rulesFor takes it; null: not connected)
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

/**
 * @param {object} [o]
 * @param {object} [o.log]
 * @param {'pro'|'community'} [o.edition] - whose rules (services/editions.js)
 * @param {string} [o.exePath] - the exe the rules are for (the app's own)
 * @param {object} [o.source] - see above
 * @param {object} [o.parts] - tests: what an area gets instead of Windows, e.g. { lanRoute: { api, run } }
 */
function createSystem({ log = null, edition = 'pro', exePath = process.execPath, source = {}, parts = {} } = {}) {
  return Object.freeze({
    lanRoute: lanRoute(log, parts.lanRoute),
    gatedrop: gatedrop(log, edition, exePath, parts.gatedrop),
    names: names(log, source, parts.names),
  });
}

module.exports = { createSystem };
