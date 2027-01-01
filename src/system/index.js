'use strict';

/**
 * GateControl – what needs administrator rights, behind one interface
 *
 * The apps and the other services ask here and never load the modules of this folder themselves
 * (test/system-boundary.test.js). Every order is asynchronous, takes and answers plain data (area.js), and names no path,
 * no command and no finished configuration.
 *
 *   const system = createSystem({ log, edition: 'pro' });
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
 */

const { area } = require('./area');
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

/**
 * @param {object} [o]
 * @param {object} [o.log]
 * @param {'pro'|'community'} [o.edition] - whose rules (services/editions.js)
 * @param {string} [o.exePath] - the exe the rules are for (the app's own)
 * @param {object} [o.parts] - tests: what an area gets instead of Windows, e.g. { lanRoute: { api, run } }
 */
function createSystem({ log = null, edition = 'pro', exePath = process.execPath, parts = {} } = {}) {
  return Object.freeze({
    lanRoute: lanRoute(log, parts.lanRoute),
    gatedrop: gatedrop(log, edition, exePath, parts.gatedrop),
  });
}

module.exports = { createSystem };
