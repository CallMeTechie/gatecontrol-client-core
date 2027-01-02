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
 *     codes: off (the source has nothing) · source · failed
 *
 *   system.killSwitch   nothing but the tunnel and the home network gets out; killswitch.js
 *     enable()                      → { ok, enabled }
 *     disable()                     → { ok, enabled }   the firewall as it was before
 *     recover({ keep })             → { ok, enabled, result: 'none' | 'kept' | 'cleaned' }   what an earlier run left behind;
 *                                     keep: take it over instead (the setting is on and the tunnel is up)
 *     want({ on })                  → { ok, enabled }   the switch of the person. Only the service keeps it; else nothing happens here
 *     state()                       → { ok, enabled, active }   active: also left from an earlier run
 *     codes: off (no configuration) · source · bad_config · endpoint (its name cannot be resolved) · firewall; with `detail`, a text
 *     enabled: the firewall blocks because of it, also after an order that failed. Only from the service: why, when it is wanted and
 *     does not block: 'with_tunnel' | 'suspended' | 'windows' (vpn-by-service.js).
 *     The app uses it through services/killswitch-control.js.
 *
 *   system.tunnel       the WireGuard tunnel: adapter, address, DNS, routes; wireguard-native.js
 *     connect()                     → { ok }   the configuration and the networks for the tunnel: from the source
 *     disconnect()                  → { ok }
 *     state()                       → { ok, up, onlyOldAddress, keeps }   the name of the server could not be resolved for the last connect;
 *                                     keeps: the service holds it and goes on trying by itself
 *     stats()                       → { ok, stats: { connected, endpoint, handshake, handshakeTimestamp, rxBytes, txBytes } | null }
 *                                     no keys
 *     codes: off (no configuration) · source · bad_config · dll (not there) · adapter · aborted; with `detail`, a text
 *     One after the other; disconnect() ends a connect() that runs or waits: aborted.
 *     The app uses it through services/tunnel-control.js.
 *
 *   system.lead         who runs the VPN: this app, or the service for it (vpn-service/); vpn-lead.js
 *     state()                       → { ok, leads: 'app' | 'service' | null }   null: not known
 *     handOver()                    → { ok }   tunnel and kill switch off, what the app left behind away, then the service leads.
 *                                     When it fails or breaks off, the app leads on
 *     codes: service (it does already) · other (another app of this PC is at it) · unknown · left (something of ours is still there)
 *     As long as the service runs it, the orders of tunnel and killSwitch go to it (vpn-by-service.js), with more codes:
 *     policy · admin_needed · session · waiting · too_many · suspended · gone (the service does not answer).
 *     tunnel.connect and killSwitch.enable answer service, other, unknown as well: nothing
 *     has been changed then.
 *
 *   system.remoteDesktop   Remote Desktop of this PC; rdp-allow.js, rdp-session-firewall.js, windows-rdp-info.js
 *     windows()                     → { ok, edition, editionId, rdpAvailable, rdpEnabled }   null where it is not known
 *     turnOn()                      → { ok }   switches it on in Windows; opens nothing
 *     allow({ on })                 → { ok, allowed }   from the whole VPN
 *     reconcile({ wanted })         → { ok, allowed }   what an earlier run left behind becomes what the setting says
 *     openSession({ key, address }) → { ok }   from exactly one address, until closeSession({ key })
 *     closeSession({ key })         → { ok }
 *     closeSessions()               → { ok, closed }   those of earlier runs, too; null: not known
 *     builtInOpen()                 → { ok, open }   Windows' own rules let everybody in; null: not known
 *     codes: unsupported · invalid · source · firewall; with `detail`, a text
 *     The app uses it through services/remote-desktop-control.js.
 *
 *   system.update     the app's update: asked for, loaded, checked against its signature, started; updater.js
 *     state()                       → { ok, seq, ready, downloading, problem, offered, announced, info, policy }
 *                                     offered: the version the server named; announced: how often one was found ready;
 *                                     info, policy: as getUpdateInfo() and getUpdatePolicy() of services/update-control.js
 *     next({ run, seq })            → the same, as soon as it is another one than `seq` of `run`, at the latest after 25 s
 *                                     run: another one after a restart, its seq begins anew
 *     watch({ on })                 → { ok, run }   looks by itself: soon, then every 6 hours
 *     check() · ensure()            → state()   looks now · until a checked one is there, if there is one
 *     prepare()                     → { ok, version }   the installer is still the checked one; changes nothing
 *     launch()                      → { ok, via }       checks again, starts it, watches it for a moment
 *     codes: not_ready · busy · verify_failed · launch_failed · exited; with `detail`, a text
 *     The app uses it through services/update-control.js.
 *
 * `source` is where an area gets what an order must not carry (addresses, names, configurations). One that throws: code
 * 'source', its own text stays out.
 *   names() → { internalDns, wgConfig } | null   (as utils/dns-rules.js rulesFor takes it; null: not connected)
 *   config() → the text of the WireGuard configuration | null
 *   server() → { url, key } | null   where the update is asked for; the kill switch lets it through
 *   split()  → networks and names for the tunnel, one in each line | null (what the configuration says)
 */

const { randomUUID } = require('crypto');
const { rulesFor } = require('../utils/dns-rules');
const { SESSION_KEY_RE } = require('../utils/rdp-session');
const { IPV4_RE } = require('../utils/validation');
const editions = require('../services/editions');
const { area } = require('./area');
const DnsPolicy = require('./dns-policy');
const GateDropFirewall = require('./gatedrop-firewall');
const LanRoute = require('./lan-route');
const ServerAddress = require('./server-address');
const VpnLead = require('./vpn-lead');
const { createByService, CODES: SERVICE_CODES } = require('./vpn-by-service');

/**
 * What the source says; null when it has nothing. An error of it gets a code of its own; its text (it may name a path) goes
 * neither into the answer nor into the log.
 */
async function ask(source, what, log) {
  if (!source[what]) return null;
  try {
    return await source[what]();
  } catch (err) {
    log?.warn(`source.${what} failed (${(err && err.code) || (err && err.name) || 'error'})`);
    throw Object.assign(new Error('Die Angaben der App konnten nicht gelesen werden'), { reason: 'source' });
  }
}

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
        codes: ['off', 'source'],
        async run({ force }) {
          let now;
          try { now = await ask(source, 'names', log); } catch (err) { return { ok: false, code: err.reason, detail: err.message }; }
          return now ? { ok: true, zones: await policy.sync(rulesFor(now), { force }) } : { ok: false, code: 'off' };
        },
      },
      clear: { run: async () => { await policy.removeAll(); return { ok: true }; } },
    },
  });
}

const HOST_RE = /^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$/i;

const NOT_OURS = ['service', 'other', 'unknown'];

const quiet = { info() {}, warn() {}, error() {}, debug() {} };

/** Made when it is first needed: most of who asks for an area does not ask for these. */
function later(make) {
  let made = null;
  return () => { made = made || make(); return made; };
}

/** The same orders, done by the service as long as it runs the VPN (vpn-by-service.js) */
function unlessService(byService, orders) {
  return Object.fromEntries(Object.entries(orders).map(([name, o]) => [name, {
    ...o,
    codes: [...new Set([...(o.codes || []), ...SERVICE_CODES])],
    run: async (order) => { const s = byService(); return s ? s[name](order) : o.run(order); },
  }]));
}

function killSwitch(log, edition, exePath, source, addresses, lead, byService, parts) {
  const service = later(() => new (require('./killswitch'))(log || quiet, { edition, exePath, ...(parts && parts.dnsLookup ? {} : { addresses }), ...parts }));
  addresses.onAnswered = (ip) => { service().narrow(ip).catch((err) => (log || quiet).warn(`Kill-switch: the other addresses of the server stay open: ${err.message}`)); };
  const codes = ['off', 'source', 'bad_config', 'endpoint', 'firewall', ...NOT_OURS];
  const answer = (run) => async (order) => {
    const ks = service();
    try {
      const more = await run(ks, order);
      return { ok: true, enabled: ks.enabled, ...(ks.otherBlocks && !ks.enabled ? { why: 'other_blocks' } : {}), ...more };
    } catch (err) {
      return { ok: false, code: err.reason || 'firewall', detail: err.message, enabled: ks.enabled };
    } finally {
      if (waiting === 0 && !ks.enabled) lead.leave('killSwitch');
    }
  };
  let waiting = 0;
  /** Only whoever leads may block */
  const mine = (run) => async (ks, order) => {
    waiting += 1;
    try {
      const who = await lead.take('killSwitch');
      if (who !== 'app') throw Object.assign(new Error(`Kill-Switch: ${who}`), { reason: who });
      return await run(ks, order);
    } finally { waiting -= 1; }
  };
  return area({
    log,
    name: 'killSwitch',
    orders: unlessService(byService, {
      // the switch of the person; here it is only looked at when connecting
      want: { takes: { on: 'flag' }, codes, run: answer(async () => ({})) },
      enable: { codes, run: answer(mine((ks) => ks.enable(() => ask(source, 'config', log), async () => (await ask(source, 'server', log))?.url))) },
      disable: { codes, run: answer((ks) => ks.disable()) },
      recover: { takes: { keep: 'flag' }, codes, run: (order) => {
        const recover = async (ks, { keep }) => ({ result: await ks.recoverStaleState({ keepActive: keep }) });
        // nothing of ours is kept next to the service
        const kept = async (ks) => { try { return await mine(recover)(ks, order); } catch (err) { if (err.reason !== 'service') throw err; return recover(ks, { keep: false }); } };
        return answer(order.keep ? kept : recover)(order);
      } },
      state: { codes, run: answer(async (ks) => ({ active: await ks.isActive() })) },
      // a server this PC is being set up at; HOST_RE: a name or an IPv4 address, nothing netsh could read as more
      letTry: { takes: { host: 'text', port: 'number' }, codes: [...codes, 'invalid'], run: async (o) => (HOST_RE.test(o.host) ? answer(async (ks) => ({ open: await ks.letTry(o.host, String(o.port)) }))(o) : { ok: false, code: 'invalid' }) },
      endTry: { takes: { taken: 'flag' }, codes, run: answer((ks, { taken }) => ks.endTry({ taken })) },
    }),
  });
}

function tunnel(log, resourcesPath, source, addresses, lead, byService, parts) {
  const service = later(() => parts?.service || new (require('./wireguard-native'))(log || quiet, { resourcesPath, addresses }));
  const codes = ['off', 'source', 'bad_config', 'dll', 'adapter', 'aborted', ...NOT_OURS];
  let waiting = 0;
  let ended = 0;
  /** Nothing stands and nothing is on its way: another one may have it */
  const leave = async (wg) => { if (waiting === 0 && !(await wg.isConnected()) && waiting === 0) lead.leave('tunnel'); };
  const answer = (run) => async () => {
    try {
      return { ok: true, ...(await run(service())) };
    } catch (err) {
      return { ok: false, code: err.reason || 'adapter', detail: err.message };
    }
  };
  return area({
    log,
    name: 'tunnel',
    orders: unlessService(byService, {
      connect: { codes, run: answer(async (wg) => {
        waiting += 1;
        try {
          const at = ended;
          const who = await lead.take('tunnel');
          if (at !== ended) throw Object.assign(new Error('Tunnel: aborted'), { reason: 'aborted' });
          if (who !== 'app') throw Object.assign(new Error(`Tunnel: ${who}`), { reason: who });
          await wg.connect(() => ask(source, 'config', log), () => ask(source, 'split', log));
        } finally { waiting -= 1; await leave(wg); }
      }) },
      disconnect: { codes, run: answer(async (wg) => { ended += 1; await wg.disconnect(); await leave(wg); }) },
      state: { codes, run: answer(async (wg) => ({ up: await wg.isConnected(), onlyOldAddress: addresses.onlyOld })) },
      stats: {
        codes,
        run: answer(async (wg) => {
          const s = await wg.getStats();
          if (!s) return { stats: null };
          const { endpoint, handshake, handshakeTimestamp, rxBytes, txBytes } = s;
          return { stats: { connected: !!s.connected, endpoint, handshake, handshakeTimestamp, rxBytes, txBytes } };
        }),
      },
    }),
  });
}

/** `areas`: tunnel, killSwitch and names, which have to be empty before the service begins */
function leading(log, source, addresses, lead, areas, parts) {
  const codes = [...NOT_OURS, 'left'];
  return area({
    log,
    name: 'lead',
    orders: {
      state: { run: async () => ({ ok: true, leads: lead.value() }) },
      handOver: {
        codes,
        async run() {
          const left = (what) => Object.assign(new Error(`${what} is still there`), { reason: 'left' });
          try {
            const who = await lead.handOver(async () => {
              await areas.tunnel.disconnect();
              if ((await areas.tunnel.state()).up !== false) throw left('the tunnel');
              // enabled by this run, or left by an earlier one or by the other edition
              await areas.killSwitch.disable();
              await areas.killSwitch.recover({ keep: false });
              if ((await areas.killSwitch.state()).active !== false) throw left('the kill switch');
              if (!(await areas.names.clear()).ok) throw left('a rule for names');
              await (parts?.clearOldRoutes || require('./old-routes').clear)(log || quiet, await ask(source, 'config', log), addresses);
            });
            return who === 'app' ? { ok: true } : { ok: false, code: who };
          } catch (err) {
            return { ok: false, code: err.reason === 'left' ? 'left' : 'failed', detail: err.message };
          }
        },
      },
    },
  });
}

function remoteDesktop(log, edition, source, parts) {
  const parted = later(() => {
    const to = log || quiet;
    const { platform, reg, netsh, powershell, otherEditionPresent } = parts || {};
    return {
      allow: new (require('./rdp-allow'))(to, { edition, netsh, otherEditionPresent }),
      sessions: new (require('./rdp-session-firewall'))({ log: to, netsh, powershell }),
      windows: new (require('./windows-rdp-info'))({ log: to, reg, platform }),
      on: (platform || process.platform) === 'win32',
    };
  });
  const codes = ['unsupported', 'source', 'firewall'];
  const config = () => ask(source, 'config', log);
  const answer = (run) => async (order) => {
    try {
      return { ok: true, ...(await run(parted(), order)) };
    } catch (err) {
      return { ok: false, code: err.reason || 'firewall', detail: err.message };
    }
  };
  const invalid = async () => ({ ok: false, code: 'invalid' });
  const open = answer(async ({ sessions }, { key, address }) => { await sessions.open(key, address); });
  const close = answer(async ({ sessions }, { key }) => { await sessions.close(key); });
  return area({
    log,
    name: 'remoteDesktop',
    orders: {
      windows: {
        codes,
        run: answer(async ({ windows }) => {
          const { edition: kind, editionId, rdpAvailable, rdpEnabled } = await windows.detect();
          return { edition: kind, editionId, rdpAvailable, rdpEnabled };
        }),
      },
      turnOn: {
        codes,
        run: answer(async ({ windows, on }) => {
          if (!on) throw Object.assign(new Error('Windows only'), { reason: 'unsupported' });
          await windows.enable();
        }),
      },
      allow: { takes: { on: 'flag' }, codes, run: answer(async ({ allow }, { on }) => { await (on ? allow.enable(config) : allow.disable()); return { allowed: allow.enabled }; }) },
      reconcile: { takes: { wanted: 'flag' }, codes, run: answer(async ({ allow }, { wanted }) => ({ allowed: await allow.reconcile({ wanted, configPath: config }) })) },
      openSession: { takes: { key: 'text', address: 'text' }, codes, run: (order) => (SESSION_KEY_RE.test(order.key) && IPV4_RE.test(order.address) ? open : invalid)(order) },
      closeSession: { takes: { key: 'text' }, codes, run: (order) => (SESSION_KEY_RE.test(order.key) ? close : invalid)(order) },
      closeSessions: { codes, run: answer(async ({ sessions }) => ({ closed: await sessions.closeAll() })) },
      builtInOpen: { codes, run: answer(async ({ sessions }) => ({ open: await sessions.builtInOpen() })) },
    },
  });
}

const NEXT_MS = 25000;
const FOLDER_RE = /(?:[A-Za-z]:|\\\\[^\\/:*?"<>|\s]+)\\(?:[^\\/:*?"<>|\r\n]*[^\\/:*?"<>|\s]\\)*/g; // C:\folder\ and \\pc\folder\; no folder ends with a space

function update(log, edition, source, publicKey, parts) {
  let seq = 1;
  let announced = 0;
  let last = '';
  const run = randomUUID(); // seq and announced count within it: a service that started again is another one
  const wake = new Set();
  const changed = () => {
    const now = JSON.stringify(stand());
    if (now === last) return;
    last = now;
    seq += 1;
    for (const w of [...wake]) w();
  };
  const service = later(() => {
    const u = new (require('./updater'))({ log: log || quiet, product: edition, publicKey, server: () => ask(source, 'server', log), onChange: () => changed(), ...parts });
    u.onUpdateReady = () => { announced += 1; changed(); };
    u.onPolicyChange = () => changed();
    return u;
  });
  const stand = () => {
    const u = service();
    return {
      ready: u.isUpdateReady(), downloading: u.isDownloading(), problem: u.problem || null, offered: u.latestRelease ? u.latestRelease.version : null,
      announced, info: u.getUpdateInfo(), policy: u.getUpdatePolicy(),
    };
  };
  const state = () => { const s = stand(); changed(); return { ok: true, run, seq, ...s }; };
  const codes = ['not_ready', 'busy', 'verify_failed', 'launch_failed', 'exited'];
  // the message of Windows names the file; its folder is nobody's business. Each path for itself: what is between them stays
  const told = (r) => (r.ok ? r : { ok: false, code: r.code, detail: String(r.message || '').replace(FOLDER_RE, '') });
  return area({
    log,
    name: 'update',
    orders: {
      state: { run: async () => state() },
      next: {
        takes: { run: 'text', seq: 'number' },
        async run({ run: of, seq: known }) {
          state();
          if (of === run && known === seq) {
            await new Promise((r) => {
              const go = () => { clearTimeout(t); wake.delete(go); r(); };
              const t = setTimeout(go, parts?.nextMs ?? NEXT_MS);
              t.unref?.();
              wake.add(go);
            });
          }
          return state();
        },
      },
      watch: { takes: { on: 'flag' }, run: async ({ on }) => { const u = service(); u.stop(); if (on) u.start(u.onUpdateReady); return { ok: true, run }; } },
      check: { run: async () => { await service().check(); return state(); } },
      ensure: { run: async () => { await service().ensureUpdate(); return state(); } },
      prepare: { codes, run: async () => { const r = await service().prepareInstall(); changed(); return told(r); } },
      launch: { codes, run: async () => { const r = await service().launchInstaller(); changed(); return told(r); } },
    },
  });
}

/**
 * @param {object} o
 * @param {object} [o.log]
 * @param {'pro'|'community'} o.edition - whose rules (services/editions.js); without it this throws
 * @param {string} [o.exePath] - the exe the rules are for (the app's own)
 * @param {string} [o.resourcesPath] - the folder with bin/wireguard.dll
 * @param {string} [o.publicKey] - Ed25519 (PEM) updates are signed with; without it none is taken
 * @param {object} [o.source] - see above
 * @param {object} [o.parts] - tests: what an area gets instead of Windows, e.g. { lanRoute: { api, run } }
 */
function createSystem({ log = null, edition, exePath = process.execPath, resourcesPath, publicKey, source = {}, parts = {} } = {}) {
  editions.getEdition(edition);
  const addresses = new ServerAddress({ log: log || quiet });
  const lead = parts.lead || new VpnLead({ log: log || quiet });
  const service = later(() => createByService({ ask: parts.ask || require('./vpn-pipe').createAsk(), log: log || quiet }));
  const by = (what) => () => (lead.value() === 'service' ? service()[what] : null);
  const areas = {
    names: names(log, source, parts.names),
    killSwitch: killSwitch(log, edition, exePath, source, addresses, lead, by('killSwitch'), parts.killSwitch),
    tunnel: tunnel(log, resourcesPath, source, addresses, lead, by('tunnel'), parts.tunnel),
  };
  return Object.freeze({
    lanRoute: lanRoute(log, parts.lanRoute),
    gatedrop: gatedrop(log, edition, exePath, parts.gatedrop),
    ...areas,
    lead: leading(log, source, addresses, lead, areas, parts.leading),
    remoteDesktop: remoteDesktop(log, edition, source, parts.remoteDesktop),
    update: update(log, edition, source, publicKey, parts.update),
  });
}

/** The area lanRoute alone: it has nothing of an edition (Medien without createSystem). */
const createLanRoute = ({ log = null, parts } = {}) => lanRoute(log, parts);

module.exports = { createSystem, createLanRoute };
