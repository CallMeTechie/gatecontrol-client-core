'use strict';

/**
 * GateControl – which zones of the VPN Windows asks the VPN's own name server for (pure; system/dns-policy.js sets the rules)
 *
 *   rulesFor({ internalDns, wgConfig })  → [{ namespace: '.zone', nameServer }]
 *   ruleFor({ internalDns, wgConfig })   → the one rule for the main zone, or null
 *   covers(name, zones)                  → is the host name below one of the zones ('.zone') with a rule?
 */

const DOMAIN_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$/i;
// Only for servers that do not report their zone (GateControl < 1.195); every
// other zone comes from the server.
const LEGACY = { namespace: '.gc.internal', nameServer: '10.8.0.1' };
// The server answers two zones today; anything far beyond that is not a zone list.
const MAX_ZONES = 8;

/** A zone as it may appear in a PowerShell command line: a plain DNS name, lowercased; else null. */
function cleanZone(zone) {
  if (typeof zone !== 'string' || zone.length > 253 || !DOMAIN_RE.test(zone)) return null;
  return zone.toLowerCase();
}

function isIPv4(s) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || ''));
  return !!m && m.slice(1).every((o) => Number(o) <= 255);
}

const ipToNum = (ip) => ip.split('.').reduce((n, o) => ((n << 8) | Number(o)) >>> 0, 0);
const numToIp = (n) => [24, 16, 8, 0].map((s) => (n >>> s) & 255).join('.');

/** Values of `key = a, b` lines in the [Interface] section of a WireGuard config. */
function interfaceValues(wgConfig, key) {
  const out = [];
  let inInterface = false;
  for (const raw of String(wgConfig || '').split(/\r?\n/)) {
    const line = raw.trim();
    if (line.startsWith('[')) { inInterface = /^\[interface\]$/i.test(line); continue; }
    if (!inInterface) continue;
    const m = /^([A-Za-z]+)\s*=\s*(.*)$/.exec(line);
    if (m && m[1].toLowerCase() === key) out.push(...m[2].split(',').map((v) => v.trim()).filter(Boolean));
  }
  return out;
}

/**
 * Resolver for a server that does not say which one (GateControl < 1.195):
 * a DNS entry of the tunnel config inside the VPN subnet, else the subnet's
 * first address (the gateway, where the server's dnsmasq listens).
 */
function nameServerFromConfig(wgConfig) {
  const addr = interfaceValues(wgConfig, 'address').map((a) => a.split('/')).find(([ip]) => isIPv4(ip));
  if (!addr) return LEGACY.nameServer;
  // Clients get a /32; the VPN subnet itself is (at least) a /24.
  const mask = Math.min(Number(addr[1] ?? 32), 24);
  const maskNum = mask === 0 ? 0 : (0xFFFFFFFF << (32 - mask)) >>> 0;
  const network = (ipToNum(addr[0]) & maskNum) >>> 0;
  const inSubnet = interfaceValues(wgConfig, 'dns').find((d) => isIPv4(d) && ((ipToNum(d) & maskNum) >>> 0) === network);
  return inSubnet || numToIp(network + 1);
}

/** A host name as "laptop.vpn.example.com" below one of `zones`: only then it resolves reliably on Windows. */
function covers(name, zones) {
  const host = cleanZone(name);
  if (!host) return false;
  for (const ns of zones) {
    if (host.length > ns.length && host.endsWith(ns)) return true;
  }
  return false;
}

/**
 * Which NRPT rules to install for the peers' hostnames.
 *
 * internalDns is what GET /client/config and /client/config/check reported:
 * { domain, server, domains, primary } from the server's settings, null when
 * its internal DNS is off (no rule), or undefined when unknown (older
 * server, or the config could not be fetched) — then the server default
 * domain and the resolver from the tunnel config.
 *
 * `domains` (GateControl >= 1.271) lists every zone the server answers: one
 * rule each, all to `server`. Without it (older server) the one rule for
 * `domain`, as before. Entries that are not plain DNS names are dropped —
 * they would end up inside a PowerShell command line.
 *
 * @returns {Array<{ namespace: string, nameServer: string }>}
 */
function rulesFor({ internalDns, wgConfig } = {}) {
  if (internalDns === null) return [];
  if (internalDns && typeof internalDns === 'object' && isIPv4(internalDns.server)) {
    const zones = [];
    if (Array.isArray(internalDns.domains)) {
      for (const entry of internalDns.domains.slice(0, 4 * MAX_ZONES)) {
        const zone = cleanZone(entry);
        if (zone && !zones.includes(zone)) zones.push(zone);
        if (zones.length >= MAX_ZONES) break;
      }
    }
    if (!zones.length) {
      const zone = cleanZone(internalDns.domain);
      if (zone) zones.push(zone);
    }
    if (zones.length) return zones.map((zone) => ({ namespace: '.' + zone, nameServer: internalDns.server }));
  }
  return [{ namespace: LEGACY.namespace, nameServer: nameServerFromConfig(wgConfig) }];
}

/**
 * The one rule for `internalDns.domain` — what clients installed before the
 * server listed its zones. Kept for callers that have not moved to
 * rulesFor() / sync().
 *
 * @returns {{ namespace: string, nameServer: string } | null}
 */
function ruleFor({ internalDns, wgConfig } = {}) {
  if (internalDns === null) return null;
  const single = internalDns && typeof internalDns === 'object'
    ? { domain: internalDns.domain, server: internalDns.server }
    : internalDns;
  return rulesFor({ internalDns: single, wgConfig })[0];
}

module.exports = { MAX_ZONES, cleanZone, isIPv4, rulesFor, ruleFor, covers };
