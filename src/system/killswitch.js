/**
 * GateControl – Kill-Switch Service (Core)
 *
 * Blockiert allen Netzwerkverkehr außer:
 * - WireGuard-Tunnel-Traffic
 * - DNS über VPN
 * - Lokales Netzwerk
 * - GateControl Server-Kommunikation
 *
 * Implementiert über Windows Firewall (netsh advfirewall)
 * Verwendet Default-Policy "block" statt expliziter Block-Regeln,
 * damit Allow-Regeln korrekt greifen.
 *
 * Robustheit:
 * - Die Firewall-Policy wird vor dem Aktivieren pro Profil
 *   (Domain/Private/Public) gesichert und beim Deaktivieren exakt so
 *   wiederhergestellt.
 * - Der Zustand "Kill-Switch aktiv + gesicherte Policy" wird in
 *   userData/killswitch-state.json persistiert, BEVOR die Firewall
 *   verändert wird. Nach einem Absturz räumt recoverStaleState() beim
 *   nächsten Start Regeln und Policy wieder auf.
 * - Alle Regeln tragen ein Präfix pro Edition ("GateControl_Pro_KS_" bzw.
 *   "GateControl_Community_KS_", siehe editions.js) und werden beim
 *   Aufräumen per Präfix gefunden und gelöscht. So löscht eine App nie die
 *   Regeln der anderen, wenn beide installiert sind.
 * - Die Grundeinstellung gibt es nur einmal. Sperrt auch die andere Edition, bleibt sie beim Ausschalten zu, und nur unsere
 *   Regeln gehen; wer zuletzt ausschaltet, öffnet. Das gilt nur, wenn die andere App da ist und einen eigenen Notausgang hat:
 *   Übrige Regeln einer entfernten App halten nichts zu (siehe _otherBlocks()).
 * - Regeln mit dem alten gemeinsamen Präfix "GateControl_KS_" (Versionen
 *   vor der Trennung) tragen kein program= und lassen sich keiner App
 *   zuordnen. Sie werden nur entfernt, wenn keine andere Edition
 *   installiert ist oder läuft (siehe _mayRemoveLegacyRules()).
 * - Alle Werte, die an netsh gehen, werden validiert; netsh-Fehler werden
 *   mit der netsh-Ausgabe weitergereicht statt verschluckt.
 */

const { execFile } = require('child_process');
const { promisify } = require('util');
const dns = require('dns').promises;
const fs = require('fs').promises;
const { realpathSync } = require('fs');
const os = require('os');
const path = require('path');

const { systemExe } = require('../utils/windows-paths');

const execFileAsync = promisify(execFile);

const { validateIp, validateCidr, IPV4_RE } = require('../utils/validation');
const { readConfig } = require('../utils/tunnel-config');
const { validateWgConfig } = require('@callmetechie/gatecontrol-config-hash');
const editions = require('../services/editions');
const ServerAddress = require('./server-address');

const LEGACY_RULE_PREFIX = editions.LEGACY_KILLSWITCH_RULE_PREFIX;
// Alle Kill-Switch-Regeln aller Editionen und der Altversion:
// GateControl_KS_…, GateControl_Pro_KS_…, GateControl_Community_KS_…
// Die Lookbehind-Grenze verhindert Treffer mitten in fremden Namen.
const ANY_KS_RULE_SCAN_RE = /(?<![A-Za-z0-9_])GateControl_(?:[A-Za-z0-9]+_)?KS_[A-Za-z0-9_]+/g;
const PROFILES = ['domain', 'private', 'public'];
const INBOUND_POLICIES = ['blockinbound', 'blockinboundalways', 'allowinbound', 'notconfigured'];
const OUTBOUND_POLICIES = ['allowoutbound', 'blockoutbound', 'notconfigured'];
const POLICY_RE = /\b(BlockInboundAlways|BlockInbound|AllowInbound|NotConfigured)\s*,\s*(AllowOutbound|BlockOutbound|NotConfigured)\b/i;
const STATE_FILE_NAME = 'killswitch-state.json';
const STATE_VERSION = 1;
const API_ASK_MS = 60000; // so oft höchstens wird nach dem Namen des GateControl-Servers gefragt
const API_WAIT_MS = 3000;
const NETSH_MAX_BUFFER = 64 * 1024 * 1024;
// Ein hängender Aufruf darf die Aufträge danach nicht aufhalten. Alle Regeln aufzulisten dauert auf langsamen PCs Sekunden.
const NETSH_TIMEOUT_MS = 60000;

/** Fehler mit fester Kennung für die Schnittstelle (index.js): off, bad_config, endpoint; ohne sie: firewall. */
const fail = (reason, message) => Object.assign(new Error(message), { reason });

/**
 * netsh ausführen. netsh schreibt Fehlermeldungen nach stdout, deshalb
 * wird die Ausgabe an die Fehlermeldung angehängt (sonst steht im Log
 * nur "Command failed").
 */
async function runNetsh(args) {
  try {
    return await execFileAsync(systemExe('netsh'), args, { windowsHide: true, maxBuffer: NETSH_MAX_BUFFER, timeout: NETSH_TIMEOUT_MS });
  } catch (err) {
    const output = `${err.stdout || ''} ${err.stderr || ''}`.replace(/\s+/g, ' ').trim();
    const wrapped = new Error(
      `netsh ${args.slice(0, 4).join(' ')} fehlgeschlagen: ` +
      (err.killed ? 'keine Antwort (Zeitlimit)' : output ? output.slice(0, 500) : err.message)
    );
    wrapped.cause = err;
    wrapped.code = err.code;
    wrapped.killed = err.killed === true; // vielleicht hat es trotzdem gewirkt
    throw wrapped;
  }
}

/**
 * Policy-String aus "netsh advfirewall show <profil> firewallpolicy" lesen.
 * Die Werte (BlockInbound,AllowOutbound …) sind nicht lokalisiert, die
 * Beschriftungen schon — deshalb wird nur nach den Werten gesucht.
 * @returns {string|null} z.B. "blockinbound,allowoutbound"
 */
function parsePolicyOutput(stdout) {
  const m = String(stdout || '').match(POLICY_RE);
  if (!m) return null;
  return `${m[1].toLowerCase()},${m[2].toLowerCase()}`;
}

function isValidPolicyValue(value) {
  if (typeof value !== 'string') return false;
  const [inbound, outbound, rest] = value.split(',');
  return rest === undefined && INBOUND_POLICIES.includes(inbound) && OUTBOUND_POLICIES.includes(outbound);
}

function isValidPolicyMap(policy) {
  return !!policy && typeof policy === 'object' && PROFILES.every(p => isValidPolicyValue(policy[p]));
}

function validatePortStrict(val) {
  const s = String(val);
  if (!/^\d{1,5}$/.test(s)) throw new Error(`Ungültiger Port: ${val}`);
  const n = Number(s);
  if (n < 1 || n > 65535) throw new Error(`Port außerhalb des Bereichs: ${val}`);
  return String(n);
}

const blocksOut = (value) => value.endsWith(',blockoutbound');

/** Woran eine Regel wiedererkannt wird, die wir gesetzt haben: alles, was netsh von ihr bekommen hat. */
const specOf = (rule) => JSON.stringify(rule);

// „Nein“ in der Ausgabe von netsh: Die Beschriftungen und Ja/Nein sind übersetzt.
const NO_RE = /^(?:no|nein|non|nee|nej|nei|ei|não|nie|ne|nem|nu|hayır|нет|ні|όχι|否|いいえ|아니요)\.?$/iu;

/**
 * Ausgabe von "show rule name=all" → Map Name → eingeschaltet? für die Regeln, auf die `nameRe` passt. Der erste Wert nach der
 * Trennlinie ist "Enabled". Nicht erkannt: gilt als eingeschaltet.
 */
function parseRules(stdout, nameRe) {
  const out = new Map();
  const parts = String(stdout || '').split(/\r?\n-{5,}\r?\n/);
  for (let i = 1; i < parts.length; i++) {
    const head = parts[i - 1].slice(parts[i - 1].lastIndexOf('\n') + 1);
    const name = (head.match(ANY_KS_RULE_SCAN_RE) || [])[0];
    if (!name || !nameRe.test(name)) continue;
    const first = parts[i].split(/\r?\n/, 1)[0];
    const on = !NO_RE.test(first.slice(first.indexOf(':') + 1).trim());
    out.set(name, on && out.get(name) !== false);
  }
  return out;
}

/** Regex für genau die Regelnamen "<prefix>_<Name>" */
function ruleNameRe(prefix) {
  if (!/^[A-Za-z0-9_]+$/.test(prefix)) throw new Error(`Ungültiges Regelpräfix: ${prefix}`);
  return new RegExp(`^${prefix}_[A-Za-z0-9_]+$`);
}

function defaultStateFile() {
  try {
    const electron = require('electron');
    if (electron && electron.app && typeof electron.app.getPath === 'function') {
      return path.join(electron.app.getPath('userData'), STATE_FILE_NAME);
    }
  } catch { /* nicht unter Electron (Tests) */ }
  return null;
}

// Ein neuer Server, an dem gerade eingerichtet wird (letTry).
const TRY_RULE = 'Allow_API_Try';
const TRY_WAIT_MS = 5000;

class KillSwitch {
  /**
   * @param {object} log - electron-log kompatibler Logger
   * @param {object} options
   * @param {'pro'|'community'} options.edition - Edition der App (Pflicht).
   *   Daraus wird das Regelpräfix abgeleitet (editions.killSwitchRulePrefix).
   * @param {Function} [options.otherEditionPresent] - async () => boolean;
   *   Standard: editions.isOtherEditionPresent(edition). Entscheidet, ob
   *   Altregeln "GateControl_KS_*" entfernt werden dürfen (für Tests).
   * @param {string|null} [options.stateFile] - Pfad der Zustandsdatei.
   *   Standard: <userData>/killswitch-state.json (unter Electron).
   *   null deaktiviert die Persistenz.
   * @param {Function} [options.netsh] - async (args[]) => { stdout } (für Tests)
   * @param {Function} [options.dnsLookup] - wie dns.promises.lookup (für Tests)
   * @param {object} [options.addresses] - ServerAddress (server-address.js), gemeinsam mit dem Tunnel
   * @param {string} [options.exePath] - das Programm, das den GateControl-Server fragt: Nur dieses lässt die Regel API_Server hinaus.
   *   Ohne den Pfad gibt es sie nicht.
   * @param {Function} [options.otherEditionHasExit] - () => boolean;
   *   Standard: editions.otherEditionHasExit(edition).
   * @param {Function} [options.networkInterfaces] - wie os.networkInterfaces (für Tests)
   */
  constructor(log, options = {}) {
    this.log = log;
    this.edition = editions.getEdition(options.edition).id;
    this.rulePrefix = editions.killSwitchRulePrefix(this.edition);
    this._ruleNameRe = ruleNameRe(this.rulePrefix);
    this._legacyRuleNameRe = ruleNameRe(LEGACY_RULE_PREFIX);
    this._otherEditionPresent = options.otherEditionPresent ||
      (() => editions.isOtherEditionPresent(this.edition));
    this._otherEditionHasExit = options.otherEditionHasExit ||
      (() => editions.otherEditionHasExit(this.edition));
    this._savedPolicy = null;      // die Grundeinstellung der Person, solange unsere Sperre gilt
    this.otherBlocks = false;      // ausgeschaltet, und es bleibt zu, weil die andere Edition sperrt
    this._blocked = new Set();     // die Profile, die jetzt wegen uns sperren
    this._applied = new Map();     // Regelname → specOf(), was wir gesetzt haben
    this._netsh = options.netsh || runNetsh;
    this._addresses = options.addresses || new ServerAddress({ log, lookup: options.dnsLookup });
    this._lookup = options.dnsLookup || ((host, opts) => dns.lookup(host, opts));
    this._api = null;              // { host, ips, at, asked } der GateControl-Server, wenn er nicht der VPN-Server ist
    this._exePath = options.exePath || null;
    this._networkInterfaces = options.networkInterfaces || (() => os.networkInterfaces());
    this._stateFileOption = options.stateFile;
    this._trying = null;           // die Regel für einen Server, an dem gerade eingerichtet wird (letTry)
    this._queue = Promise.resolve();
  }

  // ── Öffentliche API ─────────────────────────────────────────

  /** Sperrt die Firewall jetzt wegen uns? Nach einem gescheiterten Auftrag auch, wenn es nur noch ein Profil ist. */
  get enabled() { return this._blocked.size > 0; }

  /**
   * Kill-Switch aktivieren
   * @param {string|(() => Promise<string|null>)} from - Pfad der WireGuard-Konfiguration oder wer sie liefert
   * @param {() => Promise<string|null>} [server] - die Adresse (URL) des GateControl-Servers, an dem das Gerät eingerichtet ist
   */
  enable(from, server = null) {
    return this._serialize(() => this._enable(from, server));
  }

  /**
   * Der VPN-Server hat unter dieser Adresse geantwortet: Andere, die er auch hätte haben können, werden wieder gesperrt.
   * Scheitert das, bleibt es beim bisherigen; das nächste Verbinden plant ohnehin neu.
   */
  narrow(ip) {
    return this._serialize(async () => {
      validateIp(ip);
      if (this._blocked.size === 0) return;
      let changed = false;
      for (const short of ['WG_Endpoint', 'WG_Endpoint_In', 'API']) {
        const name = `${this.rulePrefix}_Allow_${short}`;
        const spec = this._applied.get(name);
        const rule = spec ? JSON.parse(spec) : null;
        const ips = rule ? String(rule.remoteip).split(',') : [];
        if (ips.length < 2 || !ips.includes(ip)) continue;
        // ändern statt löschen und neu anlegen: Der Tunnel steht schon
        // Bis netsh fertig ist, gilt die Regel als unbekannt: Nach einem Fehler, auch einem nur gemeldeten, legt das nächste Verbinden sie neu an
        this._applied.set(name, '');
        await this._netsh(['advfirewall', 'firewall', 'set', 'rule', `name=${name}`, `dir=${rule.dir}`, 'new', `remoteip=${ip}`]);
        this._applied.set(name, specOf({ ...rule, remoteip: ip }));
        changed = true;
      }
      if (changed) {
        await this._writeState({ blocking: true, complete: true });
        this.log.info('Kill-switch: only the address the server has answered at is let through');
      }
    });
  }

  /**
   * Beim Einrichten an einem neuen Server: Solange gesperrt ist, kommt auch er durch, nur für die App und nur an diesem Port.
   * → true; false, wenn nicht gesperrt ist. Die Regel geht mit endTry(), mit dem nächsten enable() oder disable() und beim
   * nächsten Start. Wird der Server übernommen, steht er danach in der Regel API_Server.
   */
  letTry(host, port) {
    return this._serialize(async () => {
      if (this._blocked.size === 0) return false;
      const program = this._program();
      if (!program) throw fail('firewall', 'Kill-Switch: der Pfad der App ist nicht bekannt');
      const remoteport = validatePortStrict(port);
      let ips = [host];
      if (!IPV4_RE.test(host)) {
        let timer;
        const late = new Promise((_, no) => { timer = setTimeout(() => no(fail('endpoint', 'Kill-Switch: keine Adresse')), TRY_WAIT_MS); });
        try { ips = (await Promise.race([this._lookup(host, { family: 4, all: true }), late])).map((a) => a.address); } catch { ips = []; } finally { clearTimeout(timer); }
      }
      ips = [...new Set(ips.filter(ServerAddress.possible))].sort().slice(0, 4);
      if (ips.length === 0) throw fail('endpoint', 'Kill-Switch: der neue Server hat keine Adresse');
      const rule = { name: `${this.rulePrefix}_${TRY_RULE}`, dir: 'out', action: 'allow', protocol: 'tcp', remoteip: ips.join(','), remoteport, program };
      await this._dropTry();
      await this._addRule(rule);
      this._trying = rule; // bleibt auch, wenn inzwischen verbunden wird
      await this._writeState({ blocking: true, complete: true });
      return true;
    });
  }

  /** `taken`: Der Server wurde übernommen. Dann bleibt der Weg bis zum nächsten enable(), das die Konfiguration von dort holt. */
  endTry({ taken = false } = {}) {
    return this._serialize(async () => {
      this._trying = null;
      if (taken || this._blocked.size === 0) return;
      await this._dropTry();
      await this._writeState({ blocking: true, complete: true });
    });
  }

  /** Nach dem Namen, nicht nach dem Merkzettel: Die App kann zwischen Anlegen und Merken geendet haben. */
  async _dropTry() {
    const name = `${this.rulePrefix}_${TRY_RULE}`;
    if ((await this._ownRules()).has(name)) await this._deleteRule(name);
    this._applied.delete(name);
  }

  /**
   * Kill-Switch deaktivieren: gesicherte Policy wiederherstellen, alle
   * GateControl-Regeln löschen. Wirft, wenn etwas davon fehlschlägt —
   * der persistierte Zustand bleibt dann erhalten, damit ein späterer
   * Aufruf (oder der nächste App-Start) es erneut versucht.
   */
  disable() {
    return this._serialize(() => this._disable());
  }

  /**
   * Beim App-Start aufrufen: erkennt Reste eines nicht sauber beendeten
   * Kill-Switch (Zustandsdatei oder verwaiste Regeln) und räumt sie auf.
   *
   * @param {object} [opts]
   * @param {boolean} [opts.keepActive=false] - true nur wenn die Einstellung
   *   an ist UND der Tunnel tatsächlich läuft; dann wird der Zustand
   *   übernommen statt aufgeräumt — wenn noch alles gilt, was er sagt.
   * @returns {Promise<'none'|'kept'|'cleaned'>}
   */
  recoverStaleState({ keepActive = false } = {}) {
    return this._serialize(async () => {
      if (this.enabled) {
        try { await this._look(); } catch { /* im Zweifel gilt es noch */ }
        if (this._blocked.size === PROFILES.length) return 'kept';
      }

      const state = await this._loadState();
      let leftovers = [];
      try {
        leftovers = await this._listRemovableRuleNames();
      } catch (err) {
        this.log.error('Kill-switch: firewall rules could not be listed:', err.message);
      }

      if (!state && leftovers.length === 0) return 'none';

      if (keepActive && state && await this._stillStands(state)) {
        this._savedPolicy = state.savedPolicy;
        this._applied = new Map(state.rules.map(n => [n, state.specs[n] || '']));
        this._blocked = new Set(PROFILES);
        // von einem Einrichten, das die App nicht zu Ende gebracht hat
        await this._dropTry().catch((err) => this.log.warn(`Kill-switch: the rule of an unfinished setup stays: ${err.message}`));
        this.log.info('Kill-switch state from previous session adopted (tunnel is up)');
        return 'kept';
      }

      this.log.warn(`Stale kill-switch state found (state file: ${state ? 'yes' : 'no'}, leftover rules: ${leftovers.length}) — cleaning up`);
      await this._disable({ force: true });
      return 'cleaned';
    });
  }

  /**
   * Prüft ob Kill-Switch aktiv ist (inkl. Reste einer früheren Sitzung)
   */
  async isActive() {
    if (this.enabled) return true;
    if (await this._loadState()) return true;
    try {
      const { stdout } = await this._netsh(['advfirewall', 'firewall', 'show', 'rule',
        `name=${this.rulePrefix}_Allow_WG_Endpoint`]);
      return String(stdout || '').includes(this.rulePrefix);
    } catch {
      return false;
    }
  }

  // ── Ablauf ──────────────────────────────────────────────────

  /** Operationen nacheinander ausführen (Toggle + Connect + Recovery) */
  _serialize(fn) {
    const run = this._queue.then(fn, fn);
    this._queue = run.catch(() => {});
    return run;
  }

  async _enable(from, server) {
    this.otherBlocks = false;
    // Erst nachsehen, was noch gilt: Auch andere können die Firewall ändern.
    let current = null;
    const state = await this._loadState();
    if (this._blocked.size > 0) {
      try { current = await this._look(); } catch (err) {
        this.log.warn('Kill-switch: firewall policy could not be read:', err.message);
      }
    } else if (state && state.blocking !== false) {
      current = await this._look(state);
    }

    const wanted = await this._plan(from, server);
    if (this._blocked.size > 0) await this._complete(wanted, current);
    else await this._engage(wanted, current, state);
  }

  /**
   * Grundeinstellung lesen und `_blocked` danach richten. Mit `state` (Zustand eines früheren Laufs) zählt ein gesperrtes
   * Profil als unseres, wenn es vorher nicht gesperrt war.
   */
  async _look(state = null) {
    const current = await this._getCurrentPolicy();
    if (state) {
      if (state.savedPolicy) this._savedPolicy = state.savedPolicy;
      for (const p of PROFILES) if (blocksOut(current[p]) && !(state.savedPolicy && blocksOut(state.savedPolicy[p]))) this._blocked.add(p);
      if (this._blocked.size > 0) this._applied = new Map(state.rules.map(n => [n, state.specs[n] || '']));
    } else {
      for (const p of PROFILES) if (!blocksOut(current[p])) this._blocked.delete(p);
    }
    return current;
  }

  /** Aus der Konfiguration: alle Regeln, die gelten sollen, in der Reihenfolge, in der sie angelegt werden. */
  async _plan(from, serverUrl) {
    this.log.info('Enabling kill-switch...');

    const config = typeof from === 'function' ? await from() : await readConfig(from);
    if (!config) throw fail('off', 'Kill-Switch: keine WireGuard-Konfiguration');

    // Fail-closed: Config validieren, bevor irgendetwas an der Firewall
    // geändert wird.
    const validation = validateWgConfig(config);
    if (!validation.ok) {
      this.log.error('Kill-switch aborted — invalid WireGuard config: ' + validation.errors.join(', '));
      throw fail('bad_config', 'Invalid WireGuard config: ' + validation.errors.join(', '));
    }
    if (validation.warnings && validation.warnings.length > 0) {
      this.log.warn(`WireGuard config warnings: ${validation.warnings.join(', ')}`);
    }

    let endpoint = null;
    let vpnSubnet = null;
    let vpnLocalIp = null;
    try {
      const parsed = this._parseConfig(config);
      endpoint = parsed.endpoint;
      vpnSubnet = parsed.vpnSubnet;
      vpnLocalIp = parsed.vpnLocalIp;
    } catch (err) {
      this.log.warn('Config could not be parsed:', err.message);
    }

    if (!endpoint) {
      this.log.error('Kill-switch aborted: WireGuard endpoint could not be determined');
      throw fail('bad_config', 'Kill-Switch: WireGuard-Endpoint nicht gefunden');
    }

    let port;
    let server;
    const apiServer = this._apiServer(serverUrl, endpoint.host); // zugleich gefragt; wirft nie
    try {
      port = validatePortStrict(endpoint.port);
      server = (await this._resolveEndpoint(endpoint)).join(',');
    } catch (err) {
      if (!err.reason) err.reason = 'bad_config';
      throw err;
    }

    const rules = [];
    const allow = (name, dir, more) => rules.push({ name: `${this.rulePrefix}_Allow_${name}`, dir, action: 'allow', ...more });
    const suffix = (subnet) => subnet.replace(/[./]/g, '_');

    // 1. WireGuard Endpoint (UDP zum VPN-Server, Antworten zurück) — ZUERST!
    allow('WG_Endpoint', 'out', { protocol: 'udp', remoteip: server, remoteport: port });
    allow('WG_Endpoint_In', 'in', { protocol: 'udp', remoteip: server, remoteport: port });
    // 2. GateControl API (TCP/HTTPS zum Server)
    allow('API', 'out', { protocol: 'tcp', remoteip: server, remoteport: '443' });
    // Steht der GateControl-Server woanders, etwa nach dem Einrichten an einem neuen, kommt auch er durch: Von ihm kommt die
    // neue Konfiguration. Hinaus darf dort nur die App: Unter der Adresse können auch fremde Seiten liegen.
    const api = await apiServer;
    const program = api ? this._program() : null;
    if (program) allow('API_Server', 'out', { protocol: 'tcp', remoteip: api.ips || server, remoteport: api.port, program });
    // 3. Aller ausgehende Traffic von der lokalen VPN-IP (Internet durch den Tunnel)
    if (vpnLocalIp) allow('VPN_Out', 'out', { localip: vpnLocalIp });
    if (vpnSubnet) {
      // 4.–6. VPN-Subnetz, DNS über VPN, eingehend vom VPN-Subnetz
      allow('VPN_Subnet', 'out', { remoteip: vpnSubnet });
      allow('VPN_DNS', 'out', { protocol: 'udp', remoteip: vpnSubnet, remoteport: '53' });
      allow('VPN_DNS_TCP', 'out', { protocol: 'tcp', remoteip: vpnSubnet, remoteport: '53' });
      allow('VPN_In', 'in', { remoteip: vpnSubnet });
    }
    // 7. Loopback
    allow('Loopback', 'out', { remoteip: '127.0.0.0/8' });
    allow('Loopback_In', 'in', { remoteip: '127.0.0.0/8' });
    // 8. Lokales Netzwerk (private Subnetze)
    for (const subnet of ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']) {
      allow(`LAN_${suffix(subnet)}`, 'out', { remoteip: subnet });
      allow(`LAN_In_${suffix(subnet)}`, 'in', { remoteip: subnet });
    }
    // 9. Physisches Netzwerk-Subnetz (z.B. andere VMs auf OVH)
    for (const subnet of this._getLocalSubnets(vpnLocalIp)) {
      allow(`PhysNet_${suffix(subnet)}`, 'out', { remoteip: subnet });
      allow(`PhysNet_In_${suffix(subnet)}`, 'in', { remoteip: subnet });
      this.log.info(`Physical subnet allowed: ${subnet}`);
    }
    // 10. DHCP (Anfrage raus, Antwort rein)
    allow('DHCP', 'out', { protocol: 'udp', localport: '68', remoteport: '67' });
    allow('DHCP_In', 'in', { protocol: 'udp', localport: '68', remoteport: '67' });
    if (this._trying) rules.push(this._trying);
    return rules;
  }

  /** Von „offen“ nach „gesperrt“. Scheitert ein Schritt, wird alles zurückgenommen. */
  async _engage(wanted, current, state) {
    let policy = current || await this._getCurrentPolicy();
    const shut = PROFILES.some(p => blocksOut(policy[p]));
    // Ohne Zustand eines früheren Laufs oder mit einem, der nicht gesperrt hat: Eine Sperre ist die der Person oder der
    // anderen Edition.
    if (!state || state.blocking === false) policy = await this._repairPolicyIfLeftover(policy, { own: !state });
    else policy = this._userPolicy(policy, state.savedPolicy);
    this._savedPolicy = policy;

    try {
      await this._removeAllRules(state);
      this._applied.clear();
      // Zustand VOR jeder Firewall-Änderung persistieren
      await this._writeState({ blocking: false });

      // WICHTIG: Alle Allow-Regeln ZUERST erstellen, DANN Block-Policy setzen.
      // Verhindert Race Condition: Ohne Regeln würde Block-Policy den
      // WireGuard-Tunnel sofort unterbrechen (Keepalives geblockt → Tunnel stirbt).
      for (const rule of wanted) await this._addRule(rule);

      // Regelliste persistieren, bevor die Block-Policy greift
      await this._writeState({ blocking: true });

      // JETZT Block-Policy setzen — alle Regeln sind bereits aktiv
      await this._setPolicy(this._blockPolicyFor(policy), { block: true });
      this.log.info('Firewall default policy set to block');
      await this._writeState({ blocking: true, complete: true });
      this.log.info('Kill-switch enabled');
    } catch (err) {
      this.log.error('Kill-switch activation failed:', err.message);
      try {
        await this._disable({ force: true, rollback: true, wasShut: shut });
      } catch (rollbackErr) {
        this.log.error('Kill-switch rollback failed:', rollbackErr.message);
        err.message += ` (Rollback fehlgeschlagen: ${rollbackErr.message})`;
      }
      throw err;
    }
  }

  /**
   * Er sperrt schon: nur ergänzen, was fehlt oder nicht stimmt. Die Sperre wird dabei nie geöffnet, auch nicht, wenn ein Schritt
   * scheitert. Die Regeln für den Server kommen zuletzt dran, damit der Tunnel nicht verstummt.
   */
  async _complete(wanted, current) {
    const policy = current || await this._look();
    const there = await this._ownRules();
    const names = new Set(wanted.map(r => r.name));
    const isServer = (r) => /_Allow_(?:WG_Endpoint|WG_Endpoint_In|API)$/.test(r.name);
    const wrong = wanted.filter(r => there.get(r.name) !== true || this._applied.get(r.name) !== specOf(r));
    const extra = [...there.keys()].filter(n => !names.has(n));
    const open = PROFILES.filter(p => !blocksOut(policy[p]));
    if (wrong.length + extra.length + open.length === 0) {
      this.log.debug('Kill-switch already active');
      return;
    }

    this.log.warn(`Kill-switch is active, but ${wrong.length} rules are missing or wrong, ${extra.length} too many, ${open.length} profiles open — completing`);
    this._savedPolicy = this._userPolicy(policy, this._savedPolicy);
    await this._writeState({ blocking: true });
    try {
      for (const rule of [...wrong.filter(r => !isServer(r)), ...wrong.filter(isServer)]) {
        if (there.has(rule.name)) await this._deleteRule(rule.name);
        await this._addRule(rule);
      }
      if (open.length > 0) await this._setPolicy(this._blockPolicyFor(this._savedPolicy), { block: true, profiles: open });
    } catch (err) {
      this.log.error('Kill-switch could not be completed, the block stays:', err.message);
      await this._writeState({ blocking: true }).catch(() => {});
      throw err;
    }
    for (const name of extra) {
      try { await this._deleteRule(name); } catch (err) {
        this.log.warn(`Kill-switch: rule ${name} could not be deleted:`, err.message);
        if (err.killed) break;
      }
    }
    await this._writeState({ blocking: true, complete: true });
    this.log.info('Kill-switch completed');
  }

  /**
   * Die Grundeinstellung der Person aus der jetzigen: Was unserer Sperre entspricht, stand vorher in `earlier`; alles andere hat
   * jemand seitdem geändert.
   */
  _userPolicy(current, earlier) {
    if (!earlier) return Object.fromEntries(PROFILES.map(p => [p, blocksOut(current[p]) ? `${current[p].split(',')[0]},allowoutbound` : current[p]]));
    const ours = this._blockPolicyFor(earlier);
    return Object.fromEntries(PROFILES.map(p => {
      const [inNow, outNow] = current[p].split(',');
      const [inBefore, outBefore] = earlier[p].split(',');
      return [p, `${inNow === ours[p].split(',')[0] ? inBefore : inNow},${outNow === 'blockoutbound' ? outBefore : outNow}`];
    }));
  }

  /** Gilt noch alles, was die Zustandsdatei eines früheren Laufs sagt: überall gesperrt, jede Regel da und eingeschaltet? */
  async _stillStands(state) {
    if (!state.savedPolicy || state.blocking === false || state.complete === false || state.rules.length === 0) return false;
    try {
      const policy = await this._getCurrentPolicy();
      const there = await this._ownRules();
      return PROFILES.every(p => blocksOut(policy[p])) && state.rules.every(n => there.get(n) === true);
    } catch (err) {
      this.log.warn('Kill-switch: state of the firewall could not be read:', err.message);
      return false;
    }
  }

  /** `rollback`: aus diesem Lauf heraus, `_blocked` ist genau. `wasShut`: Davor war schon gesperrt, von jemand anderem oder uns. */
  async _disable({ force = false, rollback = false, wasShut = true } = {}) {
    this.otherBlocks = false; // was vom letzten Mal war, kann sich geändert haben
    const state = await this._loadState();
    const savedPolicy = this._savedPolicy || (state && state.savedPolicy) || null;
    // Hat der frühere Lauf noch nicht oder nicht mehr gesperrt, gehört die Grundeinstellung der Person.
    const untouched = !this.enabled && !!state && state.blocking === false;

    if (!force && !this.enabled && !state) {
      // Nichts von uns aktiv — nur evtl. verwaiste Regeln entfernen,
      // die Policy des Benutzers bleibt unangetastet.
      let leftovers = [];
      try { leftovers = await this._listRemovableRuleNames(); } catch (err) {
        this.log.warn('Kill-switch: firewall rules could not be listed:', err.message);
      }
      if (leftovers.length === 0) {
        this.otherBlocks = await this._otherBlocks();
        this.log.debug('Kill-switch not active — nothing to disable');
        return;
      }
    }

    this.log.info('Disabling kill-switch...');
    const errors = [];
    let restored = true;

    try {
      if (untouched) {
        this.log.debug('Firewall default policy was not changed');
      } else if ((this.otherBlocks = wasShut && await this._otherBlocks())) {
        this.log.warn('Kill-switch: the other GateControl edition blocks as well — the default policy stays closed, only the rules of this edition are removed');
      } else {
        await this._openPolicy(savedPolicy);
      }
    } catch (err) {
      restored = false;
      if (state && !this.enabled && !rollback) await this._claim(state);
      errors.push(err);
    }

    // Sperrt es noch, bleiben auch die Regeln: Ohne sie käme nicht einmal der Tunnel durch.
    if (restored) {
      try {
        await this._removeAllRules(state);
      } catch (err) {
        errors.push(err);
      }
      // Beide zugleich (Abmelden, Herunterfahren): Jede hat die andere noch gesehen. Wer seine Regeln zuletzt löscht, findet hier
      // keine mehr und öffnet. Der Zustand geht erst danach: Endet die App dazwischen, räumt der nächste Start auf.
      if (this.otherBlocks && !(this.otherBlocks = await this._otherBlocks())) {
        try { await this._openPolicy(savedPolicy); } catch (err) {
          restored = false;
          if (state) await this._claim(state);
          errors.push(err);
        }
      }
    }

    if (errors.length > 0) {
      const msg = errors.map(e => e.message).join('; ');
      this.log.error('Kill-switch could not be fully disabled:', msg);
      if (restored) {
        // Es sperrt nichts mehr von uns. Gemerkt bleibt nur, dass noch Regeln wegzuräumen sind.
        await this._writeState({ blocking: false }).catch(() => {});
        this._savedPolicy = null;
      }
      throw new Error(`Kill-Switch konnte nicht vollständig deaktiviert werden: ${msg}`);
    }

    await this._clearState();
    this._blocked.clear();
    this._savedPolicy = null;
    this._applied.clear();
    this.log.info('Kill-switch disabled');
  }

  /** Aufräumen eines früheren Laufs ist gescheitert: Welche Profile sperren noch wegen ihm? Im Zweifel alle. */
  async _claim(state) {
    // Auch nach dem Aufräumen gebraucht: Beim nächsten Ausschalten kommt zurück, was vorher galt.
    if (state.savedPolicy) this._savedPolicy = state.savedPolicy;
    try {
      const current = await this._getCurrentPolicy();
      for (const p of PROFILES) if (blocksOut(current[p]) && !(state.savedPolicy && blocksOut(state.savedPolicy[p]))) this._blocked.add(p);
    } catch {
      if (state.blocking === true || state.rules.length > 0) for (const p of PROFILES) this._blocked.add(p);
    }
  }

  /**
   * → { ips, port } | null (die Regel API deckt ihn ab, oder seine Adresse ist noch nicht bekannt); ips: null, wenn es der VPN-Server ist.
   * Gewartet wird nur, wenn es seit dem letzten Mal ein anderer Server ist. Sonst zählt, was schon bekannt ist.
   */
  async _apiServer(serverUrl, vpnHost) {
    try {
      const url = new URL(await serverUrl());
      const port = validatePortStrict(url.port || (url.protocol === 'http:' ? '80' : '443'));
      const host = url.hostname;
      const another = !!this._api && this._api.host !== host;
      if (!this._api || another) this._api = { host, ips: null, at: -Infinity, asked: null };
      if (host === vpnHost.toLowerCase()) return port === '443' ? null : { ips: null, port };
      const known = this._api;
      if (IPV4_RE.test(host)) known.ips = [host];
      else if (Date.now() - known.at >= API_ASK_MS) {
        known.at = Date.now(); // nach einer Frage ohne Antwort auch nicht gleich wieder
        known.asked = Promise.resolve().then(() => this._lookup(host, { family: 4, all: true }))
          .then((found) => { known.ips = found.map((a) => a.address); })
          .catch((err) => this.log.debug(`Kill-switch: the name of the GateControl server cannot be resolved now (${err.code || err.name})`));
      }
      if (another) {
        let timer;
        await Promise.race([known.asked, new Promise((r) => { timer = setTimeout(r, API_WAIT_MS); })]);
        clearTimeout(timer);
      }
      const ips = [...new Set((known.ips || []).filter(ServerAddress.possible))].sort().slice(0, 4);
      return ips.length > 0 ? { ips: ips.join(','), port } : null;
    } catch (err) {
      if (serverUrl) this.log.warn(`Kill-switch: the GateControl server is not let through (${err.code || err.name})`);
      return null;
    }
  }

  async _resolveEndpoint(endpoint) {
    let ips;
    if (endpoint.needsResolve) {
      try {
        ips = await this._addresses.all(endpoint.host);
        this.log.info(`Kill-switch endpoint resolved: ${endpoint.host} -> ${ips.join(', ')}`);
      } catch (err) {
        this.log.error(`Kill-switch DNS resolution failed for ${endpoint.host}: ${err.message}`);
        throw fail(err.reason || 'endpoint', `Kill-Switch: DNS-Auflösung für Endpoint ${endpoint.host} fehlgeschlagen`);
      }
    } else {
      ips = [endpoint.host];
    }
    ips = [...new Set(ips)].sort(); // DNS nennt sie jedes Mal in anderer Reihenfolge
    if (ips.length === 0) throw new Error(`Kill-Switch: Endpoint ${endpoint.host} ohne IPv4-Adresse`);
    for (const ip of ips) {
      validateIp(ip);
      if (ip === '0.0.0.0' || ip === '255.255.255.255') {
        throw new Error(`Kill-Switch: ungültige Endpoint-Adresse ${ip}`);
      }
    }
    return ips;
  }

  // ── Firewall-Policy ─────────────────────────────────────────

  /**
   * Aktuelle Firewall-Policy pro Profil abfragen.
   * @returns {Promise<{domain:string, private:string, public:string}>}
   */
  async _getCurrentPolicy() {
    const policy = {};
    for (const profile of PROFILES) {
      const { stdout } = await this._netsh(['advfirewall', 'show', `${profile}profile`, 'firewallpolicy']);
      const value = parsePolicyOutput(stdout);
      if (!value) {
        throw new Error(`Kill-Switch: Firewall-Policy für Profil "${profile}" konnte nicht gelesen werden`);
      }
      policy[profile] = value;
    }
    return policy;
  }

  /**
   * Policy pro Profil setzen. Versucht alle Profile und wirft danach
   * gesammelt, damit ein fehlschlagendes Profil die anderen nicht blockiert.
   */
  async _setPolicy(policy, { block = false, profiles = PROFILES } = {}) {
    if (!isValidPolicyMap(policy)) {
      throw new Error('Kill-Switch: ungültige Firewall-Policy');
    }
    const errors = [];
    for (const profile of profiles) {
      try {
        await this._netsh(['advfirewall', 'set', `${profile}profile`, 'firewallpolicy', policy[profile]]);
        if (block) this._blocked.add(profile); else this._blocked.delete(profile);
      } catch (err) {
        if (block && err.killed) this._blocked.add(profile);
        errors.push(`${profile}: ${err.message}`);
      }
    }
    if (errors.length > 0) {
      throw new Error(`Firewall-Policy konnte nicht gesetzt werden (${errors.join('; ')})`);
    }
  }

  /** Block-Policy ableiten; "blockinboundalways" des Benutzers bleibt erhalten. */
  _blockPolicyFor(savedPolicy) {
    const block = {};
    for (const profile of PROFILES) {
      const inbound = savedPolicy[profile].split(',')[0];
      block[profile] = `${inbound === 'blockinboundalways' ? 'blockinboundalways' : 'blockinbound'},blockoutbound`;
    }
    return block;
  }

  /**
   * Wenn noch GateControl-Kill-Switch-Regeln vorhanden sind (Absturz einer
   * Version ohne Zustandsdatei), stammt ein "blockoutbound" fast sicher von
   * einem GateControl-Kill-Switch — dann gilt für das Profil
   * "allowoutbound" als ursprüngliche Policy. Als Indiz zählen Regeln
   * JEDER Edition und die Altregeln: Ist z.B. der Kill-Switch der anderen
   * Edition aktiv, darf dessen "blockoutbound" nicht als Policy des
   * Benutzers gesichert werden (sonst bliebe der PC nach dem Deaktivieren
   * beider Kill-Switches offline). `own: false`: eigene Regeln zählen nicht
   * (der Zustand sagt, dass wir nicht gesperrt haben).
   */
  async _repairPolicyIfLeftover(policy, { assumeLeftover = false, own = true } = {}) {
    if (!PROFILES.some(p => policy[p].endsWith(',blockoutbound'))) return policy;
    let leftover = assumeLeftover;
    if (!leftover) {
      try {
        const scan = await this._scanRuleNames();
        leftover = scan.all.some(n => own || !scan.own.includes(n));
      } catch {
        leftover = false;
      }
    }
    if (!leftover) return policy;
    const repaired = {};
    for (const profile of PROFILES) {
      const [inbound, outbound] = policy[profile].split(',');
      repaired[profile] = outbound === 'blockoutbound' ? `${inbound},allowoutbound` : policy[profile];
    }
    this.log.warn('Leftover kill-switch rules found without saved state — assuming outbound was allowed');
    return repaired;
  }

  /** Die Grundeinstellung, wie sie vor der Sperre war */
  async _openPolicy(savedPolicy) {
    if (savedPolicy) {
      await this._setPolicy(savedPolicy);
      this.log.info('Firewall default policy restored');
      return;
    }
    // Keine gesicherte Policy (z.B. Absturz einer alten Version):
    // nur Profile mit "blockoutbound" auf "allowoutbound" zurücksetzen,
    // Eingangs-Policy unverändert lassen.
    const current = await this._getCurrentPolicy();
    const repaired = await this._repairPolicyIfLeftover(current, { assumeLeftover: true });
    if (PROFILES.some(p => repaired[p] !== current[p])) {
      await this._setPolicy(repaired);
      this.log.warn('Firewall policy repaired without saved state (outbound set to allow)');
    }
  }

  /**
   * Sperrt auch die andere Edition, sodass die Grundeinstellung ihr gehört, wenn wir gehen? Nur wenn ihre Regeln da sind, sie
   * selbst da ist und ihr Notausgang auch: Sonst bliebe der PC ohne Ausweg zu. Im Zweifel nicht.
   */
  async _otherBlocks() {
    try {
      if (!this._otherEditionHasExit()) return false;
      const { all, own, legacy } = await this._scanRuleNames();
      if (all.length === own.length + legacy.length) return false;
      const policy = await this._getCurrentPolicy();
      return PROFILES.some(p => blocksOut(policy[p])) && await this._otherEditionPresent() === true;
    } catch (err) {
      this.log.warn('Kill-switch: whether the other edition blocks could not be read:', err && err.message);
      return false;
    }
  }

  // ── Regeln ──────────────────────────────────────────────────

  /**
   * Firewall-Regel hinzufügen (alle Werte validiert)
   */
  async _addRule(rule) {
    const { name, dir, action, protocol, remoteip, remoteport, localip, localport, program } = rule;
    if (!this._ruleNameRe.test(name)) throw new Error(`Ungültiger Regelname: ${name}`);
    if (!['in', 'out'].includes(dir)) throw new Error(`Ungültige Richtung: ${dir}`);
    if (action !== 'allow') throw new Error(`Ungültige Aktion: ${action}`);
    const proto = protocol || 'any';
    if (!['any', 'tcp', 'udp'].includes(proto)) throw new Error(`Ungültiges Protokoll: ${protocol}`);

    const args = ['advfirewall', 'firewall', 'add', 'rule',
      `name=${name}`,
      `dir=${dir}`,
      `action=${action}`,
      `protocol=${proto}`,
    ];

    if (localip) {
      validateIp(localip);
      args.push(`localip=${localip}`);
    }
    if (remoteip) {
      for (const part of String(remoteip).split(',')) {
        if (part.includes('/')) validateCidr(part);
        else validateIp(part);
      }
      args.push(`remoteip=${remoteip}`);
    }
    if (remoteport) {
      args.push(`remoteport=${validatePortStrict(remoteport)}`);
    }
    if (localport) {
      args.push(`localport=${validatePortStrict(localport)}`);
    }

    if (program) args.push(`program=${program}`);

    args.push('enable=yes');

    this.log.debug(`Firewall rule: netsh ${args.join(' ')}`);
    await this._netsh(args);
    this._applied.set(name, specOf(rule));
  }

  /** Der volle Pfad, ohne kurze Namen (C:\\Users\\VORNAM~1, portable App): Die Firewall vergleicht ihn wörtlich. Jedes Mal neu, er kann sich ändern. */
  _program() {
    if (!this._exePath) return null;
    try { return realpathSync.native(this._exePath); } catch (err) {
      this.log.warn(`Kill-switch: the path of the app cannot be read (${err.code || err.name})`);
      return null;
    }
  }

  /** Eine eigene Regel löschen; gibt es den Namen mehrmals, alle. */
  async _deleteRule(name) {
    await this._netsh(['advfirewall', 'firewall', 'delete', 'rule', `name=${name}`]);
    this._applied.delete(name);
  }

  /** Die vorhandenen Regeln dieser Edition: Map Name → eingeschaltet? */
  async _ownRules() {
    const { stdout } = await this._netsh(['advfirewall', 'firewall', 'show', 'rule', 'name=all']);
    return parseRules(stdout, this._ruleNameRe);
  }

  /**
   * Alle Kill-Switch-Regeln aufgeteilt nach Herkunft:
   * own = eigenes Präfix, legacy = altes gemeinsames Präfix,
   * all = zusätzlich die Regeln anderer Editionen.
   */
  async _scanRuleNames() {
    const { stdout } = await this._netsh(['advfirewall', 'firewall', 'show', 'rule', 'name=all']);
    const all = [...new Set(String(stdout || '').match(ANY_KS_RULE_SCAN_RE) || [])];
    return {
      all,
      own: all.filter(n => this._ruleNameRe.test(n)),
      legacy: all.filter(n => this._legacyRuleNameRe.test(n)),
    };
  }

  /** Namen der vorhandenen Regeln dieser Edition */
  async _listRuleNames() {
    return (await this._scanRuleNames()).own;
  }

  /**
   * Dürfen Altregeln "GateControl_KS_*" gelöscht werden?
   *
   * Die Altregeln beider Editionen hießen identisch und tragen kein
   * program=, sind also keiner App zuzuordnen. Sie werden deshalb nur
   * gelöscht, wenn keine andere Edition installiert ist oder läuft — dann
   * können sie nur von dieser App stammen. Ist eine andere Edition
   * vorhanden (oder lässt sich das nicht feststellen), bleiben sie stehen:
   * Sie könnten zu deren aktivem Kill-Switch (Altversion) gehören, und
   * ohne sie würde deren Block-Policy den PC komplett vom Netz trennen.
   * Die übrig bleibenden Allow-Regeln sind dagegen harmlos.
   */
  async _mayRemoveLegacyRules() {
    let present;
    try {
      present = await this._otherEditionPresent();
    } catch (err) {
      this.log.warn('Kill-switch: other GateControl edition could not be detected:', err && err.message);
      present = true;
    }
    if (present !== false) {
      this.log.warn(`Kill-switch: legacy rules "${LEGACY_RULE_PREFIX}_*" left in place — another GateControl edition is installed or running`);
      return false;
    }
    return true;
  }

  /** Eigene Regeln plus Altregeln, sofern diese gelöscht werden dürfen */
  async _listRemovableRuleNames() {
    const { own, legacy } = await this._scanRuleNames();
    if (legacy.length > 0 && await this._mayRemoveLegacyRules()) return [...own, ...legacy];
    return own;
  }

  _knownRuleNames() {
    const p = this.rulePrefix;
    return [
      `${p}_Allow_Loopback`, `${p}_Allow_Loopback_In`,
      `${p}_Allow_WG_Endpoint`, `${p}_Allow_WG_Endpoint_In`,
      `${p}_Allow_API`, `${p}_Allow_API_Server`, `${p}_${TRY_RULE}`,
      `${p}_Allow_VPN_Subnet`, `${p}_Allow_VPN_Out`,
      `${p}_Allow_VPN_DNS`, `${p}_Allow_VPN_DNS_TCP`, `${p}_Allow_VPN_In`,
      `${p}_Allow_DHCP`, `${p}_Allow_DHCP_In`,
      `${p}_Allow_LAN_10_0_0_0_8`, `${p}_Allow_LAN_172_16_0_0_12`, `${p}_Allow_LAN_192_168_0_0_16`,
      `${p}_Allow_LAN_In_10_0_0_0_8`, `${p}_Allow_LAN_In_172_16_0_0_12`, `${p}_Allow_LAN_In_192_168_0_0_16`,
      // Regeln älterer Versionen
      `${p}_Block_All_Out`, `${p}_Block_All_In`,
    ];
  }

  /**
   * Alle Kill-Switch-Regeln dieser Edition entfernen (per Präfix gefunden),
   * dazu Altregeln, sofern _mayRemoveLegacyRules() es erlaubt.
   * Regeln anderer Editionen werden nie angefasst.
   * Wirft, wenn danach noch zu löschende Regeln vorhanden sind.
   */
  async _removeAllRules(state = null) {
    let listed = null;
    try {
      listed = await this._listRemovableRuleNames();
    } catch (err) {
      this.log.error('Kill-switch: firewall rules could not be listed, deleting known names:', err.message);
    }

    let names;
    if (listed) {
      names = listed;
    } else {
      names = [...new Set([
        ...this._knownRuleNames(),
        ...this._applied.keys(),
        ...((state && state.rules) || []),
      ])];
    }
    const removingLegacy = names.some(n => this._legacyRuleNameRe.test(n));
    names = names.filter(n => this._ruleNameRe.test(n) || (listed && this._legacyRuleNameRe.test(n)));
    if (names.length === 0) return;

    const failures = [];
    for (const name of names) {
      try {
        await this._deleteRule(name);
      } catch (err) {
        // netsh antwortet nicht: nicht auf jede weitere Regel genauso lange warten
        if (err.killed) throw new Error(`Firewall-Regeln konnten nicht entfernt werden: ${err.message}`, { cause: err });
        failures.push({ name, err });
      }
    }

    if (!listed) {
      // Ohne Liste ist "Regel nicht vorhanden" nicht von echten Fehlern zu
      // unterscheiden — nur protokollieren.
      // Haben wir welche angelegt oder ein früherer Lauf vielleicht, bleibt das gemerkt: Sie können noch da sein.
      const ours = failures.filter(f => state || this._applied.has(f.name));
      if (ours.length > 0) throw new Error(`Firewall-Regeln konnten nicht entfernt werden: ${ours.map(f => f.name).join(', ')} (${ours[0].err.message})`);
      if (failures.length > 0) {
        this.log.debug(`Kill-switch: ${failures.length} rule deletions reported errors (rules may not exist)`);
      }
      return;
    }

    let remaining;
    try {
      const scan = await this._scanRuleNames();
      remaining = removingLegacy ? [...scan.own, ...scan.legacy] : scan.own;
    } catch (err) {
      this.log.error('Kill-switch: rule removal could not be verified:', err.message);
      if (failures.length > 0) throw new Error(`Firewall-Regeln konnten nicht entfernt werden: ${failures.map(f => f.name).join(', ')} (${failures[0].err.message})`, { cause: err });
      return;
    }
    if (remaining.length > 0) {
      const detail = failures.map(f => `${f.name}: ${f.err.message}`).join('; ');
      throw new Error(`Firewall-Regeln konnten nicht entfernt werden: ${remaining.join(', ')}${detail ? ` (${detail})` : ''}`);
    }
  }

  // ── Zustandsdatei ───────────────────────────────────────────

  _stateFilePath() {
    if (this._stateFileOption === undefined) this._stateFileOption = defaultStateFile();
    return this._stateFileOption || null;
  }

  /**
   * @returns {Promise<null|{savedPolicy: object|null, rules: string[], specs: object, blocking?: boolean, complete?: boolean}>}
   *   null = keine Zustandsdatei; eine unlesbare Datei gilt als "aktiv,
   *   Policy unbekannt", damit trotzdem aufgeräumt wird.
   */
  async _loadState() {
    const file = this._stateFilePath();
    if (!file) return null;
    let raw;
    try {
      raw = await fs.readFile(file, 'utf-8');
    } catch (err) {
      if (err.code === 'ENOENT') return null;
      this.log.error('Kill-switch state file could not be read:', err.message);
      return { savedPolicy: null, rules: [], specs: {} };
    }
    try {
      const data = JSON.parse(raw);
      return {
        savedPolicy: isValidPolicyMap(data && data.savedPolicy) ? data.savedPolicy : null,
        rules: Array.isArray(data && data.rules)
          ? data.rules.filter(n => typeof n === 'string' && this._ruleNameRe.test(n))
          : [],
        // nur zum Vergleichen, nie für einen Aufruf
        specs: data && data.specs && typeof data.specs === 'object' ? data.specs : {},
        // fehlen in Dateien älterer Versionen
        ...(typeof (data && data.blocking) === 'boolean' ? { blocking: data.blocking } : {}),
        ...(typeof (data && data.complete) === 'boolean' ? { complete: data.complete } : {}),
      };
    } catch (err) {
      this.log.error('Kill-switch state file is corrupt:', err.message);
      return { savedPolicy: null, rules: [], specs: {} };
    }
  }

  /** `blocking`: die Sperre gilt oder kommt gleich; `complete`: alles ist gesetzt. */
  async _writeState({ blocking, complete = false }) {
    const file = this._stateFilePath();
    if (!file) return;
    const data = {
      version: STATE_VERSION,
      engaged: true,
      savedPolicy: this._savedPolicy,
      rules: [...this._applied.keys()],
      specs: Object.fromEntries(this._applied),
      blocking,
      complete,
      updatedAt: new Date().toISOString(),
    };
    await fs.mkdir(path.dirname(file), { recursive: true });
    const tmp = `${file}.tmp`;
    await fs.writeFile(tmp, JSON.stringify(data, null, 2), 'utf-8');
    await fs.rename(tmp, file);
  }

  async _clearState() {
    const file = this._stateFilePath();
    if (!file) return;
    try {
      await fs.unlink(file);
    } catch (err) {
      if (err.code !== 'ENOENT') {
        this.log.warn('Kill-switch state file could not be removed:', err.message);
      }
    }
  }

  // ── Netzwerk-Helfer ─────────────────────────────────────────

  /**
   * Lokale Netzwerk-Subnetze ermitteln (physische Interfaces, nicht VPN)
   * Gibt CIDR-Notationen zurück für alle nicht-internen, nicht-privaten Subnetze
   */
  _getLocalSubnets(vpnLocalIp) {
    const subnets = [];
    const interfaces = this._networkInterfaces ? this._networkInterfaces() : os.networkInterfaces();
    const privateRanges = [
      { start: 0x0A000000, end: 0x0AFFFFFF },   // 10.0.0.0/8
      { start: 0xAC100000, end: 0xAC1FFFFF },   // 172.16.0.0/12
      { start: 0xC0A80000, end: 0xC0A8FFFF },   // 192.168.0.0/16
      { start: 0x7F000000, end: 0x7FFFFFFF },   // 127.0.0.0/8
      { start: 0xA9FE0000, end: 0xA9FEFFFF },   // 169.254.0.0/16 (APIPA)
    ];

    for (const [, addrs] of Object.entries(interfaces || {})) {
      for (const addr of addrs || []) {
        if (addr.family !== 'IPv4' && addr.family !== 4) continue;
        if (addr.internal) continue;
        if (addr.address === vpnLocalIp) continue;
        if (!IPV4_RE.test(addr.address || '') || !IPV4_RE.test(addr.netmask || '')) continue;

        const ipNum = this._ipToNum(addr.address);
        const isPrivate = privateRanges.some(r => ipNum >= r.start && ipNum <= r.end);
        if (isPrivate) continue; // Already covered by LAN rules / not routable

        // Calculate subnet from IP and netmask
        const maskNum = this._ipToNum(addr.netmask);
        let prefix = this._maskToPrefix(maskNum);

        // Öffentliche Subnetze auf /24 begrenzen.
        // Windows/OVH meldet oft /8 für öffentliche IPs — das würde
        // Millionen von IPs außerhalb des VPN erlauben und den
        // Kill-Switch wirkungslos machen.
        if (prefix < 24) prefix = 24;
        const cappedMask = (0xFFFFFFFF << (32 - prefix)) >>> 0;
        const networkNum = (ipNum & cappedMask) >>> 0;
        const networkIp = this._numToIp(networkNum);
        const cidr = `${networkIp}/${prefix}`;

        if (!subnets.includes(cidr)) {
          subnets.push(cidr);
        }
      }
    }
    return subnets;
  }

  _ipToNum(ip) {
    const parts = ip.split('.').map(Number);
    return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
  }

  _numToIp(num) {
    return [(num >>> 24) & 0xFF, (num >>> 16) & 0xFF, (num >>> 8) & 0xFF, num & 0xFF].join('.');
  }

  _maskToPrefix(maskNum) {
    let bits = 0;
    let m = maskNum;
    while (m & 0x80000000) { bits++; m = (m << 1) >>> 0; }
    return bits;
  }

  /**
   * Config parsen für Endpoint-Extraktion (mit Validierung)
   */
  _parseConfig(content) {
    let endpoint = null;
    let vpnSubnet = null;
    let vpnLocalIp = null;

    const PORT_RE = /^\d{1,5}$/;
    // Hostname (RFC 1123) oder IPv4-Literal — nichts anderes wird übernommen
    const HOST_RE = /^(?=.{1,253}$)[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*\.?$/;

    for (const line of content.split('\n')) {
      const trimmed = line.trim();

      const epMatch = trimmed.match(/^Endpoint\s*=\s*(.+):(\d+)$/i);
      if (epMatch) {
        const host = epMatch[1].trim();
        const port = epMatch[2].trim();
        if (PORT_RE.test(port) && (IPV4_RE.test(host) || HOST_RE.test(host))) {
          // Accept both IP literals and hostnames — hostname resolution
          // happens in enable() before the endpoint is used for firewall rules.
          endpoint = { host, port, needsResolve: !IPV4_RE.test(host) };
        }
      }

      const addrMatch = trimmed.match(/^Address\s*=\s*(.+)$/i);
      if (addrMatch) {
        const cidr = addrMatch[1].trim().split(',')[0].trim();
        const parts = cidr.split('/');
        if (parts.length === 2 && IPV4_RE.test(parts[0]) && /^\d{1,2}$/.test(parts[1])) {
          vpnLocalIp = parts[0];
          let mask = parseInt(parts[1], 10);
          if (mask >= 0 && mask <= 32) {
            // /32 ist eine Host-Adresse, nicht das VPN-Subnetz.
            // WireGuard vergibt /32 an Clients, das Subnetz ist aber /24.
            // Ohne Erweiterung würden DNS-Regeln nur die eigene IP abdecken,
            // nicht den DNS-Server (z.B. 10.8.0.1).
            if (mask > 24) mask = 24;
            const maskNum = mask === 0 ? 0 : (0xFFFFFFFF << (32 - mask)) >>> 0;
            const network = (this._ipToNum(parts[0]) & maskNum) >>> 0;
            vpnSubnet = `${this._numToIp(network)}/${mask}`;
          }
        }
      }
    }

    return { endpoint, vpnSubnet, vpnLocalIp };
  }
}

KillSwitch.parsePolicyOutput = parsePolicyOutput;
KillSwitch.parseRules = parseRules;
KillSwitch.STATE_FILE_NAME = STATE_FILE_NAME;
KillSwitch.LEGACY_RULE_PREFIX = LEGACY_RULE_PREFIX;
KillSwitch.rulePrefixFor = editions.killSwitchRulePrefix;

module.exports = KillSwitch;
