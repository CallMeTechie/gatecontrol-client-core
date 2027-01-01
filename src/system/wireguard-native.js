/**
 * GateControl – WireGuard Native Service (Core)
 *
 * Verwaltet WireGuard-Tunnel direkt über wireguard-nt (wireguard.dll)
 * und wintun (wintun.dll) via koffi FFI. Keine externe WireGuard-
 * Installation erforderlich.
 *
 * DLL path resolution:
 * 1. Explicit `resourcesPath` option passed to constructor
 * 2. Electron app.isPackaged detection (original behavior)
 * 3. Core package's own resources/bin/ directory (fallback)
 */

const koffi = require('koffi');
const path = require('path');
const dgram = require('dgram');
const dns = require('dns').promises;
const { execFile } = require('child_process');
const { promisify } = require('util');
const { systemExe, powershellEnv, PS_MODULES } = require('../utils/windows-paths');

const execFileAsync = promisify(execFile);

const { validateIp, validateCidr, validateInt, validateIfaceName, IPV4_RE } = require('../utils/validation');
const { validateWgConfig } = require('@callmetechie/gatecontrol-config-hash');
const tunnelConfig = require('../utils/tunnel-config');
const ServerAddress = require('./server-address');

// Ein hängendes Programm darf Verbinden und Trennen nicht aufhalten.
const PROGRAM_TIMEOUT_MS = 30000;

/** Fehler mit fester Kennung für die Schnittstelle (index.js). */
const fail = (reason, message) => Object.assign(new Error(message), { reason });

// Shell-safe netsh execution via execFile (no shell, argument array)
function netsh(...args) {
  return execFileAsync(systemExe('netsh'), args, { timeout: PROGRAM_TIMEOUT_MS });
}

// ── Adapter State Enum ──────────────────────────────────────
const WIREGUARD_STATE_DOWN = 0;
const WIREGUARD_STATE_UP = 1;

// ── Interface/Peer Flags ────────────────────────────────────
const WIREGUARD_INTERFACE_HAS_PUBLIC_KEY = (1 << 0);
const WIREGUARD_INTERFACE_HAS_PRIVATE_KEY = (1 << 1);
const WIREGUARD_INTERFACE_HAS_LISTEN_PORT = (1 << 2);
const WIREGUARD_INTERFACE_REPLACE_PEERS = (1 << 3);

const WIREGUARD_PEER_HAS_PUBLIC_KEY = (1 << 0);
const WIREGUARD_PEER_HAS_PRESHARED_KEY = (1 << 1);
const WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE = (1 << 2);
const WIREGUARD_PEER_HAS_ENDPOINT = (1 << 3);
const WIREGUARD_PEER_REPLACE_ALLOWED_IPS = (1 << 5);

// ── SOCKADDR_IN (IPv4 Endpoint) ─────────────────────────────
// 16 bytes: family(2) + port(2) + addr(4) + padding(8)
const SOCKADDR_IN_SIZE = 16;

// ── SOCKADDR_INET union size (covers both IPv4 and IPv6) ────
const SOCKADDR_INET_SIZE = 28;

// ── Struct sizes (ALIGNED(8), natural alignment with padding) ─
// WireGuardInterface: Flags(4) + ListenPort(2) + PrivateKey(32) + PublicKey(32)
//   + pad(2) + PeersCount(4) + pad(4) = 80
const WG_INTERFACE_SIZE = 80;

// WireGuardPeer: Flags(4) + Reserved(4) + PublicKey(32) + PresharedKey(32)
//   + PersistentKeepalive(2) + pad(2) + Endpoint(28) + TxBytes(8) + RxBytes(8)
//   + LastHandshake(8) + AllowedIPsCount(4) + pad(4) = 136
const WG_PEER_SIZE = 136;

// WireGuardAllowedIP: Address(16) + AddressFamily(2) + Cidr(1) + pad(1) + Flags(4) = 24
const WG_ALLOWED_IP_SIZE = 24;

/** Eine IPv4-Adresse, die durch den Tunnel geht, nicht die eigene: am liebsten im Netz der eigenen. → string | null */
function addressInside(allowedIps, own) {
  const num = (ip) => ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
  const text = (n) => [24, 16, 8, 0].map((s) => Math.floor(n / 2 ** s) % 256).join('.');
  const me = String(own || '').split(',')[0].trim().split('/')[0];
  const nets = String(allowedIps || '').split(',').map((s) => s.trim().split('/')).filter(([ip]) => IPV4_RE.test(ip))
    .map(([ip, bits = '32']) => { const size = 2 ** (32 - Number(bits)); return { from: Math.floor(num(ip) / size) * size, size }; });
  const inside = (n) => nets.some((net) => n >= net.from && n < net.from + net.size);
  const mine = IPV4_RE.test(me) ? num(me) : null;
  const near = mine === null ? [] : [Math.floor(mine / 256) * 256 + 1, Math.floor(mine / 256) * 256 + 2].filter(inside);
  const any = nets.flatMap((net) => (net.size === 1 ? [net.from] : [net.from + 1, net.from + 2]));
  const found = [...near, ...any].find((n) => n !== mine);
  return found === undefined ? null : text(found);
}

class WireGuardNative {
  /**
   * @param {object} log - electron-log compatible logger
   * @param {object} [options]
   * @param {string} [options.resourcesPath] - Path to directory containing bin/wireguard.dll.
   *   If not provided, falls back to Electron's app.isPackaged detection,
   *   then to the core package's own resources/ directory.
   * @param {object} [options.addresses] - ServerAddress (server-address.js), shared with the kill switch
   */
  constructor(log, options = {}) {
    this.log = log;
    this.tunnelName = 'gatecontrol0';
    this.adapter = null;
    this.lib = null;
    this._queue = Promise.resolve(); // Verbinden und Trennen nacheinander
    this._turns = new Set();         // wartende und laufende Verbinden
    this._turn = null;               // das laufende Verbinden

    this._resourcesPath = options.resourcesPath || null;
    this._addresses = options.addresses || new ServerAddress({ log });
    this._loadLibrary();
  }

  /**
   * Resolve the resources path for DLL loading.
   * Priority: explicit option > Electron detection > core fallback
   */
  _resolveResourcesPath() {
    if (this._resourcesPath) {
      return this._resourcesPath;
    }

    // Try Electron detection
    try {
      const { app } = require('electron');
      return app.isPackaged
        ? path.join(process.resourcesPath, 'resources')
        : path.join(__dirname, '..', '..', 'resources');
    } catch {
      // Not in Electron context — use core's own resources
      return path.join(__dirname, '..', '..', 'resources');
    }
  }

  /**
   * wireguard.dll laden und Funktionen binden
   */
  _loadLibrary() {
    const resourcesPath = this._resolveResourcesPath();
    const dllPath = path.join(resourcesPath, 'bin', 'wireguard.dll');

    try {
      this.lib = koffi.load(dllPath);
      this.log.info(`wireguard.dll loaded: ${dllPath}`);
    } catch (err) {
      this.log.error(`wireguard.dll could not be loaded: ${err.message}`);
      throw fail('dll', `WireGuard-DLL nicht gefunden: ${dllPath}`);
    }

    // ── Funktionen binden ──────────────────────────────────
    // Der Adapter ist ein opaker Pointer (void*), ohne eigenen Typ: Einen benannten nimmt koffi je Prozess nur einmal an.
    this._createAdapter = this.lib.func(
      'void* __stdcall WireGuardCreateAdapter(const char16_t*, const char16_t*, void*)'
    );

    this._closeAdapter = this.lib.func(
      'void __stdcall WireGuardCloseAdapter(void*)'
    );

    this._getAdapterState = this.lib.func(
      'bool __stdcall WireGuardGetAdapterState(void*, _Out_ int*)'
    );

    this._setAdapterState = this.lib.func(
      'bool __stdcall WireGuardSetAdapterState(void*, int)'
    );

    this._setConfiguration = this.lib.func(
      'bool __stdcall WireGuardSetConfiguration(void*, const void*, uint32_t)'
    );

    this._getConfiguration = this.lib.func(
      'bool __stdcall WireGuardGetConfiguration(void*, void*, _Inout_ uint32_t*)'
    );
  }

  // ── Config Parsing ──────────────────────────────────────────

  /**
   * WireGuard .conf Datei parsen
   */
  _parseConfig(content) {
    const config = {
      privateKey: null,
      address: null,
      dns: null,
      mtu: null,
      peers: [],
    };

    let currentSection = null;
    let currentPeer = null;

    for (const line of content.split('\n')) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith('#')) continue;

      if (trimmed === '[Interface]') {
        currentSection = 'interface';
        continue;
      }
      if (trimmed === '[Peer]') {
        currentSection = 'peer';
        currentPeer = {};
        config.peers.push(currentPeer);
        continue;
      }

      const match = trimmed.match(/^(\w+)\s*=\s*(.+)$/);
      if (!match) continue;

      const [, key, value] = match;

      if (currentSection === 'interface') {
        if (key === 'PrivateKey') config.privateKey = value.trim();
        if (key === 'Address') config.address = value.trim();
        if (key === 'DNS') config.dns = value.trim();
        if (key === 'MTU') config.mtu = parseInt(value.trim(), 10);
      }

      if (currentSection === 'peer' && currentPeer) {
        currentPeer[key] = value.trim();
      }
    }

    return config;
  }

  /**
   * Base64 Key -> 32-Byte Buffer
   */
  _decodeKey(base64Key) {
    const buf = Buffer.from(base64Key, 'base64');
    if (buf.length !== 32) {
      throw new Error(`Ungültiger Key: erwartet 32 Bytes, bekam ${buf.length}`);
    }
    return buf;
  }

  /**
   * Endpoint-String (host:port) -> SOCKADDR_IN Buffer (28 Bytes)
   * Resolves hostnames to IPv4 addresses if needed
   */
  async _encodeEndpoint(endpointStr) {
    const buf = Buffer.alloc(SOCKADDR_INET_SIZE, 0);

    if (!endpointStr || endpointStr === '(none)') return buf;

    const match = endpointStr.match(/^(.+):(\d+)$/);
    if (!match) return buf;

    let [, host, portStr] = match;
    const port = parseInt(portStr, 10);

    // Resolve hostname to IP if not already an IPv4 address
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) {
      try {
        const address = await this._wait(() => this._addresses.choose(host));
        this.log.info(`Endpoint resolved: ${host} -> ${address}`);
        this._serverIp = { host, address };
        host = address;
      } catch (err) {
        this._complain('error', err, `DNS resolution failed for ${host}: ${err.message}`);
        return buf;
      }
    }

    // AF_INET = 2
    buf.writeUInt16LE(2, 0); // sin_family
    buf.writeUInt16BE(port, 2); // sin_port (network byte order)

    // IPv4-Adresse schreiben
    const parts = host.split('.');
    for (let i = 0; i < 4; i++) {
      buf.writeUInt8(parseInt(parts[i], 10), 4 + i);
    }

    return buf;
  }

  /**
   * AllowedIPs String -> Array von Buffers (je WG_ALLOWED_IP_SIZE Bytes)
   */
  _encodeAllowedIPs(allowedIPsStr) {
    const ips = allowedIPsStr.split(',').map(s => s.trim()).filter(Boolean);
    const buffers = [];

    for (const ipCidr of ips) {
      // 24 bytes: Address(16) + AddressFamily(2) + Cidr(1) + pad(1) + Flags(4)
      const buf = Buffer.alloc(WG_ALLOWED_IP_SIZE, 0);
      const [addr, cidrStr] = ipCidr.split('/');
      const cidr = parseInt(cidrStr || '32', 10);

      if (addr.includes(':')) {
        // IPv6: AF_INET6 = 23
        const groups = this._expandIPv6(addr);
        for (let i = 0; i < 8; i++) {
          buf.writeUInt16BE(groups[i], i * 2);
        }
        buf.writeUInt16LE(23, 16); // AddressFamily
        buf.writeUInt8(cidr, 18); // Cidr
      } else {
        // IPv4: AF_INET = 2
        const parts = addr.split('.');
        for (let i = 0; i < 4; i++) {
          buf.writeUInt8(parseInt(parts[i], 10), i);
        }
        buf.writeUInt16LE(2, 16); // AddressFamily
        buf.writeUInt8(cidr, 18); // Cidr
      }

      buffers.push(buf);
    }

    return buffers;
  }

  /**
   * Expand IPv6 address (handle :: shorthand) -> array of 8 uint16 groups
   */
  _expandIPv6(addr) {
    const groups = new Array(8).fill(0);
    if (addr === '::') return groups;

    const sides = addr.split('::');
    const left = sides[0] ? sides[0].split(':').map(g => parseInt(g, 16)) : [];
    const right = sides.length > 1 && sides[1] ? sides[1].split(':').map(g => parseInt(g, 16)) : [];

    for (let i = 0; i < left.length; i++) groups[i] = left[i];
    for (let i = 0; i < right.length; i++) groups[8 - right.length + i] = right[i];

    return groups;
  }

  /**
   * Parsed config -> Binärer Buffer für WireGuardSetConfiguration
   */
  async _buildConfigBuffer(parsed) {
    const peerBuffers = [];

    for (const peer of parsed.peers) {
      const allowedIPs = this._encodeAllowedIPs(peer.AllowedIPs || '0.0.0.0/0');

      const peerBuf = Buffer.alloc(WG_PEER_SIZE, 0);
      let flags = WIREGUARD_PEER_HAS_PUBLIC_KEY | WIREGUARD_PEER_REPLACE_ALLOWED_IPS;
      let offset = 0;

      if (peer.Endpoint) {
        flags |= WIREGUARD_PEER_HAS_ENDPOINT;
      }

      if (peer.PresharedKey) {
        flags |= WIREGUARD_PEER_HAS_PRESHARED_KEY;
      }

      const keepalive = parseInt(peer.PersistentKeepalive || '0', 10);
      if (keepalive > 0) {
        flags |= WIREGUARD_PEER_HAS_PERSISTENT_KEEPALIVE;
      }

      // Flags (4 bytes)
      peerBuf.writeUInt32LE(flags, offset); offset += 4;
      // Reserved (4 bytes)
      offset += 4;
      // PublicKey (32 bytes)
      this._decodeKey(peer.PublicKey).copy(peerBuf, offset); offset += 32;
      // PresharedKey (32 bytes)
      if (peer.PresharedKey) {
        this._decodeKey(peer.PresharedKey).copy(peerBuf, offset);
      }
      offset += 32;
      // PersistentKeepalive (2 bytes)
      peerBuf.writeUInt16LE(keepalive, offset); offset += 2;
      // Padding (2 bytes)
      offset += 2;
      // Endpoint (SOCKADDR_INET, 28 bytes)
      (await this._encodeEndpoint(peer.Endpoint)).copy(peerBuf, offset); offset += SOCKADDR_INET_SIZE;
      // TxBytes (8), RxBytes (8), LastHandshake (8) — all zero for set
      offset += 24;
      // AllowedIPsCount (4 bytes)
      peerBuf.writeUInt32LE(allowedIPs.length, offset); offset += 4;

      peerBuffers.push({ header: peerBuf, allowedIPs });
    }

    // Interface Header (80 bytes, ALIGNED(8))
    const ifaceBuf = Buffer.alloc(WG_INTERFACE_SIZE, 0);
    let ifaceFlags = WIREGUARD_INTERFACE_HAS_PRIVATE_KEY | WIREGUARD_INTERFACE_REPLACE_PEERS;
    let offset = 0;

    // Flags (4 bytes)
    ifaceBuf.writeUInt32LE(ifaceFlags, offset); offset += 4;
    // ListenPort (2 bytes) — 0 = random
    offset += 2;
    // PrivateKey (32 bytes)
    this._decodeKey(parsed.privateKey).copy(ifaceBuf, offset); offset += 32;
    // PublicKey (32 bytes) — derived automatically, leave zero
    offset += 32;
    // Padding (2 bytes)
    offset += 2;
    // PeersCount (4 bytes)
    ifaceBuf.writeUInt32LE(parsed.peers.length, offset); offset += 4;

    // Gesamtbuffer zusammenbauen
    const parts = [ifaceBuf];
    for (const { header, allowedIPs } of peerBuffers) {
      parts.push(header);
      for (const aip of allowedIPs) {
        parts.push(aip);
      }
    }

    return Buffer.concat(parts);
  }

  // ── File I/O ────────────────────────────────────────────────

  /**
   * Konfigurationsdatei schreiben
   */
  async writeConfig(configPath, content) {
    await tunnelConfig.writeConfig(configPath, content);
    this.log.info(`Config written: ${configPath}`);
  }

  /**
   * Konfigurationsdatei lesen
   */
  async readConfig(configPath) {
    return tunnelConfig.readConfig(configPath);
  }

  // ── Tunnel Lifecycle ────────────────────────────────────────

  /**
   * Verbinden und Trennen laufen nacheinander. Ein Trennen bricht jedes Verbinden ab, das vorher kam: Es endet dann mit
   * „aborted“, spätestens nach dem Schritt, der gerade läuft.
   */
  _serial(fn) {
    const run = this._queue.then(fn, fn);
    this._queue = run.catch(() => {});
    return run;
  }

  _newTurn() {
    const turn = { gone: false, stop: null, stopped: null };
    turn.stopped = new Promise((_resolve, reject) => {
      turn.stop = () => { turn.gone = true; reject(fail('aborted', 'Verbinden abgebrochen')); };
    });
    turn.stopped.catch(() => {}); // meist wartet niemand darauf
    return turn;
  }

  /** Hat inzwischen jemand getrennt, endet das laufende Verbinden hier. */
  _still() {
    if (this._turn && this._turn.gone) throw fail('aborted', 'Verbinden abgebrochen');
  }

  /** Auf etwas warten, das nichts verändert (Namen, Abfragen): Ein Trennen beendet das Warten sofort. */
  async _wait(start) {
    this._still();
    const result = await (this._turn ? Promise.race([start(), this._turn.stopped]) : start());
    this._still();
    return result;
  }

  /** Ins Protokoll, was nicht ging; dass jemand getrennt hat, ist kein Fehler. */
  _complain(level, err, text) {
    if (!err || err.reason !== 'aborted') this.log[level](text);
  }

  /** netsh beim Verbinden: angefangen wird nur, solange niemand getrennt hat. */
  async _do(...args) {
    this._still();
    await netsh(...args);
  }

  /**
   * Tunnel verbinden
   * @param {string|(() => Promise<string|null>)} from - Pfad der Konfiguration oder wer sie liefert
   * @param {string|null|(() => Promise<string|null>)} [splitTunnelRoutes] - Netze und Namen, je Zeile einer, oder wer sie liefert;
   *   null: was die Konfiguration sagt
   */
  connect(from, splitTunnelRoutes = null) {
    const turn = this._newTurn();
    this._turns.add(turn);
    return this._serial(async () => {
      this._turn = turn;
      try {
        await this._connect(from, splitTunnelRoutes);
      } finally {
        this._turn = null;
        this._turns.delete(turn);
      }
    });
  }

  async _connect(from, splitTunnelRoutes) {
    this._still();
    if (!from) throw fail('off', 'Kein Konfigurationspfad angegeben');

    const content = await this._wait(() => (typeof from === 'function' ? from() : this.readConfig(from)));
    if (!content) throw fail('off', typeof from === 'function' ? 'Keine WireGuard-Konfiguration' : `Konfigurationsdatei nicht gefunden: ${from}`);
    const routes = typeof splitTunnelRoutes === 'function' ? await this._wait(splitTunnelRoutes) : splitTunnelRoutes;

    // Fail-closed: validate raw config text before bringing up the tunnel.
    const validation = validateWgConfig(content);
    if (!validation.ok) {
      throw fail('bad_config', 'Invalid WireGuard config: ' + validation.errors.join(', '));
    }
    if (validation.warnings && validation.warnings.length > 0) {
      this.log.warn(`WireGuard config warnings: ${validation.warnings.join(', ')}`);
    }

    const parsed = this._parseConfig(content);
    if (!parsed.privateKey) throw fail('bad_config', 'PrivateKey fehlt in der Konfiguration');
    if (parsed.peers.length === 0) throw fail('bad_config', 'Kein Peer in der Konfiguration');

    // Ab hier gibt es den bisherigen Tunnel nicht mehr. Die Route zu seinem Server bleibt, bis feststeht, ob der neue sie braucht.
    const before = this._endpointRoute || null;
    const replaces = !!this.adapter || !!before;
    this._endpointRoute = null;
    if (this.adapter) {
      try {
        this._closeAdapter(this.adapter);
      } catch { /* ok */ }
      this.adapter = null;
    }

    try {
      // Adapter erstellen
      this.log.info(`Creating WireGuard adapter: ${this.tunnelName}`);
      const nameUtf16 = Buffer.from(this.tunnelName + '\0', 'utf16le');
      const typeUtf16 = Buffer.from('GateControl\0', 'utf16le');

      this.adapter = this._createAdapter(nameUtf16, typeUtf16, null);
      if (!this.adapter) {
        throw new Error('WireGuard-Adapter konnte nicht erstellt werden (Admin-Rechte?)');
      }

      this.log.info('Adapter created, applying configuration...');
      await this._bringUp(parsed, routes);
      this._still();
    } catch (err) {
      // Ein halber Tunnel gilt als keiner: Adapter zu, angefangene Routen weg, auch die vom Tunnel davor.
      const now = this._endpointRoute;
      if (this.adapter || replaces) await this._disconnect().catch(() => {});
      if (before && !(now && now.endpointIP === before.endpointIP)) await this._deleteEndpointRoute(before);
      throw err;
    }
    if (before && !(this._endpointRoute && this._endpointRoute.endpointIP === before.endpointIP)) await this._deleteEndpointRoute(before);

    this.log.info('Tunnel connection established');
  }

  async _deleteEndpointRoute({ endpointIP, ifIndex }) {
    try {
      await netsh('interface', 'ip', 'delete', 'route', `${validateIp(endpointIP)}/32`, `interface=${validateInt(ifIndex)}`);
      this.log.info(`Endpoint route removed: ${endpointIP}`);
    } catch { /* Route ggf. schon weg */ }
  }

  /** Der Adapter ist da: Konfiguration setzen, einschalten, Adresse, DNS und Routen. */
  async _bringUp(parsed, splitTunnelRoutes) {
    this._serverIp = null;
    let configBuffer;
    try {
      configBuffer = await this._buildConfigBuffer(parsed);
      if (parsed.address) validateIp(parsed.address.split(',')[0].trim().split('/')[0]);
    } catch (err) {
      throw Object.assign(err, { reason: err.reason || 'bad_config' });
    }
    this._still();
    const success = this._setConfiguration(this.adapter, configBuffer, configBuffer.length);
    if (!success) {
      this._closeAdapter(this.adapter);
      this.adapter = null;
      throw new Error('WireGuard-Konfiguration konnte nicht gesetzt werden');
    }

    const stateSet = this._setAdapterState(this.adapter, WIREGUARD_STATE_UP);
    if (!stateSet) {
      this._closeAdapter(this.adapter);
      this.adapter = null;
      throw new Error('WireGuard-Adapter konnte nicht aktiviert werden');
    }

    await this._configureNetwork(parsed, splitTunnelRoutes);
    this._firstPacket(parsed);
  }

  /**
   * WireGuard fragt den Server erst, wenn etwas durch den Tunnel will. Ohne PersistentKeepalive kann das dauern, und bis dahin
   * sähe es aus, als antworte er nicht. Deshalb ein leeres Paket an eine Adresse im VPN; ob sie jemandem gehört, ist gleich.
   */
  _firstPacket(parsed) {
    const peer = parsed.peers[0];
    if (parseInt(peer.PersistentKeepalive || '0', 10) > 0) return;
    const to = addressInside(peer.AllowedIPs, parsed.address);
    if (!to) return;
    const socket = dgram.createSocket('udp4');
    const close = () => { try { socket.close(); } catch { /* schon zu */ } };
    socket.on('error', close);
    socket.send(Buffer.alloc(1), 9, to, () => {}); // 9: discard
    // noch einmal, falls die Route gerade erst entsteht; dann wiederholt WireGuard selbst
    setTimeout(() => { try { socket.send(Buffer.alloc(1), 9, to, close); } catch { /* schon zu */ } }, 1500).unref?.();
  }

  /**
   * IP-Adresse und DNS über netsh konfigurieren
   */
  async _configureNetwork(parsed, splitTunnelRoutes = null) {
    if (!parsed.address) return;

    const addrParts = parsed.address.split(',')[0].trim().split('/');
    const ip = validateIp(addrParts[0]);
    const cidr = parseInt(addrParts[1] || '24', 10);
    const mask = this._cidrToMask(cidr);
    const ifName = validateIfaceName(this.tunnelName);

    this.log.info(`Configuring network: ${ip}/${cidr}`);

    try {
      await this._do('interface', 'ip', 'set', 'address', ifName, 'static', ip, mask);
    } catch (err) {
      this._complain('warn', err, `IP configuration failed: ${err.message}`);
    }

    // DNS auf VPN-Interface setzen
    {
      let dnsServers = [];
      if (parsed.dns) {
        dnsServers = parsed.dns.split(',').map(s => s.trim()).filter(s => IPV4_RE.test(s));
      }
      // Fallback: VPN gateway IP (dnsmasq/split-horizon resolver)
      if (dnsServers.length === 0) {
        const gatewayIp = ip.split('.').slice(0, 3).join('.') + '.1';
        dnsServers = [gatewayIp];
        this.log.info(`No DNS in config, using gateway fallback: ${gatewayIp}`);
      }

      try {
        await this._do('interface', 'ip', 'set', 'dns', ifName, 'static', validateIp(dnsServers[0]));
        for (let i = 1; i < dnsServers.length; i++) {
          await this._do('interface', 'ip', 'add', 'dns', ifName, validateIp(dnsServers[i]), `index=${i + 1}`);
        }
      } catch (err) {
        this._complain('warn', err, `DNS configuration failed: ${err.message}`);
      }

      try {
        await this._wait(() => execFileAsync(systemExe('ipconfig'), ['/flushdns'], { timeout: PROGRAM_TIMEOUT_MS }));
        this.log.info('DNS cache flushed');
      } catch {}
    }

    // Routing konfigurieren
    const peer = parsed.peers[0];
    const isFullTunnel = peer?.AllowedIPs?.includes('0.0.0.0/0');

    if (isFullTunnel && !splitTunnelRoutes) {
      if (peer.Endpoint) {
        const epMatch = peer.Endpoint.match(/^(.+):(\d+)$/);
        if (epMatch) {
          let endpointIP = epMatch[1];

          // Hostname → DNS-Resolution (wie _encodeEndpoint)
          if (!IPV4_RE.test(endpointIP)) {
            try {
              if (!this._serverIp || this._serverIp.host !== endpointIP) throw new Error('no address');
              const { address } = this._serverIp; // the one the adapter has
              this.log.info(`Endpoint resolved for route: ${endpointIP} -> ${address}`);
              endpointIP = address;
            } catch (err) {
              this._complain('warn', err, `Endpoint DNS resolution failed: ${err.message} — skipping route`);
              endpointIP = null;
            }
          } else {
            endpointIP = validateIp(endpointIP);
          }

          if (endpointIP) {
            try {
              // Single PowerShell call instead of two — saves ~3-5s of .NET cold-start
              const { stdout } = await this._wait(() => execFileAsync(systemExe('powershell'), ['-NoProfile', '-NonInteractive', '-Command',
                PS_MODULES + '$r = Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1; "$($r.NextHop)|$($r.InterfaceIndex)"'], { windowsHide: true, env: powershellEnv(), timeout: PROGRAM_TIMEOUT_MS }));
              const [gwStr, ifStr] = stdout.trim().split('|');
              const gateway = validateIp(gwStr);
              if (gateway && gateway !== '0.0.0.0') {
                const ifIndex = validateInt(ifStr);
                this._endpointRoute = { endpointIP, gateway, ifIndex };
                await this._do('interface', 'ip', 'add', 'route', `${endpointIP}/32`, `interface=${ifIndex}`, `nexthop=${gateway}`, 'metric=1');
                this.log.info(`Endpoint route: ${endpointIP} via ${gateway} (if=${ifIndex})`);
              }
            } catch (err) {
              this._complain('warn', err, `Endpoint route failed: ${err.message}`);
            }
          }
        }
      }

      try {
        await this._do('interface', 'ip', 'add', 'route', '0.0.0.0/0', ifName, ip, 'metric=5');
      } catch (err) {
        this._complain('debug', err, `Route configuration: ${err.message}`);
      }

    } else if (splitTunnelRoutes) {
      this.log.info(`Split tunneling active, configuring routes...`);
      this._splitRoutes = [];

      const entries = splitTunnelRoutes.split('\n')
        .map(s => s.trim())
        .filter(s => s && !s.startsWith('#'));

      if (entries.length === 0) {
        this.log.warn('Split tunneling: no valid entries found');
      }

      for (const entry of entries) {
        try {
          let targets = [];

          if (/^[\d./]+$/.test(entry)) {
            // IP oder CIDR
            const routeTarget = entry.includes('/') ? validateCidr(entry) : `${validateIp(entry)}/32`;
            targets.push(routeTarget);
          } else if (/^[a-zA-Z0-9][a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/.test(entry)) {
            // Domain — DNS-Auflösung
            try {
              const addresses = await this._wait(() => dns.resolve4(entry));
              for (const addr of addresses) {
                targets.push(`${validateIp(addr)}/32`);
              }
              this.log.info(`Domain ${entry} resolved: ${addresses.join(', ')}`);
            } catch (dnsErr) {
              this._complain('warn', dnsErr, `DNS resolution failed for ${entry}: ${dnsErr.message}`);
              continue;
            }
          } else {
            this.log.warn(`Split route skipped (invalid format): ${entry}`);
            continue;
          }

          for (const routeTarget of targets) {
            await this._do('interface', 'ip', 'add', 'route', routeTarget, ifName, ip, 'metric=5');
            this._splitRoutes.push(routeTarget);
            this.log.info(`Split route: ${routeTarget} -> Tunnel`);
          }
        } catch (err) {
          this._complain('warn', err, `Split route failed for ${entry}: ${err.message}`);
        }
      }

      const vpnSubnet = validateIp(parsed.address.split('/')[0]).split('.').slice(0, 3).join('.') + '.0/24';
      try {
        await this._do('interface', 'ip', 'add', 'route', validateCidr(vpnSubnet), ifName, ip, 'metric=5');
        this._splitRoutes.push(vpnSubnet);
      } catch {}

      if (peer?.Endpoint) {
        const epMatch = peer.Endpoint.match(/^(.+):(\d+)$/);
        if (epMatch && IPV4_RE.test(epMatch[1])) {
          const endpointIP = validateIp(epMatch[1]);
          try {
            await this._do('interface', 'ip', 'add', 'route', `${endpointIP}/32`, ifName, ip, 'metric=5');
            this._splitRoutes.push(`${endpointIP}/32`);
          } catch {}
        }
      }

      this.log.info(`Split tunneling: ${this._splitRoutes.length} routes active`);
    }
  }

  /**
   * CIDR -> Subnet-Maske
   */
  _cidrToMask(cidr) {
    const mask = new Array(4).fill(0);
    for (let i = 0; i < cidr; i++) {
      mask[Math.floor(i / 8)] |= (128 >> (i % 8));
    }
    return mask.join('.');
  }

  /**
   * Tunnel trennen; ein laufendes oder wartendes Verbinden endet
   */
  disconnect() {
    for (const turn of this._turns) turn.stop();
    return this._serial(() => this._disconnect());
  }

  async _disconnect() {
    this.log.info('Disconnecting tunnel...');

    if (this.adapter) {
      try {
        this._setAdapterState(this.adapter, WIREGUARD_STATE_DOWN);
      } catch (err) {
        this.log.debug('Adapter deactivation:', err.message);
      }

      try {
        this._closeAdapter(this.adapter);
      } catch (err) {
        this.log.debug('Adapter close:', err.message);
      }

      this.adapter = null;
    }

    let stuck = false; // netsh antwortet nicht
    // Split-Routen aufräumen
    if (this._splitRoutes && this._splitRoutes.length > 0) {
      const ifName = validateIfaceName(this.tunnelName);
      for (const route of this._splitRoutes) {
        // Mit dem Adapter sind sie ohnehin weg: Antwortet netsh nicht, lohnt das Warten bei jeder weiteren nicht.
        try {
          await netsh('interface', 'ip', 'delete', 'route', route, ifName);
        } catch (err) {
          stuck = err.killed === true;
          if (stuck) break;
        }
      }
      this.log.info(`${this._splitRoutes.length} split routes removed`);
      this._splitRoutes = null;
    }

    try { await execFileAsync(systemExe('ipconfig'), ['/flushdns'], { timeout: PROGRAM_TIMEOUT_MS }); } catch {}

    // Endpoint-Route aufräumen
    if (this._endpointRoute) {
      await this._deleteEndpointRoute(this._endpointRoute);
      this._endpointRoute = null;
    }

    try {
      const ifName = validateIfaceName(this.tunnelName);
      if (!stuck) await netsh('interface', 'ip', 'delete', 'address', ifName, 'addr=0.0.0.0', 'gateway=all');
    } catch { /* Interface ggf. schon weg */ }

    this.log.info('Tunnel disconnected');
  }

  /**
   * Prüft ob der Tunnel aktiv ist
   */
  async isConnected() {
    if (!this.adapter) return false;

    try {
      const statePtr = Buffer.alloc(4);
      const result = this._getAdapterState(this.adapter, statePtr);
      if (!result) return false;
      return statePtr.readInt32LE(0) === WIREGUARD_STATE_UP;
    } catch {
      return false;
    }
  }

  /**
   * Immer true — DLLs sind gebundelt
   */
  async isInstalled() {
    return true;
  }

  /**
   * Embedded-Version zurückgeben
   */
  async getVersion() {
    return 'wireguard-nt (embedded)';
  }

  // ── Statistics ──────────────────────────────────────────────

  /**
   * Tunnel-Statistiken abfragen
   */
  async getStats() {
    if (!this.adapter) return null;

    try {
      const bufSize = 65536;
      const buf = Buffer.alloc(bufSize);
      const sizePtr = Buffer.alloc(4);
      sizePtr.writeUInt32LE(bufSize, 0);

      const result = this._getConfiguration(this.adapter, buf, sizePtr);
      if (!result) return null;

      const actualSize = sizePtr.readUInt32LE(0);
      const stats = this._parseConfigBuffer(buf.subarray(0, actualSize));
      if (stats && stats.handshake && this._serverIp) await this._addresses.answered();
      return stats;
    } catch (err) {
      this.log.debug('Stats query failed:', err.message);
      return null;
    }
  }

  /**
   * Binären Config-Buffer -> Stats-Objekt parsen
   */
  _parseConfigBuffer(buf) {
    if (buf.length < WG_INTERFACE_SIZE) return null;

    let offset = 0;

    // Interface Header (80 bytes, ALIGNED(8))
    offset += 4; // Flags
    offset += 2; // ListenPort
    offset += 32; // PrivateKey
    const publicKey = buf.subarray(offset, offset + 32);
    offset += 32; // PublicKey
    offset += 2; // Padding
    const peersCount = buf.readUInt32LE(offset);
    offset += 4; // PeersCount
    offset += 4; // Padding to ALIGNED(8)

    const peers = [];

    for (let i = 0; i < peersCount; i++) {
      if (offset + WG_PEER_SIZE > buf.length) break;

      offset += 4; // Flags
      offset += 4; // Reserved

      const peerPubKey = buf.subarray(offset, offset + 32).toString('base64');
      offset += 32;

      const presharedKey = buf.subarray(offset, offset + 32);
      const hasPreshared = !presharedKey.every(b => b === 0);
      offset += 32;

      offset += 2; // PersistentKeepalive
      offset += 2; // Padding

      const endpointBuf = buf.subarray(offset, offset + SOCKADDR_INET_SIZE);
      const endpoint = this._decodeEndpoint(endpointBuf);
      offset += SOCKADDR_INET_SIZE;

      const txBytes = Number(buf.readBigUInt64LE(offset));
      offset += 8;

      const rxBytes = Number(buf.readBigUInt64LE(offset));
      offset += 8;

      const lastHandshakeRaw = buf.readBigUInt64LE(offset);
      const lastHandshake = this._filetimeToUnix(lastHandshakeRaw);
      offset += 8;

      const allowedIPsCount = buf.readUInt32LE(offset);
      offset += 4;
      offset += 4; // Padding

      const allowedIPsSize = allowedIPsCount * WG_ALLOWED_IP_SIZE;
      if (offset + allowedIPsSize > buf.length) break;
      offset += allowedIPsSize;

      peers.push({
        publicKey: peerPubKey,
        presharedKey: hasPreshared ? presharedKey.toString('base64') : null,
        endpoint,
        rxBytes,
        txBytes,
        lastHandshake,
        keepalive: 0,
      });
    }

    const peer = peers[0];
    const now = Math.floor(Date.now() / 1000);
    const handshakeAge = peer?.lastHandshake ? now - peer.lastHandshake : null;

    return {
      interface: {
        publicKey: publicKey.toString('base64'),
      },
      peers,
      connected: peer && handshakeAge !== null && handshakeAge < 180,
      endpoint: peer?.endpoint || null,
      handshake: handshakeAge !== null ? this._formatAge(handshakeAge) : null,
      handshakeTimestamp: peer?.lastHandshake || null,
      rxBytes: peer?.rxBytes || 0,
      txBytes: peer?.txBytes || 0,
    };
  }

  /**
   * SOCKADDR_INET Buffer -> "host:port" String
   */
  _decodeEndpoint(buf) {
    const family = buf.readUInt16LE(0);
    if (family !== 2) return null;

    const port = buf.readUInt16BE(2);
    const ip = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;

    if (ip === '0.0.0.0' && port === 0) return null;
    return `${ip}:${port}`;
  }

  /**
   * Windows FILETIME (100ns seit 1601) -> Unix Timestamp (Sekunden)
   */
  _filetimeToUnix(filetime) {
    if (filetime === 0n) return 0;
    const unixTime = Number(filetime / 10000000n) - 11644473600;
    return unixTime > 0 ? unixTime : 0;
  }

  /**
   * Zeitdifferenz formatieren
   */
  _formatAge(seconds) {
    if (seconds < 60) return `vor ${seconds}s`;
    if (seconds < 3600) return `vor ${Math.floor(seconds / 60)}m`;
    if (seconds < 86400) return `vor ${Math.floor(seconds / 3600)}h`;
    return `vor ${Math.floor(seconds / 86400)}d`;
  }
}

module.exports = WireGuardNative;
module.exports.addressInside = addressInside;
