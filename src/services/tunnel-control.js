'use strict';

/**
 * GateControl – the WireGuard tunnel as the app sees it: src/system behind the methods the app has always called
 *
 *   const wgService = new TunnelControl(system.tunnel, { log });
 *   await wgService.connect();        throws an Error with { code } when it did not work. Which server and which networks:
 *                                     from the source given to createSystem(), not from here
 *   await wgService.disconnect();
 *   await wgService.getStats()        → { connected, endpoint, handshake, handshakeTimestamp, rxBytes, txBytes } | null
 *   await wgService.isConnected()     → boolean
 *   await wgService.keepsItself()     → boolean: a lost connection comes back without the app (connection-flow.js)
 *   await wgService.onlyOldAddress()  → boolean: its name could not be resolved, an address from before was used
 *   writeConfig(file, text) / readConfig(file)   the app's own copy of the configuration (utils/tunnel-config.js)
 */

const { writeConfig, readConfig } = require('../utils/tunnel-config');

class TunnelControl {
  /**
   * @param {object} area - createSystem().tunnel
   * @param {object} [o]
   * @param {object} [o.log]
   */
  constructor(area, { log = null } = {}) {
    this._area = area;
    this.log = log;
  }

  _take(answer) {
    if (!answer.ok) throw Object.assign(new Error(answer.detail || `Tunnel: ${answer.code}`), { code: answer.code });
    return answer;
  }

  async connect() { this._take(await this._area.connect()); }

  async disconnect() { this._take(await this._area.disconnect()); }

  async getStats() { return (await this._area.stats()).stats || null; }

  async isConnected() { return (await this._area.state()).up === true; }

  /** Somebody else holds the tunnel (the service for the VPN): a lost connection comes back by itself. */
  async keepsItself() { return (await this._area.state()).keeps === true; }

  /** The server was last looked for at addresses from before: its name could not be resolved. */
  async onlyOldAddress() { return (await this._area.state()).onlyOldAddress === true; }

  async writeConfig(file, text) {
    await writeConfig(file, text);
    this.log?.info(`Config written: ${file}`);
  }

  async readConfig(file) { return readConfig(file); }

  /** The DLL comes with the app. */
  async isInstalled() { return true; }

  async getVersion() { return 'wireguard-nt (embedded)'; }
}

module.exports = TunnelControl;
