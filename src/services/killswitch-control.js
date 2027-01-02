'use strict';

/**
 * GateControl – the kill switch as the app sees it: src/system behind the methods the app has always called
 *
 *   const killSwitch = new KillSwitchControl(system.killSwitch);
 *   await killSwitch.enable();             throws an Error with { code } when it did not work
 *   await killSwitch.disable();            the same
 *   await killSwitch.want(on)              the person turned it on or off; the same
 *   killSwitch.enabled                     as the last answer said; no question is asked
 *   killSwitch.why                         wanted and not blocking: why, or null (system/vpn-by-service.js); only from the service.
 *                                          'other_blocks': turned off here, and the other edition of GateControl blocks on
 *   await killSwitch.recoverStaleState({ keepActive })   → 'none' | 'kept' | 'cleaned'   (lifecycle/killswitch-startup.js)
 *   await killSwitch.isActive()
 */
class KillSwitchControl {
  /** @param {object} area - createSystem().killSwitch */
  constructor(area) {
    this._area = area;
    this._enabled = false;
  }

  get enabled() { return this._enabled; }

  _take(answer) {
    if (typeof answer.enabled === 'boolean') { this._enabled = answer.enabled; this._why = answer.why || null; }
    if (!answer.ok) throw Object.assign(new Error(answer.detail || `Kill-Switch: ${answer.code}`), { code: answer.code });
    return answer;
  }

  get why() { return this._why || null; }

  async enable() { this._take(await this._area.enable()); }

  async disable() { this._take(await this._area.disable()); }

  async recoverStaleState({ keepActive = false } = {}) { return this._take(await this._area.recover({ keep: keepActive === true })).result; }

  /** A server this PC is being set up at may be asked although everything is blocked → was there something to open? */
  async letTry(url) {
    const u = new URL(url);
    return this._take(await this._area.letTry({ host: u.hostname, port: Number(u.port || 443) })).open;
  }

  async endTry({ taken = false } = {}) { this._take(await this._area.endTry({ taken: taken === true })); }

  /** The switch of the person. Without the service for the VPN the app keeps it itself, and nothing happens here. */
  async want(on) { this._take(await this._area.want({ on: on === true })); }

  async isActive() { return this._take(await this._area.state()).active; }
}

module.exports = KillSwitchControl;
