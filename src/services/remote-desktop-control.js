'use strict';

/**
 * GateControl – Remote Desktop of this PC as the app sees it: src/system behind the methods the app has always called
 *
 *   const { allow, sessions, windows } = remoteDesktopControl(system.remoteDesktop);
 *
 *   allow      from the whole VPN:    enable() · disable() · reconcile({ wanted }) → is it allowed · enabled (no question is asked)
 *   sessions   from one address each: open(key, address) · close(key) · closeAll() → how many · builtInOpen()
 *   windows    what Windows offers:   detect() → { edition, editionId, rdpAvailable, rdpEnabled, osUser } · enable()
 *
 * sessions and windows are what services/remote-host.js takes as `firewall` and `info`. What did not work throws an Error with
 * { code }.
 */

const os = require('os');

function take(answer) {
  if (!answer.ok) throw Object.assign(new Error(answer.detail || `Remotedesktop: ${answer.code}`), { code: answer.code });
  return answer;
}

/** @param {object} area - createSystem().remoteDesktop */
function remoteDesktopControl(area) {
  let allowed = false;
  const now = (answer) => { allowed = take(answer).allowed; return allowed; };
  return {
    allow: {
      get enabled() { return allowed; },
      async enable() { now(await area.allow({ on: true })); },
      async disable() { now(await area.allow({ on: false })); },
      async reconcile({ wanted }) { return now(await area.reconcile({ wanted: wanted === true })); },
    },
    sessions: {
      async open(key, address) { take(await area.openSession({ key, address })); },
      async close(key) { take(await area.closeSession({ key })); },
      async closeAll() { return take(await area.closeSessions()).closed; },
      async builtInOpen() { return take(await area.builtInOpen()).open; },
    },
    windows: {
      async detect() {
        const { edition, editionId, rdpAvailable, rdpEnabled } = take(await area.windows());
        let osUser = null; // who is signed in here, nothing of the service
        try { osUser = os.userInfo().username || null; } catch { /* not known */ }
        return { edition, editionId, rdpAvailable, rdpEnabled, osUser };
      },
      async enable() { take(await area.turnOn()); },
    },
  };
}

module.exports = { remoteDesktopControl };
