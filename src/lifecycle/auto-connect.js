'use strict';

/**
 * GateControl – connecting without the person, for both apps: at the start, with „always on“, and on after a restart of the
 * tunnel that failed. Often there is no network yet, so it is tried again quietly. When it has not worked several times, the
 * app says once why, and goes on, less often and quietly.
 *
 *   const auto = createAutoConnect({ flow, handlers, wanted, log });
 *   await auto.run()             until it is connected or somebody disconnects; while it runs a second call changes nothing.
 *                                { keep: true }: also without the setting (it was connected before an update)
 *   await auto.restart(steps)    disconnect and connect again (another server, a policy) → is it connected? When not, it goes on
 *                                behind that: the VPN was on, or wanted
 *   auto.byHand()                the person wants to connect now: what comes of it is said
 *   auto.wantsNoMore()           the setting has changed: would this now be for nobody? Then the app disconnects
 *   auto.active                  it is still trying, also in the pause in between: the window says „connecting“
 *   auto.quiet                   an error belongs in the log now, not in the window
 *
 * In handlers.failed the app asks `quiet`. An error that leaves the PC open although the kill switch is wanted is for the app
 * to say at once; `auto.tell()` → true the first time in a run.
 */
const QUIET = 5; // the fifth time it is said
const PAUSE_MS = 5000;
const LATER_MS = 60000;

/**
 * @param {object} o
 * @param {object} o.flow - connection-flow
 * @param {object} o.handlers - { prepare, connected, failed } for flow.connect
 * @param {() => boolean} o.wanted - does the setting or the policy want the VPN without the person?
 * @param {object} o.log
 * @param {(ms: number) => Promise<void>} [o.sleep]
 */
function createAutoConnect({ flow, handlers, wanted, log, sleep = (ms) => new Promise((r) => { setTimeout(r, ms).unref?.(); }) }) {
  const auto = { ...handlers, auto: true };
  let current = null; // stops: nobody has disconnected since as long as the number is the same; keep: also without the setting
  const counts = (run) => current === run && flow.stops === run.stops;
  const going = () => !!current && counts(current);

  async function go(run, first) {
    const wants = () => counts(run) && !flow.up && (run.keep || wanted());
    try {
      for (let n = 1; n === 1 || wants(); n++) {
        // a connect of the person that is under way is only waited for
        if (!flow.busy) Object.assign(run, { quiet: n !== QUIET, hand: false });
        log.info(`Connecting without the person, attempt ${n}`);
        let up = false;
        try { up = await (n === 1 ? first() : flow.connect(auto)); } catch (err) { log.warn(`Connecting without the person: ${err && err.message}`); }
        if (up || !wants()) break;
        await sleep(n < QUIET ? PAUSE_MS : LATER_MS);
      }
    } finally {
      if (current === run) current = null;
    }
  }

  return {
    get active() { return going() && !flow.up; },
    get quiet() { return going() && current.quiet; },
    byHand() { if (going()) Object.assign(current, { quiet: false, hand: true }); },
    tell() {
      if (!going() || current.told) return false;
      current.told = true;
      return true;
    },
    wantsNoMore() { return going() && !flow.up && !current.keep && !current.hand && !wanted(); },
    async run({ keep = false } = {}) {
      if (going() || flow.up) return;
      const run = { stops: flow.stops, keep, quiet: !flow.busy, hand: flow.busy };
      current = run;
      await go(run, () => flow.connect(auto));
    },
    restart(steps) {
      // what only the setting wants stays so; a connection, or a connect of the person, is wanted in any case
      const keep = flow.up || !going() || current.keep || current.hand === true;
      const run = { stops: flow.stops + 1, keep, quiet: true }; // + 1: the disconnect of the restart itself
      current = run;
      let once;
      go(run, () => { once = flow.restart(steps, auto); return once; });
      return once.catch(() => false);
    },
  };
}

module.exports = { createAutoConnect, QUIET, PAUSE_MS, LATER_MS };
