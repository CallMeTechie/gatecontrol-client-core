'use strict';

/**
 * GateControl – connecting, reconnecting and disconnecting as one flow for both apps (no Electron, tested)
 *
 * Connecting takes many steps, and the person, the server (device blocked) or an update can disconnect between any two of them.
 * Every connect is a run of its own; disconnect() makes all runs so far out of date. An outdated run ends at its next step: it
 * starts nothing more, sets nothing and says nothing – the disconnect does. A connect that comes meanwhile waits for it.
 *
 *   const flow = createConnectionFlow({ log, tunnel, killSwitch, verify, reconnectDelay });
 *
 *   await flow.disconnect(async () => …)     ends the run under way at once; then the app's own steps, one disconnect after the other
 *   await flow.connect({ prepare, connected, failed, auto })    → is it connected? false is no error: failed() or a disconnect
 *                                            said why. A run under way is joined; while the connection is being restored,
 *                                            the next attempt begins at once (after the one that runs)
 *   await flow.reconnect({ started, connected, failed })  the connection was lost: until the server answers; a tunnel that cannot
 *                                            be made is tried maxRetries times, with pauses. Nothing
 *                                            happens when there is none any more (a check that was still under way says so late)
 *   await flow.restart(async () => …, { prepare, … })     disconnect, then connect – unless somebody disconnects meanwhile
 *   flow.up                                  the tunnel is there; a connect that fails before it touches the tunnel leaves it so
 *   flow.busy                                a run is under way, or a restart disconnects and will connect again
 *                                            silent(run) after every tunnel the server did not answer through, with no tunnel: the app
 *                                            asks the server whether the device is blocked and for its configuration, if it gets there
 *   flow.wake()                              there is a network again, or the PC woke up: restoring, the next tunnel is built at once
 *   flow.reconnecting                        … to restore a lost connection
 *   flow.stops                               how often disconnect() was called: has somebody disconnected since?
 *   flow.offByPerson                         the person disconnected (disconnect(…, { byPerson: true })) and nothing has connected since
 *
 * prepare(run) and connected(run) wait through `run`:
 *   await run.step(() => …)   its result; throws when the run is out of date, before and after (the app lets it through)
 *   await run.pause(ms)
 *   run.check()               the same without waiting
 *
 * auto: not the person, the app connects by itself (auto-connect.js); `verify` is told, it may wait longer then.
 *
 * Connected with the kill switch wanted means: it blocks. It is turned on before the tunnel, for every connect – also
 * right after the PC has started, when there is no network yet (decided by the user) –, and looked at again afterwards (the
 * person may have turned it on meanwhile). When it does not block, or cannot be turned on, the connect has failed (code
 * 'kill_switch'; whether it blocks all the same says the kill switch itself).
 * failed(err, { aborted }) is never called for a run that disconnect() ended. aborted: the tunnel was taken away in another way;
 * that is no error to report and is not tried again.
 */

class Outdated extends Error {
  constructor() { super('Connection run is out of date'); this.outdated = true; }
}

const aborted = (err) => !!err && (err.outdated === true || err.code === 'aborted' || err.reason === 'aborted');

const YOUNG_MS = 5000; // a tunnel is given this long after a wake()
const FAILED_MS = 2000; // the question itself failed
const LOOK_MS = 2000;
const TELL_MS = 10000;

/**
 * @param {object} o
 * @param {object} o.log
 * @param {{ connect: () => Promise<void>, disconnect: () => Promise<void>, keepsItself?: () => Promise<boolean> }} o.tunnel -
 *   keepsItself: a lost connection comes back without the app; then restoring only waits for the answer
 * @param {{ wanted: () => boolean, enabled: () => boolean, enable: () => Promise<void> }} o.killSwitch
 * @param {(o: { auto: boolean, calm: boolean }) => Promise<boolean>} [o.verify] - does the other end answer? (handshake); calm: it
 *   did not the last time, asking less often will do. An error counts as no answer
 * @param {() => string[]} [o.addresses] - the addresses of this PC without the tunnel (utils/network-addresses.js): a new one is a wake()
 * @param {(attempt: number) => number} o.reconnectDelay
 * @param {number} [o.maxRetries=10]
 */
function createConnectionFlow({ log, tunnel, killSwitch, verify = null, addresses = null, reconnectDelay, maxRetries = 10 }) {
  let current = null; // the run under way: { kind, done }
  let stops = 0;
  let restarts = 0; // restarts that still disconnect
  let offByPerson = false;
  let isUp = false; // connected, as far as the flow knows
  let down = Promise.resolve(); // the disconnects under way

  function newRun(kind, auto) {
    let end;
    const over = new Promise((_resolve, reject) => { end = () => reject(new Outdated()); });
    over.catch(() => {});
    const run = {
      kind,
      auto: auto === true,
      outdated: false,
      why: null, // what ended it, for the log
      hurry: false, // somebody asked to connect: the next pause is left out
      resume: null, // ends the pause that runs
      skip() { if (run.resume) run.resume(); else run.hurry = true; },
      end(why) { run.outdated = true; run.why = why; end(); },
      check() { if (run.outdated) throw new Outdated(); },
      async step(fn) {
        run.check();
        const result = await Promise.race([Promise.resolve().then(fn), over]);
        run.check();
        return result;
      },
      async pause(ms) {
        if (run.hurry) { run.hurry = false; run.check(); return; }
        let timer;
        try {
          await run.step(() => new Promise((r) => { timer = setTimeout(r, ms); run.resume = r; }));
        } finally { clearTimeout(timer); run.resume = null; }
      },
    };
    return run;
  }

  /** Has the other end answered? One question; woken by run.wake it is over at once. */
  async function answers(run, calm = false) {
    if (!verify) return true;
    let timer;
    const woken = new Promise((r) => {
      const since = Date.now();
      // a tunnel that has only just been built gets its time, also when networks come and go
      run.wake = () => { clearTimeout(timer); timer = setTimeout(() => r('woken'), Math.max(0, since + YOUNG_MS - Date.now())); };
    });
    try {
      return await run.step(() => Promise.race([verify({ auto: run.auto || run.kind === 'reconnect', calm }), woken]));
    } catch (err) {
      run.check();
      log.warn(`No answer could be asked for: ${err && err.message}`);
      await run.pause(FAILED_MS);
      return false;
    } finally { clearTimeout(timer); run.wake = null; }
  }

  /** While a connection is being restored: is there a new network? */
  function watchAddresses() {
    const look = () => { try { return addresses(); } catch { return []; } };
    let known = new Set(look());
    return setInterval(() => {
      const now = look();
      const more = now.some((a) => !known.has(a));
      known = new Set(now);
      if (more) { log.info('There is a network (again)'); flow.wake(); }
    }, LOOK_MS);
  }

  const block = async () => {
    try { await killSwitch.enable(); } catch (err) {
      throw aborted(err) ? err : Object.assign(new Error(err.message), { code: 'kill_switch', reason: err.reason, cause: err });
    }
  };

  async function up(run) {
    // `wanted` is asked in the step itself: the person may have changed it a moment ago.
    // Restoring a connection: the rules are looked at again, the server may have another address by now. That this does not work
    // is no reason to give up the attempt as long as it goes on blocking.
    await run.step(() => (killSwitch.wanted() ? block().catch((err) => {
      if (run.kind !== 'reconnect' || aborted(err) || !killSwitch.enabled()) throw err;
      log.warn(`Kill switch, looked at again: ${err.message}`);
    }) : undefined));
    try {
      await run.step(() => { isUp = false; return tunnel.connect(); }); // until here the tunnel before is still there
      // Restoring waits for the answer itself, with the tunnel standing: it comes back once there is a network (reconnect)
      if (run.kind === 'connect' && !(await answers(run))) throw Object.assign(new Error('No WireGuard handshake'), { code: 'no_handshake' });
      await run.step(() => (killSwitch.wanted() && !killSwitch.enabled() ? block() : undefined));
      if (killSwitch.wanted() && !killSwitch.enabled()) throw Object.assign(new Error('The kill switch does not block'), { code: 'kill_switch' });
    } catch (err) {
      // not when somebody disconnected: that is done there
      if (!aborted(err)) await run.step(() => tunnel.disconnect().catch(() => {}));
      throw err;
    }
  }

  /** The app asks the server itself; what comes of it may end the run (the device is blocked). Not for longer than TELL_MS. */
  async function tell(run, silent) {
    let timer;
    try {
      await run.step(() => Promise.race([silent(run), new Promise((r) => { timer = setTimeout(r, TELL_MS); })]));
    } catch (err) {
      run.check();
      log.warn(`While there is no answer: ${err && err.message}`);
    } finally { clearTimeout(timer); }
  }

  /** What belongs to a connection that is up: an error there is no failed connect. */
  async function after(run, connected) {
    run.check(); // disconnected at the very end: not up
    isUp = true;
    try {
      await connected(run);
    } catch (err) {
      if (!aborted(err)) log.warn(`After connecting: ${err && err.message}`);
    }
    return !run.outdated;
  }

  function start(kind, body, auto) {
    const run = newRun(kind, auto);
    current = run;
    run.done = (async () => {
      try {
        await run.step(() => down);
        return await body(run);
      } catch (err) {
        if (run.outdated) { log.info(`Connecting ended: ${run.why}`); return false; }
        throw err;
      } finally {
        if (current === run) current = null;
      }
    })();
    return run.done;
  }

  const flow = {
    get up() { return isUp; },
    get busy() { return !!current || restarts > 0; },
    get reconnecting() { return !!current && current.kind === 'reconnect'; },
    get stops() { return stops; },
    get offByPerson() { return offByPerson; },

    wake() {
      const run = current;
      if (!run || run.kind !== 'reconnect') return;
      run.silent = 0;
      if (run.wake) run.wake(); else if (run.resume) run.resume();
    },

    disconnect(steps, { byPerson = false } = {}) {
      stops += 1;
      if (byPerson) offByPerson = true;
      if (current) current.end('disconnected meanwhile');
      current = null;
      isUp = false;
      const done = down.then(steps);
      down = done.catch(() => {});
      return done;
    },

    connect({ prepare = async () => {}, connected, failed, auto = false }) {
      offByPerson = false;
      // while the connection is being restored: the next attempt begins now
      if (current && current.kind === 'reconnect') current.skip();
      if (current) return current.done;
      return start('connect', async (run) => {
        try {
          await prepare(run);
          run.check();
          await up(run);
        } catch (err) {
          run.check();
          failed(err, { aborted: aborted(err) });
          return false;
        }
        return after(run, connected);
      }, auto);
    },

    reconnect({ started = () => {}, connected, failed, silent = null }) {
      if (current && current.kind === 'reconnect') return current.done;
      if (!isUp) return Promise.resolve(false);
      isUp = false;
      // a connect that is still busy with what comes after connecting has lost its connection as well
      if (current) current.end('the connection was lost, it is being restored');
      const looks = addresses && watchAddresses();
      return start('reconnect', async (run) => {
        let last = null;
        started();
        run.silent = 0; // tunnels the server has not answered through, since there was a network
        let asks = false;
        for (let i = 0; i < maxRetries;) {
          await run.pause(reconnectDelay(i));
          log.info(`Reconnect attempt ${i + 1}/${maxRetries}...`);
          try {
            const keeps = tunnel.keepsItself ? await run.step(() => tunnel.keepsItself().catch(() => false)) : false;
            if (!keeps) await run.step(() => tunnel.disconnect().catch(() => {}));
            if (asks && silent) await tell(run, silent);
            asks = false;
            if (!keeps) await up(run);
          } catch (err) {
            run.check();
            if (aborted(err)) { failed(err, { aborted: true }); return false; }
            last = err;
            log.warn(`Reconnect attempt ${i + 1} failed: ${err.message}`);
            i += 1;
            continue;
          }
          // The tunnel stands, and comes back by itself once there is a network. Connected it is when the server has answered.
          // No answer is no error: built anew (the server may have another address by now), less and less often.
          const calm = run.silent > 0;
          run.silent += 1;
          for (let n = 0; n < Math.min(run.silent, 10); n++) {
            const answer = await answers(run, calm || n > 0);
            if (answer === 'woken') break;
            if (answer) return after(run, connected);
          }
          asks = true;
          log.warn('The tunnel is back, the VPN server does not answer yet');
        }
        failed(last, { aborted: false });
        return false;
      }).finally(() => clearInterval(looks));
    },

    async restart(steps, handlers) {
      const off = flow.disconnect(steps);
      const mine = stops;
      restarts += 1;
      try { await off; } finally { restarts -= 1; }
      return stops === mine ? flow.connect(handlers) : false;
    },
  };
  return flow;
}

/**
 * The app's steps of a disconnect, in their order. A step that fails or takes too long does not keep the next ones from
 * running, and the flow goes on: a disconnect always ends.
 *
 * @param {Array<[string, () => any, number?]>} steps - name, what is done, its own limit in ms
 * @param {{ log: object, limitMs?: number }} o
 * @returns {Promise<string[]>} the names of the steps that failed
 */
async function inOrder(steps, { log, limitMs = 45000 }) {
  const failed = [];
  for (const [name, fn, ms = limitMs] of steps) {
    let timer;
    try {
      const late = new Promise((_resolve, reject) => { timer = setTimeout(() => reject(new Error(`no answer after ${ms} ms`)), ms); });
      await Promise.race([Promise.resolve().then(fn), late]);
    } catch (err) {
      failed.push(name);
      log.error(`Disconnecting, ${name}: ${err && err.message}`);
    } finally {
      clearTimeout(timer);
    }
  }
  return failed;
}

module.exports = { createConnectionFlow, inOrder };
