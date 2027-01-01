'use strict';

/**
 * GateControl – the areas tunnel and killSwitch while the service for the VPN runs it (vpn-service/)
 *
 *   const service = createByService({ ask, log });
 *   service.tunnel       connect · disconnect · state · stats     the same answers as of the app's own tunnel (index.js)
 *   service.killSwitch   enable · disable · recover · state · want · letTry · endTry
 *
 * The service has its own configuration and asks the server itself. What is different from the app's own way:
 *   - It goes on trying until somebody disconnects. connect() is ok although the server has not answered yet: the app asks
 *     stats() for that, as ever.
 *   - It blocks and opens by itself, along with the tunnel. disable() is what the app calls when a connection ends: it takes
 *     away no wish. want({ on }) is the switch of the person.
 */

const STATUS_MS = 400;     // stats() is asked for several times a second while connecting
const CONNECT_MS = 30000;  // the service itself waits 20 s for the server
const LOOK_MS = 3000;      // a server that is slow does not hold up connecting

/** What the service says when it refuses → the codes of the areas; what is not here stays as it is */
const TUNNEL = { not_set_up: 'off', driver: 'dll', windows: 'adapter', store: 'adapter', ended: 'aborted', app: 'unknown', answer: 'bad_config' };
const CODES = ['off', 'dll', 'adapter', 'aborted', 'unknown', 'bad_config', 'policy', 'admin_needed', 'session', 'waiting', 'too_many', 'gone'];

function createByService({ ask, log = null, now = Date.now }) {
  let last = { at: -Infinity, vpn: null };
  let asking = null;
  let turn = 0; // orders so far: a state asked for before one is old

  const refused = (code, detail) => ({ ok: false, code: CODES.includes(code) ? code : 'gone', detail: detail || `Service for the VPN: ${code}` });
  const old = () => { turn += 1; last.at = -Infinity; asking = null; };
  /** → its answer; an answer that did not come is one as well */
  async function order(o, more) {
    old();
    try { return await ask(o, more); } catch (err) {
      log?.warn(err.message);
      return { ok: false, code: 'gone', detail: err.message };
    } finally { old(); }
  }
  const told = (a) => (a.ok ? { ok: true } : refused(TUNNEL[a.code] || a.code, a.detail));

  async function status() {
    if (now() - last.at < STATUS_MS) return last.vpn;
    if (asking) return asking;
    const mine = turn;
    const question = (async () => {
      try {
        const a = await ask({ order: 'status' });
        if (!a.ok) throw Object.assign(new Error(`Service for the VPN: ${a.code}`), { code: a.code });
        const vpn = { ...a.vpn, rules: a.rules || {} };
        if (mine === turn) last = { at: now(), vpn };
        return vpn;
      } finally { if (asking === question) asking = null; }
    })();
    asking = question;
    return question;
  }
  /** `body` with the state; when it cannot be asked for, that is the answer */
  const withStatus = (body) => async () => { try { return body(await status()); } catch (err) { return refused(err.code, err.message); } };

  async function look() {
    let timer;
    const late = new Promise((r) => { timer = setTimeout(r, LOOK_MS); });
    await Promise.race([order({ order: 'look' }, { waitMs: CONNECT_MS * 2 }), late]);
    clearTimeout(timer);
  }

  const stands = (v) => ['connecting', 'connected'].includes(v.state);
  const tunnel = {
    async connect() {
      await look(); // what the server has changed; without an answer it is what the service knows
      const a = await order({ order: 'connect' }, { waitMs: CONNECT_MS });
      return !a.ok && ['name', 'no_answer'].includes(a.code) ? { ok: true } : told(a);
    },
    disconnect: async () => told(await order({ order: 'disconnect' })),
    state: withStatus((v) => ({ ok: true, up: stands(v), onlyOldAddress: v.waits === 'name', keeps: true })),
    stats: withStatus((v) => {
      if (!stands(v)) return { ok: true, stats: null };
      const connected = v.state === 'connected';
      // whether the server still answers the service judges itself; when it last did, it does not say
      return { ok: true, stats: { connected, endpoint: null, handshake: connected ? 'ok' : null, handshakeTimestamp: null, rxBytes: v.received || 0, txBytes: v.sent || 0 } };
    }),
  };

  /** Wanted or prescribed counts as enabled: the service sees to it before the tunnel stands */
  const enabled = (v) => v.kill_switch === true || v.rules.kill_switch === true || v.blocked === true;
  const stand = (more = () => ({})) => async () => {
    try { const v = await status(); return { ok: true, enabled: enabled(v), ...more(v) }; } catch (err) { return { ...refused(err.code, err.message), enabled: false }; }
  };
  const want = async ({ on }) => {
    const a = await order({ order: 'killswitch', on });
    const s = await stand()();
    return a.ok ? s : { ...told(a), enabled: s.enabled };
  };
  const killSwitch = {
    enable: () => want({ on: true }),
    want,
    // it has opened along with the tunnel, or it is prescribed
    disable: stand((v) => ({ enabled: v.blocked === true })),
    recover: stand(() => ({ result: 'none' })),
    state: stand((v) => ({ active: v.blocked === true })),
    // the service reaches its server by itself, and another one while it is being set up
    letTry: stand(() => ({ open: false })),
    endTry: stand(),
  };
  return { tunnel, killSwitch };
}

module.exports = { createByService, CODES };
