'use strict';

/**
 * GateControl – files of the PC with the rights of the person signed in, not with those of this app (Core service)
 *
 * The app runs as administrator. A program of the person can turn a folder of theirs into a junction at any moment; if
 * the app read or wrote there itself, it would do so somewhere else as administrator. So gc-files-helper.exe does it
 * (files-helper/): its launcher starts it with the token of the Explorer of this session. Without it there is
 * no reading and no saving; the app never does it instead.
 *
 *   choose(paths)   what the person chose, folders with what is in them → { items, skipped }
 *                   items: { name, size, folders, link, open() → { read(at, n), close() → still the same }, forget() },
 *                   an empty folder: { name: null, folders }. link: the person chose a link, where it leads.
 *                   skipped: { links, denied, other, more }: named, not followed, not read
 *   begin()         a new file in „Downloads“ of the person → { claim(bytes), write(chunk), finish(name) → { id, name,
 *                   changed, marked }, drop() }; under a provisional name until finish, never written over. drop also takes
 *                   a file that was finished a moment ago, unless it is no longer the very same: then → its name. claim:
 *                   how much will come; there must be room for all files that are being saved together
 *   show(id)        shows a file saved with begin() in its folder; nothing is opened or started
 *   stop()
 *
 * Another program of the person can take the helper over, it has the same rights. So what it says is checked like
 * anything from outside, it learns neither server nor sign-in, and nothing it names is ever touched by this app itself:
 * for the app there are only numbers. Errors: { code } local_helper (it does not start; `why`), local_unsafe (the
 * portable app: the person could change the helper), local_denied, local_changed, local_space, too_many, invalid.
 */

const path = require('path');
const { performance } = require('perf_hooks');
const { windowsName, fitName, NAME_MAX } = require('../utils/remote-files');

const FRAME_MAX = 4 * 1024 * 1024 + 16;
const READ_MAX = 1024 * 1024;
const START_MS = 30000;
const ASK_MS = 120000; // a network drive may take its time
const ALIVE_MS = 30 * 60 * 1000; // so long signs of life and parts of an answer give more time
const ITEMS_MAX = 20000;
const CHOICE_MAX = 32 * 1024 * 1024; // bytes one choice may take here (names, folders, links)
const LINK_MAX = 2000;
const CODES = new Set(['invalid', 'local_denied', 'local_changed', 'local_space', 'too_many', 'busy']);
const WHY_RE = /^[a-z_]{1,30}$/;

const fault = (code, more) => Object.assign(new Error(code), { code }, more);
const isNumber = (v) => Number.isSafeInteger(v) && v >= 0;
/** One name inside a folder, as the helper lists it: shown and sent to the device, never used as a path here. */
const isName = (v) => typeof v === 'string' && v.length > 0 && v.length <= 1024 && !/[\\/\0]/.test(v) && v !== '.' && v !== '..';
/** A copy of the beginning: slice() alone would keep all of a long text in the memory. */
const short = (s, n) => (s.length > n ? Buffer.from(s.slice(0, n), 'utf16le').toString('utf16le') : s);
const strings = (v, max) => (Array.isArray(v) ? v.slice(0, max).filter((x) => typeof x === 'string').map((x) => short(x, 2000)) : []);

function noopLog() { return { info() {}, warn() {}, debug() {}, error() {} }; }

class UserFiles {
  /**
   * @param {object} o
   * @param {string} o.exe - absolute path of gc-files-helper.exe
   * @param {object} [o.log]
   * @param {Function} [o.spawn] - child_process.spawn (tests)
   * @param {string[]} [o.args] - tests
   * @param {number} [o.askMs]
   * @param {() => number} [o.clock] - ms, not the time of day: that one can be set
   */
  constructor({ exe, log, spawn = require('child_process').spawn, args = ['launch'], askMs = ASK_MS, clock = () => performance.now() }) {
    if (typeof exe !== 'string' || !path.isAbsolute(exe)) throw new TypeError('UserFiles: exe');
    Object.assign(this, { exe, spawn, args, askMs, clock });
    this.log = log || noopLog();
    this.run = null; // { proc, ready, asks: Map, buf, dead }
    this.next = 1;
    this.space = { free: 0, sent: 0, outs: new Set() }; // of the drive with „Downloads“, for all that is being saved
  }

  _start() {
    if (this.run && !this.run.dead) return this.run.ready;
    const run = { proc: null, ready: null, asks: new Map(), parts: [], size: 0, dead: false, pid: null, state: 'new' };
    this.run = run;
    run.ready = new Promise((ok, no) => {
      const timer = setTimeout(() => this._end(run, 'timeout'), START_MS);
      run.started = (e) => { clearTimeout(timer); if (e) no(e); else ok(run); };
    });
    run.ready.catch(() => {});
    try {
      // nothing of the person's environment is passed on, it must not steer the launcher. Node adds a few variables on
      // Windows by itself (PATH, SYSTEMROOT, TEMP …); the helper reads none
      run.proc = this.spawn(this.exe, this.args, { stdio: ['pipe', 'pipe', 'ignore'], windowsHide: true, env: {} });
    } catch (e) { this._end(run, 'spawn'); return run.ready; }
    run.proc.on('error', () => this._end(run, 'spawn'));
    run.proc.on('exit', () => this._end(run, 'ended'));
    run.proc.stdin.on('error', () => this._end(run, 'ended'));
    run.proc.stdout.on('error', () => this._end(run, 'ended'));
    run.proc.stdout.on('data', (d) => this._data(run, d));
    return run.ready;
  }

  /** It is over, whatever the reason: what was asked fails, the next one starts anew. */
  _end(run, why) {
    if (run.dead) return;
    run.dead = true;
    const first = run.state !== 'ready';
    if (why !== 'stopped') this.log.warn(`Files helper: ${first ? 'not started' : 'ended'} (${why})`);
    const e = first ? fault(why === 'not_safe' ? 'local_unsafe' : 'local_helper', { why }) : fault('local_helper', { why });
    run.started(e);
    for (const a of run.asks.values()) a.fail(e);
    run.asks.clear();
    try { run.proc.stdin.destroy(); } catch { /* not started */ }
    // the launcher takes the helper with it
    try { run.proc.kill(); } catch { /* gone */ }
  }

  _data(run, d) {
    if (run.dead) return;
    run.parts.push(d);
    run.size += d.length;
    while (run.size >= 4) {
      if (run.parts.length > 1 && run.parts[0].length < 4) run.parts = [Buffer.concat(run.parts)];
      const n = run.parts[0].readUInt32LE(0);
      if (n < 1 || n > FRAME_MAX) { this._end(run, 'protocol'); return; }
      if (run.size < 4 + n) return;
      const all = run.parts.length > 1 ? Buffer.concat(run.parts) : run.parts[0];
      run.parts = all.length > 4 + n ? [all.subarray(4 + n)] : [];
      run.size -= 4 + n;
      if (!this._frame(run, all[4], all.subarray(5, 4 + n))) { this._end(run, 'protocol'); return; }
      if (run.dead) return;
    }
  }

  /** → false: not what we agreed on */
  _frame(run, kind, body) {
    if (kind === 0x44) { // D: the bytes that were asked for
      if (run.state !== 'ready' || body.length < 8) return false;
      const a = run.asks.get(Number(body.readBigUInt64LE(0)));
      if (!a || a.bytes !== body.length - 8) return false;
      a.done(Buffer.from(body.subarray(8)));
      return true;
    }
    if (kind !== 0x4a) return false;
    let m;
    try { m = JSON.parse(body.toString('utf8')); } catch { return false; }
    if (!m || typeof m !== 'object') return false;
    if (run.state !== 'ready') return this._hello(run, m);
    const a = isNumber(m.r) ? run.asks.get(m.r) : null;
    if (!a) return false;
    if (m.error !== undefined) { a.fail(fault(CODES.has(m.error) ? m.error : 'local_denied')); return true; }
    if (m.more === true) {
      if (!a.more || !a.more(m)) return false;
      this._moved(run, a);
      return true;
    }
    if (m.alive === true) {
      if (!a.more) return false;
      this._moved(run, a);
      return true;
    }
    if (a.bytes !== null) return false;
    a.done(m);
    return true;
  }

  /**
   * It goes on with `busy`: the time begins anew, also for what waits behind it (one after the other). Not for ever: a
   * helper that was taken over could hold up everything.
   */
  _moved(run, busy) { if (this.clock() - busy.since < ALIVE_MS) for (const a of run.asks.values()) a.moved(); }

  _hello(run, m) {
    if (m.event === 'error') {
      if (typeof m.detail === 'string') this.log.warn(`Files helper: ${m.detail.replace(/[^\x20-\x7e]/g, '?').slice(0, 200)}`);
      this._end(run, WHY_RE.test(String(m.code)) ? m.code : 'launch');
      return true;
    }
    // first the launcher, which has checked whose process it is, then the helper itself
    if (run.state === 'new' && m.event === 'launched' && isNumber(m.pid)) { run.pid = m.pid; run.state = 'launched'; return true; }
    const direct = !this.args.includes('launch');
    if (m.event !== 'ready' || m.protocol !== 1 || (direct ? run.state !== 'new' : run.state !== 'launched' || m.pid !== run.pid)) return false;
    run.state = 'ready';
    this.log.info('Files helper: ready');
    run.started(null);
    return true;
  }

  async _ask(body, { bytes = null, data = null, more = null, run: want = null } = {}) {
    if (want && want.dead) throw fault('local_changed'); // numbers of a helper that is gone
    const run = await this._start();
    if (want && want !== run) throw fault('local_changed');
    if (run.dead) throw fault('local_helper', { why: 'ended' });
    const r = this.next++;
    return new Promise((ok, no) => {
      const late = () => setTimeout(() => this._end(run, 'timeout'), this.askMs);
      let timer = late();
      const moved = () => { clearTimeout(timer); timer = late(); };
      const over = (fn) => (v) => { clearTimeout(timer); run.asks.delete(r); fn(v); };
      run.asks.set(r, { bytes, more, moved, since: this.clock(), done: over((v) => ok({ run, m: v })), fail: over(no) });
      frame(run.proc.stdin, 0x4a, Buffer.from(JSON.stringify({ ...body, r })));
      if (data) frame(run.proc.stdin, 0x44, data);
    });
  }

  // ─── what the person chose ───

  async choose(paths) {
    if (!Array.isArray(paths) || !paths.length || paths.length > 1000 || !paths.every((p) => typeof p === 'string' && p)) throw fault('invalid');
    const raw = [];
    const seen = new Set();
    let count = 0;
    let size = 0;
    // only what is known and checked is kept, never the object that came
    const keep = (i) => {
      const link = typeof i.link === 'string' ? short(i.link, LINK_MAX) : null;
      size += 200 + 2 * (link ? link.length : 0) + i.folders.reduce((n, f) => n + 2 * f.length + 40, 0) + (i.n === null ? 0 : 2 * i.name.length);
      if (size > CHOICE_MAX) { raw.length = 0; return; }
      raw.push(i.n === null ? { n: null, name: null, size: 0, folders: [...i.folders], link } : { n: i.n, name: i.name, size: i.size, folders: [...i.folders], link });
    };
    const good = (i) => {
      if (!i || typeof i !== 'object' || !Array.isArray(i.folders) || i.folders.length > 64 || !i.folders.every(isName)) return false;
      if (i.link !== null && i.link !== undefined && typeof i.link !== 'string') return false;
      if (i.n === null) return i.folders.length > 0;
      if (!isNumber(i.n) || seen.has(i.n) || !isName(i.name) || !isNumber(i.size)) return false;
      seen.add(i.n);
      return true;
    };
    const { run, m } = await this._ask({ op: 'choose', paths }, {
      more: (x) => {
        if (!Array.isArray(x.items) || !x.items.length || (count += x.items.length) > ITEMS_MAX || !x.items.every(good)) return false;
        x.items.forEach(keep);
        return true;
      },
    });
    if (size > CHOICE_MAX) throw fault('too_many');
    const s = m.skipped && typeof m.skipped === 'object' ? m.skipped : {};
    return {
      items: raw.map((i) => this._item(run, i)),
      skipped: { links: strings(s.links, 50), denied: strings(s.denied, 50), other: strings(s.other, 50), more: isNumber(s.more) ? s.more : 0 },
    };
  }

  _item(run, i) {
    const { link } = i;
    if (i.n === null) return { name: null, size: 0, folders: i.folders, link };
    return {
      name: i.name, size: i.size, folders: i.folders, link,
      open: async () => {
        const { m } = await this._ask({ op: 'open', n: i.n }, { run });
        if (m.size !== i.size) throw fault('local_changed');
        return {
          read: async (at, n) => {
            const all = [];
            for (let got = 0; got < n;) {
              const len = Math.min(READ_MAX, n - got);
              all.push((await this._ask({ op: 'read', n: i.n, at: at + got, len }, { run, bytes: len })).m);
              got += len;
            }
            return all.length === 1 ? all[0] : Buffer.concat(all, n);
          },
          close: async () => (await this._ask({ op: 'close', n: i.n }, { run })).m.same === true,
        };
      },
      forget: () => { if (!run.dead) this._ask({ op: 'forget', n: i.n }, { run }).catch(() => {}); },
    };
  }

  // ─── „Downloads“ ───

  async begin() {
    const { space } = this;
    const before = space.sent;
    const { run, m } = await this._ask({ op: 'begin' });
    if (!isNumber(m.n) || !isNumber(m.room)) throw fault('local_denied');
    const n = m.n;
    const max = isNumber(m.nameMax) ? Math.min(NAME_MAX, Math.max(20, m.nameMax)) : NAME_MAX;
    let over = false;
    let last = null; // the name it may have got
    space.free = m.room - (space.sent - before); // what others wrote since the question is not in the answer
    const me = { claimed: 0, written: 0 };
    space.outs.add(me);
    const others = () => [...space.outs].reduce((n2, o) => (o === me ? n2 : n2 + Math.max(0, o.claimed - o.written)), 0);
    return {
      claim: (bytes) => {
        if (bytes > space.free - others()) throw fault('local_space');
        me.claimed = me.written + bytes;
      },
      write: async (chunk) => {
        if (chunk.length > space.free - others()) throw fault('local_space');
        space.free -= chunk.length;
        space.sent += chunk.length;
        me.written += chunk.length;
        for (let at = 0; at < chunk.length; at += READ_MAX) await this._ask({ op: 'write', n }, { run, data: chunk.subarray(at, at + READ_MAX) });
      },
      finish: async (raw) => {
        const w = windowsName(raw);
        for (let i = 1; i < 1000; i++) {
          const name = fitName(w.name, max, i === 1 ? '' : ` (${i})`);
          last = name;
          const r = (await this._ask({ op: 'finish', n, name }, { run })).m;
          if (over) throw fault('invalid'); // dropped in the meantime
          if (r.taken === true) continue;
          over = true;
          space.outs.delete(me);
          return { id: { run, n }, name, changed: w.changed || w.name.length > max, marked: r.marked === true };
        }
        throw fault('local_denied');
      },
      drop: async () => {
        space.outs.delete(me);
        if (over || run.dead) return null;
        over = true;
        try { return (await this._ask({ op: 'drop', n }, { run })).m.kept === true ? last : null; } catch { return null; }
      },
    };
  }

  async show(id) {
    if (!id || !id.run || !isNumber(id.n)) throw fault('invalid');
    return (await this._ask({ op: 'show', n: id.n }, { run: id.run })).m.shown === true;
  }

  stop() { if (this.run && !this.run.dead) this._end(this.run, 'stopped'); }
}

function frame(to, kind, body) {
  const head = Buffer.alloc(5);
  head.writeUInt32LE(body.length + 1, 0);
  head[4] = kind;
  to.write(head);
  to.write(body);
}

module.exports = UserFiles;
