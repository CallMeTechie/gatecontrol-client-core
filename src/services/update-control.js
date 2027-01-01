'use strict';

/**
 * GateControl – the update as the app sees it: src/system behind the methods the app has always called
 *
 *   const updater = new UpdateControl(system.update, { log });
 *   updater.start(onUpdateReady, { onPolicyChange })    { version, releaseNotes, mandatory, channel, minVersion } · getUpdatePolicy()
 *   updater.stop()
 *   await updater.check()           looks now → getUpdateInfo()
 *   await updater.ensureUpdate()    until a checked one is there → isUpdateReady()
 *   await updater.prepareInstall()  → { ok, version } | { ok: false, code, message }
 *   await updater.launchInstaller() → { ok, via } | { ok: false, code, message }
 *   isUpdateReady() · isDownloading() · isMandatory() · getUpdateInfo() · getUpdatePolicy() · latestRelease · problem
 *                                   as the last answer said; no question is asked
 *   updater.configure()             nothing to do: src/system asks the source for the server each time
 */

const NO_POLICY = Object.freeze({ channel: null, minVersion: null, belowMinimum: false, mandatory: false, updateReady: false, version: null });

class UpdateControl {
  /** @param {object} area - createSystem().update */
  constructor(area, { log = null, retryMs = 2000 } = {}) {
    this._area = area;
    this._log = log;
    this._retryMs = retryMs;
    this._state = { run: '', seq: 0, ready: false, downloading: false, problem: null, offered: null, announced: 0, info: null, policy: NO_POLICY };
    this._ready = null;
    this._policy = null;
    this._run = null; // the loop that waits for news
  }

  _take(s) {
    // src/system started again: it counts from the beginning, and nothing of before holds
    const anew = s.run !== this._state.run;
    if (!s.ok || (!anew && s.seq < this._state.seq)) return;
    const was = anew ? { ...this._state, announced: 0 } : this._state;
    this._state = s;
    const call = (f, what) => { try { f(what); } catch (err) { this._log?.warn(`Update: ${err.message}`); } };
    if (this._ready && s.announced > was.announced && s.info) call(this._ready, { ...s.info });
    if (this._policy && JSON.stringify(s.policy) !== JSON.stringify(was.policy)) call(this._policy, { ...s.policy });
  }

  start(onUpdateReady, { onPolicyChange = null } = {}) {
    this._ready = onUpdateReady;
    this._policy = onPolicyChange;
    const loop = {};
    this._run = loop;
    (async () => {
      let watched = null; // the run of src/system that looks by itself: one that started again has to be told
      while (this._run === loop) {
        const { run, seq } = this._state;
        let s;
        try {
          if (watched === null || (run && watched !== run)) watched = (await this._area.watch({ on: true })).run ?? null;
          if (this._run !== loop) { this._unwatch(); return; }
          s = await this._area.next({ run, seq });
        } catch (err) {
          this._log?.warn(`Update: ${err && err.message}`);
          s = { ok: false };
          watched = null;
        }
        if (this._run !== loop) return;
        this._take(s);
        // no answer, nothing new in it, or src/system started again (it may do so again and again): never without a pause
        if (!s.ok || (run && s.run !== run) || (s.run === run && s.seq === seq)) await new Promise((r) => { setTimeout(r, this._retryMs).unref?.(); });
      }
    })();
  }

  /** No longer by itself – unless somebody has started again meanwhile: that one still needs it. */
  _unwatch() {
    Promise.resolve().then(() => (this._run ? null : this._area.watch({ on: false }))).catch((err) => this._log?.warn(`Update: ${err && err.message}`));
  }

  stop() {
    this._run = null;
    this._unwatch();
  }

  configure() {}

  get latestRelease() { return this._state.offered ? { version: this._state.offered } : null; }

  get problem() { return this._state.problem; }

  isUpdateReady() { return this._state.ready; }

  isDownloading() { return this._state.downloading; }

  isMandatory() { return this._state.policy.mandatory === true; }

  getUpdateInfo() { return this._state.info && { ...this._state.info }; }

  getUpdatePolicy() { return { ...this._state.policy }; }

  async check() {
    this._take(await this._area.check());
    return this.getUpdateInfo();
  }

  async ensureUpdate() {
    this._take(await this._area.ensure());
    return this.isUpdateReady();
  }

  async prepareInstall() {
    let a = await this._area.prepare();
    // the file is gone since the last answer: it is loaded once more
    if (!a.ok && a.code === 'not_ready' && await this.ensureUpdate()) a = await this._area.prepare();
    return this._told(a);
  }

  async launchInstaller() { return this._told(await this._area.launch()); }

  async _told(a) {
    try { this._take(await this._area.state()); } catch { /* the answer itself counts */ }
    return a.ok ? a : { ok: false, code: a.code, message: a.detail || '' };
  }
}

module.exports = UpdateControl;
