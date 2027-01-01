'use strict';

// ipc/sender.js: a channel is called from the page of its own window only; and no channel of the core is registered without it.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const fs = require('node:fs');
const path = require('node:path');
const { guardIpc } = require('../src/ipc/sender');
const { registerBaseHandlers } = require('../src/ipc/base-handlers');

const window = (gone = false) => { const mainFrame = {}; return { gone, isDestroyed() { return this.gone; }, webContents: { mainFrame } }; };
const from = (w, frame = w.webContents.mainFrame) => ({ sender: w.webContents, senderFrame: frame });
function fakeIpc() {
  const ipc = new EventEmitter();
  ipc.handlers = {};
  ipc.handle = (c, fn) => { ipc.handlers[c] = fn; };
  ipc.removeHandler = (c) => { delete ipc.handlers[c]; };
  return ipc;
}

describe('channels and their windows', () => {
  it('only the page itself of a window that is named for the channel', async () => {
    const [main, quick] = [window(), window()];
    const ipc = fakeIpc();
    const lines = [];
    const g = guardIpc(ipc, (c) => (c === 'both' ? [main, quick] : main), { log: { warn: (x) => lines.push(x) } });
    g.handle('a', (_e, x) => x);
    g.handle('both', () => 1);
    assert.equal(ipc.handlers.a(from(main), 5), 5);
    assert.equal(ipc.handlers.both(from(quick)), 1);
    const bad = [from(quick), from(main, {}), from(main, null), { sender: main.webContents }, { senderFrame: main.webContents.mainFrame }, {}, null];
    for (const e of bad) assert.throws(() => ipc.handlers.a(e, 5), /not from this window/);
    assert.deepEqual(lines, ['IPC: a refused, not from its window'], 'said once');
    main.gone = true;
    assert.throws(() => ipc.handlers.a(from(main), 5));
  });

  it('on(): others are ignored; a listener can be removed', () => {
    const main = window();
    const ipc = fakeIpc();
    const g = guardIpc(ipc, () => main);
    const got = [];
    const fn = (_e, x) => got.push(x);
    g.on('b', fn);
    ipc.emit('b', from(main), 1);
    ipc.emit('b', from(window()), 2);
    g.removeListener('b', fn);
    ipc.emit('b', from(main), 3);
    assert.deepEqual([got, ipc.listenerCount('b')], [[1], 0]);
    assert.throws(() => guardIpc(ipc), TypeError);

    // the same listener twice: each registration is removed on its own
    g.on('b', fn);
    g.on('b', fn);
    g.removeListener('b', fn);
    assert.equal(ipc.listenerCount('b'), 1);
    g.removeListener('b', fn);
    g.removeListener('b', fn);
    assert.equal(ipc.listenerCount('b'), 0);
  });

  it('sendSync: a refused page gets null and goes on, the answer of an accepted one is the listener’s', () => {
    const main = window();
    const ipc = fakeIpc();
    guardIpc(ipc, () => main).on('s', (e) => { e.returnValue = 7; });
    const [good, bad] = [from(main), from(window())];
    ipc.emit('s', good);
    ipc.emit('s', bad);
    assert.deepEqual([good.returnValue, bad.returnValue], [7, null]);
  });

  it('the handlers of the core: the main window, and another one only where the app names it', () => {
    const [main, quick] = [window(), window()];
    const ipc = fakeIpc();
    const log = { info() {}, warn() {}, debug() {}, error() {} };
    const all = registerBaseHandlers(ipc, {
      app: { getPath: () => '/tmp', getVersion: () => '1.0.0' }, dialog: {}, store: { get: (_k, d) => d, set() {}, store: {} }, apiClient: {}, log, wgService: {},
      getMainWindow: () => main, getTunnelState: () => ({ connected: true }), alsoFrom: (c) => (c === 'tunnel:status' ? quick : null), overrides: { 'own:x': () => 1 },
    });
    assert.ok(all.includes('own:x') && all.length > 20);
    for (const c of all) for (const e of [from(window()), from(main, {}), {}]) assert.throws(() => ipc.handlers[c](e), /not from this window/, c);
    assert.equal(ipc.handlers['own:x'](from(main)), 1);
    assert.throws(() => ipc.handlers['own:x'](from(quick)));
    if (ipc.handlers['tunnel:status']) assert.doesNotThrow(() => ipc.handlers['tunnel:status'](from(quick)));
    let hidden = 0;
    main.hide = () => { hidden++; };
    ipc.emit('window:close', from(window()));
    ipc.emit('window:close', from(main));
    assert.equal(hidden, 1);
  });

  it('no channel without it', () => {
    const src = path.join(__dirname, '..', 'src');
    const bad = [];
    for (const f of fs.readdirSync(src, { recursive: true })) {
      if (!String(f).endsWith('.js') || String(f) === path.join('ipc', 'sender.js')) continue;
      const s = fs.readFileSync(path.join(src, String(f)), 'utf8').replace(/^\s*(?:\*|\/\/|\/\*).*$/gm, '');
      for (const m of s.matchAll(/\b(\w*[iI]pc\w*)\.(handle|handleOnce|on|once|addListener)\(/g)) {
        const guarded = new RegExp(`\\b(?:const|let)\\s+${m[1]}\\s*=\\s*guardIpc\\(`).test(s);
        if (m[1] !== 'ipcRenderer' && !guarded) bad.push(`${f}: ${m[0]}`);
      }
    }
    assert.deepEqual(bad, []);
  });
});
