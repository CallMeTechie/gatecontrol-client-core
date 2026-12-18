'use strict';

// Toast activation on Windows (NotificationCenter.handleActivation, the app's one
// Notification.handleActivation callback): a click on a toast opens its entry also
// when the toast object is gone — from the Windows notification center, after
// MAX_TOASTS, after a restart (cold start) — through the signed activation argument
// `gcnotify|open|<id>|<nonce>`; chat toasts go through addActivationHandler.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const EventEmitter = require('node:events');
const NotificationCenter = require('../src/services/notification-center');
const { parseNotifyArgs, notifyArgs, notifyLocalArgs } = require('../src/utils/toast-xml');
const { createMemoryStore } = require('./fixtures/memory-store');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const T0 = Date.parse('2026-10-10T21:45:00Z');
const tick = () => new Promise((r) => setImmediate(r));
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

function fakeNotification({ activation = true } = {}) {
  const created = [];
  class FakeNotification extends EventEmitter {
    constructor(opts) { super(); this.opts = opts; this.shown = false; this.closed = false; created.push(this); }
    show() { this.shown = true; }
    close() { this.closed = true; this.emit('close'); }
    static isSupported() { return true; }
  }
  FakeNotification.created = created;
  FakeNotification.registrations = 0;
  if (activation) {
    FakeNotification.handleActivation = (cb) => { FakeNotification.registrations++; FakeNotification.activate = cb; };
  }
  return FakeNotification;
}

function fakePush(inbox = []) {
  const p = new EventEmitter();
  p.acks = [];
  p.inbox = inbox;
  p.fetches = 0;
  p.ack = async (seqs, state, action) => { p.acks.push({ seqs, state, action }); return { ok: true }; };
  p.fetchInbox = async () => { p.fetches++; return { ok: true, items: p.inbox, unread: 0 }; };
  p.start = () => {};
  p.stop = () => {};
  p.restart = () => {};
  p.applySettings = () => {};
  p.status = () => ({ state: 'connected', reason: null, via: 'tunnel' });
  return p;
}

function mailPush(seq, extra = {}) {
  return {
    seq, id: seq + 5000, topic: 'plugin:gatecontrol-mail:mail', priority: 'normal',
    title: 'Neue Mail', body: 'Betreff', created_at: '2026-10-10T21:44:00Z', expires_at: null,
    collapse_key: null, silent: false, data: { mail: { messageId: 77, accountId: 3 } }, ...extra,
  };
}

function setup({ store, push, activation = true, now = T0, extra = {} } = {}) {
  const s = store || createMemoryStore({ notifications: { enabled: true, toasts: true, criticalBypass: true, mutedTopics: [] } });
  const N = fakeNotification({ activation });
  const p = push || fakePush();
  const shown = [];
  const center = new NotificationCenter({
    store: s, log, pushClient: p, Notification: N, platform: 'win32', protocol: 'gatecontrol-pro',
    showWindow: () => shown.push(1), now: () => now, ...extra,
  });
  const navigate = [];
  center.on('navigate', (x) => navigate.push(x));
  center.start();
  return { center, store: s, N, push: p, shown, navigate };
}

const launchOf = (n) => /launch="([^"]+)"/.exec(n.opts.toastXml)[1];

describe('toast activation arguments', () => {
  it('only the expected shapes parse; ids are numbers', () => {
    assert.deepEqual(parseNotifyArgs('gcnotify|open|5001|AAAAAAAAAAAAAAAAAAAAAA'), { action: 'open', id: 5001, nonce: 'AAAAAAAAAAAAAAAAAAAAAA' });
    assert.deepEqual(parseNotifyArgs(notifyLocalArgs('0123456789ab')), { action: 'local', localId: '0123456789ab' });
    assert.equal(notifyArgs(7, 'n'), 'gcnotify|open|7|n');
    for (const bad of [
      null, 42, '', 'gatecontrol-notify', 'gcnotify|open|abc|AAAAAAAAAAAAAAAAAAAAAA', 'gcnotify|open|0|AAAAAAAAAAAAAAAAAAAAAA',
      'gcnotify|open|-1|AAAAAAAAAAAAAAAAAAAAAA', 'gcnotify|open|1|<script>alert(1)</script>', 'gcnotify|open|1|short',
      'gcnotify|delete|1|AAAAAAAAAAAAAAAAAAAAAA', 'gcnotify|open|1|AAAAAAAAAAAAAAAAAAAAAA|x', 'gcnotify|open|1234567890123456|AAAAAAAAAAAAAAAAAAAAAA',
      'gcnotify|local|xyz', 'gcnotify|local|0123456789AB', `gcnotify|open|1|${'A'.repeat(200)}`,
    ]) {
      assert.equal(parseNotifyArgs(bad), null, String(bad));
    }
  });
});

describe('NotificationCenter toast activation', () => {
  it('registers the one Electron callback; an entry toast carries its signed activation argument', () => {
    const { center, N } = setup();
    center.handleNotification(mailPush(1));
    assert.equal(N.registrations, 1);
    const launch = launchOf(N.created[0]);
    const args = parseNotifyArgs(launch);
    assert.equal(args.action, 'open');
    assert.equal(args.id, 5001);
    assert.equal(args.nonce.length, 22);
    center.listenActivations();
    assert.equal(N.registrations, 1, 'idempotent');
  });

  it('a click from the notification center (no live toast object) opens the entry and reads it', async () => {
    const { center, N, push, shown, navigate } = setup({ extra: { burstLimit: 1000 } });
    center.addClickRoute('plg-gatecontrol-mail', (e) => (e.topic === 'plugin:gatecontrol-mail:mail' ? { kind: 'message', messageId: e.data.mail.messageId, accountId: e.data.mail.accountId } : null));
    center.handleNotification(mailPush(1));
    const launch = launchOf(N.created[0]);
    // 50 newer toasts: the center no longer keeps the first one (MAX_TOASTS) — it is only in the notification center
    for (let i = 2; i <= 51; i++) center.handleNotification(mailPush(i));
    N.created[0].removeAllListeners('click');
    assert.equal(N.activate({ arguments: launch, type: 'click' }), true);
    await tick();
    assert.equal(shown.length, 1);
    assert.deepEqual(navigate, [{ route: 'plg-gatecontrol-mail', id: 5001, context: { kind: 'message', messageId: 77, accountId: 3 } }]);
    assert.deepEqual(push.acks, [{ seqs: [1], state: 'read', action: null }]);
  });

  it('a live toast reports its click twice (object + callback): it opens once', async () => {
    const { center, N, navigate } = setup();
    center.handleNotification(mailPush(1));
    N.created[0].emit('click');
    N.activate({ arguments: launchOf(N.created[0]), type: 'click' });
    await tick();
    assert.deepEqual(navigate, [{ route: 'inbox', id: 5001 }]);
  });

  it('cold start: a toast of the last run opens its entry once the page claims it', async () => {
    const store = createMemoryStore({ notifications: { enabled: true, toasts: true, criticalBypass: true, mutedTopics: [] } });
    const first = setup({ store });
    first.center.handleNotification(mailPush(1));
    const launch = launchOf(first.N.created[0]);
    first.center.dispose();

    // the app is started by the click: the activation comes right when the center listens, the services start later
    const second = setup({ store, extra: { activationWaitMs: 2000 } });
    assert.equal(second.N.activate({ arguments: launch, type: 'click' }), true);
    await wait(60);
    assert.deepEqual(second.navigate, [], 'waits for the page');
    second.center.addClickRoute('plg-gatecontrol-mail', (e) => ({ kind: 'message', messageId: e.data.mail.messageId, accountId: e.data.mail.accountId }));
    await wait(400);
    assert.deepEqual(second.navigate, [{ route: 'plg-gatecontrol-mail', id: 5001, context: { kind: 'message', messageId: 77, accountId: 3 } }]);
    assert.equal(second.shown.length, 1);
  });

  it('cold start: nobody claims it in time → the inbox on the entry', async () => {
    const store = createMemoryStore({ notifications: { enabled: true, toasts: true, criticalBypass: true, mutedTopics: [] } });
    const first = setup({ store });
    first.center.handleNotification(mailPush(1));
    const launch = launchOf(first.N.created[0]);
    const second = setup({ store, extra: { activationWaitMs: 100 } });
    second.N.activate({ arguments: launch, type: 'click' });
    await wait(400);
    assert.deepEqual(second.navigate, [{ route: 'inbox', id: 5001 }]);
  });

  it('an entry the cache does not know yet is fetched from the server first', async () => {
    const store = createMemoryStore({ notifications: { enabled: true, toasts: true, criticalBypass: true, mutedTopics: [] } });
    const first = setup({ store });
    first.center.handleNotification(mailPush(1));
    const launch = launchOf(first.N.created[0]);
    store.set('notificationsInbox', { v: 1, items: [] }); // cache lost
    const push = fakePush([{ ...mailPush(1), state: 'delivered' }]);
    const second = setup({ store, push });
    second.center.addClickRoute('plg-gatecontrol-mail', (e) => ({ kind: 'message', messageId: e.data.mail.messageId, accountId: e.data.mail.accountId }));
    second.N.activate({ arguments: launch, type: 'click' });
    await wait(20);
    assert.equal(push.fetches, 1);
    assert.deepEqual(second.navigate, [{ route: 'plg-gatecontrol-mail', id: 5001, context: { kind: 'message', messageId: 77, accountId: 3 } }]);
  });

  it('a forged or foreign token opens only the inbox: nothing is opened or read', async () => {
    const { center, N, push, navigate } = setup();
    center.handleNotification(mailPush(1));
    const other = setup(); // another installation: another key
    other.center.handleNotification(mailPush(1));
    const foreign = launchOf(other.N.created[0]);
    assert.notEqual(foreign, launchOf(N.created[0]));
    assert.equal(N.activate({ arguments: foreign, type: 'click' }), true);
    assert.equal(N.activate({ arguments: 'gcnotify|open|5001|AAAAAAAAAAAAAAAAAAAAAA', type: 'click' }), true);
    // another entry's nonce does not open this one
    const nonce = parseNotifyArgs(launchOf(N.created[0])).nonce;
    N.activate({ arguments: `gcnotify|open|5002|${nonce}`, type: 'click' });
    await tick();
    assert.deepEqual(navigate, [{ route: 'inbox', id: null }, { route: 'inbox', id: null }, { route: 'inbox', id: null }]);
    assert.deepEqual(push.acks, []);
    // malformed: ignored
    for (const bad of ['gcnotify|open|x|y', 'gcnotify|run|1|AAAAAAAAAAAAAAAAAAAAAA', 'calc.exe', '']) {
      assert.equal(N.activate({ arguments: bad, type: 'click' }), false, bad);
    }
    assert.equal(N.activate(null), false);
    assert.equal(navigate.length, 3);
  });

  it('the key outlives a restart and an invalid stored key is replaced', () => {
    const store = createMemoryStore({ notifications: { enabled: true }, notificationsLaunchKey: 'not-hex' });
    const a = setup({ store });
    a.center.handleNotification(mailPush(1));
    const key = store.get('notificationsLaunchKey');
    assert.match(key, /^[0-9a-f]{64}$/);
    const b = setup({ store });
    b.center.handleNotification(mailPush(1));
    assert.equal(launchOf(b.N.created[0]), launchOf(a.N.created[0]));
  });

  it('handleArgv: the body click on the command line opens the entry as well', async () => {
    const { center, N, navigate } = setup({ extra: { coldStartMs: 0 } }); // the app runs for a while already
    center.handleNotification(mailPush(1));
    const launch = launchOf(N.created[0]);
    assert.equal(center.handleArgv(['GateControl.exe', '--minimized', launch]), true);
    await tick();
    assert.deepEqual(navigate, [{ route: 'inbox', id: 5001 }]);
    assert.equal(center.handleArgv(['GateControl.exe', 'gcnotify|open|x|y']), false);
    assert.equal(center.handleArgv(['GateControl.exe', 'gcchat|open|1|2|3|abcdefghijkl']), false, 'chats only through the callback');
  });

  it('local toasts: a live one runs its own click, one from the notification center brings the app up', () => {
    const { center, N, shown, navigate } = setup();
    const clicks = [];
    center.notify({ title: 'Update bereit', onClick: () => clicks.push(1) });
    const launch = launchOf(N.created[0]);
    assert.match(launch, /^gcnotify\|local\|[0-9a-f]{12}$/);
    N.created[0].emit('click');
    assert.equal(N.activate({ arguments: launch, type: 'click' }), true);
    assert.deepEqual(clicks, [1]);
    assert.equal(shown.length, 0);
    center.clear(); // forgets the toast objects
    N.activate({ arguments: launch, type: 'click' });
    assert.equal(shown.length, 1);
    assert.deepEqual(navigate, []);
    // a toast from before the activation arguments: the inbox
    assert.equal(N.activate({ arguments: 'gatecontrol-notify', type: 'click' }), true);
    assert.deepEqual(navigate, [{ route: 'inbox', id: null }]);
  });

  it('chat activations: the handlers come first; one that came before its handler is handed over', () => {
    const { center, N } = setup();
    const args = 'gcchat|open|12|900|7|abcdefghijkl';
    assert.equal(N.activate({ arguments: args, type: 'click' }), true, 'kept for the chat handler');
    const got = [];
    const off = center.addActivationHandler((d) => { if (!d.arguments.startsWith('gcchat|')) return false; got.push(d.arguments); return true; });
    assert.deepEqual(got, [args]);
    assert.equal(N.activate({ arguments: args, type: 'click' }), true);
    assert.equal(got.length, 2);
    off();
    assert.equal(N.registrations, 1);
    assert.throws(() => center.addActivationHandler(null), TypeError);
  });

  it('without Notification.handleActivation (older Electron, other platforms) nothing is registered', () => {
    const { center, N } = setup({ activation: false });
    assert.equal(center.supportsActivation(), false);
    assert.equal(center.listenActivations(), false);
    center.handleNotification(mailPush(1));
    assert.equal(N.created.length, 1);
  });
});
