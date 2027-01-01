'use strict';

/**
 * GateControl – who may call a channel of the main process
 *
 * guardIpc(ipcMain, allowed, { log }) → { handle, on, removeHandler, removeListener } like ipcMain, for the windows that
 * allowed(channel) names (one, or a list). A message counts only from the page of such a window itself, not from a frame
 * inside it and not from another window; else handle() refuses and on() does nothing (sendSync gets null).
 *
 * Every channel of the apps is registered through it: test/ipc-sender.test.js here, a like one in each app.
 */

/** Is this message from the page of `win` itself? */
function fromWindow(win, e) {
  if (!win || !e || (typeof win.isDestroyed === 'function' && win.isDestroyed())) return false;
  const wc = win.webContents;
  // senderFrame is null when the frame is gone already
  return !!wc && e.sender === wc && !!e.senderFrame && e.senderFrame === wc.mainFrame;
}

function guardIpc(ipcMain, allowed, { log = null } = {}) {
  if (typeof allowed !== 'function') throw new TypeError('guardIpc: allowed');
  const listeners = new Map(); // channel → Map(listener → [what is registered, once per on()])
  const told = new Set();
  const ok = (channel, e) => {
    if ([].concat(allowed(channel)).some((w) => fromWindow(w, e))) return true;
    if (log && !told.has(channel)) { told.add(channel); log.warn(`IPC: ${channel} refused, not from its window`); }
    return false;
  };
  return {
    handle(channel, fn) {
      ipcMain.handle(channel, (e, ...args) => {
        if (!ok(channel, e)) throw new Error('not from this window');
        return fn(e, ...args);
      });
    },
    on(channel, fn) {
      const own = (e, ...args) => {
        if (ok(channel, e)) fn(e, ...args);
        else if (e) e.returnValue = null; // a page that waits (sendSync) goes on
      };
      if (!listeners.has(channel)) listeners.set(channel, new Map());
      const of = listeners.get(channel);
      of.set(fn, [...(of.get(fn) || []), own]);
      ipcMain.on(channel, own);
    },
    removeHandler(channel) { ipcMain.removeHandler(channel); },
    removeListener(channel, fn) {
      const of = listeners.get(channel);
      const all = (of && of.get(fn)) || [];
      const own = all.pop(); // the latest one, as Node does
      if (!own) return;
      if (!all.length) of.delete(fn);
      ipcMain.removeListener(channel, own);
    },
  };
}

module.exports = { guardIpc, fromWindow };
