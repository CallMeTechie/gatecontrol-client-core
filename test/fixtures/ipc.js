'use strict';

// For the tests of what the channels do: registerBaseHandlers as it is, called from a window it knows. Who may call is
// tested in ipc-sender.test.js.

const base = require('../../src/ipc/base-handlers');

const mainFrame = {};
const win = { isDestroyed: () => false, webContents: { mainFrame } };
const asWindow = (fn) => (e, ...args) => fn({ ...(e || {}), sender: win.webContents, senderFrame: mainFrame }, ...args);

module.exports = {
  ...base,
  registerBaseHandlers: (ipcMain, ctx) => base.registerBaseHandlers(
    { handle: (c, fn) => ipcMain.handle(c, asWindow(fn)), on: (c, fn) => ipcMain.on(c, asWindow(fn)) },
    { ...ctx, alsoFrom: () => win },
  ),
};
