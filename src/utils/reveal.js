'use strict';

/**
 * Opening files, folders and links: the one way for both apps and every service.
 *
 * On Windows the desktop of the person signed in does it (utils/desktop-open.js), not the app itself: the app has other rights
 * than the person's programs and may run as another Windows user. When the desktop does not do it, there is no other way
 * instead: the caller hears of it.
 *
 *   const shell = explorerShell(require('electron').shell, { log, onError });
 *   await shell.openPath(file)        → '' | the reason, as Electron's
 *   await shell.openExternal(url)     throws; only http(s), tel and the pages of the Windows settings the apps use
 *   shell.showItemInFolder(file)      the Explorer with the file selected; what fails goes to onError(err)
 *   everything else                   Electron's own
 *
 * test/reveal.test.js keeps Electron's own shell out of the rest of the code.
 */

const fs = require('fs');
const path = require('path');
const { systemExe } = require('./windows-paths');
const { isSafeExternalUrl, isAllowedSettingsUri } = require('./external-url');
const { openOnDesktop } = require('./desktop-open');

const W = path.win32;
const TEL_RE = /^tel:\+?\d{3,40}$/;

/** Links that may be handed on. Everything else could start a program or reach a file. */
const isOpenable = (url) => isSafeExternalUrl(url) || isAllowedSettingsUri(url) || (typeof url === 'string' && TEL_RE.test(url.trim()));

/**
 * What the Explorer gets for a file: it must be there. One without an ending gets a dot, which Windows drops again: it would
 * look for the name with .exe, .com and so on first.
 */
function pathFor(file, io = fs) {
  if (typeof file !== 'string' || !W.isAbsolute(file) || /["\0]/.test(file) || /^[\\/]{2}[?.][\\/]/.test(file)) throw Object.assign(new Error('not a path'), { code: 'failed' });
  const full = W.normalize(file);
  const st = io.statSync(full);
  return !st.isDirectory() && W.extname(full) === '' ? `${full}.` : full;
}

/** Shows `file` selected in its folder. Throws { code }. */
async function revealItem(file, { open = openOnDesktop } = {}) {
  if (typeof file !== 'string' || !W.isAbsolute(file) || /["\0]/.test(file)) throw Object.assign(new Error('not a path'), { code: 'failed' });
  // always in quotation marks: a comma would end the path. A path cannot contain any
  await open(systemExe('explorer.exe'), { args: `/select,"${W.normalize(file)}"` });
}

/**
 * @param {object} shell - Electron's shell
 * @param {{ platform?: string, log?: object, onError?: (err: Error) => void, open?: Function, io?: object }} [opts] - open, io: tests
 */
function explorerShell(shell, { platform = process.platform, log = null, onError = null, open = openOnDesktop, io = fs } = {}) {
  if (!shell || platform !== 'win32') return shell;
  const said = (what, err) => log?.warn(`${what}: ${err.code || 'error'} (${err.message})`);
  const own = {
    async openPath(file) {
      try { await open(pathFor(file, io)); return ''; } catch (err) { said('Opening a file', err); return err.message || 'failed'; }
    },
    async openExternal(url) {
      if (!isOpenable(url)) throw Object.assign(new Error('this link is not opened'), { code: 'refused' });
      try { await open(url.trim()); } catch (err) { said('Opening a link', err); throw err; }
    },
    showItemInFolder(file) {
      revealItem(file, { open }).catch((err) => { said('Showing a file', err); onError?.(err); });
    },
  };
  return new Proxy(shell, {
    get(target, prop) {
      if (Object.hasOwn(own, prop)) return own[prop];
      const v = target[prop];
      return typeof v === 'function' ? v.bind(target) : v;
    },
  });
}

module.exports = { revealItem, explorerShell, isOpenable };
