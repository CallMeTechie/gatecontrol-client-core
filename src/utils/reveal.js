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
 *   shell.showItemInFolder(file)      the Explorer with the file selected
 *   onError(err)                      for the app to say: a file could not be shown, a link not be opened, or the desktop does not
 *                                     answer (err.code no_desktop, timeout, busy)
 *   onOpened(file)                    a file or folder was opened, for what the app has to say about it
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
/** The desktop itself does not answer, whatever is to be opened */
const DESKTOP = new Set(['no_desktop', 'timeout', 'busy']);
const TEL_RE = /^tel:\+?\d{3,40}$/;

/** The link as it is handed on, or null: http(s) as the URL parser writes it, tel and the pages of the settings exactly. */
function linkFor(raw) {
  if (typeof raw !== 'string') return null;
  const url = raw.trim();
  if (isAllowedSettingsUri(url) || TEL_RE.test(url)) return url;
  if (!isSafeExternalUrl(url)) return null;
  const href = new URL(url).href.replace(/\\/g, '%5C'); // the parser leaves it in a query and behind the #
  return /["\\\s\u0000-\u0020\u007f]/.test(href) ? null : href; // eslint-disable-line no-control-regex
}

/** A full path on a drive or a share, and nothing else: no device, no stream of a file. */
function plain(file) {
  const full = typeof file === 'string' ? W.normalize(file) : '';
  if (!/^(?:[A-Za-z]:\\|\\\\[^\\?.][^\\]*\\[^\\]+)[^:]*$/.test(full) || /["\u0000-\u001f]/.test(full)) throw Object.assign(new Error('not a path'), { code: 'failed' }); // eslint-disable-line no-control-regex
  return full;
}

/**
 * What the Explorer gets for a file: it must be there. One without an ending gets a dot, which Windows drops again: it would
 * look for the name with .exe, .com and so on first.
 */
function pathFor(file, io = fs) {
  const full = plain(file);
  const st = io.statSync(full);
  return !st.isDirectory() && W.extname(full) === '' ? `${full}.` : full;
}

/** Shows `file` selected in its folder. Throws { code }. */
async function revealItem(file, { open = openOnDesktop } = {}) {
  const full = plain(file);
  // always in quotation marks: a comma would end the path. A path cannot contain any
  await open(systemExe('explorer.exe'), { args: `/select,"${full}"` });
}

/**
 * @param {object} shell - Electron's shell
 * @param {{ platform?: string, log?: object, onError?: (err: Error) => void, onOpened?: (file: string) => void, open?: Function, io?: object }} [opts] - open, io: tests
 */
function explorerShell(shell, { platform = process.platform, log = null, onError = null, onOpened = null, open = openOnDesktop, io = fs } = {}) {
  if (!shell || platform !== 'win32') return shell;
  const said = (what, err) => log?.warn(`${what}: ${err.code || 'error'} (${err.message})`);
  const own = {
    async openPath(file) {
      try { await open(pathFor(file, io)); } catch (err) {
        said('Opening a file', err);
        if (DESKTOP.has(err.code)) onError?.(err); // the caller only says that it did not open
        return err.message || 'failed';
      }
      try { onOpened?.(String(file)); } catch (err) { said('After opening a file', err); } // it is open all the same
      return '';
    },
    async openExternal(url) {
      const link = linkFor(url);
      if (!link) throw Object.assign(new Error('this link is not opened'), { code: 'refused' });
      try { await open(link); } catch (err) { said('Opening a link', err); onError?.(err); throw err; }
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

module.exports = { revealItem, explorerShell, linkFor };
