'use strict';

/**
 * Opens a file, a folder or a link the way the desktop of the person signed in does: the running Explorer is asked to do it
 * (its automation object, IShellDispatch2.ShellExecute).
 *
 *   await openOnDesktop(target)                     the program Windows has for it
 *   await openOnDesktop(program, { args: '…' })     a program with its arguments
 *   await runOnDesktop(program, [arg, …])           the same with each argument as a value of its own
 *   → nothing; throws { code }: no_desktop (no Explorer runs) | timeout | busy | failed. There is no other way instead.
 *
 * The target is a value of its own, never part of a command line. That the program really started is not told; when it cannot,
 * the Explorer says so itself.
 *
 * A process of its own asks (desktop-open-child.js), one for each order. It is ended after the answer or the limit: a call that
 * hangs can be ended that way only, and would else keep the app from ending, too.
 */

const path = require('path');

const LIMIT_MS = 10000;
const MOST = 4; // orders at a time
const CHILD = path.join(__dirname, 'desktop-open-child.js');

const fault = (code, detail) => Object.assign(new Error(detail || code), { code });

/** → { send(m), on(event, fn), kill() }: Electron's own kind of process in the app, Node's in tests */
function startChild(file = CHILD) {
  if (process.versions.electron) {
    const child = require('electron').utilityProcess.fork(file, [], { serviceName: 'GateControl Desktop', stdio: 'ignore' });
    return { send: (m) => child.postMessage(m), on: (event, fn) => child.on(event, fn), kill: () => child.kill() };
  }
  const child = require('child_process').fork(file, [], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'], windowsHide: true });
  return { send: (m) => child.send(m), on: (event, fn) => child.on(event, fn), kill: () => child.kill('SIGKILL'), pid: child.pid };
}

let running = 0;

/** @param {string} target @param {{ args?: string, limitMs?: number, start?: Function }} [o] - start: tests */
async function openOnDesktop(target, { args = null, limitMs = LIMIT_MS, start = startChild } = {}) {
  if (typeof target !== 'string' || !target || target.includes('\0') || (args && args.includes('\0'))) throw fault('failed', 'target');
  if (running >= MOST) throw fault('busy', 'others are still being opened');
  running += 1;
  let timer;
  let child = null;
  try {
    await new Promise((resolve, reject) => {
      let given = false;
      // The Explorer has the order and says nothing yet: it may be asking the person something. That is no error.
      timer = setTimeout(() => (given ? resolve() : reject(fault('timeout', 'the Explorer does not answer'))), limitMs);
      child = start();
      child.on('message', (m) => {
        if (m && m.given === true) given = true;
        else if (m && m.ok === true) resolve();
        else reject(fault((m && m.code) || 'failed', m && m.detail));
      });
      child.on('error', (err) => reject(fault('failed', err && err.message)));
      child.on('exit', () => reject(fault('failed', 'no answer')));
      child.send({ target, args });
    });
  } catch (err) {
    throw err.code && typeof err.code === 'string' && !/^E/.test(err.code) ? err : fault('failed', err.message);
  } finally {
    clearTimeout(timer);
    running -= 1;
    try { child?.kill(); } catch { /* ended */ }
  }
}

/**
 * Starts a program with its arguments on the desktop: each one arrives there as it is. Throws { code: 'failed' } for one that
 * could be read as more than itself (quotation marks, control characters).
 */
async function runOnDesktop(program, args = [], o = {}) {
  if (!path.win32.isAbsolute(String(program)) || args.some((a) => typeof a !== 'string' || /["\u0000-\u001f]/.test(a))) throw fault('failed', 'arguments'); // eslint-disable-line no-control-regex
  // a backslash before the closing quotation mark would take it in
  await openOnDesktop(program, { ...o, args: args.map((a) => `"${a.replace(/\\+$/, '$&$&')}"`).join(' ') });
}

module.exports = { openOnDesktop, runOnDesktop, startChild };
