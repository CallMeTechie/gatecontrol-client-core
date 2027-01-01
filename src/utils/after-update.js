'use strict';

/**
 * After an update the app comes back the way it was: in the background or with its window, with or without the VPN.
 *
 *   before (the installer runs, the app is about to end):  remember(store, { connected, blocking, offByPerson, hidden })
 *   after (main process, before the window):                const was = look(store, process.argv)   → the same | null
 *   when the window is there:                               forget(store)
 *   take(store, argv)                                       both at once
 *
 * Connecting again: not when the person had disconnected; when it was connected, or the kill switch blocked without a
 * connection (connecting turns the block on first, so the PC is not left open); else the setting. The policy comes before all.
 *
 * null: an ordinary start, the settings decide as always. The note counts only for the start by the installer (--updated), and
 * for the one after it when that did not get as far as its window; and only for a while: an update that was broken off must not
 * decide about a start on another day.
 */

const KEY = 'afterUpdate';
const MAX_AGE_MS = 30 * 60 * 1000;

const only = ({ connected, blocking, offByPerson, hidden }) => ({ connected: connected === true, blocking: blocking === true, offByPerson: offByPerson === true, hidden: hidden === true });

function remember(store, was, { now = Date.now() } = {}) {
  store.set(KEY, { ...only(was), at: now });
}

function forget(store) {
  try { if (store.get(KEY) !== undefined) store.delete(KEY); } catch { /* disk full: the note runs out by itself */ }
}

function look(store, argv, { now = Date.now() } = {}) {
  const note = store.get(KEY);
  if (note === undefined) return null;
  const age = now - Number(note?.at);
  const counts = age >= 0 && age <= MAX_AGE_MS && ((Array.isArray(argv) && argv.includes('--updated')) || note.started === true);
  if (!counts) { forget(store); return null; }
  try { if (note.started !== true) store.set(KEY, { ...note, started: true }); } catch { /* then only this start */ }
  return only(note);
}

function take(store, argv, o) {
  const was = look(store, argv, o);
  forget(store);
  return was;
}

/**
 * Does the app connect by itself at this start?
 * @param {{connected: boolean, blocking: boolean, offByPerson: boolean}|null} was - take()
 * @param {{autoConnect: boolean, forced: boolean}} o - the setting; forced: the policy decides, not the person
 */
function connectsAtStart(was, { autoConnect, forced }) {
  if (forced || !was) return autoConnect === true;
  if (was.offByPerson) return false;
  return was.connected || was.blocking || autoConnect === true;
}

module.exports = { remember, look, forget, take, connectsAtStart, MAX_AGE_MS };
