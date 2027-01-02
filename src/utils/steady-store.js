/**
 * GateControl – the settings file may be held by somebody else
 *
 * On Windows a virus scanner, a backup or a sync client can hold the settings file for a moment; writing it fails with EPERM or
 * EBUSY then, also after the second electron-store itself keeps trying. Most writes happen in events and timers where nobody
 * catches the error: it would end the app, and the tunnel with it.
 *
 *   steadyStore(store, { log })   the same electron-store, with
 *     store.set / store.delete    a file that cannot be written is no error: the value counts from now on, is written as soon as
 *                                 the file is free (at the latest when the app ends) and the log says so. A wrong key or value
 *                                 (schema) still throws; while something waits it is only found, and logged, when it is written.
 *     store.get / .has / .store   also while something waits, or while the file cannot be read just now
 *     store.sure.set / .delete    throw as before, and then nothing of it is kept: for what must not count as stored when it is
 *                                 not (keys, the access to a server, the kill switch, what leaves a queue for it). What waited
 *                                 is written with it, never after it.
 *   sure(store)                   store.sure, or the store itself when it has none
 *   patiently(open, { log })      opens a store: a file that cannot be read just now is tried again for a few seconds, then it throws
 */

'use strict';

const RETRY_MS = [250, 1000, 5000, 15000, 60000];
const OPEN_MS = 5000;
const OPEN_PAUSE_MS = 100;
const UNSAFE = new Set(['__proto__', 'constructor', 'prototype']);

/** An error of the file system (EPERM, EBUSY, ENOSPC …), not of the value: those have no code, or one like ERR_… */
const ofTheFile = (err) => /^E[A-Z0-9]+$/.test(String(err?.code || ''));
const isObject = (v) => v !== null && typeof v === 'object';
const copy = (v) => (isObject(v) ? structuredClone(v) : v);

/** The item at a path like `app.theme` → { found, value } */
function look(root, key) {
  let at = root;
  for (const part of key.split('.')) {
    if (!isObject(at) || !Object.hasOwn(at, part)) return { found: false };
    at = at[part];
  }
  return { found: at !== undefined, value: at };
}

/** A change in the copy kept here. */
function apply(root, { key, value, gone }) {
  const parts = key.split('.');
  if (parts.some((p) => UNSAFE.has(p))) return;
  const last = parts.pop();
  let at = root;
  for (const part of parts) {
    if (!Object.hasOwn(at, part) || !isObject(at[part])) {
      if (gone) return;
      at[part] = {};
    }
    at = at[part];
  }
  if (gone) delete at[last]; else at[last] = copy(value);
}

/** The app cannot start without its settings, and nothing else runs yet: it waits. */
function patiently(open, { log, ms = OPEN_MS }) {
  const end = Date.now() + ms;
  for (let told = false; ;) {
    try { return open(); } catch (err) {
      if (!ofTheFile(err) || Date.now() >= end) throw err;
      if (!told) log.warn(`The settings file cannot be opened just now (${err.code}), trying again`);
      told = true;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, OPEN_PAUSE_MS);
    }
  }
}

/** What set() was called with, as changes. */
function changesOf(key, value) {
  if (isObject(key)) return Object.entries(key).flatMap(([k, v]) => changesOf(k, v));
  if (typeof key !== 'string') throw new TypeError('Expected `key` to be of type `string` or `object`');
  if (value === undefined) throw new TypeError('Use `delete()` to clear values');
  return [{ key, value: copy(value) }];
}

/**
 * @param {object} store - electron-store
 * @param {object} o
 * @param {object} o.log
 * @param {number[]} [o.retryMs]
 */
function steadyStore(store, { log, retryMs = RETRY_MS }) {
  const file = { get: store.get.bind(store), has: store.has.bind(store), set: store.set.bind(store), delete: store.delete.bind(store) };
  // `store` is an accessor of conf's class; electron-store is a subclass of that
  let at = Object.getPrototypeOf(store);
  while (at && !Object.hasOwn(at, 'store')) at = Object.getPrototypeOf(at);
  const whole = Object.getOwnPropertyDescriptor(at, 'store');
  const readAll = () => copy({ ...whole.get.call(store) });
  let here = patiently(readAll, { log }); // what the settings are, also when the file does not have it yet
  let waiting = []; // the changes the file does not have yet, in order: { key, value } | { key, gone: true }
  let timer = null;
  let tries = 0;

  const write = (c) => { if (c.gone) file.delete(c.key); else file.set(c.key, c.value); };

  /** All that waits, in one write: the file never has the later of two changes without the earlier one. */
  function writeWaiting() {
    try { whole.set.call(store, here); return; } catch (err) { if (ofTheFile(err)) throw err; }
    // one of them is not allowed: the others count
    while (waiting.length) {
      try { write(waiting[0]); } catch (err) {
        if (ofTheFile(err)) throw err;
        log.warn(`Setting ${waiting[0].key} not saved: ${err.message}`);
      }
      waiting.shift();
    }
  }

  /** → the error of the file when something still waits, or null */
  function flush() {
    clearTimeout(timer);
    timer = null;
    if (!waiting.length) return null;
    try { writeWaiting(); } catch (err) { later(); return err; }
    waiting = [];
    tries = 0;
    process.off('exit', flush);
    try { here = readAll(); } catch { /* the copy has it all */ }
    log.info('The settings file can be written again, nothing is missing');
    return null;
  }

  function later() {
    timer = setTimeout(flush, retryMs[Math.min(tries, retryMs.length - 1)]);
    timer.unref?.();
    tries += 1;
  }

  function change(c) {
    if (waiting.length) {
      waiting.push(c); // the file is held: a try stops the app for a second, the timer does it
    } else {
      try { write(c); } catch (err) {
        if (!ofTheFile(err)) throw err;
        log.warn(`The settings file cannot be written just now (${err.code}), ${c.key} follows`);
        try { here = readAll(); } catch { /* the copy is as good as it gets */ } // with what the schema added, or somebody else wrote
        waiting.push(c);
        process.on('exit', flush);
        later();
      }
    }
    apply(here, c);
  }

  /** `list`: what `writeIt` writes in one go */
  function changeSure(list, writeIt) {
    const err = flush();
    if (err) throw err;
    writeIt();
    for (const c of list) apply(here, c);
  }

  /** From the file; while something waits, or when it cannot be read just now, from the copy. */
  function read(fromFile, fromHere) {
    if (!waiting.length) {
      try { return fromFile(); } catch (err) {
        if (!ofTheFile(err)) throw err;
        log.warn(`The settings file cannot be read just now (${err.code})`);
      }
    }
    return fromHere();
  }

  store.get = (key, fallback) => read(() => file.get(key, fallback), () => {
    const r = look(here, key);
    return r.found ? copy(r.value) : fallback;
  });
  store.has = (key) => read(() => file.has(key), () => look(here, key).found);
  store.set = (key, value) => { for (const c of changesOf(key, value)) change(c); };
  store.delete = (key) => change({ key, gone: true });
  store.sure = {
    set: (key, value) => changeSure(changesOf(key, value), () => file.set(key, value)),
    delete: (key) => changeSure([{ key, gone: true }], () => file.delete(key)),
  };
  Object.defineProperty(store, 'store', {
    configurable: true,
    get: () => read(() => whole.get.call(store), () => copy(here)),
    set: (value) => {
      const err = flush();
      if (err) throw err;
      whole.set.call(store, value);
      here = readAll();
    },
  });
  return store;
}

const sure = (store) => store?.sure || store;

module.exports = { steadyStore, sure, patiently };
