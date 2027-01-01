'use strict';

const { AsyncLocalStorage } = require('async_hooks');
const crypto = require('crypto');

/**
 * Work for the account it was begun for. What takes several requests (upload a file, then send the message) must not go on
 * for another server or device token that is set up meanwhile.
 *
 *   await accountJob(http, async () => { … });             every request in it uses the access of now; once another one is
 *                                                          set up the next request is refused (code 'server_changed')
 *   await accountJob(http, fn, { scope });                 … and it only begins while `scope` is the one in use
 *
 * `http`: a MessengerApi (its scope() and client; every plugin service sends through one, or an object with it as `http`).
 * A job in a job belongs to the outer one and keeps it going; `anew`: it does not. Once all of it is done, what it left
 * behind (timers) is free again. Other transports (tests): fn is simply called.
 */
const jobs = new AsyncLocalStorage();

/** The job of this transport that is under way here, or null. */
function jobOf(apiClient) {
  const job = jobs.getStore();
  return job && job.open > 0 && job.of === apiClient ? job : null;
}

async function accountJob(api, fn, { scope = null, anew = false } = {}) {
  const http = api && api.http ? api.http : api;
  if (!http || !http.apiClient || typeof http.scope !== 'function') return fn();
  const now = http.scope();
  if (scope !== null && scope !== now) throw http.changed();
  const outer = anew ? null : jobOf(http.apiClient);
  const job = outer || { of: http.apiClient, scope: now, client: http.apiClient.client, open: 0 };
  job.open += 1;
  const work = async () => { try { return await fn(); } finally { job.open -= 1; } };
  return outer ? work() : jobs.run(job, work);
}

/** In a job: is another access set up meanwhile? (For what is kept after an answer to a change.) */
function accountChanged(api) {
  const http = api && api.http ? api.http : api;
  const job = http && http.apiClient ? jobOf(http.apiClient) : null;
  return !!job && job.scope !== http.scope();
}

/**
 * check() of a service: one at a time for the access of now (svc._checking). One that is under way for another access is not
 * shared, and begins anew when nobody else has asked for the new one: run() ends with 'server_changed' then. Each time it is
 * a job of its own (svc.api), also when it was asked for in the middle of one of the access before. After a few rounds it
 * gives up, something else is wrong then, and asks again later while the service runs.
 */
const ROUNDS = 5;
const ROUND_MS = 50;
const AGAIN_MS = 60000;

function sharedCheck(svc, scopeNow, run) {
  const now = scopeNow();
  const state = () => (typeof svc.status === 'function' ? svc.status() : null);
  if (svc._checking && svc._checkingFor === now) return svc._checking;
  svc._checkingFor = now;
  const mine = (async () => {
    for (let round = 1; ; round++) {
      try { return await accountJob(svc.api, run, { anew: true }); } catch (err) {
        if (!err || err.code !== 'server_changed') throw err;
        if (svc._checking !== mine) return svc._checking || state();
        if (round >= ROUNDS) {
          const later = setTimeout(() => { if (svc._started || svc._running) svc.check().catch(() => {}); }, AGAIN_MS);
          if (later.unref) later.unref();
          return state();
        }
        await new Promise((r) => { setTimeout(r, ROUND_MS * round); });
        if (svc._checking !== mine) return svc._checking || state(); // somebody else has asked meanwhile
        svc._checkingFor = scopeNow();
      }
    }
  })().finally(() => { if (svc._checking === mine) svc._checking = null; });
  svc._checking = mine;
  return mine;
}

/**
 * The server of a scope() ('address\ntoken') without the device's access, as a short hash, or null. With the number of the
 * person there it says whose something is: a new access of the same person goes on with it. http and https at their
 * standard ports are the same server.
 */
function serverKey(scope) {
  let u;
  try { u = new URL(String(scope).split('\n')[0]); } catch { return null; }
  return crypto.createHash('sha256').update(`${u.hostname}:${u.port || 'std'}${u.pathname.replace(/\/+$/, '')}`).digest('hex').slice(0, 16);
}

/** Is it the same person at the same server? Both { server, user }; not known is no. */
const sameOwner = (a, b) => !!a && !!b && !!a.server && a.server === b.server && Number.isSafeInteger(a.user) && a.user === b.user;

module.exports = { accountJob, accountChanged, sharedCheck, serverKey, sameOwner, jobOf };
