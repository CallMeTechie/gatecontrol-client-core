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

const INSTALLATION_RE = /^[0-9a-f]{32,64}$/;

/**
 * Before it is said who somebody is: has the server told which installation it is, or that it does not know? Only an answer
 * counts, so this throws like every call while there is none (then it is asked again later, and nobody is taken for somebody).
 */
async function knowInstallation(api) {
  const http = api && api.http ? api.http : api;
  const client = http && http.apiClient;
  if (!client || client.installationAsked !== false || typeof client.ping !== 'function') return;
  const { client: asked } = client;
  try { await client.ping(); } catch (err) {
    const e = require('../services/messenger-api').toMessengerError(err);
    if (e.status !== 404) throw e;
    if (client.client === asked) client.installationAsked = true; // the page is not there: it does not know
  }
}

/** Whose something is, to be kept with it: { server, installation, user, name } of a person ({ id, name }) at the server of `api`, or null. */
function ownerOf(api, person) {
  const http = api && api.http ? api.http : api;
  const server = http && typeof http.scope === 'function' ? serverKey(http.scope()) : null;
  if (!server || !person || !Number.isSafeInteger(person.id) || person.id <= 0) return null;
  const known = http.apiClient && http.apiClient.installation;
  return { server, installation: known || null, user: person.id, name: typeof person.name === 'string' ? person.name.slice(0, 200) : '' };
}

/** Who is signed in with the access of `api` (ownerOf), from GateControl's own profile: no plugin is needed. null: not told. */
async function personOf(api) {
  const http = api && api.http ? api.http : api;
  await knowInstallation(http);
  const r = await http._call('GET', '/api/v1/client/me/profile');
  return ownerOf(http, r && r.user);
}

/** A stored owner, or null. */
function storedOwner(v) {
  if (!v || typeof v !== 'object' || !/^[0-9a-f]{16}$/.test(String(v.server)) || !Number.isSafeInteger(v.user) || v.user <= 0) return null;
  return { server: v.server, installation: INSTALLATION_RE.test(String(v.installation)) ? v.installation : null, user: v.user, name: typeof v.name === 'string' ? v.name.slice(0, 200) : '' };
}

/**
 * Is it the same person? 'same', 'server' (another server), 'person' (somebody else there) or 'unsure': not known, or the same
 * number with another name or at another installation, or the same name with another number. A server set up anew at the same address gives its numbers to others, so a number alone says
 * nothing. The installation was known and the server does not tell it any more: not certain either. Only when the server tells which installation it is (ApiClient.installation) may a person have a new name.
 */
function whose(was, now) {
  if (!was || !now) return 'unsure';
  if (was.server !== now.server) return 'server';
  const told = !!was.installation && !!now.installation;
  const named = !!was.name && was.name === now.name;
  if (was.installation && !now.installation) return was.user === now.user || named ? 'unsure' : 'person';
  if (was.user !== now.user) {
    // restored from a backup the same person may have another number: where the server tells its installation, they decide
    if (told && named) return 'unsure';
    return told && was.installation !== now.installation ? 'server' : 'person';
  }
  // another installation: set up anew, or from a backup that did not know its own yet – the person decides
  if (told) return was.installation === now.installation ? 'same' : 'unsure';
  return named ? 'same' : 'unsure';
}

/** Why it is 'unsure': 'installation' (the server was set up anew or restored), 'name' (another one), 'number' (the same name, another number) or 'unknown'. */
function whyUnsure(was, now) {
  if (!was || !now || !was.name || !now.name) return 'unknown';
  if (was.name !== now.name) return 'name';
  return was.user === now.user ? 'installation' : 'number';
}

module.exports = { accountJob, accountChanged, sharedCheck, serverKey, knowInstallation, ownerOf, personOf, storedOwner, whose, whyUnsure, INSTALLATION_RE, jobOf };
