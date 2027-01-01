'use strict';

const { AsyncLocalStorage } = require('async_hooks');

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
  const job = outer || { of: http.apiClient, scope: now, client: (http.apiClient.held || http.apiClient).client, open: 0 };
  job.open += 1;
  const work = async () => { try { return await fn(); } finally { job.open -= 1; } };
  return outer ? work() : jobs.run(job, work);
}

module.exports = { accountJob, jobOf };
