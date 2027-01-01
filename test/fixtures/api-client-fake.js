'use strict';

/** probe() and adopt() as ApiClient has them, for a fake of it: another server is tried, then taken with configure(). */
module.exports = function withProbe(api) {
  return Object.assign(api, {
    probe: (serverUrl, apiKey) => ({ serverUrl, apiKey, ping: () => api.ping(), register: () => api.register() }),
    adopt: (probe) => api.configure(probe.serverUrl, probe.apiKey),
  });
};
