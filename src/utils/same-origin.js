'use strict';

/**
 * Requests to the GateControl server stay at its address (scheme, host, port): a redirect to another one ends the request with
 * code 'redirected'. Redirects within the address are followed as ever.
 *
 *   axios.create({ baseURL, ...sameOrigin(baseURL) })
 *   catch (err) { if (isRedirected(err)) … }
 */
function sameOrigin(url) {
  let own = null;
  try { own = new URL(url).origin; } catch { /* every redirect is refused */ }
  return {
    beforeRedirect(to) {
      let next = null;
      try { next = new URL(to.href).origin; } catch { /* not an address */ }
      if (!own || next !== own) throw Object.assign(new Error('the server redirects to another address'), { code: 'redirected' });
    },
  };
}

/** follow-redirects and axios wrap the error: looked for among its causes. */
function isRedirected(err) {
  for (let e = err, i = 0; e && i < 5; e = e.cause, i++) if (e.code === 'redirected') return true;
  return false;
}

module.exports = { sameOrigin, isRedirected };
