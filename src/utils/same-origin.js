'use strict';

/**
 * Requests to the GateControl server stay at its address (scheme, host, port): a redirect to another one ends the request with
 * code 'redirected'. Redirects within the address are followed as ever. One other step is fine, the same host name from http to
 * https at their standard ports (an old entry whose server takes only https by now): the way back is not.
 *
 *   axios.create({ baseURL, ...sameOrigin(baseURL) })
 *   sameOrigin(url, { https: false })   … ends with code 'https' for that step, the caller goes on there (ApiClient)
 *   catch (err) { if (isRedirected(err)) … }
 */
const parse = (url) => { try { return new URL(url); } catch { return null; } };

/** `to` is the same host name, but https instead of http, both at their standard port. */
function isHttpsOf(from, to) {
  const a = parse(from);
  const b = parse(to);
  return !!a && !!b && a.protocol === 'http:' && b.protocol === 'https:' && a.hostname === b.hostname && !a.port && !b.port;
}

function sameServer(from, to) {
  const a = parse(from);
  const b = parse(to);
  return !!a && !!b && (a.origin === b.origin || isHttpsOf(from, to));
}

function sameOrigin(url, { https = true } = {}) {
  return {
    beforeRedirect(to) {
      if (!https && isHttpsOf(url, to.href)) throw Object.assign(new Error('the server takes only https'), { code: 'https', to: parse(to.href).origin });
      if (!sameServer(url, to.href)) throw Object.assign(new Error('the server redirects to another address'), { code: 'redirected', to: (parse(to.href) || {}).origin || null });
    },
  };
}

/** follow-redirects and axios wrap the error: looked for among its causes. */
function hasCode(err, code) {
  for (let e = err, i = 0; e && i < 5; e = e.cause, i++) if (e.code === code) return true;
  return false;
}
/** Where it was sent: an origin, or null (also for a name that cannot be one, longer than 253 characters). */
function redirectTarget(err) {
  for (let e = err, i = 0; e && i < 5; e = e.cause, i++) if (typeof e.to === 'string') {
    const u = parse(e.to);
    return u && u.hostname.length <= 253 ? e.to : null;
  }
  return null;
}
const isRedirected = (err) => hasCode(err, 'redirected');
const isHttpsOnly = (err) => hasCode(err, 'https');

module.exports = { sameOrigin, sameServer, isHttpsOf, isRedirected, isHttpsOnly, redirectTarget };
