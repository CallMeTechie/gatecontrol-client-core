'use strict';

/**
 * GateControl – has the server refused this device, or did the request not get through to it?
 *
 * 401 and 403 come from GateControl, from a plugin – and from whatever stands before them: the block of an address, a
 * firewall, a proxy, the sign-in page of a foreign WLAN. Giving up, hiding a page and deleting what is kept are right only
 * for the first two. So only a fixed list of codes counts as a refusal; everything else is trouble that passes, and the app
 * keeps what it has and asks again. The Android app goes by the same list.
 *
 *   isRefusal(err)             err: { status, code, body } (MessengerError and its like) → boolean
 *   isForeign(status, body, headers)   this 401 / 403 is no answer of GateControl → boolean
 *   retryMs(timing, n, err)    when to ask again after trouble: from timing.retryMinMs on twice as long each time, at most
 *                              timing.retryMaxMs; after a blocked request not within the first minute
 */

const REFUSALS = new Set([
  // who asks: the access of the device
  'unauthorized', 'invalid_token', 'session_expired', 'token_required', 'scope_required', 'device_scope', 'binding', 'machine_mismatch',
  'wrong_peer', 'already_registered', 'fingerprint_required', 'account_disabled', 'no_user', 'no_device', 'no_peer', 'not_registered',
  'login', 'login_required', 'session_required', 'admin_required', 'signin_required',
  // what the person or the device may use
  'household_not_allowed', 'kiosk_forbidden', 'not_allowed', 'forbidden', 'not_member', 'no_access', 'no_seat',
  'license_required', 'not_licensed', 'feature_off',
]);
/** Said by GateControl, and still not about the access: this address may not ask for a while (503 address_blocked, Retry-After) */
const PASSING = new Set(['address_blocked', 'rate_limited', 'rate_limit']);
/** Servers before the codes: their words */
const WORDS = new Set(['unauthorized', 'user account is disabled', 'token does not have permission for this resource']);

const BLOCKED_MIN_MS = 60 * 1000;

const lower = (v) => (typeof v === 'string' ? v.toLowerCase() : '');
const refused = (status) => status === 401 || status === 403;
const bodyOf = (v) => (v && typeof v === 'object' && !Array.isArray(v) && !Buffer.isBuffer(v) ? v : null);

function isRefusal(err) {
  if (!err || !refused(err.status)) return false;
  const body = bodyOf(err.body);
  if (REFUSALS.has(lower(err.code))) return true;
  // without a code: the words of an older server, or a feature that is not in the licence
  return !!body && typeof body.code !== 'string' && (WORDS.has(lower(body.error)) || (body.ok === false && typeof body.feature === 'string'));
}

/** GateControl and its plugins answer with an object that says `ok: false`, a code or an error; a block of it says so. */
function isForeign(status, body, headers = {}) {
  if (!refused(status)) return false;
  const b = bodyOf(body);
  if (!b || (headers && headers['x-gc-block'])) return true;
  const inner = bodyOf(b.error); // Mail: { error: { code } }
  if (b.ok !== false && ![b.code, b.error, inner && inner.code].some((v) => typeof v === 'string')) return true;
  return [b.code, b.error, inner && inner.code].some((v) => PASSING.has(lower(v)));
}

function retryMs({ retryMinMs, retryMaxMs }, n, err = null) {
  const ms = Math.min(retryMaxMs, retryMinMs * (2 ** n));
  return err && (err.blocked === true || lower(err.code) === 'address_blocked') ? Math.max(ms, Math.min(BLOCKED_MIN_MS, retryMaxMs)) : ms;
}

module.exports = { isRefusal, isForeign, retryMs, REFUSALS, PASSING };
