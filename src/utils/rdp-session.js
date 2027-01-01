'use strict';

/** The key of a session in the browser or of a helper (plugin „Fernzugriff“): fw_<random>. */
const SESSION_KEY_RE = /^fw_[A-Za-z0-9_-]{8,40}$/;

module.exports = { SESSION_KEY_RE };
