'use strict';

/**
 * GateControl – one area of src/system: a fixed set of orders, each asked with plain data and answered with plain data
 *
 *   area({ log, name, orders: { ensure: { takes: { nas: 'text' }, codes: ['invalid'], run } } })
 *     → { ensure({ nas }) → Promise<{ ok, code?, … }> }
 *
 * An order takes one object with exactly the fields named in `takes` ('text' up to 256 characters, 'flag', 'number'); anything
 * else is answered { ok: false, code: 'invalid' } and does nothing. It never rejects: an error becomes 'failed', and so does a
 * code that is not in `codes`. Both ways only what JSON carries, so an area can move into another process as it is.
 */

const TEXT_MAX = 256;
const TYPES = {
  text: (v) => typeof v === 'string' && v.length <= TEXT_MAX,
  flag: (v) => typeof v === 'boolean',
  number: (v) => Number.isSafeInteger(v),
};
const ALWAYS = ['invalid', 'failed'];

function fits(takes, ask) {
  if (ask === null || typeof ask !== 'object' || Array.isArray(ask)) return false;
  const names = Object.keys(takes);
  return Object.keys(ask).length === names.length && names.every((n) => Object.hasOwn(ask, n) && TYPES[takes[n]](ask[n]));
}

function area({ log, name, orders }) {
  const made = {};
  for (const [order, { takes = {}, codes = [], run }] of Object.entries(orders)) {
    for (const [field, type] of Object.entries(takes)) if (!TYPES[type]) throw new TypeError(`${name}.${order}: ${field}`);
    const known = new Set([...ALWAYS, ...codes]);
    made[order] = async (ask = {}) => {
      if (!fits(takes, ask)) return { ok: false, code: 'invalid' };
      try {
        const answer = JSON.parse(JSON.stringify(await run({ ...ask })));
        return answer.ok || known.has(answer.code) ? answer : { ...answer, ok: false, code: 'failed' };
      } catch (err) {
        log?.warn(`${name}.${order} failed: ${err && err.message}`);
        return { ok: false, code: 'failed' };
      }
    };
  }
  return Object.freeze(made);
}

module.exports = { area, TEXT_MAX };
