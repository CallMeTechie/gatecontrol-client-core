'use strict';

// Vault: what this app remembers about the keys of the vaults (services/vault.js).
//
//   { v: 1, personal: <id> | null, me: <user id> | null,
//     vaults: Map id → { keys: [{ rev, key, use, tried? }] (in the order they were learned),
//                        people: Map user id → public key (base64url) a person here compared for this vault,
//                        denied: [code of a key a person here said nobody made] } }
//
// `use`: 0 reading only; 1 may be written with; 2 the same, because a person said so (confirm()); 3 an earlier key (the vault had
// a later one since, inForce(), or a person confirmed the one that replaces it): what it opens may be encrypted anew, but nothing
// is written with it and no other key follows it. Should the server name it again, a person is asked.
// `tried`: a key this app made for a change whose answer never came; forgotten before the next attempt.
//
// On disk it is one JSON, wrapped with the user key (vault-crypto wrap(), AD "gcv1:known-keys"): it opens only for this
// account, and nothing but this app writes it. File name: known-<the first 32 hex of SHA-256(public key)>.bin — per
// account, not per login, so a new login of the same account keeps it. Local only: not part of the plugin's format.

const crypto = require('node:crypto');
const vc = require('./vault-crypto');

const AD = 'gcv1:known-keys';
const MAX_KEYS = 50;
const ID_RE = /^[A-Za-z0-9_-]{16,40}$/;

const empty = () => ({ v: 1, personal: null, me: null, vaults: new Map() });

const same = (a, b) => a.length === b.length && crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b));

const fileName = (publicKey) => `known-${crypto.createHash('sha256').update(Buffer.from(publicKey)).digest('hex').slice(0, 32)}.bin`;

/** → the text for the file. */
function seal(trust, userKey) {
  const o = {
    v: 1, personal: trust.personal, me: trust.me,
    vaults: [...trust.vaults].map(([id, x]) => ({ id, keys: x.keys.map((k) => [k.rev, vc.b64(k.key), k.use, ...(k.tried ? [1] : [])]), people: [...x.people], denied: x.denied })),
  };
  const plain = new Uint8Array(Buffer.from(JSON.stringify(o), 'utf8'));
  try { return vc.b64(vc.wrap(userKey, plain, AD)); } finally { plain.fill(0); }
}

/** The file's text → the record; null when it is damaged or another account's. */
function open(text, userKey) {
  let o;
  try { o = JSON.parse(Buffer.from(vc.unwrap(userKey, String(text).trim(), AD)).toString('utf8')); } catch { return null; }
  if (!o || o.v !== 1 || !Array.isArray(o.vaults)) return null;
  const t = empty();
  if (typeof o.personal === 'string' && ID_RE.test(o.personal)) t.personal = o.personal;
  if (Number.isSafeInteger(o.me) && o.me > 0) t.me = o.me;
  try {
    for (const x of o.vaults) {
      for (const [rev, key, use, tried] of x.keys) {
        add(t, x.id, rev, vc.unb64(key), [1, 2, 3].includes(use) ? use : 0);
        if (tried) t.vaults.get(x.id).keys.at(-1).tried = true;
      }
      for (const [uid, pk] of x.people) if (Number.isSafeInteger(uid) && vc.unb64(pk).length === 32) setPerson(t, x.id, uid, pk);
      for (const c of Array.isArray(x.denied) ? x.denied : []) if (/^[0-9a-f]{16}$/.test(c) && t.vaults.has(x.id)) t.vaults.get(x.id).denied.push(c);
    }
  } catch {
    return null;
  }
  return t;
}

/** Remembers key `key` as generation `rev` of vault `id` → true when it is new. */
function add(trust, id, rev, key, use = 1) {
  let x = trust.vaults.get(id);
  if (!x) trust.vaults.set(id, x = { keys: [], people: new Map(), denied: [] });
  if (x.keys.some((k) => k.rev === rev && same(k.key, key))) return false;
  x.keys.push({ rev, key: Uint8Array.from(key), use });
  while (x.keys.length > MAX_KEYS) {
    // the oldest goes, but not one that may be written with while there is another
    const i = x.keys.findIndex((k) => k.use === 0 || k.use === 3);
    vc.wipe(x.keys.splice(Math.max(i, 0), 1)[0].key);
  }
  return true;
}

/** A key for a change this app is about to ask for: the ones of earlier attempts that nobody ever named are forgotten first. */
function attempt(trust, id, rev, key) {
  const x = trust.vaults.get(id);
  if (x) {
    for (const k of x.keys) if (k.tried) vc.wipe(k.key);
    x.keys = x.keys.filter((k) => !k.tried);
  }
  if (add(trust, id, rev, key)) trust.vaults.get(id).keys.at(-1).tried = true;
}

/** The server names this key (as the vault's, or as the next one): it is no mere attempt any more → true when that is new. */
function named(trust, id, rev, key) {
  const k = keysOf(trust, id).find((x) => x.tried && x.rev === rev && same(x.key, key));
  if (k) delete k.tried;
  return !!k;
}

/** The vault's key of now, and it may be written with: what came before it is an earlier key from here on → true when that is new. */
function inForce(trust, id, rev, key) {
  if (!usable(trust, id, rev, key)) return false;
  let news = false;
  for (const k of keysOf(trust, id)) {
    if (!k.use || k.use === 3 || k.rev > rev || (k.rev === rev && same(k.key, key))) continue;
    k.use = 3;
    news = true;
  }
  const x = trust.vaults.get(id);
  const left = x.keys.filter((k) => !(k.tried && k.rev <= rev)); // (another change won: nothing was ever encrypted with the attempt)
  if (left.length < x.keys.length) { x.keys = left; news = true; }
  return news;
}

/** Is it a key the vault had before (and has a later one since)? */
const earlier = (trust, id, rev, key) => keysOf(trust, id).some((k) => k.use === 3 && k.rev === rev && same(k.key, key));

/** A person says: this key is the vault's. The others then only open what they made (`before`: the one it replaces). */
function confirm(trust, id, rev, key, before = null) {
  const back = earlier(trust, id, rev, key); // (a backup: what came after it may still be encrypted anew)
  add(trust, id, rev, key);
  const x = trust.vaults.get(id);
  x.denied = x.denied.filter((c) => c !== keyCode(key));
  for (const k of trust.vaults.get(id).keys) {
    if (k.rev === rev && same(k.key, key)) k.use = 2;
    else k.use = k.use && (back || (before && same(k.key, before))) ? 3 : 0;
  }
}

/** A person says: nobody here made this key. Remembered; it stays unused until someone confirms it after all. */
function deny(trust, id, key) {
  const x = trust.vaults.get(id);
  if (x && !x.denied.includes(keyCode(key))) x.denied = [...x.denied, keyCode(key)].slice(-MAX_KEYS);
}
const isDenied = (trust, id, key) => trust.vaults.has(id) && trust.vaults.get(id).denied.includes(keyCode(key));

const personOf = (trust, id, uid) => (trust.vaults.has(id) ? trust.vaults.get(id).people.get(uid) || null : null);
function setPerson(trust, id, uid, publicKey) { if (trust.vaults.has(id)) trust.vaults.get(id).people.set(uid, publicKey); }

/** Forgets one key again (a change the server refused). */
function remove(trust, id, rev, key) {
  const x = trust.vaults.get(id);
  if (x) x.keys = x.keys.filter((k) => !(k.rev === rev && same(k.key, key)));
}

const keysOf = (trust, id) => (trust && trust.vaults.has(id) ? trust.vaults.get(id).keys : []);
/** May `key` be written with as generation `rev`? */
const usable = (trust, id, rev, key) => keysOf(trust, id).some((k) => (k.use === 1 || k.use === 2) && k.rev === rev && same(k.key, key));
/** May what `key` opens be encrypted anew (with a key one may write with)? */
const source = (trust, id, rev, key) => keysOf(trust, id).some((k) => k.use > 0 && k.rev === rev && same(k.key, key));
/** Did a person here confirm it? */
const confirmed = (trust, id, rev, key) => keysOf(trust, id).some((k) => k.use === 2 && k.rev === rev && same(k.key, key));
/** The newest key to write with of a vault (the highest generation, of those the one learned last; no mere attempt), or null. */
const latest = (trust, id) => keysOf(trust, id).filter((k) => (k.use === 1 || k.use === 2) && !k.tried).reduce((a, k) => (!a || k.rev >= a.rev ? k : a), null);

function wipe(trust) {
  if (trust) for (const x of trust.vaults.values()) for (const k of x.keys) vc.wipe(k.key);
}

/** A short name of a key, to say which one a person meant (16 hex characters; nothing of the key itself). */
const keyCode = (key) => crypto.createHash('sha256').update('gcv1:key-code:').update(Buffer.from(key)).digest('hex').slice(0, 16);

module.exports = { empty, seal, open, add, attempt, named, inForce, earlier, confirm, deny, isDenied, remove, personOf, setPerson, keysOf, usable, source, confirmed, latest, wipe, same, fileName, keyCode };
