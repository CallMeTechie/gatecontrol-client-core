'use strict';

/**
 * Pure helpers of "Vault" (plugin `gatecontrol-vault`, the end-to-end
 * encrypted password manager; contract: the plugin's README "App-API" and
 * "Kryptoformat"). The same rules as the Android app (vault/VaultJson.kt,
 * VaultStore.kt, VaultModels.kt, VaultTotp.kt, VaultGenerator.kt,
 * VaultMatch.kt, VaultImport.kt):
 *
 *   - the server's answers → checked records (anything without the
 *     documented shape is dropped, or makes the whole answer invalid);
 *   - the device's copy (state): merge of a sync page (a vault missing from
 *     the list is gone with its entries, a tombstone drops the entry and an
 *     unsent change of it), the outbox (one save per entry, the first base
 *     revision stays), JSON of the copy — encrypted records only;
 *   - the entry JSON v1 `{ v: 1, type, title, fav, notes, urls, apps,
 *     fields, custom, match?, tags?, backup? }` (unknown keys are kept as they are);
 *   - tags (plugin 1.7.0, test/fixtures/tag-vectors.json): cleaning, the tag
 *     index, suggestions, renaming / removing a tag across vaults;
 *   - backup codes (plugin 1.8.0, test/fixtures/backup-code-vectors.json): the
 *     key `backup` of a login / 2FA entry, reading codes out of a text file, a
 *     paste or a PDF's text items, the entry they belong to, the counts, codes
 *     in a note, a conflict that differs only in used marks;
 *   - 2FA codes (TOTP, RFC 6238), the password generator and its strength
 *     estimate, matching by web address, import of other password managers'
 *     exports, the Vault context of a push message.
 *
 * Nothing in here holds a key; the crypto is utils/vault-crypto.js.
 */

const crypto = require('node:crypto');

const PLUGIN_ID = 'gatecontrol-vault';
const APP_ROUTE = `plg-${PLUGIN_ID}`;
const TOPIC_PREFIX = `plugin:${PLUGIN_ID}:`;
const API_BASE = `/api/v1/client/plugins/${PLUGIN_ID}/api/`;

const ID_RE = /^[A-Za-z0-9_-]{16,40}$/;
const B64_RE = /^[A-Za-z0-9_-]+$/;
const EMERGENCY_ID_RE = /^[0-9a-f]{24}$/;
const CODE_RE = /^[A-Za-z0-9_]{1,60}$/;

const ROLES = ['read', 'write', 'manage'];
const ITEM_TYPES = ['login', 'totp', 'note', 'card', 'wifi', 'identity', 'apikey'];
// a type of a later version: kept and shown read-only (normalizeEntry keepUnknown)
const TYPE_RE = /^[a-z][a-z0-9_-]{0,31}$/;
const ITEM_STATES = ['live', 'trash', 'purged'];
const EMERGENCY_STATES = ['ready', 'requested', 'granted'];
const EMERGENCY_STEPS = ['request', 'deny', 'approve'];
const PUSH_TOPICS = ['share', 'emergency'];
const PUSH_EVENTS = ['shared', 'requested', 'denied', 'granted', 'released'];
const AUTO_LOCK_CHOICES = [0, 1, 5, 15, 60];
const DEFAULT_AUTO_LOCK = 5;

// An app request is ≤ 64 KB: POST items batches stay well below (README "Limits": ≤ 100 entries).
const BATCH_BYTES = 48000;
const BATCH_ITEMS = 100;
const MAX_LIST = 5000;
const SYNC_LIMIT = 500;

const isObj = (v) => !!v && typeof v === 'object' && !Array.isArray(v);
const str = (o, k) => (typeof o[k] === 'string' ? o[k] : null);
const int = (o, k) => (Number.isSafeInteger(o[k]) && Math.abs(o[k]) <= 2e9 ? o[k] : null);
const long = (o, k) => (Number.isSafeInteger(o[k]) ? o[k] : null);
const isId = (v) => typeof v === 'string' && ID_RE.test(v);
const b64 = (v) => (typeof v === 'string' && v.length >= 1 && v.length <= 65536 && B64_RE.test(v) ? v : null);
const optStr = (o, k, max = 64) => (typeof o[k] === 'string' ? o[k].slice(0, max) : null);
const clone = (v) => JSON.parse(JSON.stringify(v));

/** The plugin's error code of a refusal body, or null. */
function errorCode(o) {
  return isObj(o) && typeof o.code === 'string' && CODE_RE.test(o.code) ? o.code : null;
}

// ── The server's records (README "App-API"), still encrypted ─────────

function parseKdf(o) {
  if (!isObj(o)) return null;
  const alg = str(o, 'alg');
  const m = int(o, 'm');
  const t = int(o, 't');
  const p = int(o, 'p');
  const salt = b64(o.salt);
  if (!alg || m == null || t == null || p == null || !salt) return null;
  return { alg, m, t, p, salt };
}

function parseAccount(o) {
  if (!isObj(o)) return null;
  const kdf = parseKdf(o.kdf);
  const a = { kdf, userKeyPw: b64(o.userKeyPw), userKeyRk: b64(o.userKeyRk), publicKey: b64(o.publicKey), privateKeyEnc: b64(o.privateKeyEnc), rev: int(o, 'rev') };
  if (!kdf || !a.userKeyPw || !a.userKeyRk || !a.publicKey || !a.privateKeyEnc || a.rev == null) return null;
  return a;
}

/** GET account → { account } (account null: Vault is not set up yet) or null for an invalid answer. */
function parseAccountAnswer(o) {
  if (!isObj(o) || !Object.prototype.hasOwnProperty.call(o, 'account')) return null;
  if (o.account === null) return { account: null };
  const account = parseAccount(o.account);
  return account ? { account } : null;
}

function parseVault(o) {
  if (!isObj(o)) return null;
  let pending = null;
  if (isObj(o.pending)) {
    const keyRev = int(o.pending, 'keyRev');
    if (keyRev == null) return null;
    pending = { keyRev, sealedKey: b64(o.pending.sealedKey) };
  }
  const id = isId(o.id) ? o.id : null;
  const kind = o.kind === 'personal' || o.kind === 'shared' ? o.kind : null;
  const nameEnc = b64(o.nameEnc);
  const role = ROLES.includes(o.role) ? o.role : null;
  const keyRev = int(o, 'keyRev');
  const sealedKey = b64(o.sealedKey);
  if (!id || !kind || !nameEnc || !role || !(keyRev > 0) || !sealedKey) return null;
  const members = [];
  for (const m of Array.isArray(o.members) ? o.members : []) {
    if (!isObj(m) || int(m, 'userId') == null) continue;
    members.push({ userId: m.userId, name: (str(m, 'name') || '').slice(0, 120), role: ROLES.includes(m.role) ? m.role : 'read' });
  }
  return {
    id, kind, ownerId: int(o, 'ownerId') || 0, nameEnc, role, keyRev, sealedKey, pending,
    needsRekey: o.needsRekey === true, members, updatedAt: optStr(o, 'updatedAt'), created: optStr(o, 'created'),
  };
}

function parseItem(o) {
  if (!isObj(o)) return null;
  const state = ITEM_STATES.includes(o.state) ? o.state : null;
  if (!state) return null;
  const blob = b64(o.blob);
  if (state !== 'purged' && !blob) return null;
  const rev = int(o, 'rev');
  const keyRev = int(o, 'keyRev');
  if (!isId(o.id) || !isId(o.vaultId) || !(rev > 0) || !(keyRev > 0)) return null;
  return {
    id: o.id, vaultId: o.vaultId, rev, keyRev, blob: state === 'purged' ? null : blob, state,
    trashedAt: optStr(o, 'trashedAt'), updatedAt: optStr(o, 'updatedAt'), updatedBy: int(o, 'updatedBy'),
    device: optStr(o, 'device', 80), seq: long(o, 'seq') || 0,
  };
}

const parseItems = (a) => (Array.isArray(a) ? a.slice(0, MAX_LIST).map(parseItem).filter(Boolean) : []);

/** GET sync → { seq, account, vaults, items, more, next } or null. */
function parseSync(o) {
  if (!isObj(o) || !Array.isArray(o.vaults)) return null;
  const seq = long(o, 'seq');
  const next = long(o, 'next');
  if (seq == null || next == null) return null;
  let account = null;
  if (isObj(o.account)) {
    account = parseAccount(o.account);
    if (!account) return null;
  }
  // 1.8.1: changes when the plugin's data came back from a backup
  return { seq, account, vaults: o.vaults.map(parseVault).filter(Boolean), items: parseItems(o.items), more: o.more === true, next, epoch: optStr(o, 'epoch'),
    // 1.8.2: vaults that ended for this person (deleted, or no member any more); null: this server does not say
    ended: Array.isArray(o.ended) ? o.ended.filter((e) => isObj(e) && isId(e.id) && optStr(e, 'created')).map((e) => ({ id: e.id, created: e.created })) : null };
}

function parsePeople(o) {
  if (!isObj(o) || !Array.isArray(o.people)) return null;
  return o.people.filter(isObj).filter((p) => int(p, 'id') != null)
    .map((p) => ({ id: p.id, name: (str(p, 'name') || '').slice(0, 120), publicKey: b64(p.publicKey) }));
}

function parseSaveResults(o) {
  if (!isObj(o) || !Array.isArray(o.results)) return null;
  return o.results.filter((r) => isObj(r) && typeof r.id === 'string').map((r) => ({
    id: r.id, ok: r.ok === true, rev: int(r, 'rev'), seq: long(r, 'seq'), code: errorCode(r), current: parseItem(r.current),
  }));
}

function parseHistory(o) {
  if (!isObj(o) || !Array.isArray(o.history)) return null;
  const out = [];
  for (const h of o.history) {
    if (!isObj(h) || int(h, 'rev') == null || int(h, 'keyRev') == null || !b64(h.blob)) continue;
    out.push({ rev: h.rev, keyRev: h.keyRev, blob: h.blob, updatedAt: optStr(h, 'updatedAt'), updatedBy: int(h, 'updatedBy'), device: optStr(h, 'device', 80) });
  }
  return out;
}

function parseEmergency(o) {
  if (!isObj(o) || !isObj(o.grantor) || !isObj(o.grantee)) return null;
  if (typeof o.id !== 'string' || !EMERGENCY_ID_RE.test(o.id)) return null;
  if (int(o.grantor, 'id') == null || int(o.grantee, 'id') == null || int(o, 'waitHours') == null) return null;
  if (!EMERGENCY_STATES.includes(o.status)) return null;
  return {
    id: o.id,
    grantor: { id: o.grantor.id, name: (str(o.grantor, 'name') || '').slice(0, 120) },
    grantee: { id: o.grantee.id, name: (str(o.grantee, 'name') || '').slice(0, 120) },
    waitHours: o.waitHours, status: o.status,
    requestedAt: optStr(o, 'requestedAt'), releaseAt: optStr(o, 'releaseAt'), grantedAt: optStr(o, 'grantedAt'),
    createdAt: optStr(o, 'createdAt'), // when the person was named (null: a plugin that does not say)
  };
}

function parseEmergencyList(o) {
  if (!isObj(o) || !Array.isArray(o.granted) || !Array.isArray(o.received)) return null;
  return { granted: o.granted.map(parseEmergency).filter(Boolean), received: o.received.map(parseEmergency).filter(Boolean) };
}

function parseAccess(o) {
  if (!isObj(o) || !isObj(o.grantor) || !Array.isArray(o.vaults)) return null;
  const g = o.grantor;
  const a = {
    sealedKey: b64(o.sealedKey),
    grantor: { id: int(g, 'id'), name: (str(g, 'name') || '').slice(0, 120), publicKey: b64(g.publicKey), privateKeyEnc: b64(g.privateKeyEnc) },
    vaults: o.vaults.map(parseVault).filter(Boolean),
  };
  if (!a.sealedKey || a.grantor.id == null || !a.grantor.publicKey || !a.grantor.privateKeyEnc) return null;
  return a;
}

function parseItemsPage(o) {
  if (!isObj(o)) return null;
  const seq = long(o, 'seq');
  const next = long(o, 'next');
  if (seq == null || next == null) return null;
  return { seq, items: parseItems(o.items), more: o.more === true, next };
}

/** One entry of POST items (and of the outbox in the device's copy). */
function parseSaveItem(o) {
  if (!isObj(o) || !isId(o.id) || !isId(o.vaultId) || !b64(o.blob)) return null;
  const keyRev = int(o, 'keyRev');
  const baseRev = int(o, 'baseRev');
  if (keyRev == null || baseRev == null || baseRev < 0) return null;
  return { id: o.id, vaultId: o.vaultId, blob: o.blob, keyRev, baseRev };
}

/** Rough size of one entry inside POST items (an app request is ≤ 64 KB). */
const saveItemBytes = (i) => i.blob.length + i.id.length + i.vaultId.length + 80;

/**
 * Splits saves into POST items requests: ≤ BATCH_ITEMS entries and about
 * ≤ BATCH_BYTES each (one entry alone may be larger; the server allows 32 KiB).
 */
function batches(list, maxBytes = BATCH_BYTES, maxItems = BATCH_ITEMS) {
  const out = [];
  let cur = [];
  let bytes = 0;
  for (const s of list) {
    const b = saveItemBytes(s);
    if (cur.length && (bytes + b > maxBytes || cur.length >= maxItems)) {
      out.push(cur);
      cur = [];
      bytes = 0;
    }
    cur.push(s);
    bytes += b;
  }
  if (cur.length) out.push(cur);
  return out;
}

/** The key generation a save must use now: the new one during a key change. */
const wantedKeyRev = (v) => (v.pending ? v.pending.keyRev : v.keyRev);
const canWrite = (v) => !!v && (v.role === 'write' || v.role === 'manage');
const canManage = (v) => !!v && v.role === 'manage';

// ── The device's copy ────────────────────────────────────────────

/**
 * The copy of the server's Vault data — encrypted, exactly as the server sent
 * it — and the outbox of saves not yet confirmed:
 * { account, known, seq, vaults: [Vault], items: Map<id, Item>, outbox: [SaveItem], lastSyncMs, fresh: [vault id] }.
 * `fresh`: vaults that appeared after the first sync (shared with the person since) whose older entries still have
 * to be fetched (vault=<id>&since=0) — kept in the copy so an interrupted sync does not skip them.
 */
function emptyState() {
  return { account: null, known: false, seq: 0, vaults: [], items: new Map(), outbox: [], lastSyncMs: 0, fresh: [], lost: [] };
}

/**
 * Which vault it is: its id and when it was made (plugin 1.8.2). `sure` holds the marks of vaults whose key is known here
 * (the service sets it): only then an end the server names counts, and another vault under the same id is told apart.
 */
const vaultMark = (v) => `${v.id}|${v.created}`;

/**
 * Applies one page of GET sync. The vault list is always complete: a vault
 * missing now goes to `lost` with its entries and unsent saves (only the unsent
 * ones when the server says that this very vault ended, see vaultMark). A tombstone drops
 * the entry; an unsent change of it stays queued (the service keeps it as a copy). An older copy of an entry (lower seq
 * or revision) never replaces a newer one.
 */
function mergePage(state, page, nowMs) {
  // another vault under an id known here (an id can be used again): not that one, left out, also when its key was not seen yet
  // (the personal vault is made again with the account, restoreAccount(); it keeps its key anyway)
  const sure = state.sure || [];
  const known = [...state.vaults, ...(state.lost || []).map((l) => l.vault)];
  const other = new Set(page.vaults.filter((v) => v.created && known.some((k) => k.kind !== 'personal' && k.id === v.id && k.created && k.created !== v.created)).map((v) => v.id));
  if (other.size) page = { ...page, vaults: page.vaults.filter((v) => !other.has(v.id)), items: page.items.filter((i) => !other.has(i.vaultId)) };
  const vaultIds = new Set(page.vaults.map((v) => v.id));
  const had = new Set(state.vaults.map((v) => v.id));
  // after the first full sync (seq > 0) a new vault's older entries are not in `since` pages: remember to fetch them
  const added = state.seq > 0 ? page.vaults.filter((v) => !had.has(v.id)).map((v) => v.id) : [];
  const fresh = [...new Set([...(state.fresh || []), ...added])].filter((id) => vaultIds.has(id));
  const items = new Map();
  for (const [id, it] of state.items) if (vaultIds.has(it.vaultId)) items.set(id, it);
  const back = (state.back || []).filter((id) => vaultIds.has(id));
  let outbox = state.outbox.filter((o) => vaultIds.has(o.vaultId));
  // a vault the server does not list any more: what is here stays (`lost`), unless the server says that it ended — then
  // only what this device never sent, until the person has seen it
  const over = new Set((page.ended || []).map(vaultMark));
  // a plugin before 1.8.2 does not say what ended: then a vault counts as missing only after a backup that shows (`back`)
  const says = page.ended !== null && page.ended !== undefined ? true : page.vaults.some((v) => v.created);
  const isOver = (v) => (says ? !!v.created && sure.includes(vaultMark(v)) && over.has(vaultMark(v)) : !(state.back || []).includes(v.id));
  const lost = (state.lost || []).filter((l) => !vaultIds.has(l.vault.id))
    .map((l) => (says && isOver(l.vault) && !l.ended ? { ...l, items: [], ended: true } : l)).filter((l) => l.items.length || l.outbox.length);
  for (const v of state.vaults) {
    if (vaultIds.has(v.id)) continue;
    const end = isOver(v);
    const mine = end ? [] : [...state.items.values()].filter((i) => i.vaultId === v.id);
    const unsent = state.outbox.filter((o) => o.vaultId === v.id);
    if (mine.length || unsent.length) lost.push({ vault: v, items: mine, outbox: unsent, ended: end, at: nowMs, take: null });
  }
  // … and it is listed again: back in its place, compared with the server (_catchUp())
  for (const l of state.lost || []) {
    if (!vaultIds.has(l.vault.id)) continue;
    for (const i of l.items) if (!items.has(i.id)) items.set(i.id, i);
    outbox = outbox.concat(l.outbox.filter((o) => !outbox.some((x) => x.id === o.id)));
    if (!back.includes(l.vault.id)) back.push(l.vault.id);
  }
  for (const i of page.items) {
    const cur = items.get(i.id);
    // (still to be compared with an older server, _catchUp(): what is here stays as it is)
    if (cur && back.includes(cur.vaultId)) continue;
    if (cur && (i.seq < cur.seq || (i.state !== 'purged' && i.rev < cur.rev))) continue;
    if (i.state === 'purged') {
      items.delete(i.id);
    } else {
      items.set(i.id, i);
    }
  }
  return {
    ...state,
    account: page.account || state.account,
    known: true,
    vaults: page.vaults,
    items,
    outbox,
    lost,
    lastSyncMs: nowMs,
    fresh,
    back,
    epoch: page.epoch || state.epoch || null,
  };
}

/** A save into the outbox: replaces an earlier one of the same entry, keeping its base revision. */
function queueSave(state, save) {
  const earlier = state.outbox.find((o) => o.id === save.id);
  const next = earlier ? { ...save, baseRev: earlier.baseRev } : save;
  return { ...state, outbox: [...state.outbox.filter((o) => o.id !== save.id), next] };
}

/** The copy as JSON (per server and login: `owner`). Encrypted records and metadata only. */
function stateToJson(state, owner) {
  return {
    v: 1,
    owner,
    known: state.known,
    account: state.account,
    seq: state.seq,
    lastSyncMs: state.lastSyncMs,
    vaults: state.vaults,
    items: [...state.items.values()],
    outbox: state.outbox,
    fresh: state.fresh || [],
    back: state.back || [],
    lost: state.lost || [],
    sure: state.sure || [],
    gone: state.gone || null,
    kept: state.kept || null,
    hadKeys: state.hadKeys === true,
    before: state.before || null,
    epoch: state.epoch || null,
  };
}

/** A vault the server does not list any more, as it is here: { vault, items, outbox, ended, at, take: null | { id, sent } }. */
function parseLost(o) {
  const v = isObj(o) ? parseVault(o.vault) : null;
  if (!v) return null;
  const sent = isObj(o.take) && isObj(o.take.sent) ? Object.entries(o.take.sent).filter(([a, b]) => isId(a) && isId(b)) : [];
  return {
    vault: v, items: parseItems(o.items), outbox: (Array.isArray(o.outbox) ? o.outbox : []).map(parseSaveItem).filter(Boolean),
    ended: o.ended === true, at: long(o, 'at') || 0,
    take: isObj(o.take) && isId(o.take.id) ? { id: o.take.id, sent: Object.fromEntries(sent) } : null,
  };
}

/** The copy back from JSON; null when it is not this owner's or damaged. */
function stateFromJson(o, owner) {
  if (!isObj(o) || o.v !== 1 || o.owner !== owner) return null;
  const items = new Map();
  for (const it of parseItems(o.items)) items.set(it.id, it);
  return {
    account: o.account ? parseAccount(o.account) : null,
    known: o.known === true,
    seq: long(o, 'seq') || 0,
    vaults: Array.isArray(o.vaults) ? o.vaults.map(parseVault).filter(Boolean) : [],
    items,
    outbox: Array.isArray(o.outbox) ? o.outbox.map(parseSaveItem).filter(Boolean) : [],
    lastSyncMs: long(o, 'lastSyncMs') || 0,
    fresh: Array.isArray(o.fresh) ? o.fresh.filter(isId) : [],
    // vaults whose entries are still to be compared with a server brought back from a backup
    back: (Array.isArray(o.back) ? o.back : []).filter(isId),
    // the server does not know this account: 'none' | 'other'; the record that last opened here
    sure: (Array.isArray(o.sure) ? o.sure : []).filter((x) => typeof x === 'string' && x.length < 200),
    gone: o.gone === 'none' || o.gone === 'other' ? o.gone : null,
    kept: o.kept ? parseAccount(o.kept) : null,
    lost: (Array.isArray(o.lost) ? o.lost : []).map(parseLost).filter(Boolean),
    // known keys (vault-trust.js): made on this device before; `before`: the vaults as an earlier version left them
    hadKeys: o.hadKeys === true,
    before: o.hadKeys === true ? null : (Array.isArray(o.before) ? o.before : Array.isArray(o.vaults) ? o.vaults : []).map(parseVault).filter(Boolean),
    epoch: optStr(o, 'epoch'),
  };
}

/** File-name-safe key of a server + login (ApiClient scope: origin and token); '' when not configured. */
function ownerKey(scope) {
  if (!scope) return '';
  return crypto.createHash('sha256').update(String(scope)).digest('hex').slice(0, 32);
}

// ── Entry JSON v1 ────────────────────────────────────────────────

const ENTRY_KNOWN = new Set(['v', 'type', 'title', 'fav', 'notes', 'urls', 'apps', 'fields', 'custom', 'match', 'tags', 'backup']);

/** „Passt zu“ of an entry's web addresses: 'exact' = only the very host; missing / 'domain' = the whole domain (default). */
const MATCH_EXACT = 'exact';
const MATCH_DOMAIN = 'domain';
const strings = (a) => (Array.isArray(a) ? a.filter((x) => typeof x === 'string' && x.trim() !== '') : []);

/**
 * An entry's plaintext in the shape every platform writes:
 * `{ v: 1, type, title, fav?, notes?, urls: [], apps: [], fields: { … }, custom: [{ name, value, secret }], match?, tags? }`.
 * Field keys per type: login `username`, `password`, `totp` · totp `totp` · card `holder`, `number`,
 * `expiry` (MM/YY), `cvc`, `pin` · wifi `ssid`, `password`, `security` · identity `name`, `email`, `phone`,
 * `address`, `birthday` · apikey `service`, `secret`, `keyId`, `environment`, `scopes`, `envName`, `expires`,
 * `remind`, `created`, `rotated`, `preset` (see APIKEY_FIELDS; a signing key from a file also `fileName`, `fileSha256`,
 * utils/vault-keys.js) · note: only `notes`. Keys this version does not
 * know are kept unchanged.
 * `match` („Passt zu“): 'exact' is written, 'domain' (the default) is left out, any other value is kept
 * as it is (and matched like 'domain').
 * `tags` (1.7.0): a list of strings is normalised (normalizeTags; none left → no key, never `[]`); anything else
 * (a later version's format) is kept exactly as it is.
 * `backup` (1.8.0, login / 2FA): { codes: [{ c, used? }], added?, source? } normalised (normalizeBackup; no code left
 * → no key, never `{ codes: [] }`); another shape (a later version's) is kept exactly as it is (shown read-only).
 * `v` may be left out (a new entry from the page); any other version → null. A type this version does not know
 * → null, unless `opts.keepUnknown` (a decrypted entry of a later version: shown read-only, never saved here).
 */
function normalizeEntry(input, opts = {}) {
  if (!isObj(input)) return null;
  if (input.v !== undefined && input.v !== 1) return null;
  if (!ITEM_TYPES.includes(input.type) && !(isObj(opts) && opts.keepUnknown === true && typeof input.type === 'string' && TYPE_RE.test(input.type))) return null;
  const out = {};
  // defineProperty: a key "__proto__" (JSON of another member's app) stays a kept key instead of setting the prototype
  for (const [k, v] of Object.entries(input)) {
    if (!ENTRY_KNOWN.has(k) && v !== undefined) Object.defineProperty(out, k, { value: clone(v), enumerable: true, writable: true, configurable: true });
  }
  out.v = 1;
  out.type = input.type;
  out.title = typeof input.title === 'string' ? input.title : '';
  if (input.fav === true) out.fav = true;
  if (typeof input.notes === 'string' && input.notes !== '') out.notes = input.notes;
  out.urls = strings(input.urls);
  out.apps = strings(input.apps);
  const fields = {};
  if (isObj(input.fields)) {
    for (const k of Object.keys(input.fields).sort()) {
      const v = input.fields[k];
      if (typeof v === 'string' && v !== '') fields[k] = v;
    }
  }
  out.fields = fields;
  out.custom = (Array.isArray(input.custom) ? input.custom : []).filter(isObj)
    .map((c) => ({ name: typeof c.name === 'string' ? c.name : '', value: typeof c.value === 'string' ? c.value : '', secret: c.secret === true }))
    .filter((c) => c.name.trim() !== '' || c.value !== '');
  if (input.match !== undefined && input.match !== MATCH_DOMAIN) out.match = clone(input.match);
  if (input.tags !== undefined) {
    if (tagsEditable(input)) {
      const tags = normalizeTags(input.tags);
      if (tags.length) out.tags = tags;
    } else out.tags = clone(input.tags);
  }
  // 1.8.0: backup codes normalised (none left: no key); another shape (a later version's) kept exactly as it is
  if (input.backup !== undefined) {
    if (isBackupShape(input.backup)) {
      const backup = normalizeBackup(input.backup);
      if (backup) out.backup = backup;
    } else out.backup = clone(input.backup);
  }
  return out;
}

/** 'exact' | 'domain' — how an entry's web addresses fit a page (any value but 'exact' is 'domain'). */
const entryMatch = (d) => (d && d.match === MATCH_EXACT ? MATCH_EXACT : MATCH_DOMAIN);

const field = (d, k) => (d && d.fields && typeof d.fields[k] === 'string' ? d.fields[k] : '');
const entryUsername = (d) => field(d, 'username') || field(d, 'email');
/** A type this version can show and save (else: a later version's entry, read-only). */
const isKnownType = (type) => ITEM_TYPES.includes(type);

/** The second line of a list row — never a password. */
function entrySubtitle(d) {
  switch (d.type) {
    case 'login': return entryUsername(d);
    case 'card': {
      const n = field(d, 'number').replace(/\D/g, '');
      return n.length >= 4 ? `•••• ${n.slice(-4)}` : field(d, 'holder');
    }
    case 'wifi': return field(d, 'ssid');
    case 'identity': return field(d, 'name') || field(d, 'email');
    case 'apikey': return field(d, 'service') || field(d, 'envName');
    default: return '';
  }
}

/** { backupLeft, backupTotal } of a login / 2FA entry with backup codes, else {} (no badge). */
function backupCounts(d) {
  const bk = backupPlace(d) ? backupInfo(d) : null;
  return bk ? { backupLeft: bk.left, backupTotal: bk.total } : {};
}

/** A list row: titles, user names and metadata, no secret. */
function entrySummary(e) {
  const d = e.data;
  return {
    id: e.id,
    vaultId: e.vaultId,
    rev: e.rev,
    type: d.type,
    title: d.title,
    subtitle: entrySubtitle(d),
    username: entryUsername(d),
    urls: d.urls.slice(0, 20),
    host: d.urls.map(urlHost).find(Boolean) || null,
    fav: d.fav === true,
    tags: entryTags(d).slice(0, MAX_TAGS),
    hasPassword: field(d, 'password') !== '',
    hasTotp: field(d, 'totp') !== '',
    known: isKnownType(d.type),
    ...(d.type === 'apikey' ? apikeySummary(d) : {}),
    ...(d.type === 'note' ? { secretNotes: noteSecrets(d.notes).items.length } : {}),
    // 1.8.0: the counts of a login's / 2FA entry's backup codes (never the codes); the programs for backupTarget
    apps: d.apps.slice(0, 20),
    ...backupCounts(d),
    trashed: e.trashed,
    trashedAt: e.trashedAt || null,
    updatedAt: e.updatedAt || null,
    updatedBy: e.updatedBy == null ? null : e.updatedBy,
    device: e.device || null,
    pending: e.pending === true,
  };
}

/**
 * One value of an entry for the clipboard: 'username', 'password', 'totp'
 * (the current code), 'notes', 'url' (the first), 'custom:<index>', 'backup:<index>' (1.8.0: one backup code), 'env'
 * (an API key as environment variables, envText) or any key of `fields`.
 * An API key's 'password' is its `secret`. '' when the entry has none.
 */
function entryValue(d, name, nowMs = Date.now()) {
  if (typeof name !== 'string') return '';
  if (name === 'username') return entryUsername(d);
  if (name === 'env') return envText(d);
  // a keystore's file as Base64 („Als Base64 kopieren“; a PEM's text encoded)
  if (name === 'fileBase64') return keystoreBase64(d);
  if (name === 'password' && d.type === 'apikey') return field(d, 'secret');
  if (name === 'totp') {
    const p = parseTotp(field(d, 'totp'));
    return p ? totpCode(p, nowMs).code : '';
  }
  if (name === 'notes') return typeof d.notes === 'string' ? d.notes : '';
  if (name === 'url') return d.urls[0] || '';
  // 1.8.0: one backup code by its place in the list ('backup:<index>', a later shape: none)
  const bk = /^backup:(\d{1,2})$/.exec(name);
  if (bk) {
    const b = isBackupShape(d.backup) ? normalizeBackup(d.backup) : null;
    const c = b ? b.codes[Number(bk[1])] : null;
    return c ? c.c : '';
  }
  const m = /^custom:(\d{1,3})$/.exec(name);
  if (m) {
    const c = d.custom[Number(m[1])];
    return c ? c.value : '';
  }
  return field(d, name);
}

// ── Tags (plugin 1.7.0) ──────────────────────────────────────────
//
// `tags`: a top-level array of strings on the entry, missing when there are none (never []). No hierarchy
// ("Privat/Familie" is one tag), no colours, no list of its own: a tag exists while an entry carries it. The same
// rules as the portal (ui/logic.js) and Android (VaultTags.kt); test/fixtures/tag-vectors.json (a copy of the
// plugin's, unchanged) holds the cases each of them checks:
//   - Unicode NFC; control characters (line breaks, tab) and commas → a blank; runs of white space (JavaScript \s,
//     the no-break space too) → one blank; trimmed; a leading # (and one blank after it) gone;
//   - at most 40 characters (code points, not UTF-16 units) — longer is cut (and trimmed again); at most 20 an entry;
//   - two tags are the same when toLocaleLowerCase('de') is: the first spelling stays, later ones go;
//   - stored in order: localeCompare('de', { sensitivity: 'base' }), equal ones by their UTF-16 code units;
//   - `tags` that is not an array of strings (a later version's format) is kept exactly as it is: its strings are
//     shown, it is not edited here.

const MAX_TAGS = 20;
const MAX_TAG_CHARS = 40;
const TAG_BLANK_RE = /[\u0000-\u001f\u007f,]/g;
const isString = (x) => typeof x === 'string';
const tagText = (v) => (typeof v === 'string' ? v : '');

/** One tag as every client writes it ('' when nothing is left). */
function cleanTag(raw) {
  if (typeof raw !== 'string') return '';
  const t = raw.normalize('NFC').replace(TAG_BLANK_RE, ' ').replace(/\s+/g, ' ').trim().replace(/^#+ ?/, '').trim();
  return Array.from(t).slice(0, MAX_TAG_CHARS).join('').trim();
}

/** The key two tags are the same by ("Bank" = "bank"; "Büro" ≠ "Buro"). */
const tagKey = (t) => tagText(t).toLocaleLowerCase('de');

/** The stored order (and the order shown): German collation, base letters; equal ones by code units. */
function compareTags(a, b) {
  const x = tagText(a);
  const y = tagText(b);
  const c = x.localeCompare(y, 'de', { sensitivity: 'base' });
  if (c) return c;
  if (x < y) return -1;
  return x > y ? 1 : 0;
}

/** A list → the tags to store: cleaned, without doubles (the first spelling), at most 20, sorted. */
function normalizeTags(list) {
  const out = [];
  const seen = new Set();
  const src = Array.isArray(list) ? list : [];
  for (let i = 0; i < src.length && out.length < MAX_TAGS; i++) {
    const t = cleanTag(src[i]);
    const k = tagKey(t);
    if (t && !seen.has(k)) {
      seen.add(k);
      out.push(t);
    }
  }
  return out.sort(compareTags);
}

/** Can this version change an entry's tags? (none, or an array of strings; anything else is a later format) */
const tagsEditable = (d) => !d || d.tags === undefined || (Array.isArray(d.tags) && d.tags.every(isString));
/** The tags to show: the strings of `tags` (also of a later format). */
const entryTags = (d) => (d && Array.isArray(d.tags) ? d.tags.filter((t) => isString(t) && t !== '') : []);
const hasTagKey = (tags, key) => (Array.isArray(tags) ? tags : []).some((t) => tagKey(cleanTag(t)) === key);

/**
 * The tags of list summaries (their `tags`, `vaultId`) → [{ tag, key, count, vaults: { vaultId: n } }] in the stored
 * order. The name is the spelling most entries use (the first one seen on a tie).
 */
function tagIndex(summaries) {
  const byKey = new Map();
  for (const e of Array.isArray(summaries) ? summaries : []) {
    const seen = new Set();
    for (const raw of e && Array.isArray(e.tags) ? e.tags : []) {
      const t = cleanTag(raw);
      const k = tagKey(t);
      if (!t || seen.has(k)) continue;
      seen.add(k);
      let it = byKey.get(k);
      if (!it) {
        it = { tag: t, key: k, count: 0, vaults: new Map(), spell: new Map() };
        byKey.set(k, it);
      }
      it.count++;
      const vid = e.vaultId == null ? '' : String(e.vaultId);
      it.vaults.set(vid, (it.vaults.get(vid) || 0) + 1);
      it.spell.set(t, (it.spell.get(t) || 0) + 1);
    }
  }
  return [...byKey.values()].map((it) => {
    let best = it.tag;
    for (const [t, n] of it.spell) if (n > it.spell.get(best)) best = t;
    return { tag: best, key: it.key, count: it.count, vaults: Object.fromEntries(it.vaults) };
  }).sort((a, b) => compareTags(a.tag, b.tag));
}

/** The n tags with the most entries (the filter's chips beyond 8), shown in the stored order. */
function topTags(index, n) {
  return (Array.isArray(index) ? index : []).slice().sort((a, b) => b.count - a.count || compareTags(a.tag, b.tag)).slice(0, n)
    .sort((a, b) => compareTags(a.tag, b.tag));
}

/** The spelling a typed tag takes: an existing tag's ("bank" → "Bank"), else the cleaned text. */
function canonicalTag(index, typed) {
  const t = cleanTag(typed);
  const k = tagKey(t);
  const hit = t ? (Array.isArray(index) ? index : []).find((it) => it.key === k) : null;
  return hit ? hit.tag : t;
}

const vaultCount = (it, vid) => (vid && Object.prototype.hasOwnProperty.call(it.vaults, vid) ? it.vaults[vid] : 0);

/**
 * Suggestions below the tag field → { items: [{ tag, count, here, vaults }], create }. Typed text: the tags that
 * start with it, then those that contain it — first the target vault's (count there, here: true), then the other
 * vaults' (count and vaults: { vaultId: n }); create: the new tag ("Neuer Tag „…“") unless it exists. An empty field:
 * the 6 most used tags of the target vault. Tags the entry has are left out. o: { vaultId, taken: [tag], limit = 8 }
 */
function tagSuggestions(index, typed, o = {}) {
  const x = o || {};
  const vid = x.vaultId || null;
  const all = Array.isArray(index) ? index : [];
  const taken = new Set((Array.isArray(x.taken) ? x.taken : []).map((t) => tagKey(cleanTag(t))));
  const q = cleanTag(typed);
  const k = tagKey(q);
  const free = all.filter((it) => !taken.has(it.key));
  const inVault = (it) => vaultCount(it, vid) > 0;
  const asHere = (it) => ({ tag: it.tag, count: vaultCount(it, vid), here: true, vaults: null });
  if (!q) {
    return { items: free.filter(inVault).sort((a, b) => vaultCount(b, vid) - vaultCount(a, vid) || compareTags(a.tag, b.tag)).slice(0, 6).map(asHere), create: null };
  }
  const rank = (a, b) => (a.key.startsWith(k) ? 0 : 1) - (b.key.startsWith(k) ? 0 : 1) || compareTags(a.tag, b.tag);
  const hits = free.filter((it) => it.key.includes(k));
  const here = hits.filter(inVault).sort(rank).map(asHere);
  const other = hits.filter((it) => !inVault(it)).sort(rank).map((it) => ({ tag: it.tag, count: it.count, here: false, vaults: it.vaults }));
  const exists = taken.has(k) || all.some((it) => it.key === k);
  return { items: [...here, ...other].slice(0, x.limit || 8), create: exists ? null : q };
}

/** A tag added to an entry's list (the editor's order kept) → { tags, added, reason: null | 'empty' | 'double' | 'full' }. */
function addTag(list, raw) {
  const tags = Array.isArray(list) ? list.slice() : [];
  const t = cleanTag(raw);
  if (!t) return { tags, added: false, reason: 'empty' };
  if (hasTagKey(tags, tagKey(t))) return { tags, added: false, reason: 'double' };
  if (tags.length >= MAX_TAGS) return { tags, added: false, reason: 'full' };
  tags.push(t);
  return { tags, added: true, reason: null };
}

/** Does a summary pass the tag filter ({ tag: a tag (any spelling) } or { untagged: true }; neither: all)? AND with the rest. */
function tagMatch(e, f) {
  const tags = e && Array.isArray(e.tags) ? e.tags : [];
  if (f && f.untagged) return !tags.length;
  const key = f && f.tag ? tagKey(cleanTag(f.tag)) : '';
  return !key || hasTagKey(tags, key);
}

/**
 * An entry with tag `from` renamed to `to` (null: removed) → its new data, or null when nothing changes (it does not
 * carry the tag, its tags are of a later format, or its type is one this version does not save). Renaming onto an
 * existing tag merges them: an entry with both keeps one.
 */
function retagEntry(d, from, to) {
  const key = tagKey(cleanTag(from));
  const target = to == null ? '' : cleanTag(to);
  if (!d || !key || (to != null && !target) || !isKnownType(d.type) || !tagsEditable(d)) return null;
  const now = normalizeTags(d.tags);
  if (!hasTagKey(now, key)) return null;
  const next = normalizeTags([...(target ? [target] : []), ...now.filter((t) => tagKey(t) !== key)]);
  if (JSON.stringify(next) === JSON.stringify(now)) return null;
  const out = clone(d);
  if (next.length) out.tags = next;
  else delete out.tags;
  return normalizeEntry(out);
}

/**
 * "Umbenennen" / "Entfernen" in "Tags verwalten": decrypted entries [{ id, vaultId, rev, trashed, data }] (the trash
 * too: a restored entry shows no old name) and { from, to (null: remove), writable: [vault ids], scope: vault id |
 * null } → { changes: [{ id, vaultId, rev, trashed, data }], kept: { vaultId: n } (vaults one may only read),
 * locked: n (a later format or type), merge: does `to` exist already } or null for an invalid request.
 */
function retagPlan(entries, o = {}) {
  const x = o || {};
  const key = tagKey(cleanTag(x.from));
  if (!key || (x.to != null && !cleanTag(x.to))) return null;
  const toKey = x.to == null ? null : tagKey(cleanTag(x.to));
  const writable = new Set(Array.isArray(x.writable) ? x.writable : []);
  const plan = { changes: [], kept: {}, locked: 0, merge: false };
  for (const e of Array.isArray(entries) ? entries : []) {
    const d = e && e.data;
    if (!d || (x.scope && e.vaultId !== x.scope)) continue;
    const tags = entryTags(d);
    if (toKey && toKey !== key && hasTagKey(tags, toKey)) plan.merge = true;
    if (!hasTagKey(tags, key)) continue;
    if (!writable.has(e.vaultId)) {
      plan.kept[e.vaultId] = (plan.kept[e.vaultId] || 0) + 1;
      continue;
    }
    const data = retagEntry(d, x.from, x.to);
    if (data) plan.changes.push({ id: e.id, vaultId: e.vaultId, rev: e.rev, trashed: e.trashed === true, data });
    else if (!tagsEditable(d) || !isKnownType(d.type)) plan.locked++;
  }
  return plan;
}

// ── API key / secret (type 'apikey') ─────────────────────────────
//
// An API token, a key pair (AWS, OAuth client), a CI secret or an SSH key. Fields (all strings, all optional):
//   service      provider ("GitHub", "AWS") — shown in the list and searched
//   secret       the value (masked; several lines allowed, e.g. a private key)
//   keyId        Access Key ID / Client-ID / public key — not secret
//   environment  production | staging | test | development
//   scopes       "repo, workflow" — overview only, nothing is checked
//   envName      the variable name it is used under ("GH_TOKEN")
//   expires      ISO day "2027-03-05"; remind: days before it ("0" = no reminder, missing = 14)
//   created, rotated  ISO days
//   preset       generic | github-token | github-actions | aws | oauth | ssh | keystore — only labels and suggestions
//                (keystore: a signing key file as Base64, utils/vault-keys.js; fileName / fileSha256 kept as fields)
// Deliberately no `password` / `username`: an API key is never offered for a login form. Reminders are worked out
// on the device after the unlock; the server never learns a date.

const APIKEY_FIELDS = ['service', 'secret', 'keyId', 'environment', 'scopes', 'envName', 'expires', 'remind', 'created', 'rotated', 'preset'];
const APIKEY_ENVIRONMENTS = ['production', 'staging', 'test', 'development'];
const APIKEY_PRESETS = ['generic', 'github-token', 'github-actions', 'aws', 'oauth', 'ssh', 'keystore'];
const REMIND_CHOICES = [0, 7, 14, 30];
const REMIND_DEFAULT = 14;

/** The field keys of each type (CSV import: which `name: value` lines are fields, which are custom fields). */
const TYPE_FIELDS = {
  login: ['username', 'password', 'totp'],
  totp: ['totp'],
  note: [],
  card: ['holder', 'number', 'expiry', 'cvc', 'pin'],
  wifi: ['ssid', 'password', 'security', 'hidden'],
  identity: ['name', 'email', 'phone', 'address', 'birthday'],
  apikey: APIKEY_FIELDS,
};

const pad2 = (n) => String(n).padStart(2, '0');

/** "2027-03-05" or "05.03.2027" → "2027-03-05" (a real day), else ''. */
function isoDay(text) {
  if (typeof text !== 'string') return '';
  const s = text.trim();
  let m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s);
  let y; let mo; let d;
  if (m) [y, mo, d] = [Number(m[1]), Number(m[2]), Number(m[3])];
  else if ((m = /^(\d{1,2})\.(\d{1,2})\.(\d{4})$/.exec(s))) [y, mo, d] = [Number(m[3]), Number(m[2]), Number(m[1])];
  else return '';
  const t = new Date(Date.UTC(y, mo - 1, d));
  if (t.getUTCFullYear() !== y || t.getUTCMonth() !== mo - 1 || t.getUTCDate() !== d) return '';
  return `${y}-${pad2(mo)}-${pad2(d)}`;
}

/** The local day of a moment as ISO ("2026-12-05"). */
function localDay(nowMs = Date.now()) {
  const t = new Date(nowMs);
  return `${t.getFullYear()}-${pad2(t.getMonth() + 1)}-${pad2(t.getDate())}`;
}

/** ISO day + n days (local calendar days). */
function addDays(iso, n) {
  const day = isoDay(iso);
  if (!day || !Number.isSafeInteger(n)) return '';
  const [y, m, d] = day.split('-').map(Number);
  const t = new Date(Date.UTC(y, m - 1, d + n));
  return `${t.getUTCFullYear()}-${pad2(t.getUTCMonth() + 1)}-${pad2(t.getUTCDate())}`;
}

const dayNo = (iso) => {
  const [y, m, d] = iso.split('-').map(Number);
  return Date.UTC(y, m - 1, d) / 86400000;
};

/** `remind` of an API key → days before the expiry (missing / unreadable: 14; "0": no reminder). */
function remindDays(text) {
  if (typeof text !== 'string' || !/^\d{1,3}$/.test(text.trim())) return REMIND_DEFAULT;
  return Math.min(365, Number(text.trim()));
}

/**
 * The expiry of an API key on the device's day → null (none) or { expires, days, remind, state }: days until it
 * (negative: past), state 'expired' (the day is over), 'soon' (within the reminder days) or 'ok'. remind 0 = the
 * person switched the reminder off (state stays 'ok' until the day is over).
 */
function expiryInfo(d, nowMs = Date.now()) {
  if (!d || d.type !== 'apikey') return null;
  const expires = isoDay(field(d, 'expires'));
  if (!expires) return null;
  const days = dayNo(expires) - dayNo(localDay(nowMs));
  const remind = remindDays(field(d, 'remind'));
  const state = days < 0 ? 'expired' : remind > 0 && days <= remind ? 'soon' : 'ok';
  return { expires, days, remind, state };
}

/** A key id shortened for a list row ("AKIA…WXYZ"); a short one as it is. Not a secret. */
function keyIdHint(keyId) {
  const s = typeof keyId === 'string' ? keyId.trim().split(/\s+/)[0] || '' : '';
  return s.length > 12 ? `${s.slice(0, 4)}…${s.slice(-4)}` : s;
}

/** The list metadata of an API key (no secret). */
function apikeySummary(d) {
  const env = field(d, 'environment');
  return {
    service: field(d, 'service'),
    environment: APIKEY_ENVIRONMENTS.includes(env) ? env : '',
    preset: APIKEY_PRESETS.includes(field(d, 'preset')) ? field(d, 'preset') : 'generic',
    envName: field(d, 'envName'),
    keyIdHint: keyIdHint(field(d, 'keyId')),
    expires: isoDay(field(d, 'expires')) || null,
    remind: remindDays(field(d, 'remind')),
    hasSecret: field(d, 'secret') !== '',
  };
}

/**
 * A keystore entry's file as one line of Base64 (preset 'keystore', utils/vault-keys.js): the secret is that already;
 * a PEM keeps its text in the secret and is encoded here. '' for any other entry.
 */
function keystoreBase64(d) {
  if (!d || d.type !== 'apikey' || field(d, 'preset') !== 'keystore') return '';
  const s = field(d, 'secret');
  if (!s) return '';
  return /^\s*-----BEGIN /.test(s) ? Buffer.from(s, 'utf8').toString('base64') : s.replace(/\s+/g, '');
}

const ENV_NAME_RE = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** A value for a shell / .env line: as it is when plain, else in single quotes (POSIX). */
const shellValue = (v) => (/^[A-Za-z0-9_\-.,:/+=@%]*$/.test(v) ? v : `'${v.replace(/'/g, "'\\''")}'`);

/**
 * An API key as environment variables ("Als Umgebungsvariablen kopieren"): `envName=secret`; an AWS key pair
 * adds AWS_ACCESS_KEY_ID (and AWS_SECRET_ACCESS_KEY when no name is set). '' when there is nothing to name.
 */
function envText(d) {
  if (!d || d.type !== 'apikey') return '';
  // a keystore: always its file as Base64 (a PEM's text too), as CI expects in KEYSTORE_BASE64
  const secret = field(d, 'preset') === 'keystore' ? keystoreBase64(d) : field(d, 'secret');
  const name = field(d, 'envName').trim();
  const lines = [];
  if (field(d, 'preset') === 'aws') {
    if (field(d, 'keyId').trim()) lines.push(`AWS_ACCESS_KEY_ID=${shellValue(field(d, 'keyId').trim())}`);
    if (secret) lines.push(`${ENV_NAME_RE.test(name) ? name : 'AWS_SECRET_ACCESS_KEY'}=${shellValue(secret)}`);
  } else if (secret && ENV_NAME_RE.test(name)) lines.push(`${name}=${shellValue(secret)}`);
  return lines.join('\n');
}

// Known formats, recognised only on this device. kind names the format for the hint below the field.
const SECRET_PREFIXES = [
  { re: /^github_pat_[A-Za-z0-9_]{20,}$/, preset: 'github-token', service: 'GitHub', kind: 'github-fine' },
  { re: /^ghp_[A-Za-z0-9]{20,}$/, preset: 'github-token', service: 'GitHub', kind: 'github-classic' },
  { re: /^gho_[A-Za-z0-9]{20,}$/, preset: 'github-token', service: 'GitHub', kind: 'github-oauth' },
  { re: /^AKIA[A-Z0-9]{16}$/, preset: 'aws', service: 'AWS', kind: 'aws-key-id' },
  { re: /^ASIA[A-Z0-9]{16}$/, preset: 'aws', service: 'AWS', kind: 'aws-temp-key-id' },
  { re: /^sk_live_[A-Za-z0-9]{10,}$/, preset: 'generic', service: 'Stripe', kind: 'stripe-live', environment: 'production' },
  { re: /^sk_test_[A-Za-z0-9]{10,}$/, preset: 'generic', service: 'Stripe', kind: 'stripe-test', environment: 'test' },
  { re: /^glpat-[A-Za-z0-9_-]{20,}$/, preset: 'generic', service: 'GitLab', kind: 'gitlab-pat' },
  { re: /^xoxb-[A-Za-z0-9-]{10,}$/, preset: 'generic', service: 'Slack', kind: 'slack-bot' },
  { re: /^xoxp-[A-Za-z0-9-]{10,}$/, preset: 'generic', service: 'Slack', kind: 'slack-user' },
];
const PEM_HEAD_RE = /^-----BEGIN ([A-Z0-9 ]{0,40})-----/;
const SSH_PUBLIC_RE = /^(ssh-(?:ed25519|rsa|dss)|ecdsa-sha2-nistp\d{3}|sk-ssh-ed25519@openssh\.com) [A-Za-z0-9+/=]{16,}/;

/**
 * A pasted value → { preset, service, kind, environment? } when its format is known (GitHub ghp_ / github_pat_ /
 * gho_, AWS AKIA / ASIA, Stripe sk_live_ / sk_test_, GitLab glpat-, Slack xoxb- / xoxp-, a PEM head, an SSH public
 * key), else null. Only on this device — nothing is sent anywhere.
 */
function detectSecret(text) {
  if (typeof text !== 'string') return null;
  const s = text.trim();
  if (!s || s.length > 16384) return null;
  const pem = PEM_HEAD_RE.exec(s);
  if (pem) {
    const label = pem[1].trim();
    if (label === 'OPENSSH PRIVATE KEY') return { preset: 'ssh', service: '', kind: 'ssh-private' };
    if (/PRIVATE KEY$/.test(label)) return { preset: 'generic', service: '', kind: 'pem-private' };
    return { preset: 'generic', service: '', kind: 'pem' };
  }
  if (SSH_PUBLIC_RE.test(s)) return { preset: 'ssh', service: '', kind: 'ssh-public' };
  if (/\s/.test(s)) return null;
  for (const p of SECRET_PREFIXES) {
    if (p.re.test(s)) {
      const out = { preset: p.preset, service: p.service, kind: p.kind };
      if (p.environment) out.environment = p.environment;
      return out;
    }
  }
  return null;
}

/** A secret for a preview: its known prefix, dots and the last 4 characters ("ghp_••••••••••••WXYZ"). */
function maskSecret(text) {
  const s = typeof text === 'string' ? text.trim() : '';
  if (s.length < 16 || /\s/.test(s)) return '•'.repeat(12);
  const m = /^([a-z]{2,8}_[a-z]{2,8}_|[a-z]{2,8}[_-]|AKIA|ASIA)/.exec(s);
  return `${m ? m[1] : ''}${'•'.repeat(12)}${s.slice(-4)}`;
}

// „Passwort“ is not among them: a password in a note is not an API key
const KEY_WORD_RE = /(key|token|secret|pat\b|api|auth|bearer|credential|schl(ü|ue)ssel)/i;
// matched against the line with its blanks collapsed to single spaces
const EXPIRY_LINE_RE = /^(?:l(?:ä|ae)uft ab|g(?:ü|ue)ltig bis|ablauf(?:datum)?|expires?|expiry|valid until)(?: am| on)?:? ?(\d{1,2}\.\d{1,2}\.\d{4}|\d{4}-\d{2}-\d{2})\.?$/i;
const unquote = (v) => (/^(["']).*\1$/.test(v) && v.length >= 2 ? v.slice(1, -1) : v);

/** "Wetter-API Key" → "Wetter-API"; "GITHUB_TOKEN" → "" (a variable name is not a service). */
function serviceOf(name) {
  if (!name || (ENV_NAME_RE.test(name) && name === name.toUpperCase())) return '';
  return name.replace(/[\s_-]+(key|token|secret|schl(ü|ue)ssel|pat)$/i, '').replace(/[\s_-]+$/, '').trim();
}

/** Does a value without a known format still look like a key (long, no blanks, letters and digits)? */
const keyLike = (value, min) => value.length >= min && value.length <= 4096 && !/\s/.test(value) && /[A-Za-z]/.test(value) && /\d/.test(value);

/**
 * Lines of a note that look like API keys („In API-Key umwandeln“): `NAME=value` (also `export NAME="value"`),
 * `Name: value` and a bare value of a known format; a following line „läuft ab 31.03.2027“ / „expires 2027-03-31“
 * becomes the expiry of the key before it. A value counts when its format is known, or when the name says key /
 * token / secret … and the value is long, without blanks, with letters and digits.
 * → { items: [{ lines: [index…], title, service, preset, envName, secret, expires, environment, kind }] }
 * (secrets included: main only; the page gets maskSecret()).
 */
function noteSecrets(notes) {
  const items = [];
  if (typeof notes !== 'string' || !notes) return { items };
  const lines = notes.split(/\r?\n/).slice(0, 2000);
  lines.forEach((line, i) => {
    const s = line.trim();
    if (!s || s.length > 4200) return;
    const exp = s.length <= 80 ? EXPIRY_LINE_RE.exec(s.replace(/\s+/g, ' ')) : null;
    if (exp) {
      const last = items[items.length - 1];
      const day = isoDay(exp[1]);
      if (last && !last.expires && day && last.lines[last.lines.length - 1] === i - 1) {
        last.expires = day;
        last.lines.push(i);
      }
      return;
    }
    let m;
    let title = '';
    let value;
    let envName = '';
    if ((m = /^([A-Za-z_]\w{1,63})\s*=\s*(\S.*)$/.exec(s.replace(/^export\s+/, '')))) {
      [title, value, envName] = [m[1], unquote(m[2].trim()), m[1]];
    } else if ((m = /^([^:=]{1,60}?)\s*:\s*(\S+)$/.exec(s))) {
      [title, value] = [m[1].trim(), unquote(m[2])];
    } else if (!/\s/.test(s)) value = s;
    else return;
    const det = detectSecret(value);
    if (!det && !(title && KEY_WORD_RE.test(title) && keyLike(value, envName ? 12 : 16))) return;
    const service = (det && det.service) || serviceOf(title);
    items.push({
      lines: [i], title: title || service, service, preset: det ? det.preset : 'generic', envName,
      secret: value, expires: '', environment: (det && det.environment) || '', kind: det ? det.kind : '',
    });
  });
  return { items };
}

/** A note without the given lines (the ones turned into API keys); blank runs collapse. */
function noteWithout(notes, lineIndexes) {
  const drop = new Set(lineIndexes);
  return String(notes || '').split(/\r?\n/).filter((_, i) => !drop.has(i)).join('\n').replace(/\n{3,}/g, '\n\n').trim();
}

// ── 2FA codes (TOTP, RFC 6238) ───────────────────────────────────

const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 base32 (spaces, '=' and '-' ignored, any case) → Buffer, or null. */
function base32Decode(text) {
  if (typeof text !== 'string') return null;
  const s = text.toUpperCase().replace(/[\s=-]/g, '');
  if (!s || /[^A-Z2-7]/.test(s)) return null;
  const out = [];
  let acc = 0;
  let bits = 0;
  for (const ch of s) {
    acc = (acc << 5) | B32.indexOf(ch);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((acc >> bits) & 0xff);
    }
    acc &= (1 << bits) - 1;
  }
  return out.length ? Buffer.from(out) : null;
}

function decodePart(s) {
  try { return decodeURIComponent(s.replace(/\+/g, ' ')); } catch { return s; }
}

function otpQuery(uri) {
  const i = uri.indexOf('?');
  const q = i < 0 ? '' : uri.slice(i + 1).split('#')[0];
  const out = {};
  for (const kv of q.split('&')) {
    const j = kv.indexOf('=');
    const k = (j < 0 ? kv : kv.slice(0, j)).toLowerCase();
    if (k && !(k in out)) out[k] = decodePart(j < 0 ? '' : kv.slice(j + 1));
  }
  return out;
}

/**
 * An entry's `totp` field → { secret: Buffer, algorithm, digits, period } or
 * null: an `otpauth://totp/…?secret=…` URI (SHA1 / SHA256 / SHA512, 6–8
 * digits, period 10–300 s) or a bare base32 secret (SHA1, 6 digits, 30 s).
 */
function parseTotp(text) {
  if (typeof text !== 'string') return null;
  const f = text.trim();
  if (!f) return null;
  if (!/^otpauth:\/\//i.test(f)) {
    const secret = base32Decode(f);
    return secret ? { secret, algorithm: 'SHA1', digits: 6, period: 30 } : null;
  }
  if (!/^totp/i.test(f.slice(10))) return null;
  const q = otpQuery(f);
  const secret = base32Decode(q.secret || '');
  if (!secret) return null;
  const algorithm = (q.algorithm || 'SHA1').toUpperCase();
  if (!['SHA1', 'SHA256', 'SHA512'].includes(algorithm)) return null;
  const d = /^\d{1,2}$/.test(q.digits || '') ? Number(q.digits) : 6;
  const p = /^\d{1,4}$/.test(q.period || '') ? Number(q.period) : 30;
  return { secret, algorithm, digits: d >= 6 && d <= 8 ? d : 6, period: p >= 10 && p <= 300 ? p : 30 };
}

/** The issuer / account an otpauth URI names (a new entry's title), else null. */
function totpLabel(text) {
  if (typeof text !== 'string' || !/^otpauth:\/\//i.test(text)) return null;
  const issuer = otpQuery(text).issuer;
  if (issuer && issuer.trim()) return issuer;
  const rest = text.slice(text.indexOf('://') + 3);
  const slash = rest.indexOf('/');
  const pathPart = slash < 0 ? '' : decodePart(rest.slice(slash + 1).split('?')[0]);
  const label = pathPart.split(':')[0];
  return label.trim() ? label : null;
}

/** The code now → { code, secondsLeft, period, digits }. */
function totpCode(p, nowMs = Date.now()) {
  const secs = Math.floor(nowMs / 1000);
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(secs / p.period)));
  const h = crypto.createHmac(p.algorithm.toLowerCase(), p.secret).update(counter).digest();
  const o = h[h.length - 1] & 0x0f;
  const bin = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  const code = String(bin % (10 ** p.digits)).padStart(p.digits, '0');
  return { code, secondsLeft: p.period - (secs % p.period), period: p.period, digits: p.digits };
}

/** "482913" → "482 913" (8 digits: 4 + 4). */
function prettyCode(code) {
  if (typeof code !== 'string') return '';
  if (code.length === 6) return `${code.slice(0, 3)} ${code.slice(3)}`;
  if (code.length === 8) return `${code.slice(0, 4)} ${code.slice(4)}`;
  return code;
}

// ── Password generator and strength ──────────────────────────────

const GEN = {
  lower: 'abcdefghijkmnopqrstuvwxyzl',
  upper: 'ABCDEFGHJKLMNPQRSTUVWXYZIO',
  digits: '2345678901',
  symbols: '!#$%&*+-=?@^_~',
  ambiguous: 'l1IO0',
  consonants: 'bdfgkmnprstvz',
  vowels: 'aeiou',
};

const pick = (s) => s[crypto.randomInt(s.length)];
const clampInt = (v, min, max, def) => (Number.isSafeInteger(v) ? Math.min(max, Math.max(min, v)) : def);

const BYTE_FORMATS = ['hex', 'base64url'];

/**
 * Generator options with defaults: { words, length 8–64 (20), upper, digits, symbols, avoidAmbiguous, wordCount 3–8 (4),
 * format: 'chars' | 'hex' | 'base64url' ('chars'), bytes 16–64 (32) }. hex / base64url: random bytes for a secret of
 * one's own (webhook, signature) — `bytes` of them, written as hex or base64url without padding.
 */
function generatorOptions(o = {}) {
  const x = isObj(o) ? o : {};
  return {
    format: BYTE_FORMATS.includes(x.format) ? x.format : 'chars',
    bytes: clampInt(x.bytes, 16, 64, 32),
    words: x.words === true,
    length: clampInt(x.length, 8, 64, 20),
    upper: x.upper !== false,
    digits: x.digits !== false,
    symbols: x.symbols !== false,
    avoidAmbiguous: x.avoidAmbiguous === true,
    wordCount: clampInt(x.wordCount, 3, 8, 4),
  };
}

/**
 * A new password. Characters: lower case always; upper case, digits, symbols
 * each on request and each at least once; "avoid look-alikes" drops l 1 I O 0.
 * Words: made-up pronounceable words (consonant-vowel syllables) joined by
 * "-", one with a number.
 */
function generatePassword(opts = {}) {
  const o = generatorOptions(opts);
  if (o.format !== 'chars') return crypto.randomBytes(o.bytes).toString(o.format);
  if (o.words) {
    const list = [];
    for (let i = 0; i < o.wordCount; i++) {
      let w = '';
      const syllables = 2 + crypto.randomInt(2);
      for (let j = 0; j < syllables; j++) w += pick(GEN.consonants) + pick(GEN.vowels);
      list.push(w[0].toUpperCase() + w.slice(1));
    }
    const k = crypto.randomInt(list.length);
    list[k] += String(2 + crypto.randomInt(98));
    return list.join('-');
  }
  const clean = (s) => (o.avoidAmbiguous ? [...s].filter((c) => !GEN.ambiguous.includes(c)).join('') : s);
  const classes = [clean(GEN.lower)];
  if (o.upper) classes.push(clean(GEN.upper));
  if (o.digits) classes.push(clean(GEN.digits));
  if (o.symbols) classes.push(GEN.symbols);
  const all = classes.join('');
  const out = Array.from({ length: o.length }, () => pick(all));
  // each chosen class at least once, at distinct random places
  const places = Array.from({ length: o.length }, (_, i) => i);
  for (let i = 0; i < classes.length; i++) {
    const j = i + crypto.randomInt(places.length - i);
    [places[i], places[j]] = [places[j], places[i]];
    out[places[i]] = pick(classes[i]);
  }
  return out.join('');
}

/** Rough entropy in bits: the character pool per class used and the length; repeats count less. */
function passwordBits(password) {
  if (typeof password !== 'string' || !password) return 0;
  const chars = Array.from(password);
  let pool = 0;
  if (chars.some((c) => /\p{Ll}/u.test(c))) pool += 26;
  if (chars.some((c) => /\p{Lu}/u.test(c))) pool += 26;
  if (chars.some((c) => /\p{Nd}/u.test(c))) pool += 10;
  if (chars.some((c) => !/[\p{L}\p{Nd}]/u.test(c))) pool += 33;
  const effective = Math.min(chars.length, new Set(chars).size * 1.5);
  return effective * Math.log2(Math.max(pool, 10));
}

/** 'weak' | 'fair' | 'strong' | 'very_strong' */
function passwordStrength(password) {
  const b = passwordBits(password);
  if (typeof password !== 'string' || Array.from(password).length < 10 || b < 50) return 'weak';
  if (b < 70) return 'fair';
  if (b < 100) return 'strong';
  return 'very_strong';
}

/** Words in a passphrase ("Sonnenblume-Kanu-Turm-47" → 4). */
const wordCount = (password) => (typeof password === 'string' ? password.split(/[\s\-_.]+/).filter((w) => w.length >= 2).length : 0);

/** The master password rule: at least 12 characters and not weak. */
const goodMasterPassword = (password) => typeof password === 'string' && Array.from(password).length >= 12 && passwordStrength(password) !== 'weak';

// ── Matching by web address ──────────────────────────────────────

const SECOND_LEVEL = new Set(['co', 'com', 'org', 'net', 'gov', 'ac', 'edu', 'or', 'ne', 'go']);

/** The registrable part of a host: "login.example.co.uk" → "example.co.uk"; an IP stays as it is. */
function siteOf(host) {
  if (/^[\d.]+$/.test(host)) return host;
  const parts = host.split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const tld = parts[parts.length - 1];
  const sld = parts[parts.length - 2];
  const n = tld.length === 2 && SECOND_LEVEL.has(sld) ? 3 : 2;
  return parts.slice(-n).join('.');
}

/**
 * The host for an exact comparison: "https://WWW.Nas.Example.test.:5001/x" → "www.nas.example.test" —
 * without case, port and a trailing dot; "www." stays (it is another host); null when it is no host.
 */
function exactHost(url) {
  if (typeof url !== 'string') return null;
  let s = url.trim().toLowerCase();
  if (!s) return null;
  const i = s.indexOf('://');
  if (i >= 0) s = s.slice(i + 3);
  s = s.split('/')[0].split('?')[0].split('#')[0];
  s = s.slice(s.lastIndexOf('@') + 1).split(':')[0].replace(/\.+$/, '');
  if (!s || !/^[\p{L}\p{Nd}.-]+$/u.test(s)) return null;
  return s;
}

/** "https://www.Login.Example.co.uk:8443/x" → "login.example.co.uk" ("www." left out); null when it is no host. */
function urlHost(url) {
  const s = exactHost(url);
  return s && s.startsWith('www.') ? s.slice(4) || null : s;
}

/**
 * How an entry's web addresses fit a page: 'host' (one of them has exactly the page's host),
 * 'domain' (only the same registrable domain) or null. Independent of the entry's `match`.
 */
function hostFit(data, webDomain) {
  const page = exactHost(webDomain);
  if (!page) return null;
  const want = siteOf(urlHost(webDomain));
  let fit = null;
  for (const u of (data && Array.isArray(data.urls) ? data.urls : [])) {
    const x = exactHost(u);
    if (!x) continue;
    if (x === page) return 'host';
    if (siteOf(urlHost(u)) === want) fit = 'domain';
  }
  return fit;
}

/** Does the entry fit the page: same host when its `match` is 'exact', else the same registrable domain. */
function fitsDomain(data, webDomain) {
  const fit = hostFit(data, webDomain);
  return fit === 'host' || (fit === 'domain' && entryMatch(data) !== MATCH_EXACT);
}

/** Rank of a fit for suggestions: the exact host (0) before only the domain (1) before anything else (2). */
const fitRank = (fit) => (fit === 'host' ? 0 : fit === 'domain' ? 1 : 2);

/**
 * Comparator for suggestions by web address: an entry with the page's exact host before one with only
 * its domain; `then` (the previous order) within each group. items → their entry JSON via `dataOf`.
 */
function byHostFit(webDomain, then = () => 0, dataOf = (x) => x.data) {
  const ranks = new Map();
  const rank = (x) => {
    if (!ranks.has(x)) ranks.set(x, fitRank(hostFit(dataOf(x), webDomain)));
    return ranks.get(x);
  };
  return (a, b) => rank(a) - rank(b) || then(a, b);
}

const fitsApp = (data, app) => typeof app === 'string' && data.apps.some((a) => a.toLowerCase() === app.toLowerCase());

/**
 * Entries for a login form: by the page's domain (same site; an entry with
 * `match: 'exact'` only on its very host), else by the app (`apps`). Logins
 * (or entries with a user name / password), not trashed. By a domain: the
 * exact host first, then the domain only; within each favourites first, then
 * A–Z. entries: [{ data, trashed }].
 */
function matchEntries(entries, { domain = null, app = null } = {}) {
  // API keys and entries of a later version are never offered for a login form
  const live = entries.filter((e) => !e.trashed && isKnownType(e.data.type) && e.data.type !== 'apikey'
    && (e.data.type === 'login' || entryUsername(e.data) || field(e.data, 'password')));
  let hits = [];
  if (typeof domain === 'string' && domain.trim()) hits = live.filter((e) => fitsDomain(e.data, domain));
  else if (typeof app === 'string' && app.trim()) hits = live.filter((e) => fitsApp(e.data, app));
  const byFav = (a, b) => (a.data.fav === b.data.fav ? a.data.title.toLowerCase().localeCompare(b.data.title.toLowerCase()) : a.data.fav ? -1 : 1);
  return hits.sort(typeof domain === 'string' && domain.trim() ? byHostFit(domain, byFav) : byFav);
}

// ── Import ───────────────────────────────────────────────────────

const entry = (type, title, extra = {}) => normalizeEntry({ v: 1, type, title, ...extra });
const nonEmpty = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => typeof v === 'string' && v !== ''));
const numText = (o, k) => (typeof o[k] === 'string' ? o[k] : typeof o[k] === 'number' ? String(o[k]) : '');

/** The names of Bitwarden's folders / collections by id (a JSON export's `folders`, `collections`). */
function namesById(list) {
  const m = new Map();
  for (const f of Array.isArray(list) ? list : []) {
    if (isObj(f) && typeof f.id === 'string' && typeof f.name === 'string') m.set(f.id, f.name);
  }
  return m;
}

function bitwardenItem(i, groups = { folders: new Map(), collections: new Map() }) {
  const name = str(i, 'name') || '';
  const notes = str(i, 'notes') || '';
  const fav = i.favorite === true;
  const custom = (Array.isArray(i.fields) ? i.fields : []).filter(isObj)
    .map((f) => ({ name: str(f, 'name') || '', value: str(f, 'value') || '', secret: f.type === 1 }))
    .filter((c) => c.name.trim() || c.value.trim());
  // the folder (folderId null: none) and the collections become tags; "Arbeit/Server" stays one tag
  const tags = [];
  if (typeof i.folderId === 'string' && groups.folders.has(i.folderId)) tags.push(groups.folders.get(i.folderId));
  for (const id of Array.isArray(i.collectionIds) ? i.collectionIds : []) {
    if (typeof id === 'string' && groups.collections.has(id)) tags.push(groups.collections.get(id));
  }
  const base = { fav, notes, custom, tags: tags.length ? tags : undefined };
  switch (i.type) {
    case 1: {
      const l = isObj(i.login) ? i.login : {};
      const urls = (Array.isArray(l.uris) ? l.uris : []).filter(isObj).map((u) => str(u, 'uri')).filter(Boolean);
      return entry('login', name.trim() ? name : (urls.map(urlHost).find(Boolean) || ''), {
        ...base,
        urls,
        apps: urls.filter((u) => u.startsWith('androidapp://')).map((u) => u.slice('androidapp://'.length)),
        fields: nonEmpty({ username: str(l, 'username') || '', password: str(l, 'password') || '', totp: str(l, 'totp') || '' }),
      });
    }
    case 2: return entry('note', name, base);
    case 3: {
      const c = isObj(i.card) ? i.card : {};
      const month = numText(c, 'expMonth').padStart(2, '0');
      const year = numText(c, 'expYear').slice(-2);
      return entry('card', name, {
        ...base,
        fields: nonEmpty({
          holder: str(c, 'cardholderName') || '', number: str(c, 'number') || '',
          expiry: month !== '00' && year ? `${month}/${year}` : '', cvc: str(c, 'code') || '',
        }),
      });
    }
    case 4: {
      const d = isObj(i.identity) ? i.identity : {};
      const s = (k) => str(d, k) || '';
      const full = [s('firstName'), s('middleName'), s('lastName')].filter((x) => x.trim()).join(' ');
      const address = [s('address1'), s('address2'), [s('postalCode'), s('city')].filter(Boolean).join(' '), s('country')].filter((x) => x.trim()).join(', ');
      return entry('identity', name, { ...base, fields: nonEmpty({ name: full, email: s('email'), phone: s('phone'), address }) });
    }
    case 5: {
      // SSH key → an API key with the preset "SSH-Schlüssel": private key as the secret, public key as the key id
      const k = isObj(i.sshKey) ? i.sshKey : {};
      const fp = str(k, 'keyFingerprint') || '';
      return entry('apikey', name, {
        ...base,
        custom: fp ? [{ name: 'Fingerprint', value: fp, secret: false }, ...custom] : custom,
        fields: nonEmpty({ preset: 'ssh', secret: str(k, 'privateKey') || '', keyId: str(k, 'publicKey') || '' }),
      });
    }
    default: return null;
  }
}

function bitwardenJson(text) {
  let o;
  try { o = JSON.parse(text); } catch { return { ok: false, code: 'unknown' }; }
  if (!isObj(o)) return { ok: false, code: 'unknown' };
  if (o.encrypted === true) return { ok: false, code: 'encrypted' };
  if (!Array.isArray(o.items)) return { ok: false, code: 'unknown' };
  const groups = { folders: namesById(o.folders), collections: namesById(o.collections) };
  const items = o.items.filter(isObj);
  const entries = items.map((i) => bitwardenItem(i, groups));
  const tagged = (n) => !!(entries[n] && entries[n].tags);
  const kinds = [];
  if (items.some((i, n) => tagged(n) && typeof i.folderId === 'string' && groups.folders.has(i.folderId))) kinds.push('folders');
  if (items.some((i, n) => tagged(n) && Array.isArray(i.collectionIds) && i.collectionIds.some((id) => groups.collections.has(id)))) kinds.push('collections');
  return { ok: true, source: 'Bitwarden', entries: entries.filter(Boolean), tagsFrom: kinds, recycled: 0, recycledFlags: [] };
}

/** RFC 4180 rows: quotes, doubled quotes, line breaks inside quotes; comma or semicolon separated. */
function csvRows(text) {
  const firstLine = text.split('\n')[0];
  const count = (c) => firstLine.split(c).length - 1;
  const sep = count(';') > count(',') ? ';' : ',';
  const rows = [];
  let row = [];
  let cell = '';
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quoted) {
      if (c === '"') {
        if (text[i + 1] === '"') { cell += '"'; i++; } else quoted = false;
      } else cell += c;
    } else if (c === '"') quoted = true;
    else if (c === sep) { row.push(cell); cell = ''; }
    else if (c === '\r') { /* CR LF */ }
    else if (c === '\n') { row.push(cell); cell = ''; rows.push(row); row = []; }
    else cell += c;
  }
  if (cell || row.length) { row.push(cell); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim()));
}

const CSV_COLUMNS = {
  title: ['title', 'name', 'account', 'item name'],
  url: ['url', 'login_uri', 'uri', 'website', 'web site', 'login url', 'origin'],
  username: ['username', 'login_username', 'user name', 'login name', 'user', 'login', 'email', 'e-mail'],
  password: ['password', 'login_password'],
  notes: ['notes', 'note', 'extra', 'comments'],
  totp: ['totp', 'login_totp', 'otpauth', 'one-time password', 'otp'],
  type: ['type'],
  favorite: ['favorite', 'favourite'],
};
// the column a CSV keeps its folder / group / tags in (the first one found), and what it is called
const TAG_COLUMNS = ['tags', 'tag', 'folder', 'group', 'grouping', 'category', 'kategorie', 'ordner', 'collections'];
const TAG_COLUMN_KIND = { tags: 'tags', tag: 'tags', category: 'tags', kategorie: 'tags', folder: 'folders', grouping: 'folders', ordner: 'folders', group: 'groups', collections: 'collections' };
const RECYCLE_RE = /^(recycle bin|papierkorb)$/i;

/** A cell with several tags ("Bank; Finanzen", "Bank, Finanzen") → the tags (1Password, generic CSV). */
function splitTags(cell) {
  return tagText(cell).split(/[,;]/).map((t) => t.trim()).filter(Boolean);
}

/**
 * A KeePass(XC) group path ("Root/Internet/Mail") → { tag, recycled }: the root group (the first part) goes, so
 * "Internet/Mail"; only the root → no tag (''); an entry in the recycle bin ("Recycle Bin" / "Papierkorb" below
 * the root) is marked, its tag is the rest of the path without the bin.
 */
function keepassGroup(path) {
  const parts = tagText(path).split('/').map((x) => x.trim());
  let rest = parts.slice(1).filter(Boolean);
  const recycled = rest.length > 0 && RECYCLE_RE.test(rest[0]);
  if (recycled) rest = rest.slice(1);
  return { tag: rest.join('/'), recycled };
}

function csv(text) {
  const rows = csvRows(text);
  if (rows.length < 2) return { ok: false, code: 'unknown' };
  const header = rows[0].map((h) => h.trim().toLowerCase());
  if (header.join(',') === EXPORT_COLUMNS.join(',')) return ownCsv(rows);
  const col = {};
  for (const [k, names] of Object.entries(CSV_COLUMNS)) {
    const n = names.find((x) => header.includes(x));
    col[k] = n === undefined ? -1 : header.indexOf(n);
  }
  if (col.password < 0 && col.notes < 0) return { ok: false, code: 'unknown' };
  const tagName = TAG_COLUMNS.find((x) => header.includes(x));
  const tagCol = tagName === undefined ? -1 : header.indexOf(tagName);
  let source = 'CSV';
  if (header.includes('login_uri')) source = 'Bitwarden';
  else if (header.includes('httprealm')) source = 'Firefox';
  else if (header.includes('group')) source = 'KeePass';
  else if (header.includes('otpauth')) source = '1Password';
  else if (header.slice(0, 5).join(',') === 'name,url,username,password,note') source = 'Chrome / Edge';
  const raw = (r, k) => (col[k] >= 0 && r[col[k]] !== undefined ? r[col[k]] : '');
  const get = (r, k) => raw(r, k).trim();
  // a Bitwarden folder and a KeePass group are one tag each (a comma in it becomes a blank); the other columns may
  // hold several, split by "," or ";"
  const tagsOf = (r) => {
    const cell = tagCol >= 0 && r[tagCol] !== undefined ? r[tagCol].trim() : '';
    if (!cell) return { tags: [], recycled: false };
    if (tagName === 'group') {
      const g = keepassGroup(cell);
      return { tags: g.tag ? [g.tag] : [], recycled: g.recycled };
    }
    return { tags: source === 'Bitwarden' && tagName === 'folder' ? [cell] : splitTags(cell), recycled: false };
  };
  const out = [];
  const recycled = [];
  for (const r of rows.slice(1)) {
    const url = get(r, 'url');
    // as it is: spaces at either end can be part of a password
    const password = raw(r, 'password');
    const username = get(r, 'username');
    const notes = get(r, 'notes');
    const title = get(r, 'title') || urlHost(url) || '';
    const isNote = get(r, 'type') === 'note' || (!password.trim() && !username && !url);
    if (!title.trim() && !password.trim() && !notes.trim()) continue;
    const tg = tagsOf(r);
    const tags = tg.tags.length ? tg.tags : undefined;
    const e = isNote ? entry('note', title.trim() ? title : notes.slice(0, 40), { notes, tags })
      : entry('login', title, {
        notes, fav: get(r, 'favorite') === '1', urls: url ? [url] : [],
        fields: nonEmpty({ username, password, totp: get(r, 'totp') }), tags,
      });
    if (!e) continue;
    out.push(e);
    recycled.push(tg.recycled);
  }
  const kinds = tagName !== undefined && out.some((e) => e.tags) ? [TAG_COLUMN_KIND[tagName]] : [];
  return { ok: true, source, entries: out, tagsFrom: kinds, recycled: recycled.filter(Boolean).length, recycledFlags: recycled };
}

/**
 * Vault's own export (exportCsv, also the portal's): every type with its fields again. The formula escape of the
 * other columns comes off; `fields` holds "name: value" lines (a line without "name: " continues the value before
 * it): the type's field keys go to fields, `url:` / `app:` to the web addresses / programs, `tags:` (1.7.0, comma
 * separated) to the tags, the rest to custom fields. A type this version does not know becomes a note with
 * everything in its text.
 */
function ownCsv(rows) {
  const out = [];
  const at = (r, k) => {
    const i = EXPORT_COLUMNS.indexOf(k);
    const cell = r[i] === undefined ? '' : r[i];
    return EXPORT_VERBATIM.includes(k) ? cell : unFormula(cell);
  };
  for (const r of rows.slice(1)) {
    const type = at(r, 'type').trim();
    const title = at(r, 'title');
    const fields = {};
    const urls = at(r, 'url').trim() ? [at(r, 'url').trim()] : [];
    const apps = [];
    const custom = [];
    const pairs = [];
    for (const line of at(r, 'fields').split(/\r?\n/)) {
      const m = /^([^:\n]{1,60}): ?(.*)$/.exec(line);
      if (m) pairs.push([m[1], m[2]]);
      else if (pairs.length) pairs[pairs.length - 1][1] += `\n${line}`;
    }
    const known = Object.prototype.hasOwnProperty.call(TYPE_FIELDS, type) ? TYPE_FIELDS[type] : null;
    let tags = [];
    let backup = [];
    for (const [k, val] of pairs) {
      if (k === 'url') urls.push(val);
      else if (k === 'app') apps.push(val);
      // no column of its own: older versions read the line as the custom field "tags"
      else if (k === 'tags') tags = tags.concat(val.split(','));
      // 1.8.0: "backup: 1047 2291 ✓, 3385 6102" (older versions: the custom field "backup")
      else if (k === 'backup') backup = backup.concat(backupFromCsv(val));
      else if (known && known.includes(k)) fields[k] = val;
      else custom.push({ name: k, value: val, secret: false });
    }
    const user = at(r, 'username');
    const pass = at(r, 'password');
    if (type === 'apikey') {
      if (user) fields.keyId = user;
      if (pass) fields.secret = pass;
    } else {
      if (user && known && known.includes('username')) fields.username = user;
      if (pass && known && known.includes('password')) fields.password = pass;
    }
    if (at(r, 'totp') && known && known.includes('totp')) fields.totp = at(r, 'totp');
    const base = { title, fav: at(r, 'favorite').trim() === '1', notes: at(r, 'notes'), urls, apps, custom, tags: tags.length ? tags : undefined };
    if (backup.length) base.backup = { codes: backup, added: localDay(), source: 'import' };
    if (known) out.push(entry(type, title, { ...base, fields: nonEmpty(fields) }));
    else {
      const rest = [at(r, 'fields'), user && `username: ${user}`, pass && `password: ${pass}`].filter(Boolean).join('\n');
      out.push(entry('note', title, { ...base, notes: [base.notes, rest].filter((x) => x.trim()).join('\n\n') }));
    }
  }
  return { ok: true, source: 'Vault', entries: out.filter((e) => e && (e.title.trim() || Object.keys(e.fields).length || e.notes)), tagsFrom: [], recycled: 0, recycledFlags: [] };
}

// ── Export ───────────────────────────────────────────────────────

/** The columns of Vault's own CSV export (the portal writes the same). */
const EXPORT_COLUMNS = ['vault', 'type', 'title', 'favorite', 'url', 'username', 'password', 'totp', 'notes', 'fields'];
// kept exactly as they are: a password, secret or 2FA key must stay usable (no formula escape)
const EXPORT_VERBATIM = ['password', 'totp'];
const FORMULA_START = /^[=+\-@\t\r]/;
const unFormula = (s) => (/^'[=+\-@\t\r]/.test(s) ? s.slice(1) : s);

/**
 * A CSV cell, quoted. In the other columns a value a spreadsheet would run as a formula (starting with = + - @, a
 * tab or CR) gets a leading ' (CSV injection); the import takes it off again.
 */
function csvCell(v, column) {
  let s = typeof v === 'string' ? v : v == null ? '' : String(v);
  if (!EXPORT_VERBATIM.includes(column) && FORMULA_START.test(s)) s = `'${s}`;
  return `"${s.replace(/"/g, '""')}"`;
}

/**
 * Decrypted entries [{ data, vaultName }] → CSV text (UTF-8 with BOM, CRLF), one row per entry. A login's user
 * name, password, 2FA key and first web address in their own columns (other password managers read them); an API
 * key's secret in `password` and its key id in `username`; everything else as "name: value" lines in `fields` — the
 * tags as the line "tags: Bank, Finanzen" (after url: / app:, before the custom fields; a tag holds no comma).
 */
function exportCsv(list) {
  const lines = [EXPORT_COLUMNS.join(',')];
  for (const x of Array.isArray(list) ? list : []) {
    const d = x && x.data;
    if (!d) continue;
    const api = d.type === 'apikey';
    const own = api ? ['keyId', 'secret'] : ['username', 'password', 'totp'];
    const rest = [];
    for (const k of Object.keys(d.fields || {})) if (!own.includes(k)) rest.push(`${k}: ${d.fields[k]}`);
    (d.urls || []).slice(1).forEach((u) => rest.push(`url: ${u}`));
    (d.apps || []).forEach((a) => rest.push(`app: ${a}`));
    const tags = entryTags(d);
    if (tags.length) rest.push(`tags: ${tags.join(', ')}`);
    // 1.8.0: the backup codes as one line, a used one with " ✓" (no column of its own either)
    const bk = backupCsvLine(d);
    if (bk) rest.push(bk);
    (d.custom || []).forEach((c) => rest.push(`${c.name || 'field'}: ${c.value}`));
    const row = [x.vaultName || '', d.type, d.title, d.fav ? '1' : '', (d.urls || [])[0] || '',
      field(d, api ? 'keyId' : 'username'), field(d, api ? 'secret' : 'password'), api ? '' : field(d, 'totp'), d.notes || '', rest.join('\n')];
    lines.push(row.map((v, i) => csvCell(v, EXPORT_COLUMNS[i])).join(','));
  }
  return `\uFEFF${lines.join('\r\n')}\r\n`;
}

/**
 * An export of another password manager → { ok: true, source, entries, tagsFrom, recycled, recycledFlags } or
 * { ok: false, code: 'encrypted' (a password-protected export: export again
 * without one) | 'unknown' }. A Bitwarden JSON export (unencrypted), or a CSV
 * of Bitwarden, 1Password, KeePass(XC), Chrome / Edge or Firefox — the
 * columns are recognised by their names.
 * Tags (1.7.0): Bitwarden folders / collections, KeePass groups (without the root group), 1Password tags, LastPass
 * `grouping` and the columns of TAG_COLUMNS; tagsFrom: what they came from ('folders' | 'collections' | 'groups' |
 * 'tags'); recycledFlags[i]: entry i lay in KeePass's recycle bin (recycled: how many) — left out unless chosen.
 * 1.8.0: { ok: false, code: 'backup_codes' } — no export, but a file of backup codes (the backup code import takes it).
 */
function parseImport(text) {
  if (typeof text !== 'string') return { ok: false, code: 'unknown' };
  const t = text.replace(/^﻿/, '').trim();
  const r = t.startsWith('{') ? bitwardenJson(t) : csv(t);
  // 1.8.0: no export, but a file of backup codes — the backup code import takes it
  if (!r.ok && r.code === 'unknown' && t.length <= MAX_BACKUP_TEXT && isBackupCodeText(t)) return { ok: false, code: 'backup_codes' };
  return r;
}

/** The app's own encrypted export (vault-crypto.js exportSeal()) → { kdf, data }, or null when the text is none. */
function encryptedExport(text) {
  if (typeof text !== 'string' || !text.includes('"gatecontrolVault"')) return null;
  let o = null;
  try { o = JSON.parse(text.replace(/^\uFEFF/, '')); } catch { return null; }
  if (!isObj(o) || o.gatecontrolVault !== 1) return null;
  const kdf = parseKdf(o.kdf);
  const data = b64(o.data);
  return kdf && data ? { kdf, data } : null;
}

/** Counts of an import for the preview. */
function importCounts(entries) {
  return {
    total: entries.length,
    logins: entries.filter((e) => e.type === 'login').length,
    withTotp: entries.filter((e) => field(e, 'totp')).length,
    notes: entries.filter((e) => e.type === 'note').length,
    cards: entries.filter((e) => e.type === 'card').length,
    apikeys: entries.filter((e) => e.type === 'apikey').length,
  };
}

/** The tags an import brings → { tags: [{ tag, count }] (stored order), tagged, untagged } for the preview. */
function importTags(entries) {
  const list = Array.isArray(entries) ? entries : [];
  const index = tagIndex(list.map((e) => ({ tags: entryTags(e), vaultId: '' })));
  const tagged = list.filter((e) => entryTags(e).length).length;
  return { tags: index.map((it) => ({ tag: it.tag, count: it.count })), tagged, untagged: list.length - tagged };
}

/**
 * The entries an import saves: o.keep false drops the tags it brought ("Als Tags übernehmen" off), o.extra adds one
 * tag to every entry ("Allen importierten Einträgen zusätzlich …"; it always fits — it is taken first).
 */
function importWithTags(entries, o = {}) {
  const x = o || {};
  const extra = cleanTag(x.extra);
  return (Array.isArray(entries) ? entries : []).map((e) => {
    const d = clone(e);
    const tags = [...(extra ? [extra] : []), ...(x.keep === false ? [] : entryTags(e))];
    if (tags.length) d.tags = tags;
    else delete d.tags;
    return normalizeEntry(d);
  });
}

/** Duplicates are found without tags (title, user name and site). */
function dupKey(e) {
  const host = e.urls.length ? urlHost(e.urls[0]) : null;
  return [e.title.trim().toLowerCase(), entryUsername(e).trim().toLowerCase(), host ? siteOf(host) : ''].join('\n');
}

/** Entries the vault already has (same title, user name and site) and repeats in the list → { keep, duplicates }. */
function withoutDuplicates(found, existing) {
  const have = new Set(existing.map(dupKey));
  const seen = new Set();
  const keep = found.filter((e) => {
    const k = dupKey(e);
    if (have.has(k) || seen.has(k)) return false;
    seen.add(k);
    return true;
  });
  return { keep, duplicates: found.length - keep.length };
}

/** Is this entry a duplicate of one in `existing`? (preview marks) */
function duplicateFlags(found, existing) {
  const have = new Set(existing.map(dupKey));
  const seen = new Set();
  return found.map((e) => {
    const k = dupKey(e);
    const dup = have.has(k) || seen.has(k);
    seen.add(k);
    return dup;
  });
}

// ── Backup codes (plugin 1.8.0) ──────────────────────────────────
//
// The one-time codes a service hands out when 2FA is set up, kept on a login or 2FA entry: the top-level key
// `backup` = { codes: [{ c, used? }], added?, source? } — not in `fields` (those are strings only, and an unknown field
// would show as a custom field). No key without codes (never { codes: [] }), so an entry without codes stays byte
// for byte as before. The same rules as the portal (ui/logic.js) and Android (VaultBackupCodes.kt);
// test/fixtures/backup-code-vectors.json (a copy of the plugin's, unchanged) holds the cases each of them checks:
//   - a code: NFC; U+0000–U+001F, U+007F and "," → a blank; runs of JavaScript \s → one blank; trimmed; 1–64 code
//     points (a longer one is dropped, never cut); kept as the original writes it (to compare with the printout);
//   - the same code: without blanks and "-", toUpperCase() equal — the first stays, used when either one is;
//   - at most 50 codes, in the order they came; `used` an ISO day ("2026-12-02") or missing — another value (a later
//     version's) is kept as it is and counts as used; other keys of the object and of each code are kept;
//   - a `backup` that is not { codes: [{ c: string, … }] } is kept exactly as it is and shown read-only.
// Counted only after the unlock, on this device: the server never learns a code, a count or a service.

const MAX_BACKUP_CODES = 50;
const MAX_BACKUP_CHARS = 64;
const MAX_BACKUP_TEXT = 65536;
const BACKUP_TYPES = ['login', 'totp'];
const BACKUP_SOURCES = ['file', 'pdf', 'paste', 'manual', 'note', 'import'];
const BACKUP_LOW = 2;

const sv = (v) => (v === null || v === undefined ? '' : String(v));
/** Folded for comparing names: lower case (de), without accents / umlaut dots. */
const fold = (s) => sv(s).toLocaleLowerCase('de-DE').normalize('NFD').replace(/[\u0300-\u036f]/g, '');

/** One code as every client stores it ('' when it is not a code: empty, or longer than 64 code points). */
function cleanBackupCode(raw) {
  if (typeof raw !== 'string') return '';
  // eslint-disable-next-line no-control-regex
  const s = raw.normalize('NFC').replace(/[\u0000-\u001f\u007f,]/g, ' ').replace(/\s+/g, ' ').trim();
  return s && Array.from(s).length <= MAX_BACKUP_CHARS ? s : '';
}

/** The key two codes are the same by: the cleaned code without blanks and "-", upper case ("k7m2-qp9x" = "K7M2 QP9X"). */
const backupKey = (raw) => cleanBackupCode(raw).replace(/[ -]/g, '').toUpperCase();
const isBackupShape = (b) => isObj(b) && Array.isArray(b.codes) && b.codes.every((x) => isObj(x) && typeof x.c === 'string');
/** Can this version change an entry's backup codes? (none, or the shape above; anything else is a later format) */
const backupEditable = (d) => !d || d.backup === undefined || isBackupShape(d.backup);
/** Does the entry's type have the section "Backup-Codes" (login, 2FA)? Other types keep the key, unshown. */
const backupPlace = (d) => !!d && BACKUP_TYPES.includes(d.type);
const usedOf = (v) => (v === undefined || v === null || v === false || v === '' ? undefined : clone(v));
const isUsed = (x) => !!x && x.used !== undefined && x.used !== null && x.used !== false && x.used !== '';
const ISO_DAY_RE = /^\d{4}-\d{2}-\d{2}$/;
/** The earlier of two `used` values (ISO days compared as text; another value: the first one given wins). */
function earlierUsed(a, b) {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return typeof a === 'string' && typeof b === 'string' && ISO_DAY_RE.test(a) && ISO_DAY_RE.test(b) && b < a ? b : a;
}
// defineProperty: a key "__proto__" (JSON of another member's app) stays a kept key instead of setting the prototype
const keep = (o, k, v) => Object.defineProperty(o, k, { value: v, enumerable: true, writable: true, configurable: true });

/** A `backup` value → the object to store, or null when no code is left (then the entry has no key). */
function normalizeBackup(b) {
  if (!isBackupShape(b)) return null;
  const codes = [];
  const byKey = new Map();
  for (const x of b.codes) {
    const c = cleanBackupCode(x.c);
    const k = c.replace(/[ -]/g, '').toUpperCase();
    if (!k) continue;
    const used = usedOf(x.used);
    const had = byKey.get(k);
    if (had) {
      const u = earlierUsed(had.used, used);
      if (u !== undefined) had.used = u;
      continue;
    }
    if (codes.length >= MAX_BACKUP_CODES) continue;
    const o = { c };
    if (used !== undefined) o.used = used;
    for (const n of Object.keys(x)) if (n !== 'c' && n !== 'used' && x[n] !== undefined) keep(o, n, clone(x[n]));
    byKey.set(k, o);
    codes.push(o);
  }
  if (!codes.length) return null;
  const out = { codes };
  if (b.added !== undefined && b.added !== null && b.added !== '') out.added = clone(b.added);
  if (b.source !== undefined && b.source !== null && b.source !== '') out.source = clone(b.source);
  for (const n of Object.keys(b)) if (!['codes', 'added', 'source'].includes(n) && b[n] !== undefined) keep(out, n, clone(b[n]));
  return out;
}

/** 'empty' | 'low' | 'ok' of a count (the warning: 2 or fewer left yellow, none red; never for a single code). */
function backupState(total, left) {
  if (!(total >= 2)) return 'ok';
  if (left <= 0) return 'empty';
  return left <= BACKUP_LOW ? 'low' : 'ok';
}

/**
 * The counts of an entry's codes → null (none, or a later format) or { total, left, used, single, state, added,
 * source, lastUsed }. state: 'empty' (none left), 'low' (2 or fewer left) or 'ok' — a single recovery code (total 1)
 * is never low.
 */
function backupInfo(d) {
  if (!d || !isBackupShape(d.backup)) return null;
  const b = normalizeBackup(d.backup);
  if (!b) return null;
  const total = b.codes.length;
  const used = b.codes.filter(isUsed);
  const left = total - used.length;
  const last = used.map((x) => x.used).filter((u) => typeof u === 'string' && isoDay(u)).sort().pop() || null;
  return {
    total, left, used: used.length, single: total === 1, state: backupState(total, left),
    added: typeof b.added === 'string' && isoDay(b.added) ? b.added : null, source: typeof b.source === 'string' ? b.source : null, lastUsed: last,
  };
}

/** The summaries whose codes run out („Wenige Backup-Codes“): fewest left first, then by title. */
function backupLowSummaries(list) {
  return (Array.isArray(list) ? list : []).filter((e) => e && !e.trashed && e.backupTotal != null && backupState(e.backupTotal, e.backupLeft) !== 'ok')
    .sort((a, b) => a.backupLeft - b.backupLeft || sv(a.title).localeCompare(sv(b.title), 'de', { sensitivity: 'base' }));
}

/** An entry with one code (by its key) marked used on `day` (null: open again) → its new data, or null (no such code). */
function backupSetUsed(d, key, day) {
  if (!d || !isBackupShape(d.backup)) return null;
  const k = backupKey(key);
  const out = clone(d);
  let hit = false;
  for (const x of out.backup.codes) {
    if (hit || backupKey(x.c) !== k) continue;
    hit = true;
    if (day) x.used = day; else delete x.used;
  }
  return hit ? normalizeEntry(out, { keepUnknown: true }) : null;
}

/**
 * A new set of codes for an entry (the import replaces the old set — it stays in the history): codes [{ c, used }]
 * (used: true → today, a day as it is), o.source / o.today → the entry's new data. No codes → the key goes.
 */
function backupApply(d, codes, o = {}) {
  const x = o || {};
  const day = x.today || localDay();
  const out = clone(d);
  const list = (Array.isArray(codes) ? codes : []).filter(isObj).map((c) => {
    const r = { c: sv(c.c) };
    if (c.used === true) r.used = day;
    else if (typeof c.used === 'string' && c.used) r.used = c.used;
    return r;
  });
  const b = normalizeBackup({ codes: list, added: day, source: BACKUP_SOURCES.includes(x.source) ? x.source : undefined });
  if (b) out.backup = b; else delete out.backup;
  return normalizeEntry(out, { keepUnknown: true });
}

/** „Neuer Eintrag“ of the import: a login without a password, only with the codes. */
function backupNewEntry(title, codes, o) {
  return backupApply({ v: 1, type: 'login', title: sv(title).trim(), urls: [], apps: [], fields: {}, custom: [] }, codes, o);
}

// a stable text of a value (keys sorted) — two entries compared whatever order their keys came in
function canon(v) {
  if (Array.isArray(v)) return `[${v.map(canon).join(',')}]`;
  if (isObj(v)) return `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${canon(v[k])}`).join(',')}}`;
  return JSON.stringify(v === undefined ? null : v);
}
/** Are two entries the same (whatever order their keys came in)? */
const sameEntry = (a, b) => canon(normalizeEntry(a, { keepUnknown: true })) === canon(normalizeEntry(b, { keepUnknown: true }));

/** An entry as its parts: 'title', 'urls', 'fields.password', … A list (web addresses, more fields) is one part. */
function partsOf(d) {
  const out = new Map();
  for (const [k, v] of Object.entries(normalizeEntry(d, { keepUnknown: true }) || {})) {
    if (k === 'fields') for (const [f, x] of Object.entries(v)) out.set(`fields.${f}`, x);
    else if (k !== 'v') out.set(k, v);
  }
  return out;
}
// a form trims what it holds: that alone is no change; an empty list is the same as none
const trimmed = (v) => (typeof v === 'string' ? v.trim() : Array.isArray(v) ? v.map(trimmed) : isObj(v) ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, trimmed(x)])) : v);
const partKey = (v) => (v === undefined || v === '' || (Array.isArray(v) && !v.length) ? '' : canon(trimmed(v)));

// parts that only work together: the login, a card, a Wi-Fi, a key pair. Never some from here and some from there
const GROUPS = [['fields.username', 'fields.email', 'fields.password'], ['fields.holder', 'fields.number', 'fields.expiry', 'fields.cvc', 'fields.pin'],
  ['fields.ssid', 'fields.security', 'fields.password'], ['fields.keyId', 'fields.secret']];

/**
 * What a form holds (`mine`), made from `base`, while the entry became `theirs` (somebody else, or another device of this
 * person) → { data, clashes, kept }. Parts only one side changed come from that side. `clashes`: parts both changed, each
 * to something else — data has theirs there, with { mine: true } ours. `kept`: parts of theirs that were not in the form.
 * Parts that belong together (GROUPS) are not mixed. Without a base every part that differs is a clash. A type changed on one side goes with nothing changed on the other.
 */
function entryMerge(base, mine, theirs, { mine: preferMine = false } = {}) {
  const b = base ? partsOf(base) : null;
  const m = partsOf(mine);
  const t = partsOf(theirs);
  const clashes = [];
  const kept = [];
  const out = new Map(t);
  const put = (k) => { if (m.has(k)) out.set(k, m.get(k)); else out.delete(k); };
  const keys = [...new Set([...(b ? b.keys() : []), ...t.keys(), ...m.keys()])];
  const at = (x, k) => partKey(x.get(k));
  const byMe = keys.filter((k) => !b || at(m, k) !== at(b, k));
  const byThem = new Set(keys.filter((k) => !b || at(t, k) !== at(b, k)));
  const typed = at(m, 'type') !== at(t, 'type') && byMe.length > 0 && byThem.size > 0;
  for (const k of byMe) {
    if (at(m, k) === at(t, k)) continue;
    if (!byThem.has(k)) { put(k); continue; }
    if (k === 'backup' && b) {
      // codes ticked on both sides
      const only = (x) => ({ v: 1, type: 'login', title: '', ...(x.has(k) ? { backup: x.get(k) } : {}) });
      const both = backupMerge(only(m), only(t), only(b));
      if (both) { if (both.backup) out.set(k, both.backup); else out.delete(k); continue; }
    }
    clashes.push(k);
    if (preferMine) put(k);
  }
  if (typed && !clashes.includes('type')) { clashes.push('type'); if (preferMine) put('type'); }
  for (const group of GROUPS) {
    const mineOnly = group.filter((k) => byMe.includes(k) && at(m, k) !== at(t, k));
    const theirsOnly = group.filter((k) => byThem.has(k) && at(m, k) !== at(t, k));
    if (!mineOnly.length || !theirsOnly.length) continue;
    // both changed something of it: all of it that differs is one question, taken from one side
    for (const k of group) {
      if (at(m, k) === at(t, k)) continue;
      if (!clashes.includes(k)) clashes.push(k);
      if (preferMine) put(k); else if (t.has(k)) out.set(k, t.get(k)); else out.delete(k);
    }
  }
  for (const k of byThem) if (at(t, k) !== at(m, k) && !clashes.includes(k) && !byMe.includes(k)) kept.push(k);
  const data = { v: 1, fields: {} };
  for (const [k, v] of out) {
    if (k.startsWith('fields.')) data.fields[k.slice(7)] = v;
    else Object.defineProperty(data, k, { value: clone(v), enumerable: true, writable: true, configurable: true });
  }
  return { data: normalizeEntry(data, { keepUnknown: true }), clashes, kept };
}

function withoutUsed(d) {
  const x = clone(d);
  if (isBackupShape(x.backup)) for (const c of x.backup.codes) delete c.used;
  return canon(x);
}
function usedByKey(d) {
  const m = new Map();
  if (d && isBackupShape(d.backup)) for (const c of d.backup.codes) m.set(backupKey(c.c), usedOf(c.used));
  return m;
}

/**
 * A save's conflict that differs only in which codes are used → the merged entry, else null (the normal conflict).
 * mine: what this device wanted to save, theirs: the server's newer version, base (optional): the version mine was
 * made from. Without base: theirs, each code used on the earliest day either side has (used wins). With base (a
 * three-way merge): when only the used marks differ between mine and theirs, or one side changed nothing but used
 * marks since base, the other side's entry with each code's mark taken from the side that changed it (mine first).
 */
function backupMerge(mine, theirs, base) {
  const m = normalizeEntry(mine);
  const t = normalizeEntry(theirs);
  const b = base ? normalizeEntry(base) : null;
  if (!m || !t || (base && !b) || !backupEditable(m) || !backupEditable(t) || (b && !backupEditable(b))) return null;
  const sm = withoutUsed(m);
  const st = withoutUsed(t);
  const sb = b ? withoutUsed(b) : null;
  let result;
  if (sm === st) result = t;
  else if (b && sb === st) result = m;
  else if (b && sb === sm) result = t;
  else return null;
  const mu = usedByKey(m);
  const tu = usedByKey(t);
  const bu = b ? usedByKey(b) : null;
  const out = clone(result);
  if (isBackupShape(out.backup)) {
    for (const c of out.backup.codes) {
      const k = backupKey(c.c);
      let u;
      if (bu) {
        const mv = mu.has(k) ? mu.get(k) : undefined;
        const bv = bu.has(k) ? bu.get(k) : undefined;
        u = mu.has(k) && canon(mv) !== canon(bv) ? mv : tu.has(k) ? tu.get(k) : mv;
      } else u = earlierUsed(tu.get(k), mu.get(k));
      if (u === undefined) delete c.used; else c.used = u;
    }
  }
  return normalizeEntry(out);
}

// ── Reading codes out of a text ──────────────────────────────────
//
// parseBackupCodes(text, { fileName }) → { codes: [{ c, used, sure, n? }], shape, expected, service, serviceFrom,
// account, single, lines, ignored, error } — the same steps as the portal and Android (backup-code-vectors.json):
//   1. at most 64 KB of text (decodeText reads a file's bytes: UTF-8, UTF-16 with BOM, else Windows-1252);
//   2. NFKC; no-break / figure / narrow spaces → a blank, a tab → three; typographic dashes → "-"; CR LF / CR → LF;
//   3. each line splits into columns at 3 or more blanks, at "," / ";" and before a list number in the line ("6. ");
//   4. list marks at the start go ("1.", "1)", "-", "*", "•", "☐", "[ ]"); "[x]", "✓", "✔", "☑", "x " before, "~~…~~"
//      around and "(used)" / "(verbraucht)" / "(benutzt)" / "(verwendet)" or "✓" after mark a code used;
//   5. a candidate: 1–8 groups of letters / digits joined by one blank or "-", 6–32 of them without the joins, with a
//      digit — or all one case with few vowels and no word of the stop list; an ISO date or a number after a line
//      "Tel / Telefon / Phone / Support / Hotline / Fax" is none;
//   6. its shape: the group lengths with their joins ("4+4", "5-5", "10") and its characters (digit, hex,
//      lower-alnum, upper-alnum, mixed); the most frequent layout with 3 or more codes wins — its codes are sure,
//      the others not ("sieht anders aus"); no such layout: exactly one candidate of 20 or more characters is a
//      single recovery code (sure), else all candidates are unsure; when every sure code has a distinct list number
//      the codes are ordered by it (a PDF in two columns, read row by row, comes back as 1–10);
//   7. the service from a head line or the file name; the account from an e-mail address, "Konto: / Account: /
//      User: …", "name@host" or a lone word in the head.
// Nothing in here is sent anywhere.

const BK_STOP = new Set(['backup', 'backups', 'codes', 'code', 'recovery', 'verification', 'account', 'konto', 'user', 'benutzer',
  'nutzer', 'username', 'einmal', 'verwenden', 'verwendet', 'your', 'ihre', 'deine', 'these', 'diese', 'keep', 'safe', 'page',
  'seite', 'from', 'with', 'mit', 'und', 'and', 'the', 'der', 'die', 'das', 'for', 'fuer', 'only', 'nur', 'once', 'sicher',
  'wiederherstellung', 'wiederherstellungscodes', 'printed', 'gedruckt', 'erstellt', 'created', 'generated', 'download']);
const BK_PREFIX_RE = /^(?:(\d{1,2})[.):](?=\s|$)|[-*•·▪◦‣](?=\s|[A-Za-z0-9])|\[([ xX✓✔]?)\]|([☐☑✓✔])|([xX])(?=\s+[A-Za-z0-9]))\s*/;
const BK_USED_AFTER_RE = /\((?:used|verbraucht|benutzt|verwendet)\)$/i;
const BK_CANDIDATE_RE = /^[A-Za-z0-9]{2,32}(?:[ -][A-Za-z0-9]{2,12}){0,7}$/;
const BK_ODD_RE = /^[A-Za-z0-9?]{2,32}(?:[ -][A-Za-z0-9?]{2,12}){0,7}$/;
const BK_PHONE_CTX_RE = /\b(?:tel|telefon|phone|support|hotline|fax|mobil|mobile)\b/i;
const BK_HEAD_RE = /(?:backup|recovery)[- ]?codes?|wiederherstellungs-?codes?/i;
const BK_KNOWN = { '4+4 digit': 10, '5-5 hex': 16, '4-4 lower-alnum': 10, '10 upper-alnum': 10, '5-5-5-5-5 upper-alnum': 1 };
const BK_CLASS_RANK = { digit: 0, hex: 1, 'lower-alnum': 2, 'upper-alnum': 2, mixed: 3 };

/** A file's bytes → text: UTF-8 (BOM or valid), UTF-16 LE / BE with BOM, else Windows-1252. */
function decodeText(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
  if (b[0] === 0xef && b[1] === 0xbb && b[2] === 0xbf) return new TextDecoder('utf-8').decode(b.subarray(3));
  if (b[0] === 0xff && b[1] === 0xfe) return new TextDecoder('utf-16le').decode(b.subarray(2));
  if (b[0] === 0xfe && b[1] === 0xff) return new TextDecoder('utf-16be').decode(b.subarray(2));
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { return new TextDecoder('windows-1252').decode(b); }
}

/** Step 2: the text every client reads codes from. */
function backupText(text) {
  return sv(text).replace(/^\uFEFF/, '').normalize('NFKC').replace(/[\u00a0\u2007\u202f]/g, ' ').replace(/\t/g, '   ')
    .replace(/[\u2010-\u2015\u2212]/g, '-').replace(/\r\n?/g, '\n');
}

/** The class of a code's characters. */
function bkClass(a) {
  if (/^[0-9]+$/.test(a)) return 'digit';
  if (/^[0-9a-f]+$/.test(a)) return 'hex';
  if (/^[0-9a-z]+$/.test(a)) return 'lower-alnum';
  if (/^[0-9A-Z]+$/.test(a)) return 'upper-alnum';
  return 'mixed';
}
const bkFits = (cls, dom) => cls === dom || cls === 'digit' || (cls === 'hex' && dom === 'lower-alnum') || dom === 'mixed';
/** "4+4", "5-5", "10" — the group lengths with their joins. */
function bkLayout(code) {
  let out = '';
  let n = 0;
  for (const ch of code) {
    if (ch === ' ' || ch === '-') { out += n + (ch === ' ' ? '+' : '-'); n = 0; } else n++;
  }
  return out + n;
}

/** One column of a line → { c, used, n } (a candidate) or null. */
function bkSegment(seg, ctx) {
  let s = seg.trim();
  let used = false;
  let n = null;
  for (let g = 0; g < 3 && s; g++) {
    const m = BK_PREFIX_RE.exec(s);
    if (!m || !m[0]) break;
    if (m[1]) n = Number(m[1]);
    if ((m[2] && m[2] !== ' ') || (m[3] && m[3] !== '☐') || m[4]) used = true;
    s = s.slice(m[0].length);
  }
  // (no regex that backtracks over a run of blanks: trimmed by hand)
  const unstrike = () => { if (s.length > 4 && s.slice(0, 2) === '~~' && s.slice(-2) === '~~') { used = true; s = s.slice(2, -2).trim(); } };
  unstrike();
  const tail = s.charAt(s.length - 1);
  if (tail === '✓' || tail === '✔' || tail === '☑') { used = true; s = s.slice(0, -1).trim(); }
  if (BK_USED_AFTER_RE.test(s)) { used = true; s = s.replace(BK_USED_AFTER_RE, '').trim(); }
  unstrike();
  s = s.trim();
  // a code with one or two "?" (a copying or reading mistake) is shown as one that looks different, never chosen
  if (!BK_CANDIDATE_RE.test(s)) {
    const odd = BK_ODD_RE.test(s) && (s.match(/\?/g) || []).length <= 2 && /[0-9]/.test(s) && s.replace(/[ -]/g, '').length >= 6;
    return odd ? { c: cleanBackupCode(s), used, n, odd: true } : null;
  }
  const a = s.replace(/[ -]/g, '');
  if (a.length < 6 || a.length > 32) return null;
  if (!/[0-9]/.test(a)) {
    if (a !== a.toLowerCase() && a !== a.toUpperCase()) return null;
    const vowels = (a.match(/[aeiouyAEIOUY]/g) || []).length;
    if (vowels / a.length > 0.25) return null;
    if (s.split(/[ -]/).some((w) => BK_STOP.has(w.toLowerCase()))) return null;
  }
  if (/^\d{4}-\d{2}-\d{2}$/.test(s)) return null;
  if (/^0\d[\d ]{6,}$/.test(s) && ctx && BK_PHONE_CTX_RE.test(ctx)) return null;
  return { c: cleanBackupCode(s), used, n };
}

/** A line → its columns (step 3). */
function bkColumns(line) {
  const out = [];
  for (const part of line.split(/ {3,}|[,;]/)) {
    // a list number inside the part ("1. 1047 2291 6. 6219 0458") starts a new column
    let cur = [];
    const all = part.split(' ').filter(Boolean);
    all.forEach((w, i) => {
      if (cur.length && /^\d{1,2}[.)]$/.test(w) && i + 1 < all.length) { out.push(cur.join(' ')); cur = []; }
      cur.push(w);
    });
    if (cur.length) out.push(cur.join(' '));
  }
  return out;
}

/** Step 6 over candidates [{ c, used, n, line }] (file order) → { list, shape, single }. */
function bkAnalyze(cands) {
  const seen = new Map();
  const list = [];
  for (const x of cands) {
    const k = x.c.replace(/[ -]/g, '').toUpperCase();
    const had = seen.get(k);
    if (had) { if (x.used) had.used = true; continue; }
    const layout = bkLayout(x.c);
    const o = { c: x.c, used: x.used, n: x.n, line: x.line, layout, glen: layout.replace(/[+-]/g, '.'), cls: bkClass(x.c.replace(/[ -]/g, '')), len: k.length, sure: false, odd: !!x.odd };
    seen.set(k, o);
    list.push(o);
  }
  const byLayout = new Map();
  // the group lengths decide ("1047 2291" and "7741-9023" are alike); the join most of them use names the shape
  for (const x of list) if (!x.odd) byLayout.set(x.glen, (byLayout.get(x.glen) || 0) + 1);
  let best = null;
  byLayout.forEach((n, l) => { if (!best || n > byLayout.get(best)) best = l; });
  let shape = null;
  let single = false;
  if (best && byLayout.get(best) >= 3) {
    const cls = {};
    for (const x of list) if (x.glen === best && !x.odd) cls[x.cls] = (cls[x.cls] || 0) + 1;
    const dom = Object.keys(cls).sort((a, b) => cls[b] - cls[a] || BK_CLASS_RANK[b] - BK_CLASS_RANK[a])[0];
    const fit = list.filter((x) => x.glen === best && !x.odd && bkFits(x.cls, dom));
    if (fit.length >= 3) {
      const joins = new Map();
      for (const x of fit) { x.sure = true; joins.set(x.layout, (joins.get(x.layout) || 0) + 1); }
      let layout = fit[0].layout;
      joins.forEach((n, l) => { if (n > joins.get(layout)) layout = l; });
      shape = { key: `${layout} ${dom}`, layout, cls: dom, count: fit.length };
    }
  }
  if (!shape) {
    const long = list.filter((x) => x.len >= 20 && !x.odd);
    if (long.length === 1) {
      long[0].sure = true;
      single = true;
      shape = { key: `${long[0].layout} ${long[0].cls}`, layout: long[0].layout, cls: long[0].cls, count: 1 };
    }
  }
  const sure = list.filter((x) => x.sure);
  const nums = sure.map((x) => x.n);
  if (sure.length >= 2 && nums.every((v) => v != null) && new Set(nums).size === nums.length) {
    const at = new Map(list.map((x, i) => [x, i]));
    list.sort((a, b) => {
      const na = a.sure ? a.n : Infinity;
      const nb = b.sure ? b.n : Infinity;
      return na - nb || at.get(a) - at.get(b);
    });
  }
  return { list, shape, single };
}

/** s without the given characters at both ends (no regex that backtracks over a run of them). */
function trimChars(s, chars) {
  let a = 0;
  let b = s.length;
  while (a < b && chars.includes(s.charAt(a))) a++;
  while (b > a && chars.includes(s.charAt(b - 1))) b--;
  return s.slice(a, b);
}

const titleCase = (s) => (s === s.toLowerCase() || s === s.toUpperCase()
  ? s.toLowerCase().replace(/(^|[\s-])(\p{L})/gu, (_, a, b) => a + b.toUpperCase()) : s);
const BK_GENERIC_NAME = /^(?:download|downloads|file|datei|dokument|document|scan|export|unbenannt|untitled|text|neu|new|codes?|backup|recovery|keys?|liste|list|notes?|notizen?)$/i;

/** The service a file name suggests ("beispiel-cloud-backup-codes.txt" → "Beispiel-Cloud"), else ''. */
function backupServiceFromFile(name) {
  let s = sv(name).split(/[\\/]/).pop().replace(/\.[A-Za-z0-9]{1,5}$/, '');
  s = s.replace(/\(\d+\)/g, ' ')
    .replace(/\d{4}-\d{2}-\d{2}(?:[ T_-]?\d{2}[-.:]?\d{2}(?:[-.:]?\d{2})?)?/g, ' ')
    .replace(/\d{1,2}\.\d{1,2}\.\d{2,4}/g, ' ')
    .replace(/(?:^|[-_ .])(?:backup|recovery|wiederherstellungs?|verification|2fa)(?:[-_ ]?(?:codes?|keys?|schl(?:ü|ue)ssel))?(?=$|[-_ .])/gi, ' ')
    .replace(/(?:^|[-_ .])(?:codes?)(?=$|[-_ .])/gi, ' ')
    .replace(/(?:^|[-_ .])\d+(?=$|[-_ .])/g, ' ')
    .replace(/[\s_.]+/g, ' ').replace(/ ?- ?/g, '-');
  s = trimChars(s, ' -');
  if (!s || s.length < 2 || s.length > 40 || BK_GENERIC_NAME.test(s) || !/\p{L}/u.test(s)) return '';
  return titleCase(s);
}

/** What a head line names: { service } or { account } or null. */
function bkHeadName(x) {
  const v = x.split(/[.!?,;:(]/)[0].replace(/[„“”"'‚‘’«»]/g, '').trim();
  const acc = /^(?:account|konto|user|benutzer|nutzer)(?: *: *| +)([^\s:]+)/i.exec(v);
  if (acc) return { account: acc[1] };
  if (v.includes('@')) return { account: v.split('@')[0].split(/\s+/).pop() };
  const words = v.split(/\s+/).filter(Boolean);
  if (!words.length || words.length > 4 || v.length > 40 || words.every((w) => BK_STOP.has(w.toLowerCase()))) return null;
  return { service: titleCase(v) };
}

/** Step 7 over the normalised lines, the index of the first code line and the file name → { service, from, account }. */
function bkNames(lines, first, fileName) {
  const head = lines.slice(0, first < 0 ? Math.min(lines.length, 12) : first).map((l) => l.trim()).filter(Boolean).slice(0, 12);
  let service = '';
  let from = null;
  let account = '';
  for (const l of head) {
    if (l.length > 200) continue;
    const line = trimChars(l, '-*•#= ');
    const m = /(?:backup|recovery|wiederherstellungs|verification)[- ]?codes?\s+(?:for|für|fuer|von)\s+(.+)$/i.exec(line)
      || /^(.+?)\s*[-:]?\s+(?:backup|recovery|verification)[- ]?codes?\s*:?$/i.exec(line)
      || /^(.+?)\s*[-:]?\s+wiederherstellungs-?codes?\s*:?$/i.exec(line);
    if (!m) continue;
    const r = bkHeadName(m[1]);
    if (r && r.service && !service) { service = r.service; from = 'head'; }
    if (r && r.account && !account) account = r.account;
  }
  const text = lines.join('\n');
  const mail = /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){1,8}/.exec(text);
  if (mail && !account) account = mail[0];
  const named = /\b(?:account|konto|user|benutzer(?:name)?|username|nutzer)\b(?: *: *| +)([^\s,;:]{1,64})/i.exec(head.join('\n'));
  const namedValue = named ? trimChars(named[1], '.!?') : '';
  if (!account && namedValue && !BK_STOP.has(namedValue.toLowerCase())) account = namedValue;
  const local = /(?:^|\s)([A-Za-z0-9._-]{1,64})@[A-Za-z0-9-]{1,63}\b(?!\.)/.exec(text);
  if (!account && local) account = local[1];
  if (!account) {
    head.some((l) => {
      if (!/^[a-z0-9][a-z0-9._+-]{2,63}$/.test(l) || !/[a-z]/.test(l) || BK_STOP.has(l)) return false;
      if (service && fold(l) === fold(service)) return false;
      account = l;
      return true;
    });
  }
  if (!service) {
    service = backupServiceFromFile(fileName);
    if (service) from = 'file';
  }
  return { service, from, account };
}

function bkEmpty(error) {
  return { codes: [], shape: null, expected: null, service: '', serviceFrom: null, account: '', single: false, lines: [], ignored: 0, error: error || null };
}

/** A text (a file's, a paste, a PDF's lines) → the codes in it, see above. */
function parseBackupCodes(text, o = {}) {
  const x = o || {};
  if (typeof text !== 'string') return bkEmpty(null);
  if (text.length > MAX_BACKUP_TEXT) return bkEmpty('too_large');
  const lines = backupText(text).split('\n').slice(0, 4000);
  const cands = [];
  const perLine = lines.map(() => []);
  let prev = '';
  lines.forEach((line, i) => {
    const ctx = `${prev}\n${line}`;
    for (const seg of bkColumns(line)) {
      const c = bkSegment(seg, ctx);
      if (!c) continue;
      c.line = i;
      cands.push(c);
      perLine[i].push(c);
    }
    if (line.trim()) prev = line;
  });
  const r = bkAnalyze(cands);
  const byCode = new Map(r.list.map((c) => [c.c.replace(/[ -]/g, '').toUpperCase(), c]));
  let firstSure = -1;
  for (const c of r.list) if (c.sure && (firstSure < 0 || c.line < firstSure)) firstSure = c.line;
  const firstAny = cands.length ? cands[0].line : -1;
  const names = bkNames(lines, firstSure >= 0 ? firstSure : firstAny, x.fileName);
  let ignored = 0;
  const shown = lines.map((line, i) => {
    if (!line.trim()) return { t: line, k: 'empty' };
    const cs = perLine[i].map((c) => byCode.get(c.c.replace(/[ -]/g, '').toUpperCase()));
    if (cs.some((c) => c && c.sure)) return { t: line, k: 'code' };
    if (cs.length) return { t: line, k: 'unsure' };
    ignored++;
    return { t: line, k: 'ignored' };
  });
  const codes = r.list.slice(0, MAX_BACKUP_CODES).map((c) => {
    const out = { c: c.c, used: c.used, sure: c.sure };
    if (c.n != null) out.n = c.n;
    return out;
  });
  return {
    codes, shape: r.shape, expected: r.shape && Object.prototype.hasOwnProperty.call(BK_KNOWN, r.shape.key) ? BK_KNOWN[r.shape.key] : null,
    service: names.service, serviceFrom: names.from, account: names.account, single: r.single, lines: shown, ignored,
    error: r.list.length > MAX_BACKUP_CODES ? 'too_many' : null,
  };
}

/** Is a text (an import that is no password manager's export) a file of backup codes? 3 sure codes, or one recovery code. */
function isBackupCodeText(text) {
  const r = parseBackupCodes(text);
  return r.single || r.codes.filter((c) => c.sure).length >= 3;
}

/**
 * The text items of a PDF → lines of text for parseBackupCodes. Items: [{ str, x, y, w, h, page }] in PDF user space
 * (x to the right, y up), page from 1 (utils/vault-pdf.js textItems gives them). Items of one page whose baselines
 * are within 0.4 of their height form a line, ordered by x; a gap of 1.5 heights or more between two of them becomes
 * three blanks (a new column for the parser), a smaller one of 0.15 heights a blank. Pages are separated by an empty
 * line. Every client builds the same lines (backup-code-vectors.json "pdfText").
 */
function pdfText(items) {
  const list = (Array.isArray(items) ? items : []).filter((it) => isObj(it) && typeof it.str === 'string' && it.str.trim() !== '' && Number.isFinite(it.x) && Number.isFinite(it.y))
    .map((it, i) => {
      const hh = Number.isFinite(it.h) && it.h > 0 ? it.h : 10;
      return { s: it.str, x: it.x, y: it.y, w: Number.isFinite(it.w) && it.w > 0 ? it.w : it.str.length * hh * 0.5, h: hh, p: Number.isSafeInteger(it.page) ? it.page : 1, i };
    });
  list.sort((a, b) => a.p - b.p || b.y - a.y || a.x - b.x || a.i - b.i);
  const pages = [];
  let lines = [];
  let page = null;
  for (const it of list) {
    if (it.p !== page) { page = it.p; lines = []; pages.push(lines); }
    const last = lines[lines.length - 1];
    if (last && Math.abs(last.y - it.y) <= 0.4 * Math.max(last.h, it.h)) { last.items.push(it); last.h = Math.max(last.h, it.h); } else lines.push({ y: it.y, h: it.h, items: [it] });
  }
  return pages.map((ls) => ls.map((l) => {
    const row = l.items.slice().sort((a, b) => a.x - b.x || a.i - b.i);
    let out = '';
    let end = null;
    for (const it of row) {
      if (end !== null) {
        const gap = it.x - end;
        const unit = Math.max(it.h, 1);
        if (gap >= 1.5 * unit) out = `${out.trimEnd()}   `;
        else if (gap >= 0.15 * unit && !/ $/.test(out) && !/^ /.test(it.s)) out += ' ';
      }
      out += it.s;
      end = Math.max(end === null ? -Infinity : end, it.x + it.w);
    }
    return out.trimEnd();
  }).join('\n')).join('\n\n');
}

/** A block of codes under a heading ("Backup-Codes:", "Recovery codes") in a note → { codes, lines, heading } or null (≥ 3 sure codes). */
function noteBackupCodes(notes) {
  if (typeof notes !== 'string' || !notes) return null;
  const lines = notes.split(/\r?\n/).slice(0, 2000);
  for (let i = 0; i < lines.length; i++) {
    if (!BK_HEAD_RE.test(lines[i]) || lines[i].length > 200) continue;
    let cands = [];
    const used = [i];
    const colon = lines[i].indexOf(':');
    if (colon >= 0) {
      for (const seg of bkColumns(backupText(lines[i].slice(colon + 1)))) { const c = bkSegment(seg, ''); if (c) { c.line = i; cands.push(c); } }
    }
    let started = cands.length > 0;
    for (let j = i + 1; j < lines.length; j++) {
      const line = backupText(lines[j]);
      if (!line.trim()) { if (started) break; used.push(j); continue; }
      const found = [];
      for (const seg of bkColumns(line)) { const c = bkSegment(seg, ''); if (c) { c.line = j; found.push(c); } }
      if (!found.length) break;
      started = true;
      cands = cands.concat(found);
      used.push(j);
    }
    const r = bkAnalyze(cands);
    const sure = r.list.filter((c) => c.sure);
    if (sure.length >= 3 && !r.single) {
      // trailing blank lines are not the block's
      while (used.length && !lines[used[used.length - 1]].trim()) used.pop();
      return { codes: sure.slice(0, MAX_BACKUP_CODES).map((c) => ({ c: c.c, used: c.used })), lines: used, heading: i };
    }
  }
  return null;
}

/**
 * Codes an entry keeps elsewhere („In der Notiz stehen 10 Backup-Codes – übernehmen?“): a block in its note, else a
 * custom field named like "Backup Codes" / "Recovery Codes" / "Wiederherstellungscodes" → { from: 'note' | 'custom',
 * codes, lines (note) | index, name (custom) } or null. Not when the entry already holds every one of them.
 */
function backupOffer(d) {
  if (!backupPlace(d) || !backupEditable(d)) return null;
  const have = new Set((isBackupShape(d.backup) ? d.backup.codes : []).map((x) => backupKey(x.c)));
  const fresh = (codes) => codes.some((c) => !have.has(backupKey(c.c)));
  const n = noteBackupCodes(d.notes);
  if (n && fresh(n.codes)) return { from: 'note', codes: n.codes, lines: n.lines };
  const custom = Array.isArray(d.custom) ? d.custom : [];
  for (let i = 0; i < custom.length; i++) {
    const c = custom[i];
    if (!isObj(c) || !BK_HEAD_RE.test(sv(c.name))) continue;
    const r = parseBackupCodes(sv(c.value));
    const codes = r.codes.filter((x) => x.sure).map((x) => ({ c: x.c, used: x.used }));
    if ((codes.length >= 3 || r.single) && fresh(codes)) return { from: 'custom', codes, index: i, name: sv(c.name) };
  }
  return null;
}

/** The codes of an offer into the entry's `backup` (replacing a set it had); o.remove: the note lines / the field go. */
function backupTakeOver(d, offer, o = {}) {
  const x = o || {};
  if (!d || !offer) return null;
  const out = clone(d);
  if (x.remove !== false) {
    if (offer.from === 'note') { const rest = noteWithout(out.notes, offer.lines); if (rest) out.notes = rest; else delete out.notes; } else if (offer.from === 'custom' && Array.isArray(out.custom)) out.custom.splice(offer.index, 1);
  }
  return backupApply(out, offer.codes, { today: x.today, source: x.source || 'note' });
}

/** How many entries of an import hold backup codes in a note or a custom field. */
function importBackupCount(entries) { return (Array.isArray(entries) ? entries : []).filter((e) => !!backupOffer(e)).length; }

/** The entries an import saves with „Backup-Codes übernehmen“ (on: the codes move into `backup`). */
function importWithBackup(entries, o = {}) {
  const x = o || {};
  return (Array.isArray(entries) ? entries : []).map((e) => {
    if (x.take === false) return e;
    const offer = backupOffer(e);
    return offer ? backupTakeOver(e, offer, { remove: true, today: x.today, source: 'import' }) : e;
  });
}

/**
 * „Speichern in“: the writable login / 2FA entries that fit what the file names → { best: id | null, ranked: [{ id,
 * score, why }] }. Title equal to the service (folded: case, umlauts and joins ignored) +3, contains it +2; a web
 * address's host contains it +2; an app package +1; the user name equal to the account +3 (its part before "@" +2).
 * Only summaries not in the trash, of o.writable vaults (when given). best: the one top score of 3 or more — not by
 * the user name alone when a service is known.
 */
function backupTarget(summaries, q, o = {}) {
  const x = o || {};
  const writable = Array.isArray(x.writable) ? new Set(x.writable) : null;
  const compact = (s) => fold(s).replace(/[^\p{L}\p{N}]/gu, '');
  const svc = compact(q && q.service);
  const acc = fold(q && q.account).trim();
  const local = (s) => s.split('@')[0];
  const ranked = [];
  for (const e of Array.isArray(summaries) ? summaries : []) {
    if (!e || e.trashed || !BACKUP_TYPES.includes(e.type)) continue;
    if (writable && !writable.has(e.vaultId)) continue;
    let score = 0;
    const why = [];
    const t = compact(e.title);
    if (svc && t) {
      if (t === svc) { score += 3; why.push('title'); } else if (t.includes(svc) || (t.length >= 4 && svc.includes(t))) { score += 2; why.push('title'); }
    }
    if (svc.length >= 3 && (e.urls || []).some((u) => { const hst = urlHost(u); return !!hst && compact(hst).includes(svc); })) { score += 2; why.push('url'); }
    if (svc.length >= 3 && (e.apps || []).some((a) => compact(a).includes(svc))) { score += 1; why.push('app'); }
    const user = fold(e.username).trim();
    if (acc && user) {
      if (user === acc) { score += 3; why.push('user'); } else if (local(user) && local(user) === local(acc)) { score += 2; why.push('user'); }
    }
    if (score > 0) ranked.push({ id: e.id, score, why, title: sv(e.title) });
  }
  ranked.sort((a, b) => b.score - a.score || a.title.localeCompare(b.title, 'de', { sensitivity: 'base' }));
  // the user name alone (people use the same one everywhere) never picks an entry for a service that names itself
  const top = ranked[0];
  const named = top && (!svc || top.why.some((w) => w !== 'user'));
  const best = top && named && top.score >= 3 && !(ranked[1] && ranked[1].score === top.score) ? top.id : null;
  return { best, ranked: ranked.slice(0, x.limit || 5).map((r) => ({ id: r.id, score: r.score, why: r.why })) };
}

/** The line `backup: 1047 2291 ✓, 3385 6102` of Vault's own CSV ('' without codes). */
function backupCsvLine(d) {
  if (!d || !isBackupShape(d.backup)) return '';
  const b = normalizeBackup(d.backup);
  return b ? `backup: ${b.codes.map((x) => x.c + (isUsed(x) ? ' ✓' : '')).join(', ')}` : '';
}

/** The value of that line → codes [{ c, used: day }] (a "✓" → used today: the day is not in the file). */
function backupFromCsv(value, today) {
  const day = today || localDay();
  return sv(value).split(',').map((s) => {
    const t = s.trim();
    const used = t.charAt(t.length - 1) === '✓';
    return { c: used ? t.slice(0, -1).trim() : t, used: used ? day : undefined };
  }).filter((x) => x.c);
}

// ── Push ─────────────────────────────────────────────────────────

/**
 * The Vault context of a push message (topics `share`, `emergency`; data
 * `{ vault: { topic, event, vault?, emergency? } }`) → { topic, event,
 * vaultId, emergencyId, page: 'emergency' | 'home' }, or null for other senders.
 * Pushes never carry names or key material.
 */
function pushContext(n) {
  if (!isObj(n)) return null;
  const topic = typeof n.topic === 'string' ? n.topic : '';
  const data = isObj(n.data) ? n.data : {};
  if (!topic.startsWith(TOPIC_PREFIX) && data.route !== APP_ROUTE) return null;
  const v = isObj(data.vault) ? data.vault : {};
  const fromTopic = topic.startsWith(TOPIC_PREFIX) ? topic.slice(TOPIC_PREFIX.length) : '';
  const t = PUSH_TOPICS.includes(fromTopic) ? fromTopic : PUSH_TOPICS.includes(v.topic) ? v.topic : null;
  return {
    topic: t,
    event: PUSH_EVENTS.includes(v.event) ? v.event : null,
    vaultId: isId(v.vault) ? v.vault : null,
    emergencyId: typeof v.emergency === 'string' && EMERGENCY_ID_RE.test(v.emergency) ? v.emergency : null,
    page: t === 'emergency' ? 'emergency' : 'home',
  };
}

// ── Wi-Fi: the QR code's text and shares (plugin 1.4.0, README "WLAN-Freigaben") ─────────

const SHARE_TARGETS = ['wall', 'portal'];
const SHARE_DURATIONS = ['5m', '1h', '24h', 'forever'];
const SHARE_SECURITY = ['WPA', 'WEP', 'SAE', 'nopass'];

const fieldOf = (data, k) => (isObj(data) && isObj(data.fields) && typeof data.fields[k] === 'string' ? data.fields[k] : '');

/**
 * The Wi-Fi of an entry as its QR code and a share need it → { ssid, security: 'WPA'|'WEP'|'SAE'|'nopass',
 * password ('' for nopass), hidden } or null without a network name. The same rules as the portal tab
 * (VaultLogic.wifiOf) and Android (VaultWifiQr): no password or security none/offen/open/keine → nopass; WEP → WEP;
 * WPA3/SAE without WPA2 → SAE; else WPA. hidden: the field `hidden` is true/1/ja/yes.
 */
function wifiOf(data) {
  const ssid = fieldOf(data, 'ssid');
  if (!ssid) return null;
  const pw = fieldOf(data, 'password');
  const sec = fieldOf(data, 'security').toUpperCase();
  let t = 'WPA';
  if (!pw || /^(NONE|OFFEN|OPEN|KEINE)$/.test(sec)) t = 'nopass';
  else if (/WEP/.test(sec)) t = 'WEP';
  else if (/SAE|WPA3/.test(sec) && !/WPA2/.test(sec)) t = 'SAE';
  return { ssid, security: t, password: t === 'nopass' ? '' : pw, hidden: /^(true|1|ja|yes)$/i.test(fieldOf(data, 'hidden').trim()) };
}

/** WIFI:T:<type>;S:<ssid>;P:<password>;H:true;; of wifiOf(…) — \ ; , : " escaped with \. */
function wifiText(w) {
  const esc = (v) => String(v == null ? '' : v).replace(/([\\;,:"])/g, '\\$1');
  return `WIFI:T:${w.security};S:${esc(w.ssid)};${w.security === 'nopass' ? '' : `P:${esc(w.password)};`}${w.hidden ? 'H:true;' : ''};`;
}

/** Does a running share still hold what the entry holds? */
function wifiSame(data, share) {
  const w = wifiOf(data);
  return !!(w && isObj(share) && w.ssid === share.ssid && w.security === share.security && w.password === (share.password || '') && w.hidden === (share.hidden === true));
}

/** One share of GET wifi-shares → a checked record (with the copy, password included), or null. */
function parseShare(o) {
  if (!isObj(o) || typeof o.id !== 'string' || !EMERGENCY_ID_RE.test(o.id) || !isId(o.itemId) || !SHARE_TARGETS.includes(o.target)) return null;
  if (typeof o.ssid !== 'string' || !SHARE_SECURITY.includes(o.security)) return null;
  const by = isObj(o.createdBy) ? o.createdBy : {};
  return {
    id: o.id, itemId: o.itemId, vaultId: isId(o.vaultId) ? o.vaultId : null, target: o.target,
    ssid: o.ssid.slice(0, 64), security: o.security, password: typeof o.password === 'string' ? o.password.slice(0, 128) : '', hidden: o.hidden === true,
    expiresAt: typeof o.expiresAt === 'string' && Number.isFinite(Date.parse(o.expiresAt)) ? o.expiresAt : null,
    createdAt: str(o, 'createdAt'), createdBy: (typeof by.name === 'string' ? by.name : '').slice(0, 120), canEnd: o.canEnd === true,
  };
}

/** GET wifi-shares → { shares, targets: { wall, portal } } or null. */
function parseShares(o) {
  if (!isObj(o) || !Array.isArray(o.shares)) return null;
  const t = isObj(o.targets) ? o.targets : {};
  return { shares: o.shares.map(parseShare).filter(Boolean), targets: { wall: t.wall === true, portal: t.portal !== false } };
}

module.exports = {
  PLUGIN_ID, APP_ROUTE, TOPIC_PREFIX, API_BASE, ID_RE, EMERGENCY_ID_RE,
  ROLES, ITEM_TYPES, EMERGENCY_STEPS, AUTO_LOCK_CHOICES, DEFAULT_AUTO_LOCK, BATCH_BYTES, BATCH_ITEMS, SYNC_LIMIT,
  isId, errorCode,
  parseKdf, parseAccount, parseAccountAnswer, parseVault, parseItem, parseSync, parsePeople, parseSaveResults,
  parseHistory, parseEmergency, parseEmergencyList, parseAccess, parseItemsPage, parseSaveItem,
  saveItemBytes, batches, wantedKeyRev, canWrite, canManage,
  emptyState, mergePage, vaultMark, queueSave, stateToJson, stateFromJson, ownerKey,
  normalizeEntry, isKnownType, entryUsername, entrySubtitle, entrySummary, entryValue,
  APIKEY_FIELDS, APIKEY_ENVIRONMENTS, APIKEY_PRESETS, REMIND_CHOICES, REMIND_DEFAULT, TYPE_FIELDS,
  isoDay, localDay, addDays, remindDays, expiryInfo, keyIdHint, envText, keystoreBase64, detectSecret, maskSecret, noteSecrets, noteWithout,
  base32Decode, parseTotp, totpLabel, totpCode, prettyCode,
  generatorOptions, generatePassword, passwordBits, passwordStrength, wordCount, goodMasterPassword,
  MATCH_EXACT, MATCH_DOMAIN, entryMatch,
  urlHost, exactHost, siteOf, hostFit, fitsDomain, fitsApp, byHostFit, matchEntries,
  csvRows, parseImport, encryptedExport, importCounts, withoutDuplicates, duplicateFlags, EXPORT_COLUMNS, exportCsv,
  MAX_TAGS, MAX_TAG_CHARS, cleanTag, tagKey, compareTags, normalizeTags, tagsEditable, entryTags, tagIndex, topTags,
  canonicalTag, tagSuggestions, addTag, tagMatch, retagEntry, retagPlan, splitTags, keepassGroup, importTags, importWithTags,
  pushContext,
  MAX_BACKUP_CODES, MAX_BACKUP_CHARS, MAX_BACKUP_TEXT, BACKUP_TYPES, BACKUP_SOURCES, BACKUP_LOW, cleanBackupCode, backupKey,
  normalizeBackup, backupEditable, backupPlace, backupInfo, backupState, backupLowSummaries, backupSetUsed, backupApply,
  backupNewEntry, backupMerge, decodeText, backupText, parseBackupCodes, isBackupCodeText, backupServiceFromFile, pdfText,
  noteBackupCodes, backupOffer, backupTakeOver, importBackupCount, importWithBackup, backupTarget, backupCsvLine,
  backupFromCsv, fold, sameEntry, entryMerge,
  SHARE_TARGETS, SHARE_DURATIONS, SHARE_SECURITY, wifiOf, wifiText, wifiSame, parseShare, parseShares,
};
