'use strict';

/**
 * IPC of "Vault" (opt-in: registerBaseHandlers(…, { vault })).
 * Arguments from the renderer are checked here and again in VaultService.
 * Every handler resolves (except vault:status, which answers status()):
 * success { ok: true, … }, failure { ok: false, code, error, status }.
 * Every call except vault:status counts as activity (auto-lock starts again).
 *
 * Secrets reach the renderer only on explicit request: vault:entry (detail),
 * vault:history, vault:copy (main writes the clipboard). Lists carry titles,
 * user names and metadata.
 *
 *   vault:status           () → status()
 *   vault:check            () → { ok, status }
 *   vault:setup            ({ password, personalName? }) → { ok, recoveryKey }   (nothing sent yet)
 *   vault:setup:confirm    () → { ok, status }                                  (POST account, unlocked)
 *   vault:setup:cancel     () → { ok }
 *   vault:unlock           ({ password }) → { ok, status }
 *   vault:unlockRemembered () → { ok, status }
 *   vault:unlockHello      () → { ok, status }                                  (Windows Hello prompt; codes hello_off,
 *                          hello_blocked, hello_cancelled, hello_locked, hello_unavailable, hello_failed, hello_invalid)
 *   vault:hello:check      () → { ok, available, reason }                       (asks Windows again, no prompt)
 *   vault:hello:set        ({ on: true, password } | { on: false }) → { ok, …settings }   (on: unlocked, then the prompt)
 *   vault:lock             () → { ok, status }
 *   vault:recover          ({ recoveryKey }) → { ok, status }                   (then completeRecovery)
 *   vault:completeRecovery ({ password }) → { ok, recoveryKey }
 *   vault:repairPassword   ({ password }) → { ok, status }                      (user_key_damaged, the vault open)
 *   vault:newRecoveryKey   ({ password }) → { ok, recoveryKey }                 (shown; nothing changed yet)
 *   vault:prepareRecovery  ({ password }) → { ok, recoveryKey }                 (after recover; confirmRecoveryKey sends both)
 *   vault:recoverySeen     () → { ok, status }                                  (status.recoverySent read)
 *   vault:confirmRecoveryKey () → { ok, status }                                (kept: from now on the new one)
 *   vault:cancelRecoveryKey () → { ok, unsure }
 *   vault:changePassword   ({ current, password }) → { ok, status }
 *   vault:deleteAccount    ({ confirm: 'DELETE' }) → { ok, status }
 *   vault:sync             () → { ok, sync: { state, code } } | { ok: false, code } (offline / error)
 *   vault:entries          ({ vaultId?, trash? }) → { ok, entries: [summary], vaults: [view], unreadable }
 *   vault:entry            ({ id, emergencyId? }) → { ok, entry: { …summary, data, base } }
 *   vault:match            ({ domain? , app? }) → { ok, entries: [summary] }   (same site / app, favourites first)
 *   vault:save             ({ id?, vaultId, data, base?, seen?, keep?: 'mine' | 'copy' }) → { ok, id, kept? }
 *                          | { ok: false, code: 'changed', gone, parts, base, entry }   (services/vault.js _onTop)
 *   vault:trash / vault:restore / vault:purge ({ id }) → { ok }
 *   vault:history          ({ id }) → { ok, history: [{ rev, updatedAt, updatedBy, device, data }] }
 *   vault:vaults           () → { ok, vaults: [view] }
 *   vault:createVault      ({ name }) → { ok, vault }
 *   vault:renameVault      ({ id, name }) → { ok, vault }
 *   vault:deleteVault      ({ id }) → { ok }
 *   vault:people           () → { ok, people: [{ id, name, hasVault, safetyNumber }] }
 *   vault:addMember        ({ vaultId, userId, role, safetyNumber }) → { ok, vault }
 *   vault:setRole          ({ vaultId, userId, role }) → { ok, vault }
 *   vault:removeMember     ({ vaultId, userId }) → { ok, vault }   (vault null after leaving)
 *   vault:keyCheck         ({ vaultId }) → { ok, check: null | 'key' | 'members', kind? ('new' | 'earlier' | 'personal'), entries? ({ total, opens, titles, seen }), code, denied, members: [{ userId, name, safetyNumber, changed }] }
 *   vault:export:encrypted ({ password }) → { ok, path, count }   every entry as an encrypted file (Save dialog); vault:import:parse takes it with { password }
 *   vault:account:restore  ({ password }) → { ok, status }   status().gone 'none': the account set up again from the copy, this master password stays
 *   vault:account:drop-copy ({ confirmed: true }) → { ok, status }   status().gone: the copy on this device goes
 *   vault:lost:take        ({ vaultId }) → { ok, vaultId }   a vault the server does not list any more (vaults()[].lost): its entries into a new one
 *   vault:lost:remove      ({ vaultId, confirmed: true }) → { ok }   its copy here goes
 *   vault:confirmKeys      ({ vaultId, code, deny?, entries? (the `seen` of keyCheck's entries: the own vault) } | { vaultId, members: [{ userId, safetyNumber }] }) → like keyCheck ('safety': not what was shown)
 *   vault:emergency        () → { ok, granted, received }                       (granted: `check` — to be asked once)
 *   vault:emergencyChecked ({ id }) → { ok }                                    (not asked again)
 *   vault:emergencyAdd     ({ userId, waitHours, safetyNumber }) → { ok, emergency }
 *   vault:emergencyRemove  ({ id }) → { ok }
 *   vault:emergencyStep    ({ id, step: 'request'|'deny'|'approve' }) → { ok, emergency }
 *   vault:emergencyOpen    ({ id }) → { ok, grantor, vaults, entries }
 *   vault:import:parse     ({ text, vaultId?, keepTags?, extraTag?, takeRecycled?, takeBackup? }) → { ok, source, counts, duplicates,
 *                          recycled, tagsFrom, tags: { tags: [{ tag, count }], tagged, untagged }, backup, preview: [{ …, tags }] }
 *                          (1.8.0: code import_backup_codes — a file of backup codes, no export: vault:backup:parse;
 *                          takeBackup „Backup-Codes übernehmen“ from notes / custom fields, default true)
 *   vault:import:preview   ({ vaultId?, keepTags?, extraTag?, takeRecycled? }) → the same, for the parsed file (a choice changed)
 *   vault:import:save      ({ vaultId, skipDuplicates?, keepTags?, extraTag?, takeRecycled? }) → { ok, saved, skipped }
 *                          (keepTags: folders / groups / collections as tags, default true; extraTag: one more tag
 *                          for every entry; takeRecycled: KeePass's recycle bin too, default false)
 *   vault:tags             () → { ok, tags: [{ tag, key, count, vaults: { vaultId: n }, canChange }], tagged, untagged }
 *                          (the entries outside the trash)
 *   vault:retag            ({ from, to: string | null (remove), scope?: vaultId, dryRun? }) → { ok, count, byVault, kept,
 *                          locked, merge, saved, queued, failed }   (every vault one may write, the trash too)
 *   vault:generate         ({ words?, length?, upper?, digits?, symbols?, avoidAmbiguous?, wordCount? }) → { ok, password, strength, bits }
 *   vault:strength         ({ password }) → { ok, strength, bits, good, words }
 *   vault:totp             ({ id, emergencyId? } | { uri }) → { ok, code, secondsLeft, period, digits }
 *   vault:settings:get     () → { ok, autoLockMinutes, choices, remember, rememberAvailable, hello, helloAvailable,
 *                          helloReason, helloBlocked }
 *   vault:settings:set     ({ autoLockMinutes?, remember? }) → same
 *   vault:copy             ({ id, field, emergencyId? } | { text }) → { ok, clearsInMs }
 *   vault:wifi-scan        () → { ok, networks: [{ ssid, security, signal, connected }] }   (unlocked; Windows, takes ~4 s;
 *                          codes no_adapter, service_off, radio_off, location_denied, failed)
 *   vault:totp-qr          ({ source: 'screen'|'clipboard'|'file' }) → { ok, uris: ['otpauth://totp/…'] }   (unlocked;
 *                          codes none_found, hotp, invalid_code, no_image, unsupported, cancelled, failed)
 *   vault:wifi-shares      ({ id }) → { ok, shares: [{ id, target, expiresAt, createdBy, canEnd, current }], targets: { wall, portal } }
 *                          (a Wi-Fi entry's running shares — never the password; current: false → offer "Aktualisieren")
 *   vault:wifi-share       ({ id, target: 'wall'|'portal', duration: '5m'|'1h'|'24h'|'forever'|'keep' }) → { ok, share }
 *                          (main decrypts the entry and sends the copy; codes forbidden, conflict, no_wall, unavailable,
 *                          limit, rate_limited)
 *   vault:wifi-share-end   ({ shareId }) → { ok }
 *   vault:wifi-qr          ({ id, emergencyId? }) → { ok, image: 'data:image/svg+xml;base64,…', ssid, hidden }
 *                          (the Wi-Fi QR code as a picture built in main — never its text, which holds the password)
 *   vault:detect           ({ text }) → { ok, match: { preset, service, kind, environment? } | null }   (an API key's format,
 *                          recognised in main only: ghp_, github_pat_, gho_, AKIA/ASIA, sk_live_/sk_test_, glpat-, xoxb-/xoxp-, PEM, SSH)
 *   vault:note-secrets     ({ id }) → { ok, found: [{ index, title, service, preset, envName, expires, environment, kind, masked }] }
 *                          (lines of a note that look like API keys — values only masked)
 *   vault:convert-note     ({ id, mode: 'new'|'replace', picks: [{ index, title?, service? }], remove? }) → { ok, created, ids }
 *   vault:backup:parse     ({ text, fileName? }) → { ok, kind, fileName, found: { codes: [{ c, used, sure, n? }], shape, expected,
 *                          service, serviceFrom, account, single, lines: [{ t, k }], ignored, error }, target: { best,
 *                          ranked: [{ id, vaultId, title, username, score, why, backupTotal, backupLeft }] } }   (a paste;
 *                          plugin 1.8.0, utils/vault.js parseBackupCodes)
 *   vault:backup:pick      () → { ok, files: [{ …parse, token, name }], rejected: [{ name, code }] }   (file dialog: text,
 *                          PDF — read in main, utils/vault-pdf.js; codes cancelled, unsupported)
 *   vault:backup:files     ({ paths }) → the same, for dropped files (paths from Electron webUtils in the preload)
 *                          (rejected codes: format, missing, empty, too_large, encrypted, no_text, unreadable, too_many)
 *   vault:backup:trash     ({ token }) → { ok }   („Originaldatei löschen?“: into the recycle bin, only the file read;
 *                          codes unsupported, not_found, changed, failed)
 *   vault:backup:save      ({ id } | { vaultId, title }, codes: [{ c, used? }], source?) → { ok, id, total }   (a new set
 *                          replaces the entry's codes — the old ones stay in its history; without id: „Neuer Eintrag“)
 *   vault:backup:mark      ({ id, code, used }) → { ok, left, total }   (tick / untick; read role: read_only)
 *   vault:backup:offer     ({ id }) → { ok, offer: { from: 'note'|'custom', codes, lines | index, name? } | null }
 *   vault:backup:takeover  ({ id, remove? }) → { ok, id, total }   (codes of the note / custom field into the section)
 *   vault:keys:pick        () → { ok, rows, counts }   (file dialog, several files: signing keys .jks, .keystore, .p12,
 *                          .pfx, .key, .pub, .pem, .ppk — read in main, utils/vault-keys.js; code cancelled)
 *   vault:keys:files       ({ paths }) → the same, for dropped files (paths from Electron webUtils in the preload)
 *   vault:keys:rows        () → { ok, rows: [{ id, kind, title, files, format, algo, state, code, errors, needs, aliases,
 *                          alias, info: { fingerprint, validFrom, validTo, subject }, pairedBy }], counts: { files,
 *                          entries, skipped, waiting } }   (the check list — never a secret)
 *   vault:keys:check       ({ row, password?, keyPassword?, passphrase?, alias? }) → the same   (checked in main)
 *   vault:keys:save        ({ vaultId, skip?: [rowId] }) → { ok, saved, skipped }
 *   vault:keys:clear       () → { ok }
 *   vault:keys:export      ({ id, what: 'file'|'private'|'public', emergencyId? }) → { ok, path }   (Save dialog with the
 *                          original name; codes cancelled, empty, failed)
 *   vault:touch            () → { ok }
 *   vault:notices:clear    () → { ok }
 *
 * Events to the main window: vault:state (status()), vault:push (context of
 * a Vault push message: { topic, event, vaultId, emergencyId, page, notificationId }).
 */

const vault = require('../utils/vault');

const VAULT_EVENTS = {
  state: 'vault:state',
  push: 'vault:push',
};

const MAX_SECRET = 1024;              // passwords, recovery key
const MAX_DETECT = 16384;             // a pasted API key (a private key has several lines)
const MAX_PICKS = 50;
const MAX_IMPORT = 20 * 1024 * 1024;  // text of an export file
const MAX_TAG_TEXT = 200;             // a typed tag (cleaned to ≤ 40 characters in VaultService)
const QR_SOURCES = ['screen', 'clipboard', 'file'];
const MAX_BACKUP_PATHS = 60;          // dropped files of the backup code import (10 read, the rest „too many“)
const MAX_BACKUP_INPUT = 100;         // codes of a save (normalised to ≤ 50)
const MAX_KEY_PATHS = 60;             // dropped files of the signing key import (20 read)
const KEY_EXPORTS = ['file', 'private', 'public'];

function fail(err) {
  return { ok: false, code: (err && err.code) || 'failed', error: (err && err.message) || 'failed', status: (err && err.status) || null };
}

const obj = (v) => (v && typeof v === 'object' && !Array.isArray(v) ? v : {});
const secret = (v) => typeof v === 'string' && v.length > 0 && v.length <= MAX_SECRET;
const name = (v) => typeof v === 'string' && v.trim().length > 0 && v.length <= 200;
const userId = (v) => Number.isSafeInteger(v) && v > 0;
const emergencyId = (v) => typeof v === 'string' && vault.EMERGENCY_ID_RE.test(v);
const optEmergency = (v) => v === undefined || v === null || emergencyId(v);

/**
 * @param {Function} handle - registerBaseHandlers' handle(channel, fn)
 * @param {object} deps
 * @param {object} deps.vault - VaultService
 * @param {Function} deps.getMainWindow
 * @param {object} deps.log
 */
function registerVaultHandlers(handle, { vault: s, getMainWindow, log }) {
  const invalid = () => ({ ok: false, code: 'invalid', error: 'invalid argument', status: null });
  // Only what a person does counts as activity for the auto-lock: the page's own refreshes (lists after
  // vault:state, the 2FA countdown, background syncs) go through `passive` and never keep the vault open.
  const wrap = (fn, { passive = false } = {}) => async (_e, arg) => {
    try {
      if (!passive) s.touch();
      const r = await fn(obj(arg));
      return r && r.ok === false ? r : { ok: true, ...(r || {}) };
    } catch (err) {
      return fail(err);
    }
  };
  const withStatus = (fn, opts) => wrap(async (a) => { const r = await fn(a); if (r && r.ok === false) return r; return { status: s.status() }; }, opts);
  const passive = { passive: true };

  handle('vault:status', () => s.status());
  handle('vault:check', withStatus(() => s.check(), passive));

  handle('vault:setup', wrap(async (a) => {
    if (!secret(a.password) || (a.personalName != null && !name(a.personalName))) return invalid();
    return s.setup({ password: a.password, personalName: a.personalName || null });
  }));
  handle('vault:setup:confirm', withStatus(() => s.confirmSetup()));
  handle('vault:setup:cancel', wrap(async () => { s.cancelSetup(); }));
  handle('vault:unlock', withStatus(async (a) => (secret(a.password) ? s.unlock({ password: a.password }) : invalid())));
  handle('vault:unlockRemembered', withStatus(() => s.unlockRemembered()));
  handle('vault:unlockHello', withStatus(() => s.unlockHello()));
  handle('vault:hello:check', wrap(() => s.checkHello(), passive));
  handle('vault:hello:set', wrap(async (a) => {
    if (a.on === false) return s.setHello({ on: false });
    if (a.on !== true || !secret(a.password)) return invalid();
    return s.setHello({ on: true, password: a.password });
  }));
  handle('vault:lock', withStatus(async () => s.lock('manual')));
  handle('vault:recover', withStatus(async (a) => (typeof a.recoveryKey === 'string' && a.recoveryKey.length <= 200 ? s.recover({ recoveryKey: a.recoveryKey }) : invalid())));
  handle('vault:completeRecovery', wrap(async (a) => (secret(a.password) ? s.completeRecovery({ password: a.password }) : invalid())));
  handle('vault:repairPassword', withStatus(async (a) => (secret(a.password) ? s.repairPassword({ password: a.password }) : invalid())));
  handle('vault:newRecoveryKey', wrap(async (a) => (secret(a.password) ? s.newRecoveryKey({ password: a.password }) : invalid())));
  handle('vault:prepareRecovery', wrap(async (a) => (secret(a.password) ? s.prepareRecovery({ password: a.password }) : invalid())));
  handle('vault:recoverySeen', withStatus(() => s.recoverySeen()));
  handle('vault:confirmRecoveryKey', withStatus(() => s.confirmRecoveryKey()));
  handle('vault:cancelRecoveryKey', wrap(() => s.cancelRecoveryKey()));
  handle('vault:changePassword', withStatus(async (a) => (secret(a.current) && secret(a.password) ? s.changePassword({ current: a.current, password: a.password }) : invalid())));
  handle('vault:deleteAccount', withStatus(async (a) => (a.confirm === 'DELETE' ? s.deleteAccount({ confirm: 'DELETE' }) : invalid())));
  handle('vault:sync', wrap(async () => {
    const r = await s.sync();
    return r.state === 'done' ? { sync: r } : { ok: false, code: r.code || r.state, error: r.state, status: null };
  }, passive));

  // entries
  handle('vault:entries', wrap(async (a) => {
    if (a.vaultId != null && !vault.isId(a.vaultId)) return invalid();
    return s.entries({ vaultId: a.vaultId || null, trash: a.trash === true });
  }, passive));
  handle('vault:entry', wrap(async (a) => {
    if (!vault.isId(a.id) || !optEmergency(a.emergencyId)) return invalid();
    return { entry: await s.entry(a.id, { emergencyId: a.emergencyId || null }) };
  }));
  handle('vault:match', wrap(async (a) => {
    const ok = (x) => x === undefined || x === null || (typeof x === 'string' && x.length <= 2048);
    if (!ok(a.domain) || !ok(a.app)) return invalid();
    return { entries: await s.match({ domain: a.domain || null, app: a.app || null }) };
  }));
  handle('vault:save', wrap(async (a) => {
    // a type this version does not know is never written (normalizeEntry without keepUnknown)
    if ((a.id != null && !vault.isId(a.id)) || !vault.isId(a.vaultId) || !vault.normalizeEntry(a.data)) return invalid();
    const mark = (x) => x == null || vault.isId(x);
    if (!mark(a.base) || !mark(a.seen) || !(a.keep == null || ['mine', 'copy'].includes(a.keep))) return invalid();
    return s.save({ id: a.id || null, vaultId: a.vaultId, data: a.data, base: a.base || null, seen: a.seen || null, keep: a.keep || null });
  }));
  for (const op of ['trash', 'restore', 'purge']) {
    handle(`vault:${op}`, wrap(async (a) => (vault.isId(a.id) ? s[op](a.id) : invalid())));
  }
  handle('vault:history', wrap(async (a) => (vault.isId(a.id) ? { history: await s.history(a.id) } : invalid())));

  const safety = (v) => typeof v === 'string' && v.length > 0 && v.length <= 80;
  // vaults and members (safetyNumber: the person's number as shown and compared)
  handle('vault:vaults', wrap(() => s.vaults(), passive));
  handle('vault:createVault', wrap(async (a) => (name(a.name) ? { vault: await s.createVault(a.name) } : invalid())));
  handle('vault:renameVault', wrap(async (a) => (vault.isId(a.id) && name(a.name) ? { vault: await s.renameVault(a.id, a.name) } : invalid())));
  handle('vault:deleteVault', wrap(async (a) => (vault.isId(a.id) ? s.deleteVault(a.id) : invalid())));
  handle('vault:export:encrypted', wrap(async (a) => (typeof a.password === 'string' && a.password && a.password.length <= 1024 ? s.exportEncrypted(a.password) : invalid())));
  handle('vault:account:restore', wrap(async (a) => (typeof a.password === 'string' && a.password && a.password.length <= 1024 ? { status: await s.restoreAccount(a.password) } : invalid())));
  handle('vault:account:drop-copy', wrap(async (a) => (a.confirmed === true ? { status: await s.dropCopy({ confirm: true }) } : invalid())));
  handle('vault:lost:take', wrap(async (a) => (vault.isId(a.vaultId) ? s.takeLost(a.vaultId) : invalid())));
  handle('vault:lost:remove', wrap(async (a) => (vault.isId(a.vaultId) && a.confirmed === true ? s.removeLost(a.vaultId) : invalid())));
  handle('vault:people', wrap(async () => ({ people: await s.people() }), passive));
  handle('vault:addMember', wrap(async (a) => (vault.isId(a.vaultId) && userId(a.userId) && vault.ROLES.includes(a.role) && safety(a.safetyNumber)
    ? { vault: await s.addMember(a.vaultId, a.userId, a.role, a.safetyNumber) } : invalid())));
  handle('vault:setRole', wrap(async (a) => (vault.isId(a.vaultId) && userId(a.userId) && vault.ROLES.includes(a.role)
    ? { vault: await s.setRole(a.vaultId, a.userId, a.role) } : invalid())));
  handle('vault:removeMember', wrap(async (a) => (vault.isId(a.vaultId) && userId(a.userId) ? { vault: await s.removeMember(a.vaultId, a.userId) } : invalid())));

  // a new key of a shared vault: what a person has to look at, and what they confirmed
  handle('vault:keyCheck', wrap(async (a) => (vault.isId(a.vaultId) ? s.keyCheck(a.vaultId) : invalid()), passive));
  handle('vault:confirmKeys', wrap(async (a) => {
    const members = Array.isArray(a.members) ? a.members.slice(0, 50) : null;
    if (!vault.isId(a.vaultId) || (members ? !members.every((m) => m && userId(m.userId) && typeof m.safetyNumber === 'string' && m.safetyNumber.length <= 80)
      : typeof a.code !== 'string' || !/^[0-9a-f]{16}$/.test(a.code))) return invalid();
    return s.confirmKeys(a.vaultId, members ? { members } : { code: a.code, deny: a.deny === true, entries: typeof a.entries === 'string' && /^[0-9a-f]{16}$/.test(a.entries) ? a.entries : null });
  }));

  // emergency access
  handle('vault:emergency', wrap(() => s.emergency(), passive));
  handle('vault:emergencyAdd', wrap(async (a) => (userId(a.userId) && Number.isSafeInteger(a.waitHours) && a.waitHours >= 1 && a.waitHours <= 720 && safety(a.safetyNumber)
    ? { emergency: await s.emergencyAdd(a.userId, a.waitHours, a.safetyNumber) } : invalid())));
  handle('vault:emergencyRemove', wrap(async (a) => (emergencyId(a.id) ? s.emergencyRemove(a.id) : invalid())));
  handle('vault:emergencyChecked', wrap(async (a) => (emergencyId(a.id) ? s.emergencyChecked(a.id) : invalid())));
  handle('vault:emergencyStep', wrap(async (a) => (emergencyId(a.id) && vault.EMERGENCY_STEPS.includes(a.step)
    ? { emergency: await s.emergencyStep(a.id, a.step) } : invalid())));
  handle('vault:emergencyOpen', wrap(async (a) => (emergencyId(a.id) ? s.emergencyOpen(a.id) : invalid())));

  // import (1.7.0: folders / groups → tags, one more tag for all, KeePass's recycle bin)
  const tagText = (v) => v === undefined || v === null || (typeof v === 'string' && v.length <= MAX_TAG_TEXT);
  const importOpts = (a) => (tagText(a.extraTag) ? { keepTags: a.keepTags !== false, extraTag: a.extraTag || '', takeRecycled: a.takeRecycled === true, takeBackup: a.takeBackup !== false } : null);
  handle('vault:import:parse', wrap(async (a) => {
    const o = importOpts(a);
    if (typeof a.text !== 'string' || !a.text || a.text.length > MAX_IMPORT || (a.vaultId != null && !vault.isId(a.vaultId)) || !o) return invalid();
    if (a.password != null && (typeof a.password !== 'string' || a.password.length > 1024)) return invalid();
    return s.importParse(a.text, { vaultId: a.vaultId || null, ...o, ...(a.password ? { password: a.password } : {}) });
  }));
  handle('vault:import:preview', wrap(async (a) => {
    const o = importOpts(a);
    if ((a.vaultId != null && !vault.isId(a.vaultId)) || !o) return invalid();
    return s.importPreview({ vaultId: a.vaultId || null, ...o });
  }));
  handle('vault:import:save', wrap(async (a) => {
    const o = importOpts(a);
    return vault.isId(a.vaultId) && o ? s.importSave(a.vaultId, { skipDuplicates: a.skipDuplicates !== false, ...o }) : invalid();
  }));

  // tags: "Tags verwalten" (rename / remove across the vaults one may write)
  handle('vault:tags', wrap(() => s.tags(), passive));
  handle('vault:retag', wrap(async (a) => {
    const to = a.to === undefined ? null : a.to;
    if (typeof a.from !== 'string' || !a.from || a.from.length > MAX_TAG_TEXT || (to !== null && (typeof to !== 'string' || to.length > MAX_TAG_TEXT))
      || (a.scope != null && !vault.isId(a.scope)) || (a.dryRun !== undefined && typeof a.dryRun !== 'boolean')) return invalid();
    return s.retag({ from: a.from, to, scope: a.scope || null, dryRun: a.dryRun === true });
  }));

  // generator, codes, clipboard, settings
  handle('vault:generate', wrap(async (a) => s.generate(a)));
  handle('vault:strength', wrap(async (a) => (typeof a.password === 'string' && a.password.length <= MAX_SECRET ? s.strength(a.password) : invalid())));
  handle('vault:totp', wrap(async (a) => {
    if (a.id != null) return vault.isId(a.id) && optEmergency(a.emergencyId) ? s.totp({ id: a.id, emergencyId: a.emergencyId || null }) : invalid();
    return typeof a.uri === 'string' && a.uri.length <= 2048 ? s.totp({ uri: a.uri }) : invalid();
  }, passive));
  handle('vault:copy', wrap(async (a) => {
    if (a.id != null) {
      return vault.isId(a.id) && typeof a.field === 'string' && a.field.length <= 64 && optEmergency(a.emergencyId)
        ? s.copy({ id: a.id, field: a.field, emergencyId: a.emergencyId || null }) : invalid();
    }
    return typeof a.text === 'string' && a.text.length <= 4096 ? s.copy({ text: a.text }) : invalid();
  }));
  handle('vault:settings:get', wrap(async () => s.settings(), passive));
  handle('vault:settings:set', wrap(async (a) => {
    const patch = {};
    if (a.autoLockMinutes !== undefined) {
      if (!vault.AUTO_LOCK_CHOICES.includes(a.autoLockMinutes)) return invalid();
      patch.autoLockMinutes = a.autoLockMinutes;
    }
    if (a.remember !== undefined) {
      if (typeof a.remember !== 'boolean') return invalid();
      patch.remember = a.remember;
    }
    return s.setSettings(patch);
  }));
  // Wi-Fi networks nearby for a Wi-Fi entry: the person asked for it (activity), needs the vault unlocked
  handle('vault:wifi-scan', wrap(() => s.wifiScan()));
  // Wi-Fi shares (plugin 1.4.0): the renderer names the entry, main builds the copy from the decrypted entry
  handle('vault:wifi-shares', wrap(async (a) => (vault.isId(a.id) ? s.wifiShares(a.id) : invalid()), passive));
  handle('vault:wifi-share', wrap(async (a) => (vault.isId(a.id) && vault.SHARE_TARGETS.includes(a.target)
    && (vault.SHARE_DURATIONS.includes(a.duration) || a.duration === 'keep') ? s.wifiShare(a.id, a.target, a.duration) : invalid())));
  handle('vault:wifi-qr', wrap(async (a) => (vault.isId(a.id) && optEmergency(a.emergencyId) ? s.wifiQr(a.id, { emergencyId: a.emergencyId || null }) : invalid()), passive));
  handle('vault:wifi-share-end', wrap(async (a) => (emergencyId(a.shareId) ? s.wifiShareEnd(a.shareId) : invalid())));
  // 2FA key from a QR code (screen, clipboard image, image file): activity, needs the vault unlocked
  handle('vault:totp-qr', wrap(async (a) => (QR_SOURCES.includes(a.source)
    ? s.totpQr({ source: a.source, getWindow: getMainWindow }) : invalid())));
  // API keys: the format of a pasted value (typing in the form), a note's lines that look like keys, converting them
  handle('vault:detect', wrap(async (a) => (typeof a.text === 'string' && a.text.length <= MAX_DETECT ? s.detectSecret(a.text) : invalid()), passive));
  handle('vault:note-secrets', wrap(async (a) => (vault.isId(a.id) ? s.noteSecrets(a.id) : invalid())));
  handle('vault:convert-note', wrap(async (a) => {
    const pick = (p) => p && typeof p === 'object' && Number.isSafeInteger(p.index) && p.index >= 0
      && (p.title === undefined || (typeof p.title === 'string' && p.title.length <= 200))
      && (p.service === undefined || (typeof p.service === 'string' && p.service.length <= 200));
    if (!vault.isId(a.id) || !['new', 'replace'].includes(a.mode) || !Array.isArray(a.picks) || !a.picks.length
      || a.picks.length > MAX_PICKS || !a.picks.every(pick)) return invalid();
    return s.convertNote(a.id, { mode: a.mode, picks: a.picks.map((p) => ({ index: p.index, title: p.title, service: p.service })), remove: a.remove !== false });
  }));
  // backup codes (plugin 1.8.0): read a paste, a file (picked, dropped) or a PDF in main, save / tick / take over
  const bkCode = (c) => c && typeof c === 'object' && typeof c.c === 'string' && c.c.length <= 256
    && (c.used === undefined || c.used === null || typeof c.used === 'boolean' || (typeof c.used === 'string' && c.used.length <= 32));
  handle('vault:backup:parse', wrap(async (a) => {
    if (typeof a.text !== 'string' || !a.text || a.text.length > vault.MAX_BACKUP_TEXT) return invalid();
    if (a.fileName !== undefined && (typeof a.fileName !== 'string' || a.fileName.length > 260)) return invalid();
    return s.backupParse({ text: a.text, fileName: a.fileName || '' });
  }));
  handle('vault:backup:pick', wrap(() => s.backupPick()));
  handle('vault:backup:files', wrap(async (a) => (Array.isArray(a.paths) && a.paths.length <= MAX_BACKUP_PATHS && a.paths.every((p) => typeof p === 'string' && p.length <= 4096)
    ? s.backupFiles(a.paths) : invalid())));
  handle('vault:backup:trash', wrap(async (a) => (typeof a.token === 'string' && vault.isId(a.token) ? s.backupTrash(a.token) : invalid())));
  handle('vault:backup:save', wrap(async (a) => {
    if ((a.id != null && !vault.isId(a.id)) || (a.id == null && (!vault.isId(a.vaultId) || !name(a.title)))
      || !Array.isArray(a.codes) || !a.codes.length || a.codes.length > MAX_BACKUP_INPUT || !a.codes.every(bkCode)
      || (a.source !== undefined && !vault.BACKUP_SOURCES.includes(a.source))) return invalid();
    return s.backupSave({ id: a.id || null, vaultId: a.vaultId || null, title: a.title || '', codes: a.codes.map((c) => ({ c: c.c, used: c.used })), source: a.source || 'manual' });
  }));
  handle('vault:backup:mark', wrap(async (a) => (vault.isId(a.id) && typeof a.code === 'string' && a.code.length <= 256 && typeof a.used === 'boolean'
    ? s.backupMark(a.id, a.code, a.used) : invalid())));
  handle('vault:backup:offer', wrap(async (a) => (vault.isId(a.id) ? s.backupOffer(a.id) : invalid()), passive));
  handle('vault:backup:takeover', wrap(async (a) => (vault.isId(a.id) ? s.backupTakeOver(a.id, { remove: a.remove !== false }) : invalid())));
  // signing keys from files: read and checked in main, the page gets rows without secrets
  const optSecret = (v) => v === undefined || v === null || (typeof v === 'string' && v.length <= MAX_SECRET);
  handle('vault:keys:pick', wrap(() => s.keysPick()));
  handle('vault:keys:files', wrap(async (a) => (Array.isArray(a.paths) && a.paths.length <= MAX_KEY_PATHS && a.paths.every((p) => typeof p === 'string' && p.length <= 4096)
    ? s.keysAdd(a.paths) : invalid())));
  handle('vault:keys:rows', wrap(() => s.keysRows(), passive));
  handle('vault:keys:check', wrap(async (a) => (vault.isId(a.row) && optSecret(a.password) && optSecret(a.keyPassword) && optSecret(a.passphrase)
    && (a.alias === undefined || a.alias === null || (typeof a.alias === 'string' && a.alias.length <= 512))
    ? s.keysCheck({ row: a.row, password: a.password, keyPassword: a.keyPassword, passphrase: a.passphrase, alias: a.alias }) : invalid())));
  handle('vault:keys:save', wrap(async (a) => (vault.isId(a.vaultId) && (a.skip === undefined || (Array.isArray(a.skip) && a.skip.length <= 200 && a.skip.every(vault.isId)))
    ? s.keysSave(a.vaultId, { skip: a.skip || [] }) : invalid())));
  handle('vault:keys:clear', wrap(async () => s.keysClear(), passive));
  handle('vault:keys:export', wrap(async (a) => (vault.isId(a.id) && KEY_EXPORTS.includes(a.what) && optEmergency(a.emergencyId)
    ? s.keyExport(a.id, a.what, { emergencyId: a.emergencyId || null }) : invalid())));
  handle('vault:touch', wrap(async () => {}));
  handle('vault:notices:clear', wrap(async () => { s.clearNotices(); }));

  const send = (channel, payload) => {
    const win = getMainWindow && getMainWindow();
    if (!win || (typeof win.isDestroyed === 'function' && win.isDestroyed()) || !win.webContents) return;
    try { win.webContents.send(channel, payload); } catch (err) { log.debug(`${channel} not delivered: ${err.message}`); }
  };
  for (const [event, channel] of Object.entries(VAULT_EVENTS)) s.on(event, (payload) => send(channel, payload));
}

module.exports = { registerVaultHandlers, VAULT_EVENTS };
