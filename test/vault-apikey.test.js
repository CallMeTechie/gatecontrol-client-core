'use strict';

// Vault's entry type „API-Key / Secret“ (apikey) and the read-only view of types a later version brings: the entry
// JSON, the list summary, the clipboard values, the formats recognised on the device, the note converter, the
// expiry, the generator's random bytes, the CSV export / re-import and the service (save, convert, unknown types,
// IPC). No real key anywhere: every key-shaped value is built at run time from random characters.

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const Module = require('node:module');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === '@callmetechie/gatecontrol-config-hash') return require.resolve('./fixtures/config-hash-stub');
  return realResolve.call(this, request, ...rest);
};

const v = require('../src/utils/vault');
const vc = require('../src/utils/vault-crypto');
const VaultService = require('../src/services/vault');
const { registerBaseHandlers } = require('../src/ipc/base-handlers');
const { vaultServer } = require('./fixtures/vault-server');

// ── dummies, made at run time ──
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const rnd = (n, set = ALNUM) => Array.from({ length: n }, () => set[crypto.randomInt(set.length)]).join('');
const join = (...parts) => parts.join('');
const fake = {
  ghClassic: () => join('gh', 'p_', rnd(36)),
  ghFine: () => join('github', '_pat_', rnd(22), '_', rnd(59)),
  ghOauth: () => join('gh', 'o_', rnd(36)),
  awsId: () => join('AK', 'IA', rnd(16, UPPER)),
  awsTemp: () => join('AS', 'IA', rnd(16, UPPER)),
  stripeLive: () => join('sk', '_live_', rnd(24)),
  stripeTest: () => join('sk', '_test_', rnd(24)),
  gitlab: () => join('gl', 'pat-', rnd(20)),
  slackBot: () => join('xo', 'xb-', rnd(12, '0123456789'), '-', rnd(24)),
  slackUser: () => join('xo', 'xp-', rnd(12, '0123456789'), '-', rnd(24)),
  pem: (label) => join('-----', 'BEGIN ', label, '-----\n', rnd(64), '\n-----', 'END ', label, '-----'),
  sshPub: () => join('ssh-', 'ed25519 ', rnd(68)),
  plain: () => rnd(40),
};

const log = { info() {}, warn() {}, debug() {}, error() {} };
const KDF = { m: 19456, t: 2 };
const PW = 'Sonnenblume-Kanu-Turm-47';
const dirs = [];
after(() => { for (const d of dirs) fs.rmSync(d, { recursive: true, force: true }); });

function device(srv, uid, name = 'pc', extra = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-vault-api-'));
  dirs.push(dir);
  return new VaultService({
    api: srv.transport(uid, name), dir, kdf: KDF, deviceName: name, log,
    timing: { recheckMs: 1e9, retryMinMs: 1e9, syncMs: 1e9 }, ...extra,
  });
}
async function setUp(s) {
  await s.check();
  await s.setup({ password: PW });
  await s.confirmSetup();
  await s.sync();
}
const personal = (s) => s._state.vaults.find((x) => x.kind === 'personal').id;
const code = (c) => (e) => e && e.code === c;

describe('utils/vault: API key entries', () => {
  it('the type is known everywhere: crypto, entry JSON, summary without the secret', () => {
    assert.ok(vc.ITEM_TYPES.includes('apikey'));
    assert.ok(v.ITEM_TYPES.includes('apikey'));
    const secret = fake.awsId() + rnd(8);
    const keyId = fake.awsId();
    const d = v.normalizeEntry({ type: 'apikey', title: 'AWS Deploy', fields: { service: 'AWS', secret, keyId, environment: 'production', expires: '2026-12-14', remind: '14', preset: 'aws', later: 'x' } });
    assert.equal(d.fields.later, 'x', 'unknown field keys stay');
    const sum = v.entrySummary({ id: 'i', vaultId: 'v', rev: 1, data: d, trashed: false });
    assert.equal(sum.subtitle, 'AWS');
    assert.equal(sum.known, true);
    assert.equal(sum.hasPassword, false, 'an API key has no password: never offered for a login form');
    assert.equal(sum.hasSecret, true);
    assert.deepEqual([sum.service, sum.environment, sum.preset, sum.expires, sum.remind], ['AWS', 'production', 'aws', '2026-12-14', 14]);
    assert.equal(sum.keyIdHint, `${keyId.slice(0, 4)}…${keyId.slice(-4)}`);
    assert.ok(!JSON.stringify(sum).includes(secret), 'no secret in the list');
    assert.equal(v.entrySummary({ data: v.normalizeEntry({ type: 'apikey', title: 'x', fields: { environment: 'mars', preset: 'nope' } }) }).environment, '');
  });

  it('clipboard: secret (also as "password"), key id, environment variables', () => {
    const secret = fake.plain();
    const d = v.normalizeEntry({ type: 'apikey', title: 'CI', fields: { secret, envName: 'DEPLOY_TOKEN', keyId: 'id-1' } });
    assert.equal(v.entryValue(d, 'secret'), secret);
    assert.equal(v.entryValue(d, 'password'), secret, 'Enter in the quick search copies the secret');
    assert.equal(v.entryValue(d, 'keyId'), 'id-1');
    assert.equal(v.entryValue(d, 'env'), `DEPLOY_TOKEN=${secret}`);
    const keyId = fake.awsId();
    const aws = v.normalizeEntry({ type: 'apikey', title: 'AWS', fields: { preset: 'aws', keyId, secret: 'a/b+c=' } });
    assert.equal(v.envText(aws), `AWS_ACCESS_KEY_ID=${keyId}\nAWS_SECRET_ACCESS_KEY=a/b+c=`);
    const quoted = v.normalizeEntry({ type: 'apikey', title: 'q', fields: { envName: 'X', secret: "it's two\nlines" } });
    assert.equal(v.envText(quoted), "X='it'\\''s two\nlines'");
    assert.equal(v.envText(v.normalizeEntry({ type: 'apikey', title: 'n', fields: { envName: '1 bad', secret: 's' } })), '', 'no valid name → nothing');
    assert.equal(v.envText(v.normalizeEntry({ type: 'login', title: 'l', fields: { password: 'p' } })), '');
  });

  it('API keys are never matched to a login form', () => {
    const e = (type, fields) => ({ trashed: false, data: v.normalizeEntry({ type, title: type, urls: ['https://github.example.test'], fields }) });
    const hits = v.matchEntries([e('apikey', { secret: fake.plain(), username: 'u' }), e('login', { username: 'u', password: 'p' })], { domain: 'github.example.test' });
    assert.deepEqual(hits.map((x) => x.data.type), ['login']);
  });
});

describe('utils/vault: formats recognised on the device', () => {
  it('known prefixes, PEM heads and SSH public keys; anything else is null', () => {
    const cases = [
      [fake.ghClassic(), 'github-token', 'GitHub', 'github-classic'],
      [fake.ghFine(), 'github-token', 'GitHub', 'github-fine'],
      [fake.ghOauth(), 'github-token', 'GitHub', 'github-oauth'],
      [fake.awsId(), 'aws', 'AWS', 'aws-key-id'],
      [fake.awsTemp(), 'aws', 'AWS', 'aws-temp-key-id'],
      [fake.stripeLive(), 'generic', 'Stripe', 'stripe-live'],
      [fake.stripeTest(), 'generic', 'Stripe', 'stripe-test'],
      [fake.gitlab(), 'generic', 'GitLab', 'gitlab-pat'],
      [fake.slackBot(), 'generic', 'Slack', 'slack-bot'],
      [fake.slackUser(), 'generic', 'Slack', 'slack-user'],
      [fake.pem('OPENSSH PRIVATE KEY'), 'ssh', '', 'ssh-private'],
      [fake.pem('RSA PRIVATE KEY'), 'generic', '', 'pem-private'],
      [fake.pem('CERTIFICATE'), 'generic', '', 'pem'],
      [fake.sshPub(), 'ssh', '', 'ssh-public'],
    ];
    for (const [value, preset, service, kind] of cases) {
      const m = v.detectSecret(`  ${value}\n`);
      assert.ok(m, kind);
      assert.deepEqual([m.preset, m.service, m.kind], [preset, service, kind], kind);
    }
    assert.equal(v.detectSecret(fake.stripeLive()).environment, 'production');
    assert.equal(v.detectSecret(fake.stripeTest()).environment, 'test');
    for (const no of [fake.plain(), 'ghp_kurz', `${fake.ghClassic()} und mehr`, '', null, 42, 'x'.repeat(20000)]) assert.equal(v.detectSecret(no), null, String(no).slice(0, 20));
  });

  it('masks for a preview: known prefix, dots, the last 4', () => {
    const gh = fake.ghClassic();
    assert.equal(v.maskSecret(gh), `ghp_${'•'.repeat(12)}${gh.slice(-4)}`);
    const aws = fake.awsId();
    assert.equal(v.maskSecret(aws), `AKIA${'•'.repeat(12)}${aws.slice(-4)}`);
    assert.equal(v.maskSecret('kurz'), '•'.repeat(12));
    assert.equal(v.maskSecret('two words here and more'), '•'.repeat(12));
  });
});

describe('utils/vault: notes with keys („In API-Key umwandeln“)', () => {
  it('KEY=value, Name: value, bare known values, an expiry line; the rest stays', () => {
    const gh = fake.ghClassic();
    const weather = `wx_${rnd(28)}1a`;
    const stripe = fake.stripeTest();
    const notes = [
      'Build-Rechner',
      `GITHUB_TOKEN=${gh}`,
      `Wetter-API Key: ${weather}`,
      'läuft ab 31.03.2027',
      'Telefon Support: +49 151 00000000',
      `export PAY_SECRET="${stripe}"`,
      'Passwort: kurz',
      `Anmerkung: ${rnd(30)}`,
      fake.awsId(),
    ].join('\n');
    const { items } = v.noteSecrets(notes);
    assert.deepEqual(items.map((x) => [x.title, x.service, x.preset, x.envName, x.expires, x.lines]), [
      ['GITHUB_TOKEN', 'GitHub', 'github-token', 'GITHUB_TOKEN', '', [1]],
      ['Wetter-API Key', 'Wetter-API', 'generic', '', '2027-03-31', [2, 3]],
      ['PAY_SECRET', 'Stripe', 'generic', 'PAY_SECRET', '', [5]],
      ['AWS', 'AWS', 'aws', '', '', [8]],
    ]);
    assert.equal(items[0].secret, gh);
    assert.equal(items[1].secret, weather);
    assert.equal(items[2].secret, stripe, 'quotes come off');
    assert.equal(items[2].environment, 'test');
    const rest = v.noteWithout(notes, items.flatMap((x) => x.lines)).split('\n');
    assert.deepEqual(rest.slice(0, 3), ['Build-Rechner', 'Telefon Support: +49 151 00000000', 'Passwort: kurz']);
    assert.equal(rest.length, 4, 'a line without a key word stays');
    assert.match(rest[3], /^Anmerkung: /);
    assert.deepEqual(v.noteSecrets('').items, []);
    assert.deepEqual(v.noteSecrets(null).items, []);
    assert.deepEqual(v.noteSecrets('läuft ab 31.03.2027').items, [], 'an expiry without a key before it is nothing');
  });

  it('the summary of a note counts the keys it seems to hold', () => {
    const d = v.normalizeEntry({ type: 'note', title: 'n', notes: `API_KEY=${fake.plain()}1\nsonst nichts` });
    assert.equal(v.entrySummary({ data: d }).secretNotes, 1);
    assert.equal(v.entrySummary({ data: v.normalizeEntry({ type: 'note', title: 'n', notes: 'Einkauf' }) }).secretNotes, 0);
  });
});

describe('utils/vault: expiry', () => {
  const at = (iso) => new Date(`${iso}T12:00:00`).getTime();
  const key = (expires, remind) => v.normalizeEntry({ type: 'apikey', title: 'k', fields: { expires, ...(remind === undefined ? {} : { remind }) } });
  it('days, state, reminder days (missing = 14, 0 = off)', () => {
    assert.deepEqual(v.expiryInfo(key('2026-12-14'), at('2026-12-05')), { expires: '2026-12-14', days: 9, remind: 14, state: 'soon' });
    assert.equal(v.expiryInfo(key('2026-12-14', '7'), at('2026-12-05')).state, 'ok');
    assert.equal(v.expiryInfo(key('2026-12-12', '7'), at('2026-12-05')).state, 'soon');
    assert.equal(v.expiryInfo(key('2026-12-05'), at('2026-12-05')).state, 'soon', 'the last day');
    assert.deepEqual(v.expiryInfo(key('2026-12-01'), at('2026-12-05')), { expires: '2026-12-01', days: -4, remind: 14, state: 'expired' });
    assert.equal(v.expiryInfo(key('2026-12-14', '0'), at('2026-12-05')).state, 'ok', 'reminder off');
    assert.equal(v.expiryInfo(key('2026-12-01', '0'), at('2026-12-05')).state, 'expired', 'past is past');
    assert.equal(v.expiryInfo(key('2027-02-30'), at('2026-12-05')), null, 'no real day');
    assert.equal(v.expiryInfo(key(''), at('2026-12-05')), null);
    assert.equal(v.expiryInfo(v.normalizeEntry({ type: 'login', title: 'l', fields: { expires: '2026-12-06' } })), null);
  });
  it('days helpers', () => {
    assert.equal(v.isoDay('5.3.2027'), '2027-03-05');
    assert.equal(v.isoDay('2027-03-05'), '2027-03-05');
    assert.equal(v.isoDay('31.02.2027'), '');
    assert.equal(v.addDays('2026-12-05', 90), '2027-03-05');
    assert.equal(v.addDays('2026-12-31', 1), '2027-01-01');
    assert.equal(v.localDay(at('2026-12-05')), '2026-12-05');
    assert.equal(v.remindDays('30'), 30);
    assert.equal(v.remindDays('x'), 14);
  });
});

describe('utils/vault: generator bytes', () => {
  it('hex and base64url of the chosen bytes', () => {
    assert.match(v.generatePassword({ format: 'hex', bytes: 32 }), /^[0-9a-f]{64}$/);
    assert.match(v.generatePassword({ format: 'base64url', bytes: 16 }), /^[A-Za-z0-9_-]{22}$/);
    assert.equal(v.generatePassword({ format: 'hex', bytes: 999 }).length, 128, 'at most 64 bytes');
    assert.equal(v.generatorOptions({ format: 'evil' }).format, 'chars');
  });
});

describe('utils/vault: CSV export and its re-import', () => {
  it('every type comes back with its fields; formula escape off again; API key: secret / key id columns', () => {
    const secret = `=${fake.plain()}`;
    const keyId = fake.awsId();
    const list = [
      { vaultName: 'Persönlich', data: v.normalizeEntry({ type: 'apikey', title: 'AWS', fav: true, notes: 'n', urls: ['https://console.example.test'], fields: { service: 'AWS', secret, keyId, environment: 'production', expires: '2027-03-05', preset: 'aws', scopes: 's3:PutObject' }, custom: [{ name: 'Region', value: 'eu-central-1', secret: false }] }) },
      { vaultName: 'Persönlich', data: v.normalizeEntry({ type: 'card', title: 'Karte', fields: { holder: 'A B', number: '4111 0000 0000 0000', expiry: '03/29', cvc: '000' } }) },
      { vaultName: 'Persönlich', data: v.normalizeEntry({ type: 'wifi', title: 'WLAN', fields: { ssid: 'Gaeste', password: 'wlan-pw', security: 'WPA' } }) },
      { vaultName: 'Persönlich', data: v.normalizeEntry({ type: 'identity', title: 'Ich', fields: { name: 'Test Person', phone: '+49 151 00000000', address: 'Weg 1\n12345 Ort' } }) },
      { vaultName: 'Persönlich', data: v.normalizeEntry({ type: 'login', title: '+Login', urls: ['https://a.example.test', 'https://b.example.test'], apps: ['com.example'], fields: { username: 'u', password: '=pw', totp: 'JBSWY3DPEHPK3PXP' } }) },
    ];
    const text = v.exportCsv(list);
    assert.ok(text.startsWith('﻿vault,type,title,favorite,url,username,password,totp,notes,fields\r\n'));
    assert.ok(text.includes(`"${secret}"`), 'the secret is verbatim (no formula escape)');
    assert.ok(text.includes('"\'+Login"'), 'other columns are escaped');
    const r = v.parseImport(text);
    assert.equal(r.source, 'Vault');
    assert.deepEqual(r.entries, list.map((x) => x.data));
    assert.deepEqual(v.importCounts(r.entries), { total: 5, logins: 1, withTotp: 1, notes: 0, cards: 1, apikeys: 1 });
  });

  it('a type this version does not know becomes a note with everything in its text', () => {
    const text = '﻿vault,type,title,favorite,url,username,password,totp,notes,fields\r\n"P","spaceship","Zukunft","","","pilot","warp-9","","Text","antrieb: warp"\r\n';
    const r = v.parseImport(text);
    assert.equal(r.entries.length, 1);
    assert.equal(r.entries[0].type, 'note');
    assert.equal(r.entries[0].notes, 'Text\n\nantrieb: warp\nusername: pilot\npassword: warp-9');
  });
});

describe('utils/vault: entries of a later version', () => {
  it('kept on reading (keepUnknown), refused on writing', () => {
    const later = { v: 1, type: 'spaceship', title: 'Zukunft', fields: { warp: '9' }, notes: 'n' };
    assert.equal(v.normalizeEntry(later), null);
    const d = v.normalizeEntry(later, { keepUnknown: true });
    assert.deepEqual([d.type, d.fields.warp, d.notes], ['spaceship', '9', 'n']);
    assert.equal(v.entrySummary({ data: d }).known, false);
    assert.equal(v.normalizeEntry({ ...later, type: 'Bad Type!' }, { keepUnknown: true }), null);
    assert.equal(v.normalizeEntry({ ...later, v: 2 }, { keepUnknown: true }), null);
    assert.equal(v.entryValue(d, 'warp'), '9');
    assert.deepEqual(v.matchEntries([{ trashed: false, data: v.normalizeEntry({ ...later, urls: ['https://x.example.test'], fields: { password: 'p' } }, { keepUnknown: true }) }], { domain: 'x.example.test' }), []);
  });

  it('crypto: encryptItem refuses an unknown type, decryptItem returns it', async () => {
    await vc.ready();
    const key = vc.newVaultKey();
    const at = { vaultId: vc.newId(), itemId: vc.newId(), rev: 1 };
    assert.throws(() => vc.encryptItem(key, at, { v: 1, type: 'spaceship', title: 'x' }), (e) => e.code === 'invalid');
    const blob = vc.encryptItemBytes(key, at, new Uint8Array(Buffer.from(JSON.stringify({ v: 1, type: 'spaceship', title: 'x' }))));
    assert.equal(vc.decryptItem(key, { id: at.itemId, vaultId: at.vaultId, rev: 1, blob }).type, 'spaceship');
    assert.equal(vc.decryptItem(key, { id: at.itemId, vaultId: at.vaultId, rev: 1, blob: vc.encryptItem(key, at, { v: 1, type: 'apikey', title: 'k' }) }).type, 'apikey');
  });
});

describe('VaultService: API keys and later types', () => {
  it('saves an API key; a later type is listed read-only (not unreadable) and never saved over', async () => {
    await vc.ready();
    const srv = vaultServer();
    const a = device(srv, 2, 'pc');
    await setUp(a);
    const secret = fake.ghClassic();
    const { id } = await a.save({ vaultId: personal(a), data: { type: 'apikey', title: 'GitHub Token Build', fields: { service: 'GitHub', secret, preset: 'github-token' } } });
    // a later version's entry, written raw (as that version would)
    const pv = a._vault(personal(a));
    const fid = vc.newId();
    const blob = vc.encryptItemBytes(a._keysOf(pv).get(pv.keyRev), { vaultId: pv.id, itemId: fid, rev: 1 }, new Uint8Array(Buffer.from(JSON.stringify({ v: 1, type: 'spaceship', title: 'Zukunft', fields: { warp: '9' } }))));
    a._setState(v.queueSave(a._state, { id: fid, vaultId: pv.id, blob, keyRev: pv.keyRev, baseRev: 0 }));
    await a.sync();

    const b = device(srv, 2, 'laptop');
    await b.check();
    await b.unlock({ password: PW });
    await b.sync();
    const list = await b.entries();
    assert.equal(list.unreadable, 0, 'a later type is not "unreadable"');
    assert.deepEqual(list.entries.map((e) => [e.title, e.type, e.known]), [['GitHub Token Build', 'apikey', true], ['Zukunft', 'spaceship', false]]);
    assert.ok(!JSON.stringify(list).includes(secret));
    assert.equal((await b.entry(fid)).data.fields.warp, '9');
    await assert.rejects(b.save({ id: fid, vaultId: personal(b), data: { type: 'note', title: 'überschrieben' } }), code('read_only'));
    await assert.rejects(b.save({ vaultId: personal(b), data: { type: 'spaceship', title: 'neu' } }), code('invalid'));
    assert.equal((await b.entry(id)).data.fields.secret, secret);
    await b.trash(fid);
    await b.restore(fid);
    assert.equal((await b.entry(fid)).data.type, 'spaceship', 'trash and restore keep it');
  });

  it('a note becomes API keys: new entries + lines removed, or the note itself', async () => {
    const srv = vaultServer();
    const clip = { text: '', writeText(t) { this.text = t; }, readText() { return this.text; } };
    const a = device(srv, 2, 'pc', { clipboard: clip, now: () => new Date('2026-12-05T12:00:00').getTime() });
    await setUp(a);
    const gh = fake.ghClassic();
    const weather = `wx${rnd(30)}7`;
    const notes = `Build-Rechner\nGITHUB_TOKEN=${gh}\nWetter-API Key: ${weather}\nläuft ab 31.03.2027\nTelefon Support: +49 151 00000000`;
    const { id } = await a.save({ vaultId: personal(a), data: { type: 'note', title: 'Server-Notizen', notes, tags: ['Server', 'Arbeit'] } });
    const found = await a.noteSecrets(id);
    assert.deepEqual(found.found.map((x) => [x.index, x.title, x.service, x.expires]), [[0, 'GITHUB_TOKEN', 'GitHub', ''], [1, 'Wetter-API Key', 'Wetter-API', '2027-03-31']]);
    assert.ok(!JSON.stringify(found).includes(gh) && !JSON.stringify(found).includes(weather), 'only masked');
    assert.equal(found.found[0].masked, `ghp_${'•'.repeat(12)}${gh.slice(-4)}`);
    await assert.rejects(a.convertNote(id, { mode: 'replace', picks: [{ index: 0 }, { index: 1 }] }), code('invalid'));
    await assert.rejects(a.convertNote(id, { mode: 'new', picks: [{ index: 7 }] }), code('invalid'));

    const r = await a.convertNote(id, { mode: 'new', picks: [{ index: 0 }, { index: 1, service: 'Wetterdienst' }] });
    assert.equal(r.created, 2);
    const k1 = (await a.entry(r.ids[0])).data;
    assert.deepEqual([k1.type, k1.title, k1.fields.secret, k1.fields.envName, k1.fields.service, k1.fields.created], ['apikey', 'GITHUB_TOKEN', gh, 'GITHUB_TOKEN', 'GitHub', '2026-12-05']);
    const k2 = (await a.entry(r.ids[1])).data;
    assert.deepEqual([k2.title, k2.fields.service, k2.fields.expires, k2.fields.secret], ['Wetter-API Key', 'Wetterdienst', '2027-03-31', weather]);
    assert.deepEqual([k1.tags, k2.tags], [['Arbeit', 'Server'], ['Arbeit', 'Server']], 'new API keys take the note\'s tags');
    assert.deepEqual((await a.entry(id)).data.tags, ['Arbeit', 'Server'], 'the note keeps its own');
    assert.equal((await a.entry(id)).data.notes, 'Build-Rechner\nTelefon Support: +49 151 00000000');
    await a.copy({ id: r.ids[0], field: 'env' });
    assert.equal(clip.text, `GITHUB_TOKEN=${gh}`);

    const { id: n2 } = await a.save({ vaultId: personal(a), data: { type: 'note', title: 'Nur ein Key', fav: true, notes: `TOKEN=${weather}\nRest` } });
    const r2 = await a.convertNote(n2, { mode: 'replace', picks: [{ index: 0 }] });
    assert.deepEqual(r2, { created: 0, ids: [n2] });
    const d2 = (await a.entry(n2)).data;
    assert.deepEqual([d2.type, d2.title, d2.fav, d2.notes, d2.fields.secret], ['apikey', 'Nur ein Key', true, 'Rest', weather]);
  });

  it('generator: random bytes', () => {
    const a = device(vaultServer(), 2);
    const g = a.generate({ format: 'hex', bytes: 32 });
    assert.deepEqual([g.password.length, g.bits, g.strength], [64, 256, 'very_strong']);
  });

  it('IPC: vault:detect, vault:note-secrets, vault:convert-note check their arguments', async () => {
    const srv = vaultServer();
    const s = device(srv, 2);
    const handlers = {};
    registerBaseHandlers({ handle: (c, fn) => { handlers[c] = fn; }, on() {} }, {
      app: { getVersion: () => '1.0.0' }, dialog: {}, getMainWindow: () => null, store: { get() {}, set() {}, store: {} },
      wgService: {}, apiClient: {}, killSwitch: {}, log, connectTunnel() {}, disconnectTunnel() {}, toggleKillSwitch() {},
      installUpdate() {}, getTunnelState: () => ({}), wgConfigFile: 'wg.conf', vault: s,
    });
    const call = (ch, arg) => handlers[ch](null, arg);
    assert.equal((await call('vault:detect', { text: fake.ghFine() })).match.service, 'GitHub');
    assert.equal((await call('vault:detect', { text: 'hallo' })).match, null);
    assert.equal((await call('vault:detect', { text: 5 })).code, 'invalid');
    assert.equal((await call('vault:detect', { text: 'x'.repeat(16385) })).code, 'invalid');
    assert.equal((await call('vault:note-secrets', { id: '../x' })).code, 'invalid');
    assert.equal((await call('vault:note-secrets', { id: vc.newId() })).code, 'locked');
    for (const bad of [{ mode: 'all', picks: [{ index: 0 }] }, { mode: 'new', picks: [] }, { mode: 'new', picks: [{ index: -1 }] }, { mode: 'new', picks: [{ index: 0, title: 5 }] }, { mode: 'new', picks: 'x' }]) {
      assert.equal((await call('vault:convert-note', { id: vc.newId(), ...bad })).code, 'invalid', JSON.stringify(bad));
    }
    assert.equal((await call('vault:convert-note', { id: vc.newId(), mode: 'new', picks: [{ index: 0 }] })).code, 'locked');
  });
});
