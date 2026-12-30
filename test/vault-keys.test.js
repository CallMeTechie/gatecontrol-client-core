'use strict';

// Signing keys from files (core utils/vault-keys.js): the readers (JKS, PKCS#12 also with the ending .jks, PEM,
// OpenSSH with bcrypt-pbkdf incl. chacha20-poly1305, PuTTY v2 / v3 with Argon2id, .pub as OpenSSH / RFC 4716 / PEM),
// password and passphrase checks, pairs of private and public keys, the check list's rows, the entries (the same JSON
// as the Android app) and the detail's file info / export. The files are throwaway keys made with keytool, openssl,
// ssh-keygen and puttygen (test/fixtures/signing-key-vectors.json, password „test123“); the expected values come from
// those tools, not from the reader.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const path = require('node:path');

const keys = require('../src/utils/vault-keys');
const vault = require('../src/utils/vault');
const V = require('./fixtures/signing-key-vectors.json');

const bytes = (name) => Buffer.from(V.files[name], 'base64');
let n = 0;
/** A file as main reads it (readKeyFile + an id). */
function file(name, as = name, data = bytes(name)) {
  n++;
  return { id: `k${String(n).padStart(17, '0')}`, path: `/x/${as}`, ...keys.readKeyFile({ name: as, bytes: data }) };
}
const rowsOf = (files, secrets = new Map(), have = new Set()) => keys.keyRows(files, secrets, have);
const one = async (f, s = {}) => (await rowsOf([f], new Map([[f.id, s]])))[0];
const ex = (name) => V.expect[name];
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');

describe('vault-keys: recognised by content', () => {
  it('every file of the vectors: kind, format, skip code', () => {
    for (const name of Object.keys(V.files)) {
      const f = file(name);
      const e = ex(name);
      assert.equal(f.kind, e.kind, name);
      if (e.kind === 'skip') assert.equal(f.code, e.code, name);
      else if (e.format) assert.equal(f.format, e.format, name);
      if (e.kind === 'private') assert.equal(f.key.encrypted, e.encrypted, name);
      if (e.kind !== 'skip') assert.equal(f.sha256, sha(bytes(name)), name);
    }
  });

  it('the file name does not matter: a PKCS#12 named .jks, a key without ending, a .txt holding a key', () => {
    assert.equal(file('signing.p12', 'release.jks').format, 'pkcs12');
    assert.equal(file('id_ed25519', 'schluessel.txt').format, 'openssh');
    assert.equal(file('upload.jks', 'upload.bin').format, 'jks');
    assert.equal(file('notizen.txt', 'notizen.key').code, 'no_key');
  });

  it('size: empty, over 20 KB (not read), binary junk', () => {
    assert.equal(keys.readKeyFile({ name: 'leer.key', bytes: Buffer.alloc(0) }).code, 'empty');
    const big = keys.readKeyFile({ name: 'big-store.jks', size: 48 * 1024 });
    assert.deepEqual([big.kind, big.code, big.size], ['skip', 'too_large', 48 * 1024]);
    assert.equal(keys.readKeyFile({ name: 'x.jks', bytes: Buffer.alloc(keys.MAX_KEY_FILE + 1, 1) }).code, 'too_large');
    assert.equal(keys.readKeyFile({ name: 'x.key', bytes: crypto.randomBytes(300).fill(0, 0, 1) }).code, 'no_key');
    assert.equal(keys.MAX_KEY_FILE, 20480);
  });
});

describe('vault-keys: keystores', () => {
  for (const name of ['upload.jks', 'pkcs12-named.jks', 'signing.p12', 'legacy.pfx', 'modern.pfx']) {
    it(`${name}: locked, wrong password at the field, then ready with alias, fingerprint, validity, holder`, async () => {
      const e = ex(name);
      const f = file(name);
      const locked = await one(f);
      assert.equal(locked.state, 'locked');
      assert.deepEqual(locked.errors, {});
      assert.equal(locked.needs.password, true);
      const wrong = await one(f, { password: 'falsch' });
      assert.deepEqual([wrong.state, wrong.errors.password], ['locked', 'wrong']);
      const r = await one(f, { password: 'test123' });
      assert.equal(r.state, 'ready');
      assert.deepEqual(r.aliases, e.aliases);
      assert.equal(r.alias, e.alias);
      assert.equal(r.algo, e.algo);
      assert.deepEqual(r.info, { fingerprint: e.fingerprint, validFrom: e.validFrom, validTo: e.validTo, subject: e.subject });
      assert.equal(r.kind, 'keystore');
      assert.equal(JSON.stringify(keys.rowView(r)).includes('test123'), false, 'no password in the row');
    });
  }

  it('a JKS shows its aliases and certificate before the password', async () => {
    const r = await one(file('upload.jks'));
    assert.deepEqual([r.state, r.alias, r.info.fingerprint], ['locked', 'upload', ex('upload.jks').fingerprint]);
  });

  it('two aliases: the chosen one; its key password like the keystore password, else a field of its own with an error', async () => {
    const e = ex('two-alias.jks');
    const f = file('two-alias.jks');
    const debug = await one(f, { password: 'test123', alias: 'debug' });
    assert.deepEqual([debug.state, debug.alias, debug.needs.keyPassword, debug.info.fingerprint, debug.algo], ['ready', 'debug', false, e.certs.debug.fingerprint, 'ECDSA P-256']);
    const release = await one(f, { password: 'test123', alias: 'release' });
    assert.deepEqual([release.state, release.needs.keyPassword, release.errors.keyPassword], ['key_password', true, 'wrong']);
    assert.equal(release.info.subject, e.certs.release.subject);
    const wrong = await one(f, { password: 'test123', alias: 'release', keyPassword: 'test123-falsch' });
    assert.deepEqual([wrong.state, wrong.errors.keyPassword], ['key_password', 'wrong']);
    const ok = await one(f, { password: 'test123', alias: 'release', keyPassword: e.keyPasswords.release });
    assert.deepEqual([ok.state, ok.errors], ['ready', {}]);
    const d = vault.normalizeEntry(keys.buildEntry(ok));
    assert.deepEqual(d.custom.map((c) => [c.name, c.secret]), [['Keystore-Passwort', true], ['Key-Passwort', true], ['Fingerprint', false]]);
    assert.deepEqual(d.custom.map((c) => c.value), ['test123', 'test123-key', e.certs.release.fingerprint]);
    assert.equal(d.fields.keyId, 'release');
  });

  it('JKS key entry: the key protector says ok / wrong', () => {
    const jks = keys.parseJks(bytes('two-alias.jks'));
    const rel = jks.entries.find((x) => x.alias === 'release');
    assert.equal(keys.jksKeyCheck(rel.key, 'test123-key'), 'ok');
    assert.equal(keys.jksKeyCheck(rel.key, 'test123'), 'wrong');
    assert.equal(keys.jksStoreOk(jks, 'test123'), true);
    assert.equal(keys.jksStoreOk(jks, 'test124'), false);
  });

  it('PEM: a certificate alone is ready; certificate + encrypted key asks for the key password', async () => {
    const cert = await one(file('cert.pem'));
    assert.deepEqual([cert.state, cert.needs.password, cert.info.fingerprint], ['ready', false, ex('cert.pem').fingerprint]);
    const f = file('bundle.pem');
    const asks = await one(f);
    assert.deepEqual([asks.state, asks.needs.keyPassword, asks.errors], ['key_password', true, {}]);
    assert.equal((await one(f, { keyPassword: 'falsch' })).errors.keyPassword, 'wrong');
    const ok = await one(f, { keyPassword: 'test123' });
    assert.equal(ok.state, 'ready');
    const d = keys.buildEntry(ok);
    assert.equal(d.fields.secret, bytes('bundle.pem').toString('utf8'), 'a PEM keeps its text');
    assert.equal(d.fields.keyId, 'Beispiel TLS', 'no alias: the CN');
    assert.deepEqual(d.custom.map((c) => c.name), ['Key-Passwort', 'Fingerprint']);
  });

  it('a PKCS#12 whose certificate has another ASN.1 type than an OCTET STRING is refused', () => {
    // the file as it should be, then only the type of this value changed
    const forge = require('node-forge');
    const pair = forge.pki.rsa.generateKeyPair(1024);
    const cert = forge.pki.createCertificate();
    cert.publicKey = pair.publicKey;
    cert.setSubject([{ name: 'commonName', value: 'Beispiel' }]);
    cert.setIssuer([{ name: 'commonName', value: 'Beispiel' }]);
    cert.sign(pair.privateKey, forge.md.sha256.create());
    const der = Buffer.from(forge.asn1.toDer(forge.pki.certificateToAsn1(cert)).getBytes(), 'binary');
    const { asn1 } = forge;
    const build = (type) => {
      const bin = (b) => asn1.toDer(b).getBytes();
      const p12 = forge.pkcs12.toPkcs12Asn1(null, [cert], null, { useMac: false });
      // PFX → authSafe → content (an OCTET STRING of SafeContents) → … → the value of the certificate bag
      const inside = (node) => {
        if (node.type === asn1.Type.OCTETSTRING && typeof node.value === 'string') {
          if (Buffer.from(node.value, 'binary').equals(der)) { node.type = type; return true; }
          let sub;
          try { sub = asn1.fromDer(node.value); } catch { return false; }
          if (!inside(sub)) return false;
          node.value = bin(sub);
          return true;
        }
        return Array.isArray(node.value) && node.value.some((n) => inside(n));
      };
      assert.equal(inside(p12), true);
      return keys.p12Asn1(Buffer.from(bin(p12), 'binary'));
    };
    const good = keys.p12Open(build(asn1.Type.OCTETSTRING), '');
    assert.equal(good.ok, true);
    assert.deepEqual(good.aliases[0].certDer, der);
    assert.deepEqual(keys.p12Open(build(asn1.Type.BMPSTRING), ''), { ok: false, code: 'damaged' });
  });

  it('a PKCS#12 without alias: keyId is the CN', async () => {
    const d = keys.buildEntry(await one(file('modern.pfx'), { password: 'test123' }));
    assert.equal(d.fields.keyId, 'Beispiel TLS');
  });
});

describe('vault-keys: SSH keys and passphrases', () => {
  for (const name of ['id_ed25519', 'id_ecdsa', 'pkcs8.key', 'traditional.key', 'ed-v3.ppk', 'rsa-v2.ppk']) {
    it(`${name}: passphrase asked, a wrong one at the field, the right one opens it`, async () => {
      const e = ex(name);
      const f = file(name);
      const ask = await one(f);
      assert.deepEqual([ask.state, ask.needs.passphrase, ask.errors], ['passphrase', true, {}]);
      const wrong = await one(f, { passphrase: 'test1234' });
      assert.deepEqual([wrong.state, wrong.errors.passphrase], ['passphrase', 'wrong']);
      const r = await one(f, { passphrase: e.passphrase });
      assert.deepEqual([r.state, r.algo, r.info.fingerprint], ['ready', e.algo, e.fingerprint]);
      const d = vault.normalizeEntry(keys.buildEntry(r));
      assert.equal(d.fields.secret, bytes(name).toString('utf8'), 'the key stays as in the file (encrypted)');
      assert.equal(d.fields.keyId.split(' ').slice(0, 2).join(' '), e.publicKey);
      if (e.keyId) assert.equal(d.fields.keyId, e.keyId);
      assert.deepEqual(d.custom, [{ name: 'Fingerprint', value: e.fingerprint, secret: false }, { name: 'Passphrase', value: 'test123', secret: true }]);
    });
  }

  for (const name of ['id_rsa', 'ec.pem', 'plain.ppk']) {
    it(`${name}: without a passphrase — ready at once, no field „Passphrase“`, async () => {
      const r = await one(file(name));
      assert.deepEqual([r.state, r.needs.passphrase, r.info.fingerprint, r.algo], ['ready', false, ex(name).fingerprint, ex(name).algo]);
      assert.deepEqual(keys.buildEntry(r).custom.map((c) => c.name), ['Fingerprint']);
    });
  }

  it('readers against the tools: OpenSSH cipher, PPK versions, public key formats', () => {
    assert.equal(keys.parseOpenssh(bytes('id_ecdsa').toString()).cipher, ex('id_ecdsa').cipher);
    assert.equal(keys.parsePpk(bytes('ed-v3.ppk').toString()).kdf, 'Argon2id');
    assert.equal(keys.parsePpk(bytes('rsa-v2.ppk').toString()).version, 2);
    for (const name of ['id_ed25519.pub', 'id_rsa.pub', 'deploy.pub', 'rfc4716.pub', 'ec-pub.pem']) {
      const p = keys.parsePublic(bytes(name).toString());
      assert.equal(keys.publicLine(p.blob), ex(name).publicKey, name);
      assert.equal(keys.sshFingerprint(p.blob), ex(name).fingerprint, name);
    }
  });

  it('PPK v3: a changed MAC is noticed (damaged), Argon2d is not supported', async () => {
    const p = keys.parsePpk(bytes('ed-v3.ppk').toString());
    const changed = { ...p, mac: Buffer.from(p.mac).fill(1, 0, 1) };
    assert.equal((await keys.ppkUnlock(changed, 'test123')).code, 'wrong');
    assert.equal((await keys.ppkUnlock({ ...p, kdf: 'Argon2d' }, 'test123')).code, 'unsupported');
    const plain = keys.parsePpk(bytes('plain.ppk').toString());
    assert.equal((await keys.ppkUnlock({ ...plain, mac: Buffer.alloc(32) }, null)).code, 'damaged');
  });
});

describe('vault-keys: pairs, lone public keys, duplicates', () => {
  it('a private key and its .pub become one entry (by the public key, whatever their names)', async () => {
    const priv = file('id_ed25519', 'arbeit');
    const pub = file('id_ed25519.pub', 'anderer-name.pub');
    const other = file('deploy.pub');
    const rows = await rowsOf([pub, other, priv], new Map([[priv.id, { passphrase: 'test123' }]]));
    assert.deepEqual(rows.map((r) => [r.files.map((x) => x.name).join(' + '), r.state, r.pairedBy]), [
      ['deploy.pub', 'public', null],
      ['arbeit + anderer-name.pub', 'ready', 'key'],
    ]);
    const d = vault.normalizeEntry(keys.buildEntry(rows[1]));
    assert.equal(d.title, 'arbeit');
    assert.equal(d.fields.keyId, ex('id_ed25519').keyId, 'the .pub line with its comment');
    assert.deepEqual([d.fields.fileName, d.fields.fileSha256], ['arbeit', sha(bytes('id_ed25519'))]);
  });

  it('an encrypted PEM: paired by name until the passphrase shows its public key', async () => {
    const pubOfPkcs8 = Buffer.from(`${ex('pkcs8.key').publicKey} server\n`);
    const priv = file('pkcs8.key', 'server.key');
    const pub = file('x', 'server.pub', pubOfPkcs8);
    let rows = await rowsOf([priv, pub]);
    assert.deepEqual(rows.map((r) => [r.files.length, r.state, r.pairedBy]), [[2, 'passphrase', 'name']]);
    rows = await rowsOf([priv, pub], new Map([[priv.id, { passphrase: 'test123' }]]));
    assert.deepEqual(rows.map((r) => [r.files.length, r.state, r.pairedBy]), [[2, 'ready', 'key']]);
    // the same name, another key: two rows once the passphrase is known
    const stranger = file('deploy.pub', 'server.pub');
    rows = await rowsOf([priv, stranger], new Map([[priv.id, { passphrase: 'test123' }]]));
    assert.deepEqual(rows.map((r) => [r.files.length, r.state]), [[1, 'ready'], [1, 'public']]);
  });

  it('a .pub alone: an entry with only the public key', async () => {
    const r = await one(file('deploy.pub'));
    assert.deepEqual([r.state, r.kind, r.format, r.algo], ['public', 'ssh', 'pub', 'Ed25519']);
    const d = vault.normalizeEntry(keys.buildEntry(r));
    assert.deepEqual(d, {
      v: 1, type: 'apikey', title: 'deploy.pub', urls: [], apps: [],
      fields: { fileName: 'deploy.pub', fileSha256: sha(bytes('deploy.pub')), keyId: ex('deploy.pub').keyId, preset: 'ssh' },
      custom: [{ name: 'Fingerprint', value: ex('deploy.pub').fingerprint, secret: false }],
    });
  });

  it('a fingerprint already in the vault or twice in the list: „Duplikat“ (not imported); skipped files stay listed', async () => {
    const have = keys.vaultFingerprints([
      { type: 'apikey', custom: [{ name: 'Fingerprint', value: ex('upload.jks').fingerprint.toLowerCase() }] },
      { type: 'apikey', custom: [{ name: 'Fingerabdruck', value: ex('id_rsa').fingerprint }] },
      // only API keys count
      { type: 'note', custom: [{ name: 'Fingerprint', value: ex('legacy.pfx').fingerprint }] },
    ]);
    const files = [file('upload.jks'), file('id_rsa'), file('rfc4716.pub', 'zweimal.pub'), file('legacy.pfx'), file('modern.pfx'), file('jceks.jks'), file('notizen.txt')];
    const s = new Map(files.map((f) => [f.id, { password: 'test123' }]));
    const rows = await rowsOf(files, s, have);
    assert.deepEqual(rows.map((r) => [r.title, r.state, r.code]), [
      ['upload.jks', 'duplicate', ''],
      ['id_rsa', 'duplicate', ''],
      ['legacy.pfx', 'ready', ''],
      ['modern.pfx', 'duplicate', ''],
      ['jceks.jks', 'skipped', 'unsupported'],
      ['notizen.txt', 'skipped', 'no_key'],
    ]);
    assert.equal(rows.filter((r) => keys.buildEntry(r)).length, 1);
  });
});

describe('vault-keys: the entry (same JSON as the Android app)', () => {
  it('JKS → apikey with preset keystore: Base64 secret, alias, validity, remind 30, KEYSTORE_BASE64, file name and checksum', async () => {
    const e = ex('upload.jks');
    const d = vault.normalizeEntry(keys.buildEntry(await one(file('upload.jks'), { password: 'test123' })));
    assert.deepEqual(d, {
      v: 1, type: 'apikey', title: 'upload.jks', urls: [], apps: [],
      fields: {
        created: e.validFrom, envName: 'KEYSTORE_BASE64', expires: e.validTo, fileName: 'upload.jks', fileSha256: sha(bytes('upload.jks')),
        keyId: 'upload', preset: 'keystore', remind: '30', secret: V.files['upload.jks'],
      },
      custom: [{ name: 'Keystore-Passwort', value: 'test123', secret: true }, { name: 'Fingerprint', value: e.fingerprint, secret: false }],
    });
    assert.equal(d.fields.secret.includes('\n'), false, 'one line');
    assert.equal(vault.APIKEY_PRESETS.includes('keystore'), true);
    assert.deepEqual([vault.entrySummary({ id: 'x', vaultId: 'y', rev: 1, data: d }).preset, vault.expiryInfo(d, Date.UTC(2051, 6, 1)).state], ['keystore', 'soon']);
  });

  it('copies: „Als Base64 kopieren“ and the environment variable (a PEM encoded)', async () => {
    const jks = vault.normalizeEntry(keys.buildEntry(await one(file('upload.jks'), { password: 'test123' })));
    assert.equal(vault.entryValue(jks, 'fileBase64'), V.files['upload.jks']);
    assert.equal(vault.envText(jks), `KEYSTORE_BASE64=${V.files['upload.jks']}`);
    const pem = vault.normalizeEntry(keys.buildEntry(await one(file('cert.pem'))));
    assert.equal(vault.entryValue(pem, 'fileBase64'), V.files['cert.pem']);
    assert.equal(pem.fields.envName, undefined, 'a PEM: no KEYSTORE_BASE64 suggestion');
    assert.equal(vault.envText(pem), '');
    assert.equal(vault.envText({ ...pem, fields: { ...pem.fields, envName: 'CERT_B64' } }), `CERT_B64=${V.files['cert.pem']}`);
    assert.equal(vault.entryValue({ type: 'apikey', fields: { preset: 'ssh', secret: 'x' }, custom: [] }, 'fileBase64'), '');
  });
});

describe('vault-keys: the detail (file info, checksum, save)', () => {
  it('keystore: name, size, format, holder; a changed secret is noticed', async () => {
    const d = vault.normalizeEntry(keys.buildEntry(await one(file('signing.p12'), { password: 'test123' })));
    assert.deepEqual(keys.keyFileInfo(d), { kind: 'keystore', fileName: 'signing.p12', ext: '.p12', size: bytes('signing.p12').length, format: 'pkcs12', intact: true, subject: 'CN=Beispiel EC' });
    const jks = vault.normalizeEntry(keys.buildEntry(await one(file('upload.jks', 'upload-keystore.jks'), { password: 'test123' })));
    assert.equal(keys.keyFileInfo(jks).subject, 'CN=Beispiel, O=Beispiel');
    const changed = JSON.parse(JSON.stringify(jks));
    changed.fields.secret = `A${changed.fields.secret.slice(1)}`;
    assert.equal(keys.keyFileInfo(changed).intact, false);
    const out = keys.keyFileExport(jks, 'file');
    assert.deepEqual([out.name, out.ext, out.bytes.equals(bytes('upload.jks'))], ['upload-keystore.jks', '.jks', true]);
    assert.equal(keys.keyFileExport(jks, 'private'), null);
  });

  it('ssh: the private key with LF line ends, the .pub as one line', async () => {
    const crlf = Buffer.from(bytes('id_rsa').toString().replace(/\n/g, '\r\n'));
    const priv = file('id_rsa', 'id_rsa', crlf);
    const pub = file('id_rsa.pub');
    const rows = await rowsOf([priv, pub]);
    const d = vault.normalizeEntry(keys.buildEntry(rows[0]));
    assert.equal(d.fields.secret, crlf.toString(), 'stored as in the file');
    assert.deepEqual(keys.keyFileInfo(d), { kind: 'ssh', fileName: 'id_rsa', hasPrivate: true, hasPublic: true, privateName: 'id_rsa', publicName: 'id_rsa.pub', intact: true });
    const p = keys.keyFileExport(d, 'private');
    assert.equal(p.bytes.toString(), bytes('id_rsa').toString());
    assert.equal(p.bytes.includes('\r'), false);
    const q = keys.keyFileExport(d, 'public');
    assert.deepEqual([q.name, q.bytes.toString()], ['id_rsa.pub', `${ex('id_rsa.pub').publicKey}\n`]);
    const lone = vault.normalizeEntry(keys.buildEntry(await one(file('deploy.pub'))));
    assert.deepEqual([keys.keyFileInfo(lone).publicName, keys.keyFileInfo(lone).hasPrivate, keys.keyFileExport(lone, 'private')], ['deploy.pub', false, null]);
    assert.equal(keys.keyFileInfo({ type: 'apikey', fields: { preset: 'generic', secret: 'x' }, custom: [] }), null);
  });
});

describe('vault-keys: nothing secret in the module’s view', () => {
  it('rowView drops the build data', async () => {
    const r = await one(file('id_ed25519'), { passphrase: 'test123' });
    const v = keys.rowView(r);
    assert.equal(v._build, undefined);
    assert.equal(JSON.stringify(v).includes('test123'), false);
    assert.equal(JSON.stringify(v).includes('OPENSSH'), false);
    assert.equal(path.basename(__filename), 'vault-keys.test.js');
  });
});
