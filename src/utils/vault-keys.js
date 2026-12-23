'use strict';

/**
 * Signing keys from files for "Vault" (the same entries as the Android app, VaultSigningKeys.kt): Java keystores
 * (.jks / .keystore), PKCS#12 (.p12 / .pfx, also with the ending .jks — keytool's default since Java 9), private
 * keys (.key: OpenSSH, PEM PKCS#1 / SEC1 / PKCS#8), public keys (.pub: OpenSSH, RFC 4716, PEM), .pem (keys and / or
 * certificates) and PuTTY keys (.ppk v2 / v3). Recognised by their content, never by the file name.
 *
 * Everything is read on this device; nothing here logs or returns a secret except buildEntry() (main only). An entry
 * is a type `apikey` (no new type, older apps show it as an API key):
 *
 *   preset 'ssh' (.key / .pub / .ppk, a .pem with only a key):
 *     secret = the private key as in the file (encrypted stays encrypted, a .ppk stays a .ppk), keyId = the public key
 *     as one OpenSSH line (when it can be worked out), fields fileName / fileSha256 (the private key's file, else the
 *     .pub's), custom „Fingerprint“ (SHA256:…) and „Passphrase“ (secret, only when there is one).
 *   preset 'keystore' (.jks / .keystore / .p12 / .pfx, a .pem with a certificate):
 *     secret = the whole file as one line of Base64 (a .pem: its text), keyId = the alias (none: the certificate's
 *     CN), created / expires = the certificate's validity (ISO day, UTC), remind '30', envName 'KEYSTORE_BASE64' (none for a .pem),
 *     fields fileName / fileSha256, custom „Keystore-Passwort“ (secret), „Key-Passwort“ (secret, only when it differs),
 *     „Fingerprint“ (SHA-256 of the certificate, AA:BB:…).
 *
 * The custom field names are fixed German words on every platform and in every language.
 *
 * Passwords are checked with the formats' own rules: JKS by its integrity hash (SHA-1 over the password, „Mighty
 * Aphrodite“ and the file) and the key entry by Sun's key protector (decrypted only to check its digest); PKCS#12 with
 * node-forge (MAC); OpenSSH keys with bcrypt-pbkdf (the library) and the cipher's check numbers; PEM / PKCS#8 with
 * Node's crypto; PuTTY keys by their MAC (v2: SHA-1, v3: Argon2 from libsodium). JCEKS is not supported.
 */

const crypto = require('node:crypto');
const forge = require('node-forge');
const bcryptPbkdf = require('bcrypt-pbkdf');

const MAX_KEY_FILE = 20 * 1024;      // one file; Base64 + the rest of the entry stays below the 32 KiB of the server
const MAX_KEY_FILES = 20;            // files of one pick / drop
const MAX_BCRYPT_ROUNDS = 256;       // ssh-keygen -a: 16 by default (≈ 0.3 s here), 100 is already slow
const MAX_ARGON_KIB = 256 * 1024;    // PuTTY: 8 MiB by default
const MAX_ARGON_WORK = 2000000;      // memory (KiB) × passes — PuTTY's default is calibrated to about 0.1 s
const KEYSTORE_ENV = 'KEYSTORE_BASE64';
const KEYSTORE_REMIND = '30';
const PRESET_SSH = 'ssh';
const PRESET_KEYSTORE = 'keystore';
/** The fixed names of the custom fields (German on every platform, also with an English interface). */
const FIELD_NAMES = {
  storePassword: 'Keystore-Passwort',
  keyPassword: 'Key-Passwort',
  fingerprint: 'Fingerprint',
  passphrase: 'Passphrase',
};
/** States of a row: ready to import, waiting for a password, or left out. */
const READY_STATES = ['ready', 'public'];
const WAIT_STATES = ['locked', 'key_password', 'passphrase'];

class KeyFileError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}
const bad = (code = 'damaged') => new KeyFileError(code);

const sha256 = (b) => crypto.createHash('sha256').update(b).digest();
const sha1 = (...parts) => {
  const h = crypto.createHash('sha1');
  for (const p of parts) h.update(p);
  return h.digest();
};
const sameBytes = (a, b) => Buffer.isBuffer(a) && Buffer.isBuffer(b) && a.length === b.length && crypto.timingSafeEqual(a, b);
const str = (v) => (typeof v === 'string' ? v : '');

// ── SSH wire format ──────────────────────────────────────────────

class Reader {
  constructor(buf) {
    this.b = buf;
    this.o = 0;
  }

  u32() {
    if (this.o + 4 > this.b.length) throw bad();
    const v = this.b.readUInt32BE(this.o);
    this.o += 4;
    return v;
  }

  u16() {
    if (this.o + 2 > this.b.length) throw bad();
    const v = this.b.readUInt16BE(this.o);
    this.o += 2;
    return v;
  }

  bytes(n) {
    if (!Number.isSafeInteger(n) || n < 0 || this.o + n > this.b.length) throw bad();
    const v = this.b.subarray(this.o, this.o + n);
    this.o += n;
    return v;
  }

  str() { return this.bytes(this.u32()); }

  text() { return this.str().toString('utf8'); }

  get left() { return this.b.length - this.o; }
}

const u32 = (n) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n >>> 0);
  return b;
};
const sshString = (b) => {
  const buf = typeof b === 'string' ? Buffer.from(b, 'utf8') : Buffer.from(b);
  return Buffer.concat([u32(buf.length), buf]);
};
/** An unsigned big number in SSH's mpint form (no leading zeros, a zero byte before a set high bit). */
function mpint(b) {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  const v = b.subarray(i);
  return sshString(v.length && v[0] & 0x80 ? Buffer.concat([Buffer.from([0]), v]) : v);
}
const bitLength = (b) => {
  let i = 0;
  while (i < b.length && b[i] === 0) i++;
  if (i === b.length) return 0;
  return (b.length - i - 1) * 8 + (32 - Math.clz32(b[i]));
};

const CURVES = { nistp256: 'P-256', nistp384: 'P-384', nistp521: 'P-521' };
const JWK_CURVES = { 'P-256': 'nistp256', 'P-384': 'nistp384', 'P-521': 'nistp521' };
const NODE_CURVES = { prime256v1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521', 'P-256': 'P-256', 'P-384': 'P-384', 'P-521': 'P-521' };

/** An SSH public key blob → { type, algo } ('Ed25519', 'RSA 4096', 'ECDSA P-256', …); throws on a broken blob. */
function sshKeyInfo(blob) {
  const r = new Reader(blob);
  const type = r.text();
  if (type === 'ssh-ed25519') {
    if (r.str().length !== 32) throw bad();
    return { type, algo: 'Ed25519' };
  }
  if (type === 'ssh-rsa') {
    r.str();
    return { type, algo: `RSA ${bitLength(r.str())}` };
  }
  if (type === 'ssh-dss') return { type, algo: 'DSA' };
  let m = /^ecdsa-sha2-(nistp\d{3})$/.exec(type);
  if (m) {
    if (r.text() !== m[1]) throw bad();
    r.str();
    return { type, algo: `ECDSA ${CURVES[m[1]] || m[1]}` };
  }
  if (type === 'sk-ssh-ed25519@openssh.com') return { type, algo: 'Ed25519-SK' };
  if (/^sk-ecdsa-sha2-nistp\d{3}@openssh\.com$/.test(type)) return { type, algo: 'ECDSA-SK' };
  if (type === 'ssh-ed448') return { type, algo: 'Ed448' };
  if (/^[a-z0-9@._-]{3,64}$/i.test(type)) return { type, algo: type };
  throw bad();
}

/** „SHA256:…“ as ssh-keygen -l prints it (Base64 without padding). */
const sshFingerprint = (blob) => `SHA256:${sha256(blob).toString('base64').replace(/=+$/, '')}`;
/** One OpenSSH line „type base64 [comment]“. */
function publicLine(blob, comment = '') {
  const { type } = sshKeyInfo(blob);
  const c = str(comment).replace(/[\r\n]+/g, ' ').trim();
  return `${type} ${blob.toString('base64')}${c ? ` ${c}` : ''}`;
}

/** A Node KeyObject (private or public) → its SSH public blob, or null (a type SSH has no blob for here). */
function blobOfKey(key) {
  let pub;
  try { pub = key.type === 'public' ? key : crypto.createPublicKey(key); } catch { return null; }
  let jwk;
  try { jwk = pub.export({ format: 'jwk' }); } catch { return null; }
  const b = (s) => Buffer.from(s, 'base64url');
  if (jwk.kty === 'OKP' && jwk.crv === 'Ed25519') return Buffer.concat([sshString('ssh-ed25519'), sshString(b(jwk.x))]);
  if (jwk.kty === 'RSA') return Buffer.concat([sshString('ssh-rsa'), mpint(b(jwk.e)), mpint(b(jwk.n))]);
  if (jwk.kty === 'EC' && JWK_CURVES[jwk.crv]) {
    const curve = JWK_CURVES[jwk.crv];
    const q = Buffer.concat([Buffer.from([4]), b(jwk.x), b(jwk.y)]);
    return Buffer.concat([sshString(`ecdsa-sha2-${curve}`), sshString(curve), sshString(q)]);
  }
  return null;
}

/** The algorithm of a Node KeyObject for the check list ('RSA 2048', 'ECDSA P-256', 'Ed25519'). */
function keyAlgo(key) {
  try {
    const t = key.asymmetricKeyType;
    const d = key.asymmetricKeyDetails || {};
    if (t === 'rsa' || t === 'rsa-pss') return `RSA ${d.modulusLength || ''}`.trim();
    if (t === 'ec') return `ECDSA ${NODE_CURVES[d.namedCurve] || d.namedCurve || ''}`.trim();
    if (t === 'ed25519') return 'Ed25519';
    if (t === 'ed448') return 'Ed448';
    if (t === 'dsa') return 'DSA';
    return t ? t.toUpperCase() : '';
  } catch {
    return '';
  }
}

// ── Certificates ─────────────────────────────────────────────────

const isoUtcDay = (ms) => (Number.isFinite(ms) ? new Date(ms).toISOString().slice(0, 10) : '');
const certDate = (dateObj, text) => (dateObj instanceof Date ? dateObj.getTime() : Date.parse(text));

/**
 * A DER certificate → { fingerprint (AA:BB:… SHA-256), validFrom / validTo (ISO day, UTC), subject ('CN=…, O=…'),
 * cn, algo }; null when it is not a certificate.
 */
function certInfo(der) {
  let c;
  try { c = new crypto.X509Certificate(der); } catch { return null; }
  // RFC 2253 order as keytool and Android show it („CN=…, O=…“): the reverse of the certificate's sequence
  const subject = String(c.subject || '').split('\n').filter(Boolean).reverse().join(', ');
  const cn = /(?:^|\n)CN=([^\n]*)/.exec(String(c.subject || ''));
  return {
    fingerprint: c.fingerprint256,
    validFrom: isoUtcDay(certDate(c.validFromDate, c.validFrom)),
    validTo: isoUtcDay(certDate(c.validToDate, c.validTo)),
    subject,
    cn: cn ? cn[1].trim() : '',
    algo: keyAlgo(c.publicKey),
  };
}

// ── PEM ──────────────────────────────────────────────────────────

const PEM_BLOCK_RE = /-----BEGIN ([A-Z0-9 ]{1,40})-----([\s\S]*?)-----END \1-----/g;
const PRIVATE_LABELS = ['PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'DSA PRIVATE KEY'];
const CERT_LABELS = ['CERTIFICATE', 'TRUSTED CERTIFICATE', 'X509 CERTIFICATE'];
const PUBLIC_LABELS = ['PUBLIC KEY', 'RSA PUBLIC KEY'];

function pemBlocks(text) {
  const out = [];
  PEM_BLOCK_RE.lastIndex = 0;
  let m;
  while ((m = PEM_BLOCK_RE.exec(text)) && out.length < 50) out.push({ label: m[1], text: m[0], body: m[2] });
  return out;
}
/** The DER of a PEM block's body (its headers, e.g. Proc-Type, left out). */
function pemDer(body) {
  const lines = body.split(/\r?\n/).filter((l) => l.trim() && !/^[A-Za-z-]+:/.test(l.trim()));
  return Buffer.from(lines.join('').replace(/\s+/g, ''), 'base64');
}
const pemEncrypted = (block) => block.label === 'ENCRYPTED PRIVATE KEY' || /Proc-Type:\s*4,ENCRYPTED/i.test(block.body);

/** A PEM private key with its passphrase → { ok, key } | { ok: false, code: 'wrong' | 'unsupported' }. */
function pemUnlock(blockText, passphrase) {
  try {
    const key = crypto.createPrivateKey(passphrase == null ? { key: blockText, format: 'pem' } : { key: blockText, format: 'pem', passphrase: Buffer.from(String(passphrase), 'utf8') });
    return { ok: true, key };
  } catch (err) {
    const msg = String((err && (err.code || err.message)) || '');
    if (/unsupported|UNSUPPORTED/.test(msg) && !/bad decrypt|BAD_DECRYPT/i.test(msg)) return { ok: false, code: 'unsupported' };
    return { ok: false, code: 'wrong' };
  }
}

// ── OpenSSH private keys ─────────────────────────────────────────

const OPENSSH_RE = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]*?)-----END OPENSSH PRIVATE KEY-----/;
const OPENSSH_MAGIC = Buffer.from('openssh-key-v1\0', 'latin1');
// cipher → [Node name, key bytes, iv bytes]
const OPENSSH_CIPHERS = {
  'aes128-ctr': ['aes-128-ctr', 16, 16],
  'aes192-ctr': ['aes-192-ctr', 24, 16],
  'aes256-ctr': ['aes-256-ctr', 32, 16],
  'aes128-cbc': ['aes-128-cbc', 16, 16],
  'aes192-cbc': ['aes-192-cbc', 24, 16],
  'aes256-cbc': ['aes-256-cbc', 32, 16],
  'aes128-gcm@openssh.com': ['aes-128-gcm', 16, 12],
  'aes256-gcm@openssh.com': ['aes-256-gcm', 32, 12],
  'chacha20-poly1305@openssh.com': ['chacha20', 64, 0],
};

function parseOpenssh(text) {
  const m = OPENSSH_RE.exec(text);
  if (!m) throw bad();
  const buf = Buffer.from(m[1].replace(/\s+/g, ''), 'base64');
  if (buf.length < OPENSSH_MAGIC.length || !buf.subarray(0, OPENSSH_MAGIC.length).equals(OPENSSH_MAGIC)) throw bad();
  const r = new Reader(buf.subarray(OPENSSH_MAGIC.length));
  const cipher = r.text();
  const kdf = r.text();
  const kdfOpts = r.str();
  const n = r.u32();
  if (n !== 1) throw bad('unsupported');
  const pub = Buffer.from(r.str());
  const priv = Buffer.from(r.str());
  sshKeyInfo(pub);
  if (cipher !== 'none' && !OPENSSH_CIPHERS[cipher]) return { cipher, kdf, kdfOpts, pub, priv, encrypted: true, unsupported: true };
  if (cipher !== 'none' && kdf !== 'bcrypt') return { cipher, kdf, kdfOpts, pub, priv, encrypted: true, unsupported: true };
  return { cipher, kdf, kdfOpts: Buffer.from(kdfOpts), pub, priv, encrypted: cipher !== 'none', unsupported: false };
}

/** The comment after the key's own fields in the decrypted part (types known here; else ''). */
function opensshComment(plain) {
  try {
    const r = new Reader(plain);
    if (r.u32() !== r.u32()) return null;
    const type = r.text();
    const count = { 'ssh-ed25519': 2, 'ssh-rsa': 6, 'ssh-dss': 5 }[type] || (/^ecdsa-sha2-/.test(type) ? 3 : 0);
    if (!count) return '';
    for (let i = 0; i < count; i++) r.str();
    return r.text();
  } catch {
    return '';
  }
}

/** An OpenSSH key with its passphrase → { ok, comment } | { ok: false, code: 'wrong' | 'unsupported' }. */
function opensshUnlock(k, passphrase) {
  if (k.unsupported) return { ok: false, code: 'unsupported' };
  let plain;
  if (!k.encrypted) plain = k.priv;
  else {
    if (passphrase == null || passphrase === '') return { ok: false, code: 'wrong' };
    const [name, keyLen, ivLen] = OPENSSH_CIPHERS[k.cipher];
    let salt; let rounds;
    try {
      const r = new Reader(k.kdfOpts);
      salt = Buffer.from(r.str());
      rounds = r.u32();
    } catch {
      return { ok: false, code: 'damaged' };
    }
    if (!rounds || rounds > MAX_BCRYPT_ROUNDS || !salt.length || salt.length > 64) return { ok: false, code: 'unsupported' };
    const pass = Buffer.from(String(passphrase), 'utf8');
    const out = new Uint8Array(keyLen + ivLen);
    if (bcryptPbkdf.pbkdf(pass, pass.length, salt, salt.length, out, out.length, rounds) !== 0) return { ok: false, code: 'damaged' };
    const key = Buffer.from(out.subarray(0, keyLen));
    const iv = Buffer.from(out.subarray(keyLen));
    out.fill(0);
    try {
      const first = k.priv.subarray(0, Math.min(k.priv.length, 4096));
      if (name === 'chacha20') {
        // OpenSSH's chacha20-poly1305: the main stream is K_2 (the first 32 bytes), block counter 1, sequence number 0
        const ivc = Buffer.alloc(16);
        ivc[0] = 1;
        plain = crypto.createDecipheriv('chacha20', key.subarray(0, 32), ivc).update(first);
      } else {
        const d = crypto.createDecipheriv(name, key, iv);
        if (name.endsWith('-cbc')) d.setAutoPadding(false);
        // the check numbers are enough to know the passphrase (GCM's tag is not needed for that)
        plain = d.update(name.endsWith('-cbc') ? first.subarray(0, first.length - (first.length % 16)) : first);
      }
    } catch {
      return { ok: false, code: 'damaged' };
    } finally {
      key.fill(0);
      iv.fill(0);
    }
  }
  if (plain.length < 8 || plain.readUInt32BE(0) !== plain.readUInt32BE(4)) return { ok: false, code: 'wrong' };
  const comment = opensshComment(plain);
  if (k.encrypted) plain.fill(0);
  return { ok: true, comment: comment || '' };
}

// ── PuTTY keys (.ppk) ────────────────────────────────────────────

let sodiumReady = null;
function sodiumLib() {
  if (!sodiumReady) {
    const s = require('libsodium-wrappers-sumo');
    sodiumReady = s.ready.then(() => s);
  }
  return sodiumReady;
}

function parsePpk(text) {
  const lines = text.replace(/^\uFEFF/, '').split(/\r?\n/);
  const head = /^PuTTY-User-Key-File-(\d+): (\S+)\s*$/.exec(lines[0] || '');
  if (!head) throw bad();
  const version = Number(head[1]);
  if (version !== 2 && version !== 3) throw bad('unsupported');
  const h = { algo: head[2] };
  let i = 1;
  const take = (n) => {
    if (!Number.isSafeInteger(n) || n < 0 || n > 200 || i + n > lines.length) throw bad();
    const b = Buffer.from(lines.slice(i, i + n).join('').trim(), 'base64');
    i += n;
    return b;
  };
  while (i < lines.length) {
    const m = /^([A-Za-z0-9-]+): ?(.*)$/.exec(lines[i]);
    i++;
    if (!m) continue;
    const key = m[1];
    if (key === 'Public-Lines') h.pub = take(Number(m[2]));
    else if (key === 'Private-Lines') h.priv = take(Number(m[2]));
    else h[key] = m[2].trim();
  }
  if (!h.pub || !h.priv || !/^[0-9a-f]+$/i.test(h['Private-MAC'] || '')) throw bad();
  const enc = h.Encryption;
  if (enc !== 'none' && enc !== 'aes256-cbc') throw bad('unsupported');
  const info = sshKeyInfo(h.pub);
  if (info.type !== h.algo) throw bad();
  return {
    version, algo: h.algo, encryption: enc, comment: h.Comment || '', pub: h.pub, priv: h.priv, mac: Buffer.from(h['Private-MAC'], 'hex'),
    kdf: h['Key-Derivation'] || '', memory: Number(h['Argon2-Memory']), passes: Number(h['Argon2-Passes']),
    parallelism: Number(h['Argon2-Parallelism']), salt: h['Argon2-Salt'] ? Buffer.from(h['Argon2-Salt'], 'hex') : null,
    encrypted: enc !== 'none',
  };
}

/** A PuTTY key with its passphrase (checked by its MAC) → { ok } | { ok: false, code: 'wrong' | 'unsupported' | 'damaged' }. */
async function ppkUnlock(p, passphrase) {
  const pass = Buffer.from(p.encrypted ? String(passphrase == null ? '' : passphrase) : '', 'utf8');
  if (p.encrypted && !pass.length) return { ok: false, code: 'wrong' };
  let cipherKey = null;
  let iv = null;
  let macKey;
  if (p.version === 3) {
    if (p.encrypted) {
      const alg = { Argon2id: 'id', Argon2i: 'i' }[p.kdf];
      if (!alg || p.parallelism !== 1 || !p.salt || p.salt.length !== 16 || !Number.isSafeInteger(p.memory) || !Number.isSafeInteger(p.passes)
        || p.memory < 8 || p.memory > MAX_ARGON_KIB || p.passes < 1 || p.memory * p.passes > MAX_ARGON_WORK) return { ok: false, code: 'unsupported' };
      const s = await sodiumLib();
      if (alg === 'i' && p.passes < 3) return { ok: false, code: 'unsupported' };
      let out;
      try {
        out = Buffer.from(s.crypto_pwhash(80, pass, p.salt, p.passes, p.memory * 1024, alg === 'id' ? s.crypto_pwhash_ALG_ARGON2ID13 : s.crypto_pwhash_ALG_ARGON2I13));
      } catch {
        return { ok: false, code: 'unsupported' };
      }
      cipherKey = out.subarray(0, 32);
      iv = out.subarray(32, 48);
      macKey = Buffer.from(out.subarray(48, 80));
      out = null;
    } else macKey = Buffer.alloc(0);
  } else {
    if (p.encrypted) {
      cipherKey = Buffer.concat([sha1(u32(0), pass), sha1(u32(1), pass)]).subarray(0, 32);
      iv = Buffer.alloc(16);
    }
    macKey = sha1(Buffer.from('putty-private-key-file-mac-key', 'latin1'), pass);
  }
  let plain = p.priv;
  if (p.encrypted) {
    if (p.priv.length % 16) return { ok: false, code: 'damaged' };
    try {
      const d = crypto.createDecipheriv('aes-256-cbc', cipherKey, iv);
      d.setAutoPadding(false);
      plain = Buffer.concat([d.update(p.priv), d.final()]);
    } catch {
      return { ok: false, code: 'damaged' };
    }
  }
  const data = Buffer.concat([sshString(p.algo), sshString(p.encryption), sshString(p.comment), sshString(p.pub), sshString(plain)]);
  const mac = crypto.createHmac(p.version === 3 ? 'sha256' : 'sha1', macKey).update(data).digest();
  if (p.encrypted) plain.fill(0);
  if (cipherKey) cipherKey.fill(0);
  return sameBytes(mac, p.mac) ? { ok: true } : { ok: false, code: p.encrypted ? 'wrong' : 'damaged' };
}

// ── Java keystore (JKS) ──────────────────────────────────────────

const JKS_MAGIC = 0xFEEDFEED;
const JCEKS_MAGIC = 0xCECECECE;
const JKS_KEY_PROTECTOR = '1.3.6.1.4.1.42.2.17.1.1';
const MIGHTY = Buffer.from('Mighty Aphrodite', 'utf8');
/** A Java password as the keystore hashes it: each char two bytes, big-endian. */
const javaPassword = (pw) => Buffer.from(String(pw), 'utf16le').swap16();

function parseJks(buf) {
  const r = new Reader(buf);
  if (r.u32() !== JKS_MAGIC) throw bad();
  const version = r.u32();
  if (version !== 1 && version !== 2) throw bad();
  const count = r.u32();
  if (count > 1000) throw bad();
  const utf = () => r.bytes(r.u16()).toString('utf8');
  const cert = () => {
    if (version === 2 && utf() !== 'X.509') throw bad('unsupported');
    return Buffer.from(r.str());
  };
  const entries = [];
  for (let n = 0; n < count; n++) {
    const tag = r.u32();
    const alias = utf();
    r.bytes(8); // date
    if (tag === 1) {
      const key = Buffer.from(r.str());
      const chainLen = r.u32();
      if (chainLen > 20) throw bad();
      const chain = [];
      for (let c = 0; c < chainLen; c++) chain.push(cert());
      entries.push({ alias, key, chain });
    } else if (tag === 2) {
      entries.push({ alias, key: null, chain: [cert()] });
    } else throw bad();
  }
  const bodyEnd = r.o;
  const digest = Buffer.from(r.bytes(20));
  if (r.left) throw bad();
  return { entries, body: buf.subarray(0, bodyEnd), digest };
}

/** The keystore's password: its integrity hash. */
const jksStoreOk = (jks, password) => sameBytes(sha1(javaPassword(password), MIGHTY, jks.body), jks.digest);

/**
 * A key entry's password (Sun's key protector: salt ‖ data XOR SHA-1 stream ‖ SHA-1 check) → 'ok' | 'wrong' |
 * 'unsupported'. The key is decrypted only to check the digest and wiped at once.
 */
function jksKeyCheck(keyDer, password) {
  let alg; let data;
  try {
    const a = forge.asn1.fromDer(forge.util.createBuffer(keyDer.toString('binary')));
    alg = forge.asn1.derToOid(a.value[0].value[0].value);
    data = Buffer.from(a.value[1].value, 'binary');
  } catch {
    return 'damaged';
  }
  if (alg !== JKS_KEY_PROTECTOR) return 'unsupported';
  if (data.length < 41) return 'damaged';
  const pw = javaPassword(password);
  const salt = data.subarray(0, 20);
  const enc = data.subarray(20, data.length - 20);
  const check = data.subarray(data.length - 20);
  const plain = Buffer.alloc(enc.length);
  let digest = salt;
  for (let o = 0; o < enc.length; o += 20) {
    digest = sha1(pw, digest);
    for (let i = 0; i < 20 && o + i < enc.length; i++) plain[o + i] = enc[o + i] ^ digest[i];
  }
  const ok = sameBytes(sha1(pw, plain), check);
  plain.fill(0);
  pw.fill(0);
  return ok ? 'ok' : 'wrong';
}

// ── PKCS#12 (node-forge) ─────────────────────────────────────────

const P12_KEY_BAGS = [forge.pki.oids.pkcs8ShroudedKeyBag, forge.pki.oids.keyBag];

function p12Asn1(buf) {
  try {
    const a = forge.asn1.fromDer(forge.util.createBuffer(buf.toString('binary')));
    const v = a.value;
    if (!Array.isArray(v) || v.length < 2 || v[0].type !== forge.asn1.Type.INTEGER || forge.util.createBuffer(v[0].value).getInt(v[0].value.length * 8) !== 3) return null;
    return a;
  } catch {
    return null;
  }
}

/** DER of a forge certificate bag (a key type forge cannot read keeps its raw ASN.1). */
function bagCertDer(bag) {
  try {
    const asn = bag.cert ? forge.pki.certificateToAsn1(bag.cert) : bag.asn1;
    return asn ? Buffer.from(forge.asn1.toDer(asn).getBytes(), 'binary') : null;
  } catch {
    return null;
  }
}

/**
 * A PKCS#12 file with its password → { ok, aliases: [{ alias, key, certDer }] } | { ok: false, code: 'wrong' |
 * 'damaged' }. An alias: the friendly name of a key (its certificate by local key id), then certificates of their own.
 */
function p12Open(asn, password) {
  let p12;
  try {
    p12 = forge.pkcs12.pkcs12FromAsn1(asn, false, String(password == null ? '' : password));
  } catch (err) {
    return { ok: false, code: /Invalid password|MAC could not be verified|decrypt/i.test(String(err && err.message)) ? 'wrong' : 'damaged' };
  }
  const bags = [];
  for (const sc of p12.safeContents || []) for (const b of sc.safeBags || []) bags.push(b);
  const attr = (b, k) => (b.attributes && Array.isArray(b.attributes[k]) && b.attributes[k].length ? b.attributes[k][0] : null);
  const keyId = (b) => {
    const v = attr(b, 'localKeyId');
    return typeof v === 'string' ? forge.util.bytesToHex(v) : '';
  };
  const certs = bags.filter((b) => b.type === forge.pki.oids.certBag).map((b) => ({ name: str(attr(b, 'friendlyName')), id: keyId(b), der: bagCertDer(b), used: false }));
  const aliases = [];
  for (const k of bags.filter((b) => P12_KEY_BAGS.includes(b.type))) {
    const name = str(attr(k, 'friendlyName'));
    const id = keyId(k);
    const c = certs.find((x) => !x.used && id && x.id === id) || certs.find((x) => !x.used && name && x.name === name) || certs.find((x) => !x.used);
    if (c) c.used = true;
    aliases.push({ alias: name, key: true, certDer: c ? c.der : null });
  }
  if (!aliases.length) for (const c of certs) aliases.push({ alias: c.name, key: false, certDer: c.der });
  return { ok: true, aliases };
}

// ── Public keys ──────────────────────────────────────────────────

/** The text of a .pub → { blob, comment } or null. OpenSSH lines, RFC 4716 („---- BEGIN SSH2 PUBLIC KEY ----“), PEM. */
function parsePublic(text) {
  const t = text.replace(/^\uFEFF/, '');
  const rfc = /---- BEGIN SSH2 PUBLIC KEY ----([\s\S]*?)---- END SSH2 PUBLIC KEY ----/.exec(t);
  if (rfc) {
    const lines = rfc[1].split(/\r?\n/);
    let comment = '';
    const body = [];
    for (let i = 0; i < lines.length; i++) {
      let l = lines[i].trim();
      if (!l) continue;
      const h = /^([A-Za-z-]{1,64}):\s?(.*)$/.exec(l);
      if (h) {
        let v = h[2];
        while (v.endsWith('\\') && i + 1 < lines.length) v = v.slice(0, -1) + lines[++i].trim();
        if (/^comment$/i.test(h[1])) comment = v.replace(/^"(.*)"$/, '$1');
        continue;
      }
      l = l.replace(/\s+/g, '');
      body.push(l);
    }
    const blob = Buffer.from(body.join(''), 'base64');
    sshKeyInfo(blob);
    return { blob, comment };
  }
  const pem = pemBlocks(t).find((b) => PUBLIC_LABELS.includes(b.label));
  if (pem) {
    let key;
    try { key = crypto.createPublicKey(pem.text); } catch { throw bad(); }
    const blob = blobOfKey(key);
    if (!blob) throw bad('unsupported');
    return { blob, comment: '' };
  }
  for (const raw of t.split(/\r?\n/)) {
    const l = raw.trim();
    if (!l || l.startsWith('#')) continue;
    // „type base64 [comment]“ (split on blanks — no backtracking regex over the line)
    const parts = l.split(/\s+/);
    if (parts.length < 2 || !/^[A-Za-z0-9+/]+={0,3}$/.test(parts[1])) return null;
    const blob = Buffer.from(parts[1], 'base64');
    let info;
    try { info = sshKeyInfo(blob); } catch { return null; }
    if (info.type !== parts[0]) return null;
    return { blob, comment: parts.slice(2).join(' ') };
  }
  return null;
}

// ── Reading a file ───────────────────────────────────────────────

/** UTF-8 text of a file when it is text (no NUL, valid UTF-8), else null. */
function textOf(bytes) {
  if (bytes.includes(0)) return null;
  const s = bytes.toString('utf8');
  return s.includes('\uFFFD') ? null : s;
}

const baseName = (name) => String(name || '').replace(/^.*[\\/]/, '').slice(0, 260);

/**
 * One file → what it holds (main only — it keeps the bytes and parsed parts for the check list):
 * { name, size, sha256 (hex), bytes, kind: 'keystore' | 'private' | 'public' | 'skip', format, code?, … }.
 * kind 'skip' codes: empty, too_large, damaged, no_key, unsupported.
 */
function readKeyFile({ name, bytes, size } = {}) {
  const fileName = baseName(name);
  const n = Number.isSafeInteger(size) ? size : bytes ? bytes.length : 0;
  const base = { name: fileName, size: n };
  if (!n) return { ...base, kind: 'skip', code: 'empty' };
  if (n > MAX_KEY_FILE || !bytes || bytes.length > MAX_KEY_FILE) return { ...base, kind: 'skip', code: 'too_large' };
  const buf = Buffer.from(bytes);
  const out = { ...base, size: buf.length, sha256: sha256(buf).toString('hex'), bytes: buf };
  try {
    return { ...out, ...classify(buf) };
  } catch (err) {
    return { ...base, kind: 'skip', code: err instanceof KeyFileError ? err.code : 'damaged' };
  }
}

function classify(buf) {
  const magic = buf.length >= 4 ? buf.readUInt32BE(0) : 0;
  if (magic === JKS_MAGIC) return { kind: 'keystore', format: 'jks', jks: parseJks(buf) };
  if (magic === JCEKS_MAGIC) return { kind: 'skip', code: 'unsupported', format: 'jceks' };
  if (buf[0] === 0x30) {
    const asn = p12Asn1(buf);
    if (asn) return { kind: 'keystore', format: 'pkcs12', p12: asn };
    // DER of something else (a lone certificate, a binary key): not one of the formats here
    throw bad(certInfo(buf) ? 'no_key' : 'damaged');
  }
  const text = textOf(buf);
  if (text === null) throw bad('no_key');
  const t = text.replace(/^\uFEFF/, '');
  if (/^PuTTY-User-Key-File-\d+:/.test(t)) {
    const ppk = parsePpk(t);
    return { kind: 'private', format: 'ppk', text, key: { format: 'ppk', encrypted: ppk.encrypted, blob: ppk.pub, comment: ppk.comment, ppk } };
  }
  if (OPENSSH_RE.test(t)) {
    const k = parseOpenssh(t);
    if (k.unsupported) throw bad('unsupported');
    return { kind: 'private', format: 'openssh', text, key: { format: 'openssh', encrypted: k.encrypted, blob: k.pub, comment: '', openssh: k } };
  }
  if (/-----BEGIN SSH2 ENCRYPTED PRIVATE KEY-----/.test(t)) throw bad('unsupported');
  const blocks = pemBlocks(t);
  const certs = blocks.filter((b) => CERT_LABELS.includes(b.label)).map((b) => pemDer(b.body)).filter((der) => certInfo(der));
  const keyBlock = blocks.find((b) => PRIVATE_LABELS.includes(b.label)) || null;
  if (certs.length) {
    return { kind: 'keystore', format: 'pem', text, pem: { certs, keyBlock: keyBlock ? keyBlock.text : null, keyEncrypted: keyBlock ? pemEncrypted(keyBlock) : false } };
  }
  if (keyBlock) {
    const encrypted = pemEncrypted(keyBlock);
    let blob = null;
    let algo = '';
    if (!encrypted) {
      const r = pemUnlock(keyBlock.text, null);
      if (!r.ok) throw bad(r.code === 'unsupported' ? 'unsupported' : 'damaged');
      blob = blobOfKey(r.key);
      algo = keyAlgo(r.key);
    }
    return { kind: 'private', format: 'pem', text, key: { format: 'pem', encrypted, blob, algo, comment: '', block: keyBlock.text } };
  }
  if (blocks.some((b) => CERT_LABELS.includes(b.label))) throw bad('damaged');
  const pub = parsePublic(t);
  if (pub) return { kind: 'public', format: 'pub', text, pub };
  throw bad('no_key');
}

// ── The check list ───────────────────────────────────────────────

/** A fingerprint as compared for duplicates: hex without colons in upper case, SHA256:… as it is. */
function fpKey(v) {
  const s = str(v).trim();
  if (!s) return '';
  if (/^[0-9A-Fa-f:]{32,}$/.test(s)) return s.replace(/:/g, '').toUpperCase();
  return s;
}

// custom field names a fingerprint is found under for duplicates („Fingerabdruck“: entries made by hand, as on Android)
const FINGERPRINT_NAMES = [FIELD_NAMES.fingerprint, 'Fingerabdruck'];

/** The fingerprints of API keys already in the vault (custom „Fingerprint“ or „Fingerabdruck“) → Set of fpKey(). */
function vaultFingerprints(entries) {
  const set = new Set();
  for (const d of Array.isArray(entries) ? entries : []) {
    if (!d || d.type !== 'apikey' || !Array.isArray(d.custom)) continue;
    for (const c of d.custom) {
      if (c && FINGERPRINT_NAMES.includes(c.name) && fpKey(c.value)) set.add(fpKey(c.value));
    }
  }
  return set;
}

const stem = (name) => {
  const n = baseName(name).toLowerCase();
  const i = n.lastIndexOf('.');
  return i > 0 ? n.slice(0, i) : n;
};
/** Does a .pub belong to a private key by its name (id_ed25519 + id_ed25519.pub, server.key + server.pub)? */
const namesPair = (privName, pubName) => {
  const p = baseName(privName).toLowerCase();
  const q = baseName(pubName).toLowerCase();
  return q === `${p}.pub` || (stem(q) === stem(p) && stem(q) !== '');
};

/**
 * The rows of the check list — one per later entry — from the files read (readKeyFile + id) and what was typed
 * (secrets: Map rowId → { password, keyPassword, alias, passphrase }) → [row]. Async: a PuTTY v3 key needs Argon2.
 * A row (no secret in it):
 *   { id, kind: 'keystore' | 'ssh' | 'skip', title, files: [{ id, name, size }], format, algo, state, code,
 *     errors: { password?, keyPassword?, passphrase? }, needs: { password, keyPassword, passphrase }, aliases, alias,
 *     info: { fingerprint, validFrom, validTo, subject }, pairedBy: 'key' | 'name' | null }
 * state: 'ready' | 'public' (importable), 'locked' | 'key_password' | 'passphrase' (waiting for a password),
 * 'skipped' (code: empty, too_large, damaged, no_key, unsupported) | 'duplicate' (fingerprint already in the vault or
 * twice in the list). The row keeps `_build` (main only) for buildEntry().
 */
async function keyRows(files, secrets = new Map(), have = new Set()) {
  const list = Array.isArray(files) ? files : [];
  const sec = (id) => (secrets && secrets.get(id)) || {};
  const rows = [];
  const seen = new Set();
  const dupOf = (fp) => {
    const k = fpKey(fp);
    if (!k) return false;
    if (have.has(k) || seen.has(k)) return true;
    seen.add(k);
    return false;
  };
  const fileView = (f) => ({ id: f.id, name: f.name, size: f.size });

  // private keys first: their public keys (blobs) are known before a passphrase, except an encrypted PEM
  const privs = list.filter((f) => f.kind === 'private');
  const pubs = list.filter((f) => f.kind === 'public');
  const usedPub = new Set();
  const unlocked = new Map();
  for (const f of privs) {
    const s = sec(f.id);
    let unlock = null;
    if (f.key.encrypted && s.passphrase != null && s.passphrase !== '') unlock = await unlockPrivate(f, s.passphrase);
    else if (!f.key.encrypted) unlock = await unlockPrivate(f, null);
    unlocked.set(f.id, unlock);
  }
  for (const f of list) {
    if (f.kind === 'keystore') rows.push(keystoreRow(f, sec(f.id), dupOf, fileView));
    else if (f.kind === 'private') {
      const u = unlocked.get(f.id);
      const blob = f.key.blob || (u && u.ok ? u.blob : null);
      let pub = blob ? pubs.find((p) => !usedPub.has(p.id) && p.pub.blob.equals(blob)) : null;
      let pairedBy = pub ? 'key' : null;
      if (!pub && !blob) {
        pub = pubs.find((p) => !usedPub.has(p.id) && namesPair(f.name, p.name));
        if (pub) pairedBy = 'name';
      }
      if (pub) usedPub.add(pub.id);
      rows.push(sshRow(f, pub, pairedBy, u, sec(f.id), dupOf, fileView));
    } else if (f.kind === 'skip') {
      rows.push({ id: f.id, kind: 'skip', title: f.name, files: [fileView(f)], format: f.format || '', algo: '', state: 'skipped', code: f.code || 'damaged', errors: {}, needs: {}, aliases: [], alias: '', info: null, pairedBy: null });
    }
  }
  for (const p of pubs) {
    if (usedPub.has(p.id)) continue;
    rows.push(sshRow(null, p, null, null, {}, dupOf, fileView));
  }
  // the order of the files (a pair where its private key was)
  const order = new Map(list.map((f, i) => [f.id, i]));
  rows.sort((a, b) => order.get(a.files[0].id) - order.get(b.files[0].id));
  return rows;
}

/** A private key with its passphrase → { ok, blob, comment, algo } | { ok: false, code }. */
async function unlockPrivate(f, passphrase) {
  const k = f.key;
  if (k.format === 'openssh') {
    const r = opensshUnlock(k.openssh, passphrase);
    return r.ok ? { ok: true, blob: k.blob, comment: r.comment } : r;
  }
  if (k.format === 'ppk') {
    const r = await ppkUnlock(k.ppk, passphrase);
    return r.ok ? { ok: true, blob: k.blob, comment: k.comment } : r;
  }
  const r = pemUnlock(k.block, k.encrypted ? passphrase : null);
  if (!r.ok) return r;
  return { ok: true, blob: blobOfKey(r.key), comment: '', algo: keyAlgo(r.key) };
}

function sshRow(f, pub, pairedBy, unlock, s, dupOf, fileView) {
  const main = f || pub;
  const files = [fileView(main)];
  if (f && pub) files.push(fileView(pub));
  const blob = (f && f.key.blob) || (unlock && unlock.ok && unlock.blob) || (pub && pub.pub.blob) || null;
  let algo = '';
  try { algo = blob ? sshKeyInfo(blob).algo : ''; } catch { algo = ''; }
  if (!algo && f) algo = f.key.algo || (unlock && unlock.algo) || '';
  const fingerprint = blob ? sshFingerprint(blob) : '';
  const row = {
    id: main.id, kind: 'ssh', title: main.name, files, format: f ? f.format : 'pub', algo, state: 'ready', code: '',
    errors: {}, needs: { passphrase: !!(f && f.key.encrypted) }, aliases: [], alias: '', info: { fingerprint, validFrom: '', validTo: '', subject: '' }, pairedBy,
  };
  if (!f) row.state = 'public';
  else if (unlock && !unlock.ok && unlock.code !== 'wrong') { row.state = 'skipped'; row.code = unlock.code; }
  else if (f.key.encrypted && (!unlock || !unlock.ok)) {
    row.state = 'passphrase';
    if (s.passphrase != null && s.passphrase !== '') row.errors.passphrase = 'wrong';
  }
  if (row.state !== 'skipped' && fingerprint && dupOf(fingerprint)) row.state = 'duplicate';
  row._build = { preset: PRESET_SSH, priv: f, pub, unlock, passphrase: f && f.key.encrypted ? s.passphrase : null, blob, fingerprint };
  return row;
}

function keystoreRow(f, s, dupOf, fileView) {
  const row = {
    id: f.id, kind: 'keystore', title: f.name, files: [fileView(f)], format: f.format, algo: '', state: 'ready', code: '',
    errors: {}, needs: { password: f.format !== 'pem', keyPassword: false }, aliases: [], alias: '', info: null, pairedBy: null,
  };
  const pw = s.password == null ? null : String(s.password);
  let certDer = null;
  let storeOk = false;
  let keyPassword = null;
  if (f.format === 'jks') {
    const ents = f.jks.entries;
    row.aliases = ents.map((e) => e.alias);
    const chosen = ents.find((e) => e.alias === s.alias) || ents.find((e) => e.key) || ents[0];
    if (!chosen) { row.state = 'skipped'; row.code = 'no_key'; return row; }
    row.alias = chosen.alias;
    certDer = chosen.chain[0] || null;
    storeOk = pw !== null && jksStoreOk(f.jks, pw);
    if (!storeOk) {
      row.state = 'locked';
      if (pw !== null) row.errors.password = 'wrong';
    } else if (chosen.key) {
      // the key's own password: the keystore's by default, a field of its own when that is not it
      const own = s.keyPassword != null && s.keyPassword !== '' ? String(s.keyPassword) : null;
      const r = jksKeyCheck(chosen.key, own === null ? pw : own);
      if (r === 'ok') keyPassword = own !== null && own !== pw ? own : null;
      else if (r === 'wrong') {
        row.state = 'key_password';
        row.needs.keyPassword = true;
        row.errors.keyPassword = 'wrong';
      } else { row.state = 'skipped'; row.code = r; }
      if (own !== null) row.needs.keyPassword = true;
    }
  } else if (f.format === 'pkcs12') {
    // a file without a password opens with '' (asked only when that fails)
    const r = p12Open(f.p12, pw === null ? '' : pw);
    if (!r.ok) {
      if (r.code === 'damaged') { row.state = 'skipped'; row.code = 'damaged'; return row; }
      row.state = 'locked';
      if (pw !== null) row.errors.password = 'wrong';
    } else {
      storeOk = true;
      if (pw === null) row.needs.password = false;
      row.aliases = r.aliases.map((a) => a.alias);
      const chosen = r.aliases.find((a) => a.alias === s.alias) || r.aliases[0];
      if (!chosen) { row.state = 'skipped'; row.code = 'no_key'; return row; }
      row.alias = chosen.alias;
      certDer = chosen.certDer;
    }
  } else {
    certDer = f.pem.certs[0];
    storeOk = true;
    if (f.pem.keyBlock && f.pem.keyEncrypted) {
      row.needs.keyPassword = true;
      const own = s.keyPassword != null && s.keyPassword !== '' ? String(s.keyPassword) : null;
      const r = own === null ? { ok: false, code: 'wrong' } : pemUnlock(f.pem.keyBlock, own);
      if (r.ok) keyPassword = own;
      else if (r.code === 'unsupported') { row.state = 'skipped'; row.code = 'unsupported'; }
      else {
        row.state = 'key_password';
        if (own !== null) row.errors.keyPassword = 'wrong';
      }
    }
  }
  const info = certDer ? certInfo(certDer) : null;
  if (info) {
    row.info = { fingerprint: info.fingerprint, validFrom: info.validFrom, validTo: info.validTo, subject: info.subject };
    row.algo = info.algo;
  }
  if (row.state === 'ready' && !info) { row.state = 'skipped'; row.code = 'no_key'; }
  // already in the vault: shown at once (a JKS shows its certificate before the password)
  if (row.state !== 'skipped' && info && dupOf(info.fingerprint)) row.state = 'duplicate';
  row._build = { preset: PRESET_KEYSTORE, file: f, storeOk, password: storeOk && f.format !== 'pem' ? (pw === null ? '' : pw) : null, keyPassword, cert: info };
  return row;
}

/** A row without what only main may see. */
function rowView(row) {
  const { _build, ...view } = row;
  return JSON.parse(JSON.stringify(view));
}

/**
 * The entry JSON v1 of a ready row (main only: it holds the secrets) → { v: 1, type: 'apikey', … } or null.
 */
function buildEntry(row) {
  if (!row || !READY_STATES.includes(row.state) || !row._build) return null;
  const b = row._build;
  if (b.preset === PRESET_KEYSTORE) {
    const f = b.file;
    const c = b.cert || {};
    const custom = [];
    if (b.password) custom.push({ name: FIELD_NAMES.storePassword, value: b.password, secret: true });
    if (b.keyPassword) custom.push({ name: FIELD_NAMES.keyPassword, value: b.keyPassword, secret: true });
    if (c.fingerprint) custom.push({ name: FIELD_NAMES.fingerprint, value: c.fingerprint, secret: false });
    return {
      v: 1, type: 'apikey', title: f.name, urls: [], apps: [],
      fields: nonEmpty({
        preset: PRESET_KEYSTORE,
        secret: f.format === 'pem' ? f.text : f.bytes.toString('base64'),
        keyId: row.alias || c.cn || '',
        created: c.validFrom || '', expires: c.validTo || '', remind: c.validTo ? KEYSTORE_REMIND : '',
        // a PEM keeps its text in the secret: no KEYSTORE_BASE64 suggestion (the same as the Android app)
        envName: f.format === 'pem' ? '' : KEYSTORE_ENV, fileName: f.name, fileSha256: f.sha256,
      }),
      custom,
    };
  }
  const priv = b.priv;
  const pub = b.pub;
  let keyId = '';
  if (pub) keyId = publicLineOf(pub);
  else if (b.blob) keyId = publicLine(b.blob, (b.unlock && b.unlock.comment) || (priv && priv.key.comment) || '');
  const main = priv || pub;
  const custom = [];
  if (b.fingerprint) custom.push({ name: FIELD_NAMES.fingerprint, value: b.fingerprint, secret: false });
  if (priv && priv.key.encrypted && b.passphrase) custom.push({ name: FIELD_NAMES.passphrase, value: String(b.passphrase), secret: true });
  return {
    v: 1, type: 'apikey', title: main.name, urls: [], apps: [],
    fields: nonEmpty({ preset: PRESET_SSH, secret: priv ? priv.text : '', keyId, fileName: main.name, fileSha256: main.sha256 }),
    custom,
  };
}

/** The public key of a .pub file as one OpenSSH line (an RFC 4716 / PEM file converted, its comment kept). */
function publicLineOf(pubFile) {
  return publicLine(pubFile.pub.blob, pubFile.pub.comment);
}

const nonEmpty = (o) => Object.fromEntries(Object.entries(o).filter(([, v]) => typeof v === 'string' && v !== ''));

// ── A saved entry ────────────────────────────────────────────────

const field = (d, k) => (d && d.fields && typeof d.fields[k] === 'string' ? d.fields[k] : '');
const presetOf = (d) => field(d, 'preset');
const customValue = (d, name) => {
  const c = d && Array.isArray(d.custom) ? d.custom.find((x) => x && x.name === name) : null;
  return c && typeof c.value === 'string' ? c.value : '';
};

/** The bytes of a keystore entry's file (Base64 of the secret; a PEM's text as it is), null when there are none. */
function keystoreBytes(d) {
  const s = field(d, 'secret');
  if (!s) return null;
  if (/^\s*-----BEGIN /.test(s)) return Buffer.from(s, 'utf8');
  const clean = s.replace(/\s+/g, '');
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) return null;
  return Buffer.from(clean, 'base64');
}

/** The format of a keystore's bytes: 'jks' | 'pkcs12' | 'pem' | 'jceks' | ''. */
function keystoreFormat(bytes) {
  if (!bytes || bytes.length < 4) return '';
  const m = bytes.readUInt32BE(0);
  if (m === JKS_MAGIC) return 'jks';
  if (m === JCEKS_MAGIC) return 'jceks';
  if (bytes[0] === 0x30) return 'pkcs12';
  return /^\s*-----BEGIN /.test(bytes.subarray(0, 64).toString('latin1')) ? 'pem' : '';
}

const EXT_OF = { jks: '.jks', pkcs12: '.p12', pem: '.pem', jceks: '.jks' };
const extOf = (name) => {
  const m = /(\.[A-Za-z0-9]{1,10})$/.exec(baseName(name));
  return m ? m[1].toLowerCase() : '';
};

/** The certificate holder of a keystore entry (its alias), read with the stored password; '' when it cannot be read. */
function keystoreSubject(d, bytes, format) {
  try {
    if (format === 'pem') {
      const der = pemBlocks(bytes.toString('utf8')).filter((b) => CERT_LABELS.includes(b.label)).map((b) => pemDer(b.body))[0];
      return der ? (certInfo(der) || {}).subject || '' : '';
    }
    if (format === 'jks') {
      const jks = parseJks(bytes);
      const alias = field(d, 'keyId');
      const e = jks.entries.find((x) => x.alias === alias) || jks.entries.find((x) => x.key) || jks.entries[0];
      return e && e.chain[0] ? (certInfo(e.chain[0]) || {}).subject || '' : '';
    }
    if (format === 'pkcs12') {
      const asn = p12Asn1(bytes);
      if (!asn) return '';
      const r = p12Open(asn, customValue(d, FIELD_NAMES.storePassword));
      if (!r.ok) return '';
      const alias = field(d, 'keyId');
      const a = r.aliases.find((x) => x.alias === alias) || r.aliases[0];
      return a && a.certDer ? (certInfo(a.certDer) || {}).subject || '' : '';
    }
  } catch { /* unreadable: no holder shown */ }
  return '';
}

/**
 * What the detail page shows of a signing key entry (no secret): keystore → { kind: 'keystore', fileName, ext, size,
 * format, intact (fileSha256 matches: true / false, null without one), subject }; ssh → { kind: 'ssh', fileName,
 * hasPrivate, hasPublic, privateName, publicName, intact }; else null.
 */
function keyFileInfo(d) {
  if (!d || d.type !== 'apikey') return null;
  const preset = presetOf(d);
  const want = field(d, 'fileSha256').trim().toLowerCase();
  if (preset === PRESET_KEYSTORE) {
    const bytes = keystoreBytes(d);
    if (!bytes) return null;
    const format = keystoreFormat(bytes);
    const fileName = baseName(field(d, 'fileName')) || '';
    const ext = extOf(fileName) || EXT_OF[format] || '.bin';
    return {
      kind: 'keystore', fileName: fileName || `${baseName(d.title) || 'keystore'}${ext}`, ext, size: bytes.length, format,
      intact: /^[0-9a-f]{64}$/.test(want) ? sha256(bytes).toString('hex') === want : null,
      subject: keystoreSubject(d, bytes, format),
    };
  }
  if (preset === PRESET_SSH) {
    const secret = field(d, 'secret');
    const keyId = field(d, 'keyId').trim();
    if (!secret && !keyId) return null;
    const fileName = baseName(field(d, 'fileName'));
    const privName = secret ? (fileName && !/\.pub$/i.test(fileName) ? fileName : baseName(d.title) || 'id_key') : '';
    const pubBase = privName || (fileName ? fileName.replace(/\.pub$/i, '') : '') || baseName(d.title).replace(/\.pub$/i, '') || 'id_key';
    return {
      kind: 'ssh', fileName, hasPrivate: !!secret, hasPublic: !!keyId, privateName: privName, publicName: `${pubBase}.pub`,
      // a private key file's checksum; an entry of only a .pub has nothing to compare (its line is stored trimmed)
      intact: secret && /^[0-9a-f]{64}$/.test(want) ? sha256(Buffer.from(secret, 'utf8')).toString('hex') === want : null,
    };
  }
  return null;
}

/**
 * The file „… speichern“ writes: what 'file' (a keystore's bytes), 'private' (the private key, LF line ends and a last
 * line end, so OpenSSH takes it) or 'public' (the OpenSSH line and LF) → { bytes, name, ext, secret } or null.
 */
function keyFileExport(d, what) {
  const info = keyFileInfo(d);
  if (!info) return null;
  if (what === 'file' && info.kind === 'keystore') return { bytes: keystoreBytes(d), name: info.fileName, ext: info.ext, secret: true };
  if (what === 'private' && info.kind === 'ssh' && info.hasPrivate) {
    let text = field(d, 'secret').replace(/\r\n?/g, '\n');
    if (!text.endsWith('\n')) text += '\n';
    return { bytes: Buffer.from(text, 'utf8'), name: info.privateName, ext: extOf(info.privateName), secret: true };
  }
  if (what === 'public' && info.kind === 'ssh' && info.hasPublic) {
    return { bytes: Buffer.from(`${field(d, 'keyId').trim().replace(/[\r\n]+/g, ' ')}\n`, 'utf8'), name: info.publicName, ext: '.pub', secret: false };
  }
  return null;
}

module.exports = {
  MAX_KEY_FILE, MAX_KEY_FILES, FIELD_NAMES, KEYSTORE_ENV, KEYSTORE_REMIND, PRESET_SSH, PRESET_KEYSTORE, READY_STATES, WAIT_STATES,
  readKeyFile, keyRows, rowView, buildEntry, vaultFingerprints, fpKey, namesPair,
  keyFileInfo, keyFileExport, keystoreBytes, keystoreFormat,
  // the format readers (tests)
  sshKeyInfo, sshFingerprint, publicLine, parsePublic, parseJks, jksStoreOk, jksKeyCheck, p12Asn1, p12Open,
  parseOpenssh, opensshUnlock, parsePpk, ppkUnlock, pemUnlock, certInfo, blobOfKey,
};
