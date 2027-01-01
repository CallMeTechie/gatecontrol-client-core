/**
 * GateControl – Auto-Update Service (Core)
 *
 * Prüft den GateControl-Server auf neue Versionen, lädt Updates im
 * Hintergrund herunter und bietet Installation per Dialog an.
 *
 * Signierte Updates: Die Clients haben kein Authenticode-Zertifikat. Jedes
 * Release trägt deshalb ein Manifest (update-manifest.json) mit Produkt,
 * Version, Dateiname, SHA-256 und Größe des Installers, signiert mit einem
 * Ed25519-Schlüssel, der nur als GitHub-Actions-Secret existiert. Der Server
 * reicht Manifest und Signatur unverändert durch. Dieser Updater
 *   - läuft nur mit einem gültigen Ed25519-Public-Key (sonst deaktiviert),
 *   - prüft die Signatur über die exakten Manifest-Bytes,
 *   - akzeptiert nur Produkt, Version, Dateiname, Hash und Größe aus dem
 *     signierten Manifest (nie aus den unsignierten Feldern der Antwort),
 *   - lädt nur über https und schickt den API-Token nur an den eigenen Server,
 *   - verwirft Downloads mit falscher Größe oder falschem Hash und
 *   - hasht den Installer direkt vor dem Start erneut.
 * Einen Rückfall auf unsignierte Updates gibt es nicht.
 *
 * Zwischenspeicher im Heimnetz (Gateways Phase 3b): Der Check schickt die
 * privaten IPv4-Adressen der echten Adapter mit (X-GC-Local). Ist der PC im
 * Heimnetz eines Gateways, das genau diesen Installer vorhält, antwortet der
 * Server zusätzlich `lan { url, sha256, tlsSha256, exp }`. Der Installer kommt
 * dann zuerst vom Gateway – nur mit Zertifikats-Pinning auf tlsSha256, nur
 * wenn lan.sha256 der Hash des signierten Manifests ist, mit Prüfung von
 * Größe und SHA-256 wie beim normalen Download (services/home-cache.js). Bei
 * jedem Fehler lädt der Updater still von downloadUrl.
 *
 * Installation in zwei Schritten, damit die App den VPN-Tunnel erst trennt,
 * wenn der Installer wirklich startklar ist:
 *   prepareInstall()  – Update bereit? Installer erneut hashen. Ändert nichts.
 *   launchInstaller() – erneut hashen, Installer direkt starten (spawn,
 *     detached, Argument --updated: der NSIS-Installer überspringt die
 *     Seiten und beendet die laufende App selbst, ohne Rückfrage) und kurz
 *     beobachten: Fehler beim Start oder ein sofortiges Ende kommen als
 *     { ok: false, code, message } zurück statt still verloren zu gehen.
 *     Klappt der direkte Start nicht (z. B. fehlende Rechte), startet ihn
 *     die Shell (UAC-Abfrage), deren Fehlermeldung ebenfalls zurückkommt.
 * Früher startete install() den Installer per shell.openPath() ohne auf das
 * Ergebnis zu warten und meldete immer Erfolg: Die App trennte das VPN und
 * beendete sich, auch wenn kein Installer lief.
 *
 * Server-Richtlinie (Update-Kanal stable/beta, Mindestversion, Pflicht-Update):
 * Die Felder channel, minVersion und mandatory der Check-Antwort sind NICHT
 * signiert. Sie dienen nur der Anzeige (Kanal im Info-Bereich, nicht
 * ausblendbarer Hinweis „Update erforderlich“). Sie ändern nichts an der
 * Prüfung: Signatur, Produkt, Version (strikt neuer), Größe und Hash werden
 * immer geprüft, ein Pflicht-Update erlaubt kein Downgrade und gilt erst als
 * Pflicht, wenn ein geprüftes, neueres Update bereitliegt.
 */

const { app, shell } = require('electron');
const axios = require('axios');
const childProcess = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const os = require('os');
const { adminDir, hold } = require('../utils/admin-dir');
const { systemDir } = require('../utils/windows-paths');
const HC = require('../utils/home-cache');
const { fetchLan } = require('../services/home-cache');
const { sameOrigin: stayAt, sameServer } = require('../utils/same-origin');

const CHECK_DELAY = 10000;       // 10s nach App-Start
const CHECK_INTERVAL = 21600000; // 6 Stunden

const MANIFEST_SCHEMA = 1;
const MAX_MANIFEST_LENGTH = 16 * 1024;
const FILE_NAME_RE = /^[A-Za-z0-9._ -]{1,200}\.exe$/;
const VERSION_RE = /^\d+\.\d+\.\d+$/;
const SHA256_RE = /^[0-9a-f]{64}$/;
const PUBLIC_KEY_PLACEHOLDER = 'REPLACE_WITH_UPDATE_PUBLIC_KEY';
const REJECT_MSG = 'Update nicht signiert/ungültig – abgelehnt';
const CHANNELS = ['stable', 'beta'];
// NSIS (electron-builder): --updated = Update-Modus (Seiten überspringen, laufende App ohne Rückfrage beenden)
const INSTALLER_ARGS = Object.freeze(['--updated']);
// So lange wird der gestartete Installer beobachtet, bevor die App sich beendet.
const LAUNCH_GRACE_MS = 1500;
// Ein Virenscanner oder die Suche hat eine Datei, die eben geschrieben wurde, manchmal kurz offen.
const HOLD_MS = 8000;
const HOLD_AGAIN_MS = 200;

/**
 * PEM → Ed25519-KeyObject, sonst null (Platzhalter, leer, anderer Typ, kaputt).
 */
function parsePublicKey(pem) {
  if (typeof pem !== 'string' || !pem.trim() || pem.includes(PUBLIC_KEY_PLACEHOLDER)) return null;
  try {
    const key = crypto.createPublicKey(pem);
    return key.asymmetricKeyType === 'ed25519' ? key : null;
  } catch {
    return null;
  }
}

function parseVersion(v) {
  const m = /^v?(\d+)\.(\d+)\.(\d+)/.exec(String(v || ''));
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/** true, wenn a strikt neuer als b ist; bei unlesbaren Versionen false. */
function isNewerVersion(a, b) {
  const pa = parseVersion(a);
  const pb = parseVersion(b);
  if (!pa || !pb) return false;
  for (let i = 0; i < 3; i++) {
    if (pa[i] > pb[i]) return true;
    if (pa[i] < pb[i]) return false;
  }
  return false;
}

/**
 * Prüft Signatur und Inhalt eines Update-Manifests.
 * @returns {{ok: true, manifest: object} | {ok: false, reason: string}}
 */
function verifyUpdateManifest({ manifest, signature, publicKey, product, offeredVersion, currentVersion }) {
  const fail = (reason) => ({ ok: false, reason });
  const key = publicKey && typeof publicKey === 'object' ? publicKey : parsePublicKey(publicKey);
  if (!key) return fail('kein gültiger Public Key');
  if (typeof manifest !== 'string' || !manifest || manifest.length > MAX_MANIFEST_LENGTH) return fail('Manifest fehlt');
  if (typeof signature !== 'string' || !signature.trim()) return fail('Signatur fehlt');

  const sig = Buffer.from(signature.trim(), 'base64');
  if (sig.length !== 64) return fail('Signatur hat falsche Länge');

  let valid = false;
  try {
    valid = crypto.verify(null, Buffer.from(manifest, 'utf8'), key, sig);
  } catch {
    valid = false;
  }
  if (!valid) return fail('Signatur ungültig');

  let m;
  try {
    m = JSON.parse(manifest);
  } catch {
    return fail('Manifest kein JSON');
  }
  if (!m || typeof m !== 'object' || Array.isArray(m)) return fail('Manifest kein Objekt');
  if (m.schema !== MANIFEST_SCHEMA) return fail(`unbekanntes Schema ${m.schema}`);
  if (m.product !== product) return fail(`falsches Produkt ${m.product}`);
  if (typeof m.version !== 'string' || !VERSION_RE.test(m.version)) return fail('Version ungültig');
  if (m.version !== offeredVersion) return fail(`Version ${m.version} passt nicht zum Angebot ${offeredVersion}`);
  if (!isNewerVersion(m.version, currentVersion)) return fail(`Version ${m.version} ist nicht neuer als ${currentVersion}`);
  if (typeof m.fileName !== 'string' || !FILE_NAME_RE.test(m.fileName)
      || m.fileName !== path.basename(m.fileName) || m.fileName !== path.win32.basename(m.fileName)
      || m.fileName.startsWith('.')) {
    return fail('Dateiname ungültig');
  }
  if (typeof m.sha256 !== 'string' || !SHA256_RE.test(m.sha256)) return fail('SHA-256 ungültig');
  if (!Number.isSafeInteger(m.size) || m.size <= 0) return fail('Größe ungültig');

  return {
    ok: true,
    manifest: { schema: m.schema, product: m.product, version: m.version, fileName: m.fileName, sha256: m.sha256, size: m.size },
  };
}

/**
 * Unsignierte Richtlinien-Felder der Check-Antwort, bereinigt. Unbekannte
 * Kanäle, unlesbare Versionen und alles außer `mandatory === true` fallen weg.
 * @returns {{channel: string|null, minVersion: string|null, mandatory: boolean}}
 */
function sanitizeUpdatePolicy(data) {
  const d = data && typeof data === 'object' ? data : {};
  return {
    channel: CHANNELS.includes(d.channel) ? d.channel : null,
    minVersion: typeof d.minVersion === 'string' && VERSION_RE.test(d.minVersion) ? d.minVersion : null,
    mandatory: d.mandatory === true,
  };
}

/** SHA-256 + Größe einer Datei (asynchron). */
function hashFile(filePath) {
  return new Promise((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    let size = 0;
    fs.createReadStream(filePath)
      .on('data', (chunk) => { hash.update(chunk); size += chunk.length; })
      .on('error', reject)
      .on('end', () => resolve({ sha256: hash.digest('hex'), size }));
  });
}

function originOf(url) {
  try {
    return new URL(url).origin;
  } catch {
    return null;
  }
}

class Updater {
  /**
   * @param {object} opts
   * @param {string} [opts.serverUrl]
   * @param {string} [opts.apiKey]
   * @param {() => Promise<{ url: string, key: string }|null>} [opts.server] - statt serverUrl und apiKey: vor jeder Abfrage gefragt
   * @param {() => void} [opts.onChange] - am Stand (bereit, lädt, Richtlinie, Problem) hat sich vielleicht etwas geändert
   * @param {object} opts.log
   * @param {'pro'|'community'} [opts.product] - Produkt im signierten Manifest
   * @param {'pro'|'community'} [opts.clientType] - Alias für product (Altbestand)
   * @param {string} opts.publicKey - Ed25519-Public-Key (SPKI-PEM). Ohne gültigen
   *   Schlüssel bleibt der Updater deaktiviert.
   * @param {string} [opts.downloadDir] - Zielverzeichnis (Standard unter Windows: ein Ordner unter „Programme“,
   *   den nur Administratoren ändern können, utils/admin-dir.js; sonst tmp/gatecontrol-update)
   * @param {Function} [opts.spawn] - child_process.spawn (Tests)
   * @param {Function} [opts.openPath] - shell.openPath (Tests)
   * @param {number} [opts.launchGraceMs] - Beobachtung des gestarteten Installers
   * @param {() => object} [opts.getInterfaces] - os.networkInterfaces (X-GC-Local)
   * @param {Function} [opts.fetchLan] - services/home-cache.js fetchLan (Tests)
   * @param {(host: string) => boolean} [opts.lanHostOk] - erlaubte Hosts eines `lan`-Hinweises (private IPv4; Tests)
   */
  constructor({
    serverUrl, apiKey, log, clientType, product, publicKey, downloadDir, spawn, openPath, launchGraceMs,
    getInterfaces = () => os.networkInterfaces(), fetchLan: lanFetch = fetchLan, lanHostOk = HC.isPrivateV4, server = null, onChange = () => {},
  }) {
    this._server = server;
    this._changed = onChange;
    this.getInterfaces = getInterfaces;
    this._fetchLan = lanFetch;
    this.lanHostOk = lanHostOk;
    this.log = log;
    this.serverUrl = serverUrl;
    this.apiKey = apiKey;
    // Auto-detect aus app.name falls nicht explizit gesetzt
    const appName = (app.getName() || '').toLowerCase();
    this.clientType = product || clientType || (appName.includes('pro') ? 'pro' : 'community');
    this.appName = app.getName() || '';
    this.currentVersion = app.getVersion();
    this.downloadDir = downloadDir ? path.resolve(downloadDir) : null;
    this.downloadPath = null;
    this.latestRelease = null;
    this.checkTimer = null;
    this.startTimer = null;
    this.onUpdateReady = null;
    this.onPolicyChange = null;
    this.problem = null; // warum ein angebotenes Update nicht geladen werden kann: 'no_folder'
    this._ownDir = false; // downloadDir gehört nur dem Updater
    this._hold = hold;
    this._holdMs = HOLD_MS;
    this._folder = adminDir;
    this._spawn = spawn || childProcess.spawn;
    this._openPath = openPath || ((p) => shell.openPath(p));
    this.launchGraceMs = Number.isInteger(launchGraceMs) && launchGraceMs >= 0 ? launchGraceMs : LAUNCH_GRACE_MS;
    this._installing = false;
    // Single-flight: one check and one download at a time. A second check
    // (timer, "Nach Updates suchen", install click) joins the running one;
    // two downloads into the same file overwrote the verified installer.
    this._checking = null; // Promise of the running check
    this._dl = null;       // { sha256, promise } of the running download
    // Letzte vom Server gemeldete Richtlinie (unsigniert, nur Anzeige)
    this.policy = { channel: null, minVersion: null, mandatory: false };

    this.publicKey = parsePublicKey(publicKey);
    this.disabled = !this.publicKey;
    if (this.disabled) {
      this.log.warn('Auto-Update deaktiviert: kein gültiger Update-Signaturschlüssel (Ed25519) konfiguriert');
    }
  }

  /**
   * Server-Konfiguration aktualisieren
   */
  configure(serverUrl, apiKey) {
    this.serverUrl = serverUrl;
    this.apiKey = apiKey;
  }

  /**
   * Auto-Update starten (Timer)
   * @param {Function} onUpdateReady - ({version, releaseNotes, installerPath,
   *   mandatory, channel, minVersion}) sobald ein geprüftes Update bereitliegt
   * @param {object} [opts]
   * @param {Function} [opts.onPolicyChange] - (getUpdatePolicy()) wenn sich
   *   Kanal, Mindestversion oder Pflicht-Status ändern
   */
  start(onUpdateReady, { onPolicyChange } = {}) {
    this.onUpdateReady = onUpdateReady;
    if (typeof onPolicyChange === 'function') this.onPolicyChange = onPolicyChange;
    if (this.disabled) {
      this.log.warn('Auto-Update nicht gestartet: kein gültiger Update-Signaturschlüssel');
      return;
    }

    this.startTimer = setTimeout(() => this._check(), CHECK_DELAY);
    this.checkTimer = setInterval(() => this._check(), CHECK_INTERVAL);

    this.log.info('Auto-Update gestartet');
  }

  /**
   * Manueller Update-Check (öffentlich)
   */
  async check() {
    await this._check();
    return this.getUpdateInfo();
  }

  /**
   * Timer stoppen
   */
  stop() {
    if (this.startTimer) {
      clearTimeout(this.startTimer);
      this.startTimer = null;
    }
    if (this.checkTimer) {
      clearInterval(this.checkTimer);
      this.checkTimer = null;
    }
  }

  _reject(reason) {
    this.log.error(`${REJECT_MSG}: ${reason}`);
  }

  /**
   * Update-Check durchführen. Läuft schon einer, wartet der Aufrufer auf
   * genau diesen (kein zweiter Download derselben Datei).
   */
  _check() {
    if (this._checking) return this._checking;
    const run = this._runCheck().finally(() => {
      if (this._checking === run) this._checking = null;
    });
    this._checking = run;
    return run;
  }

  /**
   * Für „Installieren“ (Tray, Toast, Karte): sorgt für ein geprüftes Update.
   * Wartet auf einen laufenden Download bzw. Check und prüft/lädt sonst neu.
   * @returns {Promise<boolean>} isUpdateReady()
   */
  async ensureUpdate() {
    if (this.disabled) return false;
    if (this._dl) await this._dl.promise.catch(() => {});
    if (this._checking) await this._checking.catch(() => {});
    if (!this.isUpdateReady()) await this._check();
    return this.isUpdateReady();
  }

  /** true, solange ein Update heruntergeladen wird. */
  isDownloading() {
    return !!this._dl;
  }

  async _runCheck() {
    if (this.disabled) {
      this.log.debug('Update-Check übersprungen: Auto-Update deaktiviert (kein Signaturschlüssel)');
      return;
    }
    if (this._server) {
      const s = await this._server().catch(() => null);
      this.configure(s && s.url, s && s.key);
    }
    if (!this.serverUrl || !this.apiKey) {
      this.log.debug('Update-Check übersprungen: Server oder API-Key nicht konfiguriert');
      return;
    }

    try {
      const url = `${this.serverUrl.replace(/\/+$/, '')}/api/v1/client/update/check`;
      this.log.info(`Update-Check: ${url} (aktuelle Version: ${this.currentVersion})`);

      const res = await axios.get(url, {
        params: { version: this.currentVersion, platform: 'windows', client: this.clientType },
        headers: {
          'X-API-Token': this.apiKey,
          'X-Client-Platform': 'windows',
          'X-Client-Type': this.clientType,
          'X-Client-Name': this.appName,
          ...HC.localHeaders(this.getInterfaces),
        },
        timeout: 15000,
        ...stayAt(this.serverUrl),
      });

      const data = res.data || {};
      if (data.ok) this._applyPolicy(data);
      if (!data.ok || !data.available) {
        this.log.info(`Kein Update verfügbar (aktuell: ${this.currentVersion})`);
        return;
      }
      this.log.info(`Update-Check Antwort: Version ${data.version}, signiert: ${!!(data.manifest && data.signature)}`);

      const result = verifyUpdateManifest({
        manifest: data.manifest,
        signature: data.signature,
        publicKey: this.publicKey,
        product: this.clientType,
        offeredVersion: data.version,
        currentVersion: this.currentVersion,
      });
      if (!result.ok) {
        this._reject(result.reason);
        return;
      }
      const m = result.manifest;

      let dl;
      try {
        dl = new URL(data.downloadUrl);
      } catch {
        this._reject('Download-URL fehlt oder ungültig');
        return;
      }
      if (dl.protocol !== 'https:') {
        this._reject(`Download-URL ist nicht https (${dl.protocol})`);
        return;
      }

      this.log.info(`Signiertes Update verfügbar: ${this.currentVersion} -> ${m.version}`
        + `${this.policy.channel ? ` (Kanal ${this.policy.channel})` : ''}${this.policy.mandatory ? ' [Pflicht-Update]' : ''}`);

      // Ein neues Angebot verwirft ein früher geprüftes Download-Ergebnis,
      // außer es ist exakt dieselbe Datei.
      if (!this.latestRelease || this.latestRelease.sha256 !== m.sha256) {
        this.downloadPath = null;
      }
      // Heimnetz: nur ein Hinweis auf genau den Installer des signierten Manifests
      const lan = HC.normalizeLan(data.lan, { expectSha256: m.sha256, hostOk: this.lanHostOk });
      if (data.lan && !lan) this.log.warn('Update: Hinweis auf den Zwischenspeicher im Heimnetz ungültig – ignoriert');
      this.latestRelease = {
        version: m.version,
        downloadUrl: dl.toString(),
        fileName: m.fileName,
        fileSize: m.size,
        sha256: m.sha256,
        releaseNotes: typeof data.releaseNotes === 'string' ? data.releaseNotes : '',
        lan,
      };

      await this._download();
      this._emitPolicy();
    } catch (err) {
      this.log.warn(`Update-Check fehlgeschlagen: ${err.message}`);
    }
  }


  /**
   * Installer vom Heim-Gateway nach `partPath` (Pinning, Größe, SHA-256 des
   * Manifests). true bei Erfolg; sonst ist `partPath` weg und es geht normal weiter.
   */
  async _downloadLan(rel, partPath) {
    if (!rel.lan || rel.lan.sha256 !== rel.sha256) return false;
    this.log.info(`Lade Update aus dem Zwischenspeicher im Heimnetz (${HC.lanWhere(rel.lan)})`);
    try {
      const r = await this._fetchLan(rel.lan, partPath, { size: rel.fileSize, maxBytes: rel.fileSize });
      if (r.bytes !== rel.fileSize || r.sha256 !== rel.sha256) throw new Error('Größe/Hash passen nicht');
      return true;
    } catch (err) {
      this.log.info(`Zwischenspeicher im Heimnetz nicht nutzbar (${err.code || err.message}) – lade vom Server`);
      try { fs.unlinkSync(partPath); } catch { /* schon weg */ }
      return false;
    }
  }

  /**
   * Richtlinie aus der Check-Antwort übernehmen (nur Anzeige, unsigniert).
   */
  _applyPolicy(data) {
    const next = sanitizeUpdatePolicy(data);
    const changed = next.channel !== this.policy.channel
      || next.minVersion !== this.policy.minVersion
      || next.mandatory !== this.policy.mandatory;
    this.policy = next;
    this._changed();
    if (changed) {
      this.log.info(`Update-Richtlinie: Kanal ${next.channel || '-'}, Mindestversion ${next.minVersion || '-'}, Pflicht ${next.mandatory}`);
      this._emitPolicy();
    }
  }

  _emitPolicy() {
    if (typeof this.onPolicyChange !== 'function') return;
    const state = JSON.stringify(this.getUpdatePolicy());
    if (state === this._lastEmittedPolicy) return;
    this._lastEmittedPolicy = state;
    try {
      this.onPolicyChange(this.getUpdatePolicy());
    } catch (err) {
      this.log.warn(`onPolicyChange fehlgeschlagen: ${err.message}`);
    }
  }

  /**
   * true, wenn die laufende Version unter der vom Server gemeldeten
   * Mindestversion liegt.
   */
  isBelowMinimum() {
    return !!this.policy.minVersion && isNewerVersion(this.policy.minVersion, this.currentVersion);
  }

  /**
   * Pflicht-Update: Der Server verlangt es (mandatory oder Mindestversion
   * unterschritten) UND ein geprüftes, strikt neueres Update liegt bereit.
   * Ohne bereitliegendes Update gibt es nichts zu erzwingen.
   */
  isMandatory() {
    if (!this.policy.mandatory && !this.isBelowMinimum()) return false;
    return this.isUpdateReady() && isNewerVersion(this.latestRelease.version, this.currentVersion);
  }

  /**
   * Anzeige-Zustand für Info-Bereich und Hinweis (alles unsigniert).
   */
  getUpdatePolicy() {
    return {
      channel: this.policy.channel,
      minVersion: this.policy.minVersion,
      belowMinimum: this.isBelowMinimum(),
      mandatory: this.isMandatory(),
      updateReady: this.isUpdateReady(),
      version: this.isUpdateReady() ? this.latestRelease.version : null,
      ...(this.problem ? { problem: this.problem } : {}),
    };
  }

  /**
   * Installer herunterladen (nur mit geprüftem Manifest). Ein laufender
   * Download desselben Installers (SHA-256) wird nicht ein zweites Mal
   * gestartet; der Aufrufer wartet auf ihn. Ein anderer Installer wartet,
   * bis der laufende Download fertig ist.
   */
  async _download() {
    const rel = this.latestRelease;
    if (!rel?.downloadUrl || !rel.sha256 || !rel.fileSize || !FILE_NAME_RE.test(rel.fileName || '')) {
      this.log.warn('Kein geprüftes Update zum Herunterladen');
      return;
    }
    while (this._dl) {
      if (this._dl.sha256 === rel.sha256) {
        this.log.info(`Update-Download läuft bereits (v${rel.version}) – warte darauf`);
        await this._dl.promise.catch(() => {});
        return;
      }
      await this._dl.promise.catch(() => {});
    }
    if (!this._isCurrent(rel)) return; // inzwischen ein anderes Angebot
    const dl = { sha256: rel.sha256, promise: null };
    dl.promise = this._downloadOnce(rel).finally(() => {
      if (this._dl === dl) this._dl = null;
      this._changed();
    });
    this._dl = dl;
    this._changed();
    await dl.promise;
  }

  /** Noch das aktuelle Angebot? (Ein neuer Check kann es ersetzt haben.) */
  _isCurrent(rel) {
    return !!this.latestRelease && this.latestRelease.sha256 === rel.sha256;
  }

  async _downloadOnce(rel) {

    if (!this.downloadDir) {
      try {
        const own = this._folder(`GateControl ${this.clientType === 'pro' ? 'Pro' : 'Community'} Update`);
        this.downloadDir = own || path.join(os.tmpdir(), 'gatecontrol-update');
        this._ownDir = !!own;
      } catch (err) {
        this._reject(`Kein Ordner für das Update: ${err.message}`);
        this.problem = 'no_folder'; // für die Oberfläche: getUpdatePolicy().problem, _emitPolicy() nach dem Download
        return;
      }
    }
    this.problem = null;
    try {
      fs.mkdirSync(this.downloadDir, { recursive: true });
    } catch { /* createWriteStream meldet den Fehler */ }

    const filePath = path.join(this.downloadDir, path.basename(rel.fileName));
    if (path.dirname(filePath) !== this.downloadDir) {
      this._reject('Dateiname verlässt das Download-Verzeichnis');
      return;
    }
    // Eigene .part-Datei pro Download: nichts anderes schreibt hinein oder
    // löscht sie (früher teilten sich zwei Downloads `<Datei>.part`).
    const partPath = `${filePath}.${process.pid}-${crypto.randomBytes(6).toString('hex')}.part`;
    this._removeStaleParts(path.basename(filePath));
    this._removeOldInstallers(path.basename(filePath));

    // Vorhandene Datei nur nach erneutem Hashen wiederverwenden.
    if (fs.existsSync(filePath)) {
      let accept = false;
      try {
        const actual = await hashFile(filePath);
        accept = actual.size === rel.fileSize && actual.sha256 === rel.sha256;
        if (!accept) this.log.warn(`Zwischengespeichertes Update passt nicht zum Manifest – verwerfe ${filePath}`);
      } catch (err) {
        this.log.warn(`Zwischengespeichertes Update nicht lesbar (${filePath}): ${err.message}`);
      }
      if (accept) {
        if (!this._isCurrent(rel)) return;
        this.log.info(`Update bereits heruntergeladen und geprüft: ${filePath}`);
        this.downloadPath = filePath;
        this._notifyReady();
        return;
      }
      try { fs.unlinkSync(filePath); } catch { /* best effort */ }
    }

    // Heimnetz zuerst (gepinnt, gegen das signierte Manifest geprüft), sonst wie bisher.
    if (await this._downloadLan(rel, partPath)) {
      if (!this._isCurrent(rel)) {
        this.log.info(`Update v${rel.version} wurde inzwischen durch ein anderes Angebot ersetzt – verworfen`);
        try { fs.unlinkSync(partPath); } catch { /* best effort */ }
        return;
      }
      fs.renameSync(partPath, filePath);
      this.log.info(`Integrity-Check bestanden (${rel.fileSize} Bytes, SHA-256 ${rel.sha256}, aus dem Heimnetz)`);
      this.downloadPath = filePath;
      this.log.info(`Update heruntergeladen: ${filePath}`);
      this._notifyReady();
      return;
    }

    // Token nur an den eigenen Server (z. B. Proxy für private Repos), nie an
    // GitHub oder andere Hosts. Mit Token keine Weiterleitungen folgen, damit
    // der Header nicht an ein fremdes Ziel wandert.
    const serverOrigin = originOf(this.serverUrl);
    const sameOrigin = !!serverOrigin && sameServer(this.serverUrl, rel.downloadUrl);
    const headers = sameOrigin && this.apiKey ? { 'X-API-Token': this.apiKey } : {};

    this.log.info(`Lade Update herunter: ${rel.downloadUrl}`);

    try {
      const res = await axios.get(rel.downloadUrl, {
        responseType: 'stream',
        headers,
        timeout: 300000,
        ...(sameOrigin ? { maxRedirects: 0 } : {}),
      });

      const actual = await this._writeAndHash(res.data, partPath, rel.fileSize);
      if (actual.size !== rel.fileSize || actual.sha256 !== rel.sha256) {
        this._reject(`Download passt nicht zum Manifest (Größe ${actual.size}/${rel.fileSize}, SHA-256 ${actual.sha256})`);
        try { fs.unlinkSync(partPath); } catch { /* best effort */ }
        return;
      }
      if (!this._isCurrent(rel)) {
        this.log.info(`Update v${rel.version} wurde inzwischen durch ein anderes Angebot ersetzt – verworfen`);
        try { fs.unlinkSync(partPath); } catch { /* best effort */ }
        return;
      }
      fs.renameSync(partPath, filePath);
      this.log.info(`Integrity-Check bestanden (${actual.size} Bytes, SHA-256 ${actual.sha256})`);

      this.downloadPath = filePath;
      this.log.info(`Update heruntergeladen: ${filePath}`);
      this._notifyReady();
    } catch (err) {
      this.log.warn(`Update-Download fehlgeschlagen: ${err.message}`);
      try { fs.unlinkSync(partPath); } catch { /* best effort */ }
    }
  }

  /**
   * Übrig gebliebene .part-Dateien dieses Installers (abgebrochener Download,
   * Absturz) entfernen. Läuft nur, wenn kein anderer Download aktiv ist.
   */
  _removeStaleParts(fileName) {
    let names = [];
    try { names = fs.readdirSync(this.downloadDir); } catch { return; }
    for (const name of names) {
      if (!name.startsWith(`${fileName}.`) || !name.endsWith('.part')) continue;
      try { fs.unlinkSync(path.join(this.downloadDir, name)); } catch { /* best effort */ }
    }
  }

  /** Installer früherer Versionen aus dem eigenen Ordner räumen. */
  _removeOldInstallers(fileName) {
    if (!this._ownDir) return;
    let names = [];
    try { names = fs.readdirSync(this.downloadDir); } catch { return; }
    for (const name of names) {
      if (name === fileName || !/\.(?:exe|part)$/i.test(name)) continue;
      try { fs.unlinkSync(path.join(this.downloadDir, name)); } catch { /* läuft vielleicht noch */ }
    }
  }

  /**
   * Stream in Datei schreiben und dabei hashen; bricht ab, sobald mehr Bytes
   * als erwartet kommen.
   */
  _writeAndHash(stream, filePath, maxBytes) {
    return new Promise((resolve, reject) => {
      const hash = crypto.createHash('sha256');
      let size = 0;
      let done = false;
      const writer = fs.createWriteStream(filePath, { flags: 'wx' });
      const finish = (err) => {
        if (done) return;
        done = true;
        if (err) {
          try { stream.destroy(); } catch { /* ignore */ }
          if (writer.closed) {
            reject(err);
          } else {
            writer.once('close', () => reject(err));
            writer.destroy();
          }
        } else {
          resolve({ size, sha256: hash.digest('hex') });
        }
      };
      stream.on('data', (chunk) => {
        if (done) return;
        size += chunk.length;
        if (size > maxBytes) {
          finish(new Error(`Download größer als erwartet (> ${maxBytes} Bytes)`));
          return;
        }
        hash.update(chunk);
      });
      stream.on('error', finish);
      writer.on('error', finish);
      // erst wenn die Datei zu ist: Solange sie hier zum Schreiben offen ist, lässt sie sich nicht festhalten
      writer.on('close', () => finish(writer.writableFinished ? null : new Error('Download nicht zu Ende geschrieben')));
      stream.pipe(writer);
    });
  }

  /**
   * Callback aufrufen wenn Update bereit
   */
  _notifyReady() {
    if (this.onUpdateReady && this.latestRelease && this.downloadPath) {
      this.onUpdateReady({
        version: this.latestRelease.version,
        releaseNotes: this.latestRelease.releaseNotes,
        installerPath: this.downloadPath,
        mandatory: this.isMandatory(),
        channel: this.policy.channel,
        minVersion: this.policy.minVersion,
      });
    }
  }

  /**
   * Installer erneut hashen und mit dem Manifest vergleichen.
   * @returns {Promise<{ok: true} | {ok: false, code: string, message: string}>}
   */
  async _verifyInstaller() {
    // Ein laufender Download ersetzt die Datei gleich: erst auf ihn warten.
    if (this._dl) await this._dl.promise.catch(() => {});
    if (this.disabled || !this.latestRelease?.sha256 || !this.downloadPath || !fs.existsSync(this.downloadPath)) {
      this.log.error('Kein geprüftes Update gefunden');
      return { ok: false, code: 'not_ready', message: 'Kein geprüftes Update bereit' };
    }
    let actual;
    try {
      actual = await hashFile(this.downloadPath);
    } catch (err) {
      this._reject(`Installer nicht lesbar: ${err.message}`);
      return { ok: false, code: 'verify_failed', message: `Installer nicht lesbar: ${err.code || err.message}` };
    }
    if (actual.size !== this.latestRelease.fileSize || actual.sha256 !== this.latestRelease.sha256) {
      this._reject('Installer wurde nach dem Download verändert');
      try { fs.unlinkSync(this.downloadPath); } catch { /* best effort */ }
      this.downloadPath = null;
      this._changed();
      return { ok: false, code: 'verify_failed', message: 'Installer passt nicht mehr zum signierten Manifest' };
    }
    return { ok: true, sha256: actual.sha256 };
  }

  /**
   * Schritt 1: Ist das Update startklar? Ändert nichts am System; die App
   * trennt den Tunnel erst danach.
   * @returns {Promise<{ok: true, version: string} | {ok: false, code: string, message: string}>}
   */
  async prepareInstall() {
    if (this._installing) return { ok: false, code: 'busy', message: 'Installation läuft bereits' };
    const v = await this._verifyInstaller();
    if (!v.ok) return v;
    return { ok: true, version: this.latestRelease.version };
  }

  /**
   * Die geladene Datei festhalten, sodass niemand sie ändert. Hat sie gerade jemand offen, wird es einige Sekunden lang wieder versucht.
   * @returns {Promise<{ file: string, release: () => void } | { err: Error } | null>} null: Es ist keine da
   */
  async _holdInstaller() {
    const end = Date.now() + this._holdMs;
    for (let n = 1; ; n++) {
      if (this._dl) await this._dl.promise.catch(() => {});
      if (!this.isUpdateReady()) return null;
      const file = this.downloadPath;
      try {
        const release = this._hold(file);
        if (n > 1) this.log.info(`Installer festgehalten, beim ${n}. Versuch`);
        return { file, release };
      } catch (err) {
        if (err.code !== 'EBUSY' || Date.now() >= end) return { err };
      }
      await new Promise((r) => { setTimeout(r, HOLD_AGAIN_MS); });
    }
  }

  /**
   * Schritt 2: Installer starten (erneut gehasht) und kurz beobachten.
   * @returns {Promise<{ok: true, via: 'spawn'|'shell'} | {ok: false, code: string, message: string}>}
   */
  async launchInstaller() {
    if (this._installing) return { ok: false, code: 'busy', message: 'Installation läuft bereits' };
    this._installing = true;
    let release = () => {};
    let held = false;
    try {
      // Von der Prüfung bis zum Start festhalten: Gestartet wird genau die geprüfte Datei.
      const mine = await this._holdInstaller();
      if (mine?.err) {
        this.log.error(`Installer lässt sich nicht festhalten: ${mine.err.message}`);
        return { ok: false, code: 'verify_failed', message: 'Installer ist gerade in Benutzung' };
      }
      if (mine) { release = mine.release; held = true; }
      const v = await this._verifyInstaller();
      if (!v.ok) return v;
      const file = this.downloadPath;
      if (mine && mine.file !== file) return { ok: false, code: 'busy', message: 'Inzwischen wurde eine andere Version geladen' };
      this.log.info(`Starte Installer: "${file}" ${INSTALLER_ARGS.join(' ')} (SHA-256 ${v.sha256})`);

      let direct = await this._spawnInstaller(file);
      if (!direct.ok && direct.code === 'launch_failed' && held) {
        // Vielleicht stört die offen gehaltene Datei. Der Ordner, den nur Administratoren ändern können, genügt auch allein.
        this.log.warn(`Installer-Start mit festgehaltener Datei fehlgeschlagen (${direct.message}) – noch einmal ohne`);
        release();
        held = false;
        direct = await this._spawnInstaller(file);
      }
      if (direct.ok) {
        this.log.info(`Installer läuft (PID ${direct.pid})`);
        return { ok: true, via: 'spawn' };
      }
      if (direct.code === 'exited') {
        this.log.error(`Installer wurde sofort beendet: ${direct.message}`);
        return direct;
      }
      // Direkter Start abgelehnt (z. B. ERROR_ELEVATION_REQUIRED ohne Adminrechte):
      // die Shell startet ihn mit UAC-Abfrage.
      this.log.warn(`Installer-Start per spawn fehlgeschlagen (${direct.message}) – versuche die Shell`);
      let shellError;
      try {
        shellError = await this._openPath(file);
      } catch (err) {
        shellError = err.message || String(err);
      }
      if (shellError) {
        this.log.error(`Installer konnte nicht gestartet werden: ${direct.message}; Shell: ${shellError}`);
        return { ok: false, code: 'launch_failed', message: `${direct.message}; ${shellError}` };
      }
      this.log.info('Installer über die Shell gestartet');
      return { ok: true, via: 'shell' };
    } finally {
      if (held) release();
      this._installing = false;
    }
  }

  /** spawn → { ok: true, pid } | { ok: false, code: 'launch_failed'|'exited', message } */
  _spawnInstaller(file) {
    return new Promise((resolve) => {
      let child;
      let settled = false;
      let timer = null;
      const done = (r) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (child) {
          child.removeListener('exit', onExit);
          child.removeListener('error', onError);
          // Nach dem Erfolg darf ein späterer Fehler den Prozess nicht abstürzen lassen.
          child.on('error', () => {});
          if (r.ok && typeof child.unref === 'function') child.unref();
        }
        resolve(r);
      };
      const onError = (err) => done({ ok: false, code: 'launch_failed', message: `${err.code || 'Fehler'}: ${err.message}` });
      const onExit = (code, signal) => done({ ok: false, code: 'exited', message: `Exit-Code ${code === null ? signal : code}` });
      try {
        child = this._spawn(file, [...INSTALLER_ARGS], {
          cwd: systemDir() || path.dirname(file),
          detached: true,     // überlebt das Beenden der App (eigener Job/Prozessgruppe)
          stdio: 'ignore',
          windowsHide: false,
        });
      } catch (err) {
        onError(err);
        return;
      }
      child.once('error', onError);
      child.once('exit', onExit);
      child.once('spawn', () => {
        timer = setTimeout(() => done({ ok: true, pid: child.pid }), this.launchGraceMs);
      });
    });
  }

  /**
   * Prüfen und starten in einem Schritt (Kompatibilität; die Apps rufen
   * prepareInstall() vor dem Trennen des Tunnels und dann launchInstaller()).
   */
  async install() {
    const prep = await this.prepareInstall();
    if (!prep.ok) return prep;
    return this.launchInstaller();
  }

  /**
   * Gibt zurück ob ein Update bereit zur Installation ist
   */
  isUpdateReady() {
    return !!(!this.disabled && this.downloadPath && fs.existsSync(this.downloadPath) && this.latestRelease?.sha256);
  }

  /**
   * Release-Info des bereitstehenden Updates
   */
  getUpdateInfo() {
    if (!this.isUpdateReady()) return null;
    return {
      version: this.latestRelease.version,
      releaseNotes: this.latestRelease.releaseNotes,
      mandatory: this.isMandatory(),
      channel: this.policy.channel,
      minVersion: this.policy.minVersion,
    };
  }
}

Updater.verifyUpdateManifest = verifyUpdateManifest;
Updater.parsePublicKey = parsePublicKey;
Updater.isNewerVersion = isNewerVersion;
Updater.sanitizeUpdatePolicy = sanitizeUpdatePolicy;
Updater.CHANNELS = CHANNELS;
Updater.INSTALLER_ARGS = INSTALLER_ARGS;
Updater.PUBLIC_KEY_PLACEHOLDER = PUBLIC_KEY_PLACEHOLDER;

module.exports = Updater;
