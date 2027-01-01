'use strict';

// The updater on real Windows (CI job, elevated runner) with a real, unsigned program instead of the installer: loaded into
// the real folder for updates, checked, held and started from there. Skipped elsewhere.

const { describe, it, before, after } = require('node:test');
const assert = require('node:assert/strict');
const Module = require('node:module');
const crypto = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const { Readable } = require('node:stream');

const realResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === 'electron') return require.resolve('./fixtures/electron-stub');
  return realResolve.call(this, request, ...rest);
};
const axios = require('axios');
const Updater = require('../src/system/updater');
const { systemExe, systemDir, programFolders, powershellEnv, PS_MODULES } = require('../src/utils/windows-paths');

const FILE = 'GateControl.Pro.Client.Setup.99.0.0.exe';
const SOURCE = `using System; using System.IO; using System.Threading;
public class P { public static void Main(string[] a) {
  string me = System.Reflection.Assembly.GetExecutingAssembly().Location;
  File.WriteAllText(@"OUT", Environment.CurrentDirectory + "|" + me + "|" + string.Join(" ", a));
  Thread.Sleep(4000);
} }`;

describe('Updater on Windows', { skip: process.platform !== 'win32' }, () => {
  const realGet = axios.get;
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  let tmp;
  let out;
  let body;
  let folder = null;
  let children = [];

  before(() => {
    tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-upd-'));
    out = path.join(tmp, 'out.txt');
    const exe = path.join(tmp, 'p.exe');
    fs.writeFileSync(path.join(tmp, 'p.cs'), SOURCE.replace('OUT', out));
    execFileSync(systemExe('powershell'), ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command',
      `${PS_MODULES}$ErrorActionPreference='Stop'; Add-Type -TypeDefinition (Get-Content -Raw '${path.join(tmp, 'p.cs')}') -OutputAssembly '${exe}' -OutputType ConsoleApplication`], { env: powershellEnv() });
    body = fs.readFileSync(exe);
    const manifest = JSON.stringify({ schema: 1, product: 'pro', version: '99.0.0', fileName: FILE, sha256: crypto.createHash('sha256').update(body).digest('hex'), size: body.length });
    axios.get = async (url) => (url.endsWith('/check')
      ? { data: { ok: true, available: true, version: '99.0.0', downloadUrl: `https://example.com/${FILE}`, fileName: FILE, fileSize: body.length, manifest, signature: crypto.sign(null, Buffer.from(manifest), privateKey).toString('base64') } }
      : { data: Readable.from([body]) });
  });
  const allOver = () => Promise.all(children.map((c) => (c.exitCode === null && c.signalCode === null ? new Promise((ok) => { c.ref(); c.once('exit', ok); c.kill(); }) : null)));
  after(async () => {
    axios.get = realGet;
    // the updater lets go of the program it started (unref), so that the app can end; here its end is waited for
    await allOver();
    if (folder) fs.rmSync(folder, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
    fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
  });

  function updater(warn, spawnIt) {
    return new Updater({
      serverUrl: 'https://gate.example.com', apiKey: 'x', product: 'pro', publicKey: publicKey.export({ type: 'spki', format: 'pem' }),
      log: { info() {}, debug() {}, warn: (m) => warn.push(m), error: (m) => warn.push(m) },
      openPath: async () => { throw new Error('not through the shell'); }, spawn: spawnIt, launchGraceMs: 1500,
    });
  }
  const said = async () => { for (let i = 0; i < 50 && !fs.existsSync(out); i++) await new Promise((r) => { setTimeout(r, 100); }); return fs.readFileSync(out, 'utf8').split('|'); };

  it('held from the check on, it starts all the same; until then nobody writes to it, renames or deletes it', async (t) => {
    const warn = [];
    let starts = 0;
    const u = updater(warn, (file, args, o) => {
      starts++;
      for (const change of [() => fs.writeFileSync(file, 'x'), () => fs.renameSync(file, `${file}.old`), () => fs.unlinkSync(file)]) assert.throws(change);
      const c = spawn(file, args, o);
      children.push(c);
      return c;
    });
    assert.equal((await u.check()).version, '99.0.0');
    folder = u.downloadDir;
    assert.equal(folder, path.join(programFolders()[0], 'GateControl Pro Update'));
    assert.deepEqual(await u.launchInstaller(), { ok: true, via: 'spawn' }, warn.join('\n'));
    const [cwd, me, args] = await said();
    assert.equal(cwd.toLowerCase(), systemDir().toLowerCase());
    assert.equal(me.toLowerCase(), path.join(folder, FILE).toLowerCase());
    assert.equal(args, '--updated');
    t.diagnostic(`UPDATER-RESULT started ${starts}x while held: ${starts === 1}`);
    assert.equal(starts, 1, warn.join('\n'));
  });

  /** Another process has the file open for writing, as long as it is told. */
  async function somebodyHas(file, ms) {
    const c = spawn(systemExe('powershell'), ['-NoProfile', '-NonInteractive', '-Command', `${PS_MODULES}$f = [IO.File]::Open($env:GC_FILE, 'Open', 'ReadWrite', 'ReadWrite'); [Console]::Out.WriteLine('open'); Start-Sleep -Milliseconds ${ms}; $f.Close()`],
      { env: { ...powershellEnv(), GC_FILE: file }, stdio: ['ignore', 'pipe', 'inherit'] });
    children.push(c);
    await new Promise((ok, no) => { c.stdout.once('data', ok); c.once('exit', (code) => no(new Error(`exit ${code}`))); });
    return c;
  }

  it('another program has it open: for a moment it is waited for, for good nothing is started', async () => {
    await allOver(); // Windows lets nobody write to a program that runs
    const warn = [];
    let starts = 0;
    const u = updater(warn, (file, args, o) => { starts++; const c = spawn(file, args, o); children.push(c); return c; });
    assert.equal((await u.check()).version, '99.0.0');
    const c = await somebodyHas(u.downloadPath, 60000);
    u._holdMs = 1000;
    assert.equal((await u.launchInstaller()).code, 'verify_failed');
    assert.equal(starts, 0);
    await new Promise((ok) => { c.once('exit', ok); c.kill(); });
    u._holdMs = 8000;
    await somebodyHas(u.downloadPath, 1500);
    assert.deepEqual(await u.launchInstaller(), { ok: true, via: 'spawn' }, warn.join('\n'));
    assert.equal(starts, 1);
  });
});
