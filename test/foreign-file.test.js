'use strict';

// Files that come from others (utils/foreign-file.js): hidden characters in names, types that are not opened, the mark.

const { describe, it, afterEach } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const f = require('../src/utils/foreign-file');
const messenger = require('../src/utils/messenger');
const gd = require('../src/utils/gatedrop');
const { watchMarks, reallyMarked } = require('./fixtures/marks');

const cleanup = [];
afterEach(() => { for (const fn of cleanup.splice(0).reverse()) fn(); });
function tmpDir() {
  const d = fs.mkdtempSync(path.join(os.tmpdir(), 'gc-foreign-'));
  cleanup.push(() => fs.rmSync(d, { recursive: true, force: true }));
  return d;
}

const TURNING = ['\u202a', '\u202b', '\u202c', '\u202d', '\u202e', '\u2066', '\u2067', '\u2068', '\u2069', '\u200e', '\u200f', '\u061c'];

describe('names of files from others', () => {
  it('no hidden or turning character is left in a saved name, the page shows it', () => {
    for (const c of [...TURNING, '\u200b', '\u00ad', '\ufeff', '\u2028', '\u3164', '\u{e0041}', '\ud800']) {
      const raw = `Foto${c}gpj.pdf`;
      assert.equal(messenger.safeFileName(raw), 'Fotogpj.pdf', JSON.stringify(c));
      assert.equal(gd.safeFileName(raw), 'Fotogpj.pdf', JSON.stringify(c));
      assert.equal(f.visibleName(raw), 'Foto\ufffdgpj.pdf', JSON.stringify(c));
      // the page hands back the name it shows
      assert.equal(messenger.safeFileName(f.visibleName(raw)), 'Fotogpj.pdf');
    }
    assert.equal(messenger.safeFileName('\u202e', 'datei'), 'datei');
    assert.equal(gd.safeFileName('\u202e.\u200f', 'datei'), 'datei');
    assert.equal(gd.safeFileName('a.pdf.\u202e '), 'a.pdf');
    assert.equal(f.visibleName(null), null);
  });

  it('a long name keeps its ending or gets none, never another one', () => {
    for (const [safe, max] of [[messenger.safeFileName, 120], [gd.safeFileName, 180]]) {
      for (const e of ['exe', 'bat', 'hta']) {
        for (const tail of ['.abcdefghijklmnop', `.${'b'.repeat(30)}`, `.${'b'.repeat(2000)}`, `.x${' '.repeat(40)}y`, `${' '.repeat(30)}z`]) {
          for (let k = -3; k <= 3; k++) {
            const n = safe(`${'a'.repeat(max - 1 - e.length + k)}.${e}${tail}`);
            assert.ok(n.length <= max);
            assert.notEqual(f.endingOf(n), e, n);
          }
        }
        assert.equal(f.endingOf(safe(`${'a'.repeat(5000)}.${e}`)), e);
      }
      assert.match(safe(`${'a'.repeat(300)}.jpeg`), /^a+\.jpeg$/);
      assert.equal(safe(`${'a'.repeat(300)}.jpeg`).length, max);
    }
  });

  it('other scripts and emoji stay as they are', () => {
    for (const n of ['Größe – 5 €.pdf', '見積書.docx', 'می\u200cخواهم.pdf', 'Familie 👨\u200d👩\u200d👧 ❤\ufe0f.jpg', 'עברית.txt', 'England 🏴\u{e0067}\u{e0062}\u{e0065}\u{e006e}\u{e0067}\u{e007f}.png']) {
      assert.equal(f.visibleName(n), n);
      assert.equal(messenger.safeFileName(n), n);
    }
  });
});

describe('types that are not opened', () => {
  it('programs, scripts, links, disk images, macros and the like', () => {
    const list = `exe com bat cmd msi msix appinstaller scr pif cpl ps1 vbs js jse wsf wsh sct hta jar py reg inf lnk url website webloc
      appref-ms theme themepack deskthemepack scf library-ms search-ms searchconnector-ms settingcontent-ms iso img vhd vhdx vhdset
      docm dotm xlsm xltm xlsb xlam xll slk iqy pptm potm ppam ppsm accdb mdb one chm hlp msc rdp wsb diagcab ppkg svg html xml
      vsdm vssm vstm pub webpnp printerexport vsmacros xnk prf pcd ops wcx app asx eappx eappxbundle emsix emsixbundle appcontent-ms
      code-workspace jsproj sqlproj cab rdg oft cer crt der p7b pfx p12`;
    for (const e of list.trim().split(/\s+/)) {
      for (const n of [`a.${e}`, `a.${e.toUpperCase()}`, `Rechnung.pdf.${e}`, `a.${e}.`, `a.${e} `, `a.${e} . .`, `.${e}`, `a.${e}\u202c`, `a.${e}\u200d`, `C:\\x\\a.${e}`]) {
        assert.equal(f.unsafeToOpen(n), true, JSON.stringify(n));
      }
    }
    assert.equal(f.unsafeToOpen(`${'x'.repeat(500)}.exe`), true);
    assert.equal(f.unsafeToOpen('Bilder.{20D04FE0-3AEA-1069-A2D8-08002B30309D}'), true);
    assert.equal(f.unsafeToOpen('ohne', 'text/html'), true);
  });

  it('documents, pictures, films, archives are', () => {
    for (const n of ['a.pdf', 'a.doc', 'a.xls', 'a.ppt', 'a.rtf', 'a.docx', 'a.xlsx', 'a.pptx', 'a.odt', 'a.txt', 'a.csv', 'a.jpg', 'a.heic', 'a.mp4', 'a.ts', 'a.mkv', 'a.mp3', 'a.zip', 'a.eml', 'a.ics', 'a.vcf', 'exe', 'exe.pdf', 'ohne', '', null]) {
      assert.equal(f.unsafeToOpen(n), false, String(n));
    }
  });

  it('foreign-file.js is the only place that opens a file or a folder', () => {
    const src = path.join(__dirname, '..', 'src');
    const all = fs.readdirSync(src, { recursive: true }).map((n) => String(n).replaceAll('\\', '/')).filter((n) => n.endsWith('.js') && n !== 'utils/foreign-file.js' && n !== 'utils/reveal.js'); // reveal.js: the shell itself
    // a call, also an optional one or ['openPath'](…); comments do not count
    const calls = all.flatMap((n) => fs.readFileSync(path.join(src, n), 'utf8').split('\n')
      .filter((l) => !/^\s*(?:\*|\/\/)/.test(l) && /openPath['"\]]*(?:\?\.)?\(/.test(l)).map((l) => `${n}: ${l.trim()}`));
    // the app's own installer, checked by hash and signature
    assert.deepEqual(calls, [
      'system/updater.js: this._openPath = openPath || ((p) => shell.openPath(p));',
      'system/updater.js: shellError = await this._openPath(file);',
    ]);
  });

  it('openForeign: the type of the path that is handed on decides; openFolder: folders only', async () => {
    const opened = [];
    const shell = { openPath: async (p) => { opened.push(p); return p.endsWith('kaputt.pdf') ? 'no app' : ''; } };
    assert.deepEqual(await f.openForeign(shell, 'C:\\t\\a.pdf'), { ok: true });
    assert.equal((await f.openForeign(shell, 'C:\\t\\a.pdf.exe')).code, 'unsafe');
    assert.equal((await f.openForeign(shell, 'C:\\t\\a.pdf', { mime: 'text/html' })).code, 'unsafe');
    assert.deepEqual(await f.openForeign(shell, '/t/kaputt.pdf'), { ok: false, code: 'open_failed', error: 'no app' });
    assert.deepEqual(opened, ['C:\\t\\a.pdf', '/t/kaputt.pdf']);
    const d = tmpDir();
    const file = path.join(d, 'x.bat');
    fs.writeFileSync(file, '');
    assert.equal((await f.openFolder(shell, d)).ok, true);
    assert.equal((await f.openFolder(shell, file)).code, 'open_failed');
    assert.equal(opened.length, 3);
  });
});

describe('the mark „from the internet“', () => {
  it('is there before the first byte, whichever way a file is written', async () => {
    const seen = watchMarks(cleanup);
    const d = tmpDir();
    const old = path.join(d, 'alt.pdf');
    fs.writeFileSync(old, 'was there before');
    await f.writeMarked(old, 'neu');
    const s = await f.markedStream(path.join(d, 'b.pdf'), 'wx');
    await new Promise((ok, no) => { s.once('close', ok); s.once('error', no); s.end('stream'); });
    assert.deepEqual(seen.map((x) => [path.basename(x.file), x.size, x.text]), [['alt.pdf', 0, f.ZONE], ['b.pdf', 0, f.ZONE]]);
    assert.deepEqual([fs.readFileSync(old, 'utf8'), fs.readFileSync(path.join(d, 'b.pdf'), 'utf8')], ['neu', 'stream']);
    assert.ok(reallyMarked(old) && reallyMarked(path.join(d, 'b.pdf')));
    await assert.rejects(f.markedStream(path.join(d, 'b.pdf'), 'wx'), { code: 'EEXIST' });
  });

  it('a missing file is not created by its mark', async () => {
    watchMarks(cleanup);
    const p = path.join(tmpDir(), 'fehlt.pdf');
    assert.equal(await f.markInternet(p), false);
    assert.equal(fs.existsSync(p), false);
  });

  it('on real Windows it stays when the file gets its final name, also over another file', { skip: process.platform !== 'win32' }, async () => {
    const d = tmpDir();
    const part = path.join(d, 'a.part');
    const file = path.join(d, 'a.pdf');
    fs.writeFileSync(file, '');
    await f.writeMarked(part, 'x');
    await fs.promises.rename(part, file);
    assert.ok(reallyMarked(file));
    assert.equal(fs.readFileSync(file, 'utf8'), 'x');
    // writing over an unmarked file marks it as well
    fs.writeFileSync(part, 'long content of before');
    await f.writeMarked(part, 'y');
    assert.ok(reallyMarked(part));
  });
});
