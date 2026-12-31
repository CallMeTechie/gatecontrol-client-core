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

  it('other scripts and emoji stay as they are', () => {
    for (const n of ['Größe – 5 €.pdf', '見積書.docx', 'می\u200cخواهم.pdf', 'Familie 👨\u200d👩\u200d👧 ❤\ufe0f.jpg', 'עברית.txt']) {
      assert.equal(f.visibleName(n), n);
      assert.equal(messenger.safeFileName(n), n);
    }
  });
});

describe('types that are not opened', () => {
  it('programs, scripts, links, disk images, macros and the like', () => {
    const list = `exe com bat cmd msi msix appinstaller scr pif cpl ps1 vbs js jse wsf wsh sct hta jar py reg inf lnk url website webloc
      appref-ms theme themepack deskthemepack scf library-ms search-ms searchconnector-ms settingcontent-ms iso img vhd vhdx vhdset
      docm dotm xlsm xltm xlsb xlam xll slk iqy pptm potm ppam ppsm accdb mdb one chm hlp msc rdp wsb diagcab ppkg svg html xml`;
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
    for (const n of ['a.pdf', 'a.docx', 'a.xlsx', 'a.pptx', 'a.odt', 'a.txt', 'a.csv', 'a.jpg', 'a.heic', 'a.mp4', 'a.ts', 'a.mkv', 'a.mp3', 'a.zip', 'a.eml', 'a.ics', 'a.vcf', 'exe', 'exe.pdf', 'ohne', '', null]) {
      assert.equal(f.unsafeToOpen(n), false, String(n));
    }
  });

  it('is the one list of every place that opens a file', () => {
    assert.equal(messenger.unsafeToOpen, f.unsafeToOpen);
    const src = path.join(__dirname, '..', 'src');
    const all = fs.readdirSync(src, { recursive: true }).map(String).filter((n) => n.endsWith('.js'));
    const opening = all.filter((n) => /^(?! \*).*\b(?:shell|this)\._?openPath\(/m.test(fs.readFileSync(path.join(src, n), 'utf8'))).map((n) => n.replaceAll('\\', '/')).sort();
    // a new place belongs here and checks the type. Not others' files: drive-sync.js (a folder), updater.js (its signed installer)
    const own = ['services/drive-sync.js', 'services/updater.js'];
    assert.deepEqual(opening, ['ipc/messenger-handlers.js', 'services/drive-sync.js', 'services/drive.js', 'services/gatedrop.js', 'services/mail.js', 'services/media-external.js', 'services/notes.js', 'services/updater.js']);
    for (const n of opening.filter((x) => !own.includes(x))) assert.match(fs.readFileSync(path.join(src, n), 'utf8'), /unsafeToOpen\(/, n);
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
