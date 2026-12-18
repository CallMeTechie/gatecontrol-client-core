'use strict';

// Backup codes of Vault entries (plugin gatecontrol-vault 1.8.0): every section of test/fixtures/backup-code-vectors.json
// (a copy of the plugin's, unchanged — the portal and the Android app check the same file), the PDFs of
// test/fixtures/backup-pdf read with utils/vault-pdf.js (the port of the portal's ui/pdftext.js), the small PDFs of
// test/fixtures/pdf-sample.js (a copy of the plugin's), and what the core adds on top: entries keep the key through
// the form's paths, older shapes stay as they are, the CSV export / import and the import of other managers.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const v = require('../src/utils/vault');
const PDF = require('../src/utils/vault-pdf');
const samples = require('./fixtures/pdf-sample');

const BV = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'backup-code-vectors.json'), 'utf8'));
const PDFDIR = path.join(__dirname, 'fixtures', 'backup-pdf');
const plain = (x) => (x === undefined ? undefined : JSON.parse(JSON.stringify(x)));
const VID = 'Vt9bJm0n2QwErTyUiOpAsD';
const sum = (id, data, extra = {}) => v.entrySummary({ id, vaultId: VID, rev: 1, trashed: false, ...extra, data: v.normalizeEntry(data) });
const parsed = (r) => plain({
  codes: r.codes.map((c) => ({ c: c.c, used: c.used, sure: c.sure })), shape: r.shape ? r.shape.key : null, expected: r.expected,
  service: r.service, serviceFrom: r.serviceFrom, account: r.account, single: r.single, lines: r.lines.map((l) => l.k),
});
const pick = (c) => ({ codes: c.codes, shape: c.shape, expected: c.expected, service: c.service, serviceFrom: c.serviceFrom, account: c.account, single: c.single, lines: c.lines });
const readPdf = (f) => PDF.textItems(new Uint8Array(fs.readFileSync(path.join(PDFDIR, f))));

describe('backup codes: shared vectors (backup-code-vectors.json)', () => {
  it('version, today and limits', () => {
    assert.equal(BV.version, 1);
    assert.equal(BV.today, '2026-12-18');
    assert.deepEqual([BV.limits.maxCodes, BV.limits.maxChars, BV.limits.maxText, BV.limits.low], [v.MAX_BACKUP_CODES, v.MAX_BACKUP_CHARS, v.MAX_BACKUP_TEXT, v.BACKUP_LOW]);
  });

  it('every section of the file is checked here', () => {
    const checked = ['$comment', 'version', 'today', 'limits', 'cleanCode', 'sameCode', 'normalize', 'entry', 'info', 'summary', 'setUsed',
      'apply', 'parse', 'decode', 'serviceFromFile', 'pdfText', 'pdfFiles', 'note', 'offer', 'takeOver', 'merge', 'csvLine', 'target',
      'targetSummaries', 'importRedirect'];
    assert.deepEqual(Object.keys(BV).filter((k) => !checked.includes(k)), [], 'a new section of the plugin needs its check here');
  });

  it('cleanCode', () => {
    for (const c of BV.cleanCode) assert.equal(v.cleanBackupCode(c.in), c.out, JSON.stringify(c.in));
  });

  it('sameCode', () => {
    for (const c of BV.sameCode) assert.equal(v.backupKey(c.a) === v.backupKey(c.b), c.same, `${c.a} / ${c.b}`);
  });

  it('normalize', () => {
    for (const c of BV.normalize) {
      assert.deepEqual(plain(v.normalizeBackup(c.in)), c.out, JSON.stringify(c.in).slice(0, 80));
      assert.equal(v.backupEditable({ backup: c.in }), c.editable);
    }
  });

  it('entry: normalised on read, no key without codes, a later shape kept, stable when stored again', () => {
    for (const c of BV.entry) {
      const n = v.normalizeEntry(c.in, { keepUnknown: true });
      assert.equal(Object.prototype.hasOwnProperty.call(n, 'backup'), c.hasKey, c.$comment);
      assert.deepEqual(n.backup === undefined ? null : plain(n.backup), c.stored, c.$comment);
      assert.equal(v.backupEditable(c.in), c.editable, c.$comment);
      assert.deepEqual(v.normalizeEntry(plain(n), { keepUnknown: true }), n, `stable: ${c.$comment}`);
    }
  });

  it('info', () => {
    for (const c of BV.info) {
      const i = v.backupInfo({ backup: c.backup });
      assert.deepEqual([i.total, i.left, i.used, i.single, i.state, i.lastUsed], [c.total, c.left, c.used, c.single, c.state, c.lastUsed], JSON.stringify(c.backup).slice(0, 60));
    }
  });

  it('summary: the counts (never the codes) and the filter „Wenige Backup-Codes“', () => {
    for (const c of BV.summary) {
      const s = sum('Aa1111111111111111111a', c.entry);
      assert.deepEqual([s.backupLeft == null ? null : s.backupLeft, s.backupTotal == null ? null : s.backupTotal, v.backupLowSummaries([s]).length === 1],
        [c.backupLeft, c.backupTotal, c.low], c.$comment);
      for (const code of ((c.entry.backup && c.entry.backup.codes) || [])) assert.ok(!JSON.stringify(s).includes(code.c), 'no code in a summary');
    }
  });

  it('setUsed', () => {
    for (const c of BV.setUsed) {
      const r = v.backupSetUsed(v.normalizeEntry({ v: 1, type: 'login', title: 'X', backup: c.backup }), c.key, c.day);
      assert.deepEqual(r ? plain(r.backup) : null, c.out, c.key);
    }
  });

  it('apply (a new set replaces the old one)', () => {
    for (const c of BV.apply) assert.deepEqual(plain(v.backupApply(c.before, c.codes, { today: c.today, source: c.source })), c.out, c.source);
  });

  it('parse', () => {
    for (const c of BV.parse) {
      const text = c.text === null ? c.textRepeat.line.repeat(c.textRepeat.times) : c.text;
      const r = v.parseBackupCodes(text, { fileName: c.fileName });
      if (c.error) {
        assert.equal(r.error, c.error, c.$comment);
        continue;
      }
      assert.deepEqual(parsed(r), pick(c), c.$comment);
    }
  });

  it('decode (UTF-8 with / without BOM, UTF-16 LE / BE with BOM, else Windows-1252)', () => {
    for (const c of BV.decode) assert.equal(v.decodeText(new Uint8Array(Buffer.from(c.hex, 'hex'))), c.text, c.$comment);
  });

  it('serviceFromFile', () => {
    for (const c of BV.serviceFromFile) assert.equal(v.backupServiceFromFile(c.in), c.out, c.in);
  });

  it('pdfText: the lines of the text items, then the codes', () => {
    for (const c of BV.pdfText) {
      const text = v.pdfText(c.items);
      assert.equal(text, c.text, c.$comment);
      assert.deepEqual(parsed(v.parseBackupCodes(text, { fileName: c.fileName })), pick(c), c.$comment);
    }
  });

  it('note', () => {
    for (const c of BV.note) {
      const n = v.noteBackupCodes(c.notes);
      assert.deepEqual(n ? plain({ codes: n.codes, lines: n.lines }) : { codes: null, lines: null }, { codes: c.codes, lines: c.lines }, c.$comment);
    }
  });

  it('offer', () => {
    for (const c of BV.offer) assert.deepEqual(plain(v.backupOffer(v.normalizeEntry(c.entry))), c.offer === null ? null : c.offer, c.$comment);
  });

  it('takeOver', () => {
    for (const c of BV.takeOver) {
      const d = v.normalizeEntry(c.entry);
      assert.deepEqual(plain(v.backupTakeOver(d, v.backupOffer(d), { remove: c.remove, today: c.today })), c.out);
    }
  });

  it('merge (a conflict of used marks only)', () => {
    for (const c of BV.merge) assert.deepEqual(plain(v.backupMerge(c.mine, c.theirs, c.base)), c.out === null ? null : c.out, c.$comment);
  });

  it('csvLine', () => {
    for (const c of BV.csvLine) {
      assert.equal(v.backupCsvLine({ backup: c.backup }), c.line);
      assert.deepEqual(v.backupFromCsv(c.line.replace(/^backup: /, ''), BV.today).map((x) => ({ c: x.c, used: x.used || null })), c.back);
    }
  });

  it('target over targetSummaries', () => {
    for (const c of BV.target) {
      const r = v.backupTarget(BV.targetSummaries, c.query, c.writable ? { writable: c.writable } : {});
      assert.deepEqual(plain(r), { best: c.best, ranked: c.ranked }, c.$comment);
    }
  });

  it('importRedirect: a file of codes is no export', () => {
    for (const c of BV.importRedirect) {
      const r = v.parseImport(c.text);
      assert.equal(r.ok ? 'ok' : r.code, c.code);
    }
  });
});

describe('backup codes: PDF reader (utils/vault-pdf.js)', () => {
  it('pdfFiles: what the portal reads from the PDFs of fixtures/backup-pdf', async () => {
    for (const c of BV.pdfFiles) {
      const r = await readPdf(c.file);
      const error = r.error || (r.items.length ? null : 'no_text');
      assert.equal(error, c.error, c.file);
      if (error) continue;
      const p = v.parseBackupCodes(v.pdfText(r.items), { fileName: c.file });
      assert.deepEqual(p.codes.filter((x) => x.sure).map((x) => x.c), c.codes, c.file);
    }
  });

  it('the vectors\' items are what this reader gives (rounded to 2 decimals)', async () => {
    const r2 = (n) => Math.round(n * 100) / 100;
    for (const c of BV.pdfText.filter((x) => fs.existsSync(path.join(PDFDIR, x.fileName)))) {
      const r = await readPdf(c.fileName);
      assert.equal(v.pdfText(r.items), c.text, c.fileName);
      assert.deepEqual(r.items.map((i) => ({ str: i.str, x: r2(i.x), y: r2(i.y), w: r2(i.w), h: r2(i.h), page: i.page })), c.items, c.fileName);
    }
  });

  it('object streams with a predictor, Type0 + ToUnicode, two content streams, TJ gaps, a Form XObject, Differences, ASCIIHex, T* / \' / Tz, an inline picture, an incremental update; errors', async () => {
    const modern = await PDF.textItems(samples.modernPdf());
    assert.equal(modern.pages, 1);
    assert.deepEqual(modern.items.map((i) => i.str), ['BACKUP CODES', '1. 1047 2291', '4. 5520 7314', '2.', '3385', '6102', '3. 7741 9023']);
    const mt = v.pdfText(modern.items);
    assert.equal(mt, 'BACKUP CODES\n1. 1047 2291   4. 5520 7314\n2. 3385 6102\n3. 7741 9023');
    assert.deepEqual(v.parseBackupCodes(mt).codes.map((c) => c.c), ['1047 2291', '3385 6102', '7741 9023', '5520 7314'], 'by their numbers');
    const classic = await PDF.textItems(samples.classicPdf());
    const ct = v.pdfText(classic.items);
    assert.equal(ct, 'Recovery codes for Beispiel-Bank\n7741 9023\n3385 6102\n1047 2291\n5520 7314');
    const r = v.parseBackupCodes(ct, { fileName: 'scan.pdf' });
    assert.deepEqual([r.codes.length, r.service, r.serviceFrom, r.shape.key], [4, 'Beispiel-Bank', 'head', '4+4 digit']);
    assert.deepEqual(await PDF.textItems(samples.encryptedPdf()), { error: 'encrypted' });
    assert.deepEqual(await PDF.textItems(new Uint8Array(Buffer.from('1047 2291\n3385 6102\n'))), { error: 'not_pdf' });
    const big = new Uint8Array(PDF.MAX_BYTES + 1);
    big.set(Buffer.from('%PDF-1.7\n'));
    assert.deepEqual(await PDF.textItems(big), { error: 'too_large' });
    const broken = await PDF.textItems(new Uint8Array(Buffer.concat([Buffer.from(samples.modernPdf()).subarray(0, 900), Buffer.from('%%EOF')])));
    assert.ok(broken.error === 'unreadable' || Array.isArray(broken.items), 'a cut file never throws');
  });
});

describe('backup codes: entry JSON, CSV, the import of other managers', () => {
  const base = { v: 1, type: 'login', title: 'Bank', urls: [], apps: [], fields: { username: 'u' }, custom: [] };

  it('no key without codes; older entries and other types keep what they hold', () => {
    assert.ok(!JSON.stringify(v.normalizeEntry(base)).includes('backup'));
    const withCodes = v.normalizeEntry({ ...base, backup: { codes: [{ c: '1047 2291' }, { c: '3385 6102', used: '2026-12-02' }], added: '2026-12-18', source: 'file' } });
    assert.deepEqual(plain(withCodes.backup), { codes: [{ c: '1047 2291' }, { c: '3385 6102', used: '2026-12-02' }], added: '2026-12-18', source: 'file' });
    // a note keeps the key (no section), a later shape is kept exactly and never ticked
    assert.deepEqual(plain(v.normalizeEntry({ ...withCodes, type: 'note' }).backup), plain(withCodes.backup));
    const later = v.normalizeEntry({ ...base, backup: { codes: 'v2', sets: [1] } });
    assert.deepEqual(later.backup, { codes: 'v2', sets: [1] });
    assert.equal(v.backupEditable(later), false);
    assert.equal(v.backupInfo(later), null);
    assert.equal(v.backupSetUsed(later, '1047 2291', '2026-12-18'), null);
    assert.equal(v.backupOffer({ ...later, notes: 'Backup codes\n1047 2291\n3385 6102\n7741 9023' }), null);
    // unknown keys of the object and of each code stay (a later version's), also the entry's own unknown keys
    const extra = v.normalizeEntry({ ...base, future: { x: 1 }, backup: { codes: [{ c: '1047 2291', note: 'a' }], sets: 2 } });
    assert.deepEqual(plain(extra.future), { x: 1 });
    assert.deepEqual(plain(extra.backup), { codes: [{ c: '1047 2291', note: 'a' }], sets: 2 });
    // a single recovery code: counted 1/1, never low; the search never sees a code
    const one = sum('Dd4444444444444444444d', { ...base, backup: { codes: [{ c: 'R7K2M-9QXTB-4WZ8N-P3VEH-6JD5C', used: '2026-12-01' }] } });
    assert.deepEqual([one.backupLeft, one.backupTotal, v.backupLowSummaries([one]).length], [0, 1, 0]);
  });

  it('the CSV export writes "backup: …" after the tags, the import reads it back (no new column)', () => {
    const d = v.normalizeEntry({ ...base, title: 'Beispiel-Cloud', tags: ['Cloud'], backup: { codes: [{ c: '1047 2291', used: '2026-12-02' }, { c: '3385 6102' }] } });
    const csv = v.exportCsv([{ data: d, vaultName: 'P' }]);
    assert.equal(v.csvRows(csv.slice(1))[1][9], 'tags: Cloud\nbackup: 1047 2291 ✓, 3385 6102');
    const back = v.parseImport(csv).entries[0];
    assert.deepEqual(back.backup.codes.map((c) => [c.c, !!c.used]), [['1047 2291', true], ['3385 6102', false]]);
    assert.equal(back.backup.source, 'import');
    assert.deepEqual(back.custom, [], 'no custom field "backup"');
  });

  it('Bitwarden: a field „Recovery Codes“ and a note block become `backup` with „Backup-Codes übernehmen“', () => {
    const bw = v.parseImport(JSON.stringify({ encrypted: false, items: [
      { type: 1, name: 'Beispiel-Cloud', login: { username: 'testperson' }, fields: [{ name: 'Recovery Codes', value: '1047 2291\n3385 6102\n7741 9023', type: 1 }] },
      { type: 1, name: 'Chat-App', login: { username: 'testperson' }, notes: 'Konto seit 2020\nBackup codes:\nk7m2-qp9x\nt4wd-8nhe\nr2xa-5vbc' },
      { type: 1, name: 'Ohne', login: { username: 'x' }, notes: 'nichts' },
      { type: 2, name: 'Notiz', notes: 'Backup codes:\n1047 2291\n3385 6102\n7741 9023' },
    ] }));
    assert.equal(v.importBackupCount(bw.entries), 2, 'logins only');
    const taken = v.importWithBackup(bw.entries, { today: '2026-12-18' });
    assert.deepEqual(taken.map((e) => (e.backup ? e.backup.codes.length : 0)), [3, 3, 0, 0]);
    assert.deepEqual([taken[0].custom, taken[1].notes, taken[3].notes], [[], 'Konto seit 2020', 'Backup codes:\n1047 2291\n3385 6102\n7741 9023']);
    assert.deepEqual(plain(v.importWithBackup(bw.entries, { take: false })), plain(bw.entries), 'off: as they were');
    assert.deepEqual(v.parseImport('Beispiel-Cloud backup codes\n1. 1047 2291\n2. 3385 6102\n3. 7741 9023\n'), { ok: false, code: 'backup_codes' });
    assert.equal(v.parseImport('name,url,username,password,note\nA,https://a.example.test,u,p,\n').ok, true, 'an export stays an export');
  });
});
