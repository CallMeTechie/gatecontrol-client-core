'use strict';

// Tags of Vault entries (plugin gatecontrol-vault 1.7.0): the shared cases of test/fixtures/tag-vectors.json (a copy
// of the plugin's, unchanged — the portal and the Android app check the same file), and what the core adds on top:
// the tag index, suggestions, the filter, renaming / removing across vaults, the import of folders / groups /
// collections / tags and the line "tags: …" of Vault's own CSV.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const v = require('../src/utils/vault');

const vectors = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'tag-vectors.json'), 'utf8'));
const OWN_HEAD = v.EXPORT_COLUMNS.join(',');
const q = (s) => `"${String(s).replace(/"/g, '""')}"`;
const ownRow = (fields, type = 'login', title = 'X') => ['', type, title, '', '', '', '', '', '', fields].map(q).join(',');

describe('tags: shared vectors (tag-vectors.json)', () => {
  it('version and limits', () => {
    assert.equal(vectors.version, 1);
    assert.equal(v.MAX_TAGS, vectors.limits.maxTags);
    assert.equal(v.MAX_TAG_CHARS, vectors.limits.maxChars);
  });

  it('cleanTag', () => {
    for (const c of vectors.cleanTag) assert.equal(v.cleanTag(c.in), c.out, JSON.stringify(c.in));
  });

  it('normalizeTags', () => {
    for (const c of vectors.normalizeTags) assert.deepEqual(v.normalizeTags(c.in), c.out, JSON.stringify(c.in));
  });

  it('sameTag', () => {
    for (const c of vectors.sameTag) assert.equal(v.tagKey(v.cleanTag(c.a)) === v.tagKey(v.cleanTag(c.b)), c.same, `${c.a} / ${c.b}`);
  });

  it('entry: normalised on read, no key when empty, a later format kept', () => {
    for (const c of vectors.entry) {
      const e = v.normalizeEntry(c.in, { keepUnknown: true });
      assert.equal(Object.prototype.hasOwnProperty.call(e, 'tags'), c.hasKey, c.$comment);
      assert.deepEqual(c.hasKey ? e.tags : null, c.stored, c.$comment);
      assert.equal(v.tagsEditable(e), c.editable, c.$comment);
      assert.deepEqual(v.entryTags(e), c.shown, c.$comment);
      assert.deepEqual(v.entrySummary({ id: 'x', vaultId: 'y', rev: 1, data: e }).tags, c.shown, c.$comment);
      // and once more: stored JSON reads back the same (nothing is lost on a save)
      const again = v.normalizeEntry(JSON.parse(JSON.stringify(e)));
      assert.deepEqual(again, e, c.$comment);
    }
  });

  it('csvLine: the export writes "tags: …" in `fields`, the import reads it back', () => {
    for (const c of vectors.csvLine) {
      const d = v.normalizeEntry({ v: 1, type: 'note', title: 'X', tags: c.tags });
      const csv = v.exportCsv([{ data: d, vaultName: 'P' }]);
      const row = v.csvRows(csv.replace(/^﻿/, ''))[1];
      assert.equal(row[v.EXPORT_COLUMNS.indexOf('fields')], c.fields);
      const back = v.parseImport(csv);
      assert.equal(back.source, 'Vault');
      assert.deepEqual(back.entries[0].tags === undefined ? null : back.entries[0].tags, c.back);
    }
  });

  it('ownCsvRead: "tags:" lines become tags, never a custom field', () => {
    for (const c of vectors.ownCsvRead) {
      const r = v.parseImport(`${OWN_HEAD}\n${ownRow(c.fields)}\n`);
      assert.equal(r.source, 'Vault', c.fields);
      const e = r.entries[0];
      assert.deepEqual(e.tags === undefined ? null : e.tags, c.tags, c.fields);
      assert.deepEqual(e.custom, c.custom, c.fields);
    }
  });

  it('keepassGroup', () => {
    for (const c of vectors.keepassGroup) assert.deepEqual(v.keepassGroup(c.in), { tag: c.tag, recycled: c.recycled }, c.in);
  });

  it('splitCell', () => {
    for (const c of vectors.splitCell) assert.deepEqual(v.splitTags(c.in), c.out, c.in);
  });

  it('retag', () => {
    for (const c of vectors.retag) {
      const d = v.normalizeEntry({ v: 1, type: 'login', title: 'X', tags: c.tags });
      const out = v.retagEntry(d, c.from, c.to);
      assert.equal(out !== null, c.changed, JSON.stringify(c));
      const tags = c.changed ? out.tags : d.tags;
      assert.deepEqual(tags === undefined ? null : tags, c.out, JSON.stringify(c));
    }
  });
});

describe('tags: index, suggestions, filter', () => {
  const P = 'Pp1111111111111111111p';
  const F = 'Ff2222222222222222222f';
  const sums = [
    { vaultId: P, tags: ['Bank', 'Finanzen'] },
    { vaultId: P, tags: ['bank'] },
    { vaultId: F, tags: ['Bank', 'Streaming'] },
    { vaultId: F, tags: ['Streaming', 'Netzwerk'] },
    { vaultId: P, tags: [] },
  ];

  it('tagIndex: count per vault, the spelling most use, stored order; topTags', () => {
    const idx = v.tagIndex(sums);
    assert.deepEqual(idx.map((it) => [it.tag, it.count, it.vaults]), [
      ['Bank', 3, { [P]: 2, [F]: 1 }], ['Finanzen', 1, { [P]: 1 }], ['Netzwerk', 1, { [F]: 1 }], ['Streaming', 2, { [F]: 2 }],
    ]);
    assert.deepEqual(v.topTags(idx, 2).map((it) => it.tag), ['Bank', 'Streaming']);
    assert.equal(v.canonicalTag(idx, ' bank '), 'Bank');
    assert.equal(v.canonicalTag(idx, '#Neu'), 'Neu');
  });

  it('suggestions: the target vault first, then other vaults; a new tag; the 6 most used on an empty field', () => {
    const idx = v.tagIndex(sums);
    const s = v.tagSuggestions(idx, 'n', { vaultId: P });
    assert.deepEqual(s.items.map((x) => [x.tag, x.count, x.here]), [['Bank', 2, true], ['Finanzen', 1, true], ['Netzwerk', 1, false], ['Streaming', 2, false]]);
    assert.equal(s.create, 'n');
    assert.equal(v.tagSuggestions(idx, 'BANK', { vaultId: P }).create, null, 'exists already');
    assert.deepEqual(v.tagSuggestions(idx, 'ban', { vaultId: P, taken: ['bank'] }).items, [], 'the entry has it');
    assert.deepEqual(v.tagSuggestions(idx, '', { vaultId: F }).items.map((x) => x.tag), ['Streaming', 'Bank', 'Netzwerk']);
  });

  it('addTag: the editor\'s order, no doubles, at most 20', () => {
    assert.deepEqual(v.addTag(['Zeit'], '#Bank'), { tags: ['Zeit', 'Bank'], added: true, reason: null });
    assert.equal(v.addTag(['Bank'], 'bank').reason, 'double');
    assert.equal(v.addTag([], ' # ').reason, 'empty');
    assert.equal(v.addTag(Array.from({ length: 20 }, (_, i) => `T${i}`), 'Neu').reason, 'full');
  });

  it('tagMatch: one tag (any spelling) or "Ohne Tag"', () => {
    assert.equal(v.tagMatch(sums[1], { tag: 'BANK' }), true);
    assert.equal(v.tagMatch(sums[3], { tag: 'Bank' }), false);
    assert.equal(v.tagMatch(sums[4], { untagged: true }), true);
    assert.equal(v.tagMatch(sums[0], { untagged: true }), false);
    assert.equal(v.tagMatch(sums[0], {}), true);
  });

  it('retagPlan: writable vaults only, the trash too, later formats counted, merge, scope', () => {
    const e = (id, vaultId, tags, extra = {}) => ({ id, vaultId, rev: 3, trashed: false, data: v.normalizeEntry({ v: 1, type: 'login', title: id, tags }, { keepUnknown: true }), ...extra });
    const list = [
      e('a', P, ['Bank', 'Finanzen']),
      e('b', P, ['bank'], { trashed: true }),
      e('c', F, ['Bank']),
      { id: 'd', vaultId: P, rev: 1, trashed: false, data: v.normalizeEntry({ v: 1, type: 'login', title: 'd', tags: ['Bank', { name: 'x' }] }) },
      { id: 'e', vaultId: P, rev: 1, trashed: false, data: v.normalizeEntry({ v: 1, type: 'rocket', title: 'e', tags: ['Bank'] }, { keepUnknown: true }) },
      e('f', P, ['Geld']),
    ];
    const plan = v.retagPlan(list, { from: 'Bank', to: 'Geld', writable: [P] });
    assert.deepEqual(plan.changes.map((c) => [c.id, c.trashed, c.rev, c.data.tags]), [['a', false, 3, ['Finanzen', 'Geld']], ['b', true, 3, ['Geld']]]);
    assert.deepEqual(plan.kept, { [F]: 1 });
    assert.equal(plan.locked, 2);
    assert.equal(plan.merge, true);
    const rm = v.retagPlan(list, { from: 'bank', to: null, writable: [P, F], scope: F });
    assert.deepEqual(rm.changes.map((c) => [c.id, c.data.tags]), [['c', undefined]]);
    assert.ok(!Object.prototype.hasOwnProperty.call(rm.changes[0].data, 'tags'), 'no key when none are left');
    assert.equal(v.retagPlan(list, { from: '#', to: 'x' }), null);
    assert.equal(v.retagPlan(list, { from: 'Bank', to: ' , ' }), null);
  });
});

describe('tags: import', () => {
  it('Bitwarden JSON: folders and collections become tags; folderId null → none; a comma becomes a blank', () => {
    const json = JSON.stringify({
      encrypted: false,
      folders: [{ id: 'f1', name: 'Arbeit/Server' }, { id: 'f2', name: 'Finanzen, Privat' }],
      collections: [{ id: 'c1', name: 'Familie' }],
      items: [
        { type: 1, name: 'NAS', folderId: 'f1', login: { username: 'admin', password: 'x' } },
        { type: 2, name: 'Notiz', folderId: null, notes: 'n' },
        { type: 1, name: 'Bank', folderId: 'f2', collectionIds: ['c1', 'unbekannt'], login: {} },
      ],
    });
    const r = v.parseImport(json);
    assert.deepEqual(r.entries.map((e) => e.tags), [['Arbeit/Server'], undefined, ['Familie', 'Finanzen Privat']]);
    assert.deepEqual(r.tagsFrom, ['folders', 'collections']);
    assert.equal(r.recycled, 0);
    assert.deepEqual(v.importTags(r.entries), { tags: [{ tag: 'Arbeit/Server', count: 1 }, { tag: 'Familie', count: 1 }, { tag: 'Finanzen Privat', count: 1 }], tagged: 2, untagged: 1 });
    const plain = v.parseImport(JSON.stringify({ items: [{ type: 2, name: 'N', notes: 'x' }] }));
    assert.deepEqual(plain.tagsFrom, []);
  });

  it('Bitwarden CSV: the folder is one tag (never split at a comma); an organisation\'s collections are split', () => {
    const csv = 'folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n'
      + '"Finanzen, Privat",,login,Bank,,,0,https://bank.example,anna,pw,\n'
      + ',,login,Shop,,,0,https://shop.example,bob,pw2,\n';
    const r = v.parseImport(csv);
    assert.equal(r.source, 'Bitwarden');
    assert.deepEqual(r.entries.map((e) => e.tags), [['Finanzen Privat'], undefined]);
    assert.deepEqual(r.tagsFrom, ['folders']);
    const org = v.parseImport('collections,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n"Familie,Team",login,Router,,,0,http://router.lan,admin,pw,\n');
    assert.deepEqual(org.entries[0].tags, ['Familie', 'Team']);
    assert.deepEqual(org.tagsFrom, ['collections']);
  });

  it('KeePassXC CSV: the group without the root; the recycle bin is marked, its rest stays a tag', () => {
    const csv = '"Group","Title","Username","Password","URL","Notes","TOTP"\n'
      + '"Root/Internet/Mail","Mail","anna","pw1","https://mail.example","",""\n'
      + '"Root","Wurzel","anna","pw2","","",""\n'
      + '"Root/Papierkorb/Internet","Alt","anna","pw3","","",""\n';
    const r = v.parseImport(csv);
    assert.equal(r.source, 'KeePass');
    assert.deepEqual(r.entries.map((e) => e.tags), [['Internet/Mail'], undefined, ['Internet']]);
    assert.deepEqual(r.recycledFlags, [false, false, true]);
    assert.equal(r.recycled, 1);
    assert.deepEqual(r.tagsFrom, ['groups']);
  });

  it('1Password CSV ("Tags" with ; or ,), LastPass grouping, generic columns', () => {
    const op = v.parseImport('Title,Url,Username,Password,OTPAuth,Favorite,Archived,Tags,Notes\nBank,https://bank.example,anna,pw,,,,"Bank; Finanzen,#Privat",\n');
    assert.equal(op.source, '1Password');
    assert.deepEqual(op.entries[0].tags, ['Bank', 'Finanzen', 'Privat']);
    assert.deepEqual(op.tagsFrom, ['tags']);
    const lp = v.parseImport('url,username,password,totp,extra,name,grouping,fav\nhttps://x.example,anna,pw,,,X,Email\\Privat,0\n');
    assert.deepEqual(lp.entries[0].tags, ['Email\\Privat']);
    assert.deepEqual(lp.tagsFrom, ['folders']);
    const gen = v.parseImport('title,password,kategorie\nA,pw,"Haus;Garten"\n');
    assert.deepEqual(gen.entries[0].tags, ['Garten', 'Haus']);
    const chrome = v.parseImport('name,url,username,password,note\nA,https://a.example,u,p,\n');
    assert.deepEqual(chrome.tagsFrom, []);
    assert.equal(chrome.entries[0].tags, undefined);
  });

  it('importWithTags: "Als Tags übernehmen" off drops them; one more tag for all always fits', () => {
    const many = Array.from({ length: 20 }, (_, i) => `T${String(i).padStart(2, '0')}`);
    const list = [v.normalizeEntry({ v: 1, type: 'note', title: 'A', tags: many }), v.normalizeEntry({ v: 1, type: 'note', title: 'B' })];
    const withExtra = v.importWithTags(list, { extra: '#Import 06.12.2026' });
    assert.equal(withExtra[0].tags.length, 20);
    assert.ok(withExtra[0].tags.includes('Import 06.12.2026'));
    assert.deepEqual(withExtra[1].tags, ['Import 06.12.2026']);
    const off = v.importWithTags(list, { keep: false });
    assert.ok(off.every((e) => !Object.prototype.hasOwnProperty.call(e, 'tags')));
    assert.deepEqual(v.importWithTags(list, { keep: false, extra: 'Neu' }).map((e) => e.tags), [['Neu'], ['Neu']]);
    // duplicates are found without tags
    assert.deepEqual(v.duplicateFlags([withExtra[1]], [list[1]]), [true]);
  });

  it('own CSV: the tags line comes after url: / app:, before the custom fields', () => {
    const d = v.normalizeEntry({ v: 1, type: 'login', title: 'Bank', urls: ['https://a.example', 'https://b.example'], apps: ['de.bank'], custom: [{ name: 'PIN', value: '1' }], tags: ['Finanzen', 'Bank'] });
    const row = v.csvRows(v.exportCsv([{ data: d, vaultName: 'P' }]).replace(/^﻿/, ''))[1];
    assert.equal(row[v.EXPORT_COLUMNS.indexOf('fields')], 'url: https://b.example\napp: de.bank\ntags: Bank, Finanzen\nPIN: 1');
    const back = v.parseImport(v.exportCsv([{ data: d, vaultName: 'P' }])).entries[0];
    assert.deepEqual([back.tags, back.urls, back.apps, back.custom.map((c) => c.name)], [['Bank', 'Finanzen'], d.urls, ['de.bank'], ['PIN']]);
  });
});
