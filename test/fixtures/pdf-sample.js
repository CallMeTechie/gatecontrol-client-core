'use strict';

// A copy of the plugin's test/pdf-sample.js (gatecontrol-vault 1.8.0), for utils/vault-pdf.js (the port of its
// ui/pdftext.js). Small PDFs written byte by byte: the structures a backup code PDF may use
// that the real files in fixtures/backup-pdf (a browser's print, an office suite's export) do not all show — object
// streams with a PNG predictor, a Type0 font with a ToUnicode CMap, content split over two streams, a Form XObject,
// ASCIIHex, a Type1 font with Differences, TJ gaps, T* / ' / Tz, an inline picture, an incremental update. All codes
// are made up.

const zlib = require('node:zlib');

/** objects: { num: string | { dict: string, data: Buffer } } → a PDF (classic xref table, trailer). */
function pdf(objects, o = {}) {
  const parts = [Buffer.from('%PDF-1.5\n%\xe2\xe3\xcf\xd3\n', 'latin1')];
  let size = parts[0].length;
  const offsets = {};
  const push = (b) => { parts.push(b); size += b.length; };
  for (const [num, v] of Object.entries(objects)) {
    offsets[num] = size;
    if (typeof v === 'string') push(Buffer.from(`${num} 0 obj\n${v}\nendobj\n`, 'latin1'));
    else {
      push(Buffer.from(`${num} 0 obj\n<< ${v.dict} /Length ${v.data.length} >>\nstream\n`, 'latin1'));
      push(v.data);
      push(Buffer.from('\nendstream\nendobj\n', 'latin1'));
    }
  }
  const nums = Object.keys(offsets).map(Number);
  const max = Math.max(...nums);
  const xref = size;
  let table = `xref\n0 ${max + 1}\n0000000000 65535 f \n`;
  for (let i = 1; i <= max; i++) table += offsets[i] === undefined ? '0000000000 65535 f \n' : `${String(offsets[i]).padStart(10, '0')} 00000 n \n`;
  push(Buffer.from(`${table}trailer\n<< /Size ${max + 1} /Root 1 0 R${o.trailer || ''} >>\nstartxref\n${xref}\n%%EOF\n`, 'latin1'));
  if (o.update) for (const b of o.update) push(b);
  return new Uint8Array(Buffer.concat(parts));
}

const flate = (s) => zlib.deflateSync(Buffer.isBuffer(s) ? s : Buffer.from(s, 'latin1'));

/** PNG "Up" predictor rows (Columns bytes each) before deflate. */
function pngUp(buf, cols) {
  const rows = [];
  let prev = Buffer.alloc(cols);
  for (let i = 0; i < buf.length; i += cols) {
    const row = Buffer.alloc(cols);
    buf.copy(row, 0, i, Math.min(buf.length, i + cols));
    const out = Buffer.alloc(cols + 1);
    out[0] = 2;
    for (let j = 0; j < cols; j++) out[j + 1] = (row[j] - prev[j]) & 255;
    rows.push(out);
    prev = row;
  }
  return Buffer.concat(rows);
}

// Type0 font: glyph ids 1–10 = "0"–"9", 11 = " ", 12 = "-", 13 = ".", 17–42 = "A"–"Z" (ToUnicode bfrange / bfchar)
const CID = (text) => '<' + [...text].map((ch) => {
  let g;
  if (/[0-9]/.test(ch)) g = 1 + Number(ch);
  else if (ch === ' ') g = 11;
  else if (ch === '-') g = 12;
  else if (ch === '.') g = 13;
  else g = 17 + ch.charCodeAt(0) - 65;
  return g.toString(16).padStart(4, '0');
}).join('') + '>';

const TOUNICODE = [
  '/CIDInit /ProcSet findresource begin 12 dict begin begincmap',
  '/CMapName /Test-UCS def /CMapType 2 def',
  '1 begincodespacerange <0000> <FFFF> endcodespacerange',
  '2 beginbfrange <0001> <000A> <0030> <0011> <002A> <0041> endbfrange',
  '3 beginbfchar <000B> <0020> <000C> <002D> <000D> <002E> endbfchar',
  'endcmap CMapName currentdict /CMap defineresource pop end end',
].join('\n');

/**
 * A modern PDF: the font objects inside an object stream (Flate, PNG predictor), a Type0 font with ToUnicode, the
 * page content in two streams, a TJ with a column gap, and a Form XObject drawing the third line.
 */
function modernPdf() {
  const font = '<< /Type /Font /Subtype /Type0 /BaseFont /AAAAAA+Mono /Encoding /Identity-H /DescendantFonts [6 0 R] /ToUnicode 7 0 R >>';
  const cid = '<< /Type /Font /Subtype /CIDFontType2 /BaseFont /AAAAAA+Mono /CIDSystemInfo << /Registry (Adobe) /Ordering (Identity) /Supplement 0 >> /DW 600 /W [1 [600 600 600 600 600 600 600 600 600 600] 11 13 300] >>';
  const header = `5 0 6 ${font.length + 1}`;
  const body = Buffer.from(`${header}\n${font}\n${cid}\n`, 'latin1');
  const first = header.length + 1;
  const objstm = { dict: `/Type /ObjStm /N 2 /First ${first} /Filter /FlateDecode /DecodeParms << /Predictor 12 /Columns 7 >>`, data: flate(pngUp(body, 7)) };
  const c1 = `BT /F1 14 Tf 72 760 Td ${CID('BACKUP CODES')} Tj ET\nBT /F1 11 Tf 72 700 Td [${CID('1. 1047 2291')} -12000 ${CID('4. 5520 7314')}] TJ ET\n`;
  const c2 = `BT /F1 11 Tf 1 0 0 1 72 682 Tm [${CID('2.')} -300 ${CID('3385')} -250 ${CID('6102')}] TJ ET\nq 1 0 0 1 72 664 cm /X1 Do Q\n`;
  const form = `BT /F1 11 Tf 0 0 Td ${CID('3. 7741 9023')} Tj ET`;
  return pdf({
    1: '<< /Type /Catalog /Pages 2 0 R >>',
    2: '<< /Type /Pages /Kids [3 0 R] /Count 1 /Resources << /Font << /F1 5 0 R >> /XObject << /X1 8 0 R >> >> >>',
    3: '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents [4 0 R 9 0 R] >>',
    4: { dict: '/Filter /FlateDecode', data: flate(c1) },
    7: { dict: '/Filter /FlateDecode', data: flate(TOUNICODE) },
    8: { dict: '/Type /XObject /Subtype /Form /BBox [0 0 300 20] /Filter /FlateDecode', data: flate(form) },
    9: { dict: '/Filter /FlateDecode', data: flate(c2) },
    10: objstm,
  });
}

/**
 * A classic PDF: a Type1 font with Differences (codes 1–10 = the digits by glyph name, 11 = space), ASCIIHex content,
 * TL / T* / ' / Tz, an inline picture with "Tj" in its bytes, and an incremental update that replaces the content.
 */
function classicPdf() {
  const enc = '<< /Type /Encoding /BaseEncoding /WinAnsiEncoding /Differences [1 /zero /one /two /three /four /five /six /seven /eight /nine /space] >>';
  const dig = (s) => '(' + [...s].map((ch) => (/[0-9]/.test(ch) ? '\\' + (1 + Number(ch)).toString(8).padStart(3, '0') : ch === ' ' ? '\\013' : ch)).join('') + ')';
  const old = 'BT /F1 12 Tf 72 700 Td (stale) Tj ET';
  const content = [
    'BI /W 4 /H 1 /CS /G /BPC 8 ID \x00Tj)\x01 EI',
    'BT /F1 12 Tf 14 TL 72 760 Td (Recovery codes for Beispiel-Bank) Tj',
    '0 -30 Td 110 Tz ' + dig('7741 9023') + ' Tj',
    'T* ' + dig('3385 6102') + ' Tj',
    dig('1047 2291') + " '",
    'T* 100 Tz [' + dig('5520') + ' -260 (\\0137314)] TJ ET',
  ].join('\n');
  const hex = Buffer.from(content, 'latin1').toString('hex').replace(/(.{60})/g, '$1\n') + '>';
  const objects = {
    1: '<< /Type /Catalog /Pages 2 0 R >>',
    2: '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    3: '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>',
    4: { dict: '', data: Buffer.from(old, 'latin1') },
    5: `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /FirstChar 1 /LastChar 11 /Widths [556 556 556 556 556 556 556 556 556 556 278] /Encoding 6 0 R >>`,
    6: enc,
  };
  const base = pdf(objects);
  const upd = Buffer.from(`4 0 obj\n<< /Filter /ASCIIHexDecode /Length ${hex.length} >>\nstream\n${hex}\nendstream\nendobj\ntrailer\n<< /Size 7 /Root 1 0 R /Prev 0 >>\n%%EOF\n`, 'latin1');
  return new Uint8Array(Buffer.concat([Buffer.from(base), upd]));
}

/** An encrypted PDF (only the trailer's /Encrypt matters here). */
function encryptedPdf() {
  return pdf({
    1: '<< /Type /Catalog /Pages 2 0 R >>',
    2: '<< /Type /Pages /Kids [] /Count 0 >>',
    3: '<< /Filter /Standard /V 1 /R 2 /O (x) /U (y) /P -4 >>',
  }, { trailer: ' /Encrypt 3 0 R /ID [<00> <00>]' });
}

module.exports = { pdf, flate, modernPdf, classicPdf, encryptedPdf, CID };
