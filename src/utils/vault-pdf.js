'use strict';

/**
 * The text of a PDF with backup codes (Vault, plugin gatecontrol-vault 1.8.0): a port of the portal's own reader
 * (ui/pdftext.js, window.VaultPdf — no library), so the Windows apps build the very same text items and therefore the
 * same lines (utils/vault.js pdfText) and codes as the portal and the shared cases (backup-code-vectors.json
 * "pdfText" / "pdfFiles"). Runs in the main process on bytes in memory: no file is written, nothing is sent.
 * textItems(bytes) → Promise<{ items, pages } | { error }> reads:
 *   - the objects of the file (also those in object streams, also after incremental updates), the page tree, each
 *     page's content streams and the Form XObjects it draws (FlateDecode through DecompressionStream — global in
 *     Node ≥ 18 and Electron —, ASCIIHex, ASCII85, PNG predictors);
 *   - the text operators (BT/ET, Tf, Td/TD/Tm/T*, Tc/Tw/Tz/TL/Ts, Tj/TJ/'/") with the transformation matrices, so each
 *     shown string becomes an item { str, x, y, w, h, page } in user space (x to the right, y up);
 *   - characters through the font's ToUnicode CMap, else its encoding (WinAnsi / Standard / MacRoman base and
 *     Differences, glyph names a–z, digits, uniXXXX), widths from Widths / W (Type0) for the positions.
 * Not read: encrypted PDFs ({ error: 'encrypted' }), scans (pictures without a text layer: no items — the dialog
 * says so, no OCR), forms, annotations. Limits: 5 MB, 50 pages, 20 000 items, 16 MB decoded, 2 000 000 operators.
 * Keep it in step with the plugin's ui/pdftext.js (the same code, only CommonJS here).
 */

const { DecompressionStream } = globalThis.DecompressionStream ? globalThis : require('node:stream/web');

var MAX_BYTES = 5 * 1024 * 1024;
var MAX_PAGES = 50;
var MAX_ITEMS = 20000;
var MAX_DECODED = 16 * 1024 * 1024;
var MAX_OPS = 2000000;

function Name(n) { this.n = n; }
function Ref(num) { this.num = num; }
function Str(s) { this.s = s; }
function Op(o) { this.op = o; }

var isName = function (v, n) { return v instanceof Name && (n === undefined || v.n === n); };
var isDict = function (v) { return !!v && typeof v === 'object' && !Array.isArray(v) && !(v instanceof Name) && !(v instanceof Ref) && !(v instanceof Str) && !(v instanceof Op); };
var isWs = function (c) { return c === 0 || c === 9 || c === 10 || c === 12 || c === 13 || c === 32; };
var isDelim = function (c) { return c === 40 || c === 41 || c === 60 || c === 62 || c === 91 || c === 93 || c === 123 || c === 125 || c === 47 || c === 37; };

/** Bytes → a string of one char per byte (offsets stay the same). */
function binary(bytes) {
  var out = '';
  for (var i = 0; i < bytes.length; i += 8192) out += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(bytes.length, i + 8192)));
  return out;
}

// ── tokens and objects ───────────────────────────────────

function Lexer(s, pos) { this.s = s; this.p = pos || 0; }
Lexer.prototype.skip = function () {
  var s = this.s;
  for (;;) {
    var c = s.charCodeAt(this.p);
    if (isWs(c)) { this.p++; continue; }
    if (c === 37) { while (this.p < s.length && s.charCodeAt(this.p) !== 10 && s.charCodeAt(this.p) !== 13) this.p++; continue; }
    return;
  }
};
Lexer.prototype.token = function () {
  this.skip();
  var s = this.s;
  if (this.p >= s.length) return null;
  var c = s.charCodeAt(this.p);
  if (c === 40) return { t: 'str', v: this.literal() };
  if (c === 60) {
    if (s.charCodeAt(this.p + 1) === 60) { this.p += 2; return { t: '<<' }; }
    return { t: 'str', v: this.hex() };
  }
  if (c === 62) { this.p += s.charCodeAt(this.p + 1) === 62 ? 2 : 1; return { t: '>>' }; }
  if (c === 91 || c === 93 || c === 123 || c === 125) { this.p++; return { t: String.fromCharCode(c) }; }
  if (c === 41) { this.p++; return { t: 'kw', v: ')' }; }
  if (c === 47) {
    this.p++;
    var start = this.p;
    while (this.p < s.length && !isWs(s.charCodeAt(this.p)) && !isDelim(s.charCodeAt(this.p))) this.p++;
    return { t: 'name', v: s.slice(start, this.p).replace(/#([0-9a-fA-F]{2})/g, function (_, h) { return String.fromCharCode(parseInt(h, 16)); }) };
  }
  var b = this.p;
  while (this.p < s.length && !isWs(s.charCodeAt(this.p)) && !isDelim(s.charCodeAt(this.p))) this.p++;
  var w = s.slice(b, this.p);
  if (/^[+-]?(?:\d+(?:\.\d*)?|\.\d+)$/.test(w)) return { t: 'num', v: Number(w) };
  return { t: 'kw', v: w };
};
Lexer.prototype.literal = function () {
  var s = this.s;
  var depth = 0;
  var out = '';
  this.p++;
  while (this.p < s.length) {
    var ch = s.charAt(this.p++);
    if (ch === '\\') {
      var n = s.charAt(this.p++);
      var map = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', '(': '(', ')': ')', '\\': '\\' };
      if (Object.prototype.hasOwnProperty.call(map, n)) out += map[n];
      else if (/[0-7]/.test(n)) {
        var oct = n;
        while (oct.length < 3 && /[0-7]/.test(s.charAt(this.p))) oct += s.charAt(this.p++);
        out += String.fromCharCode(parseInt(oct, 8) & 0xff);
      } else if (n === '\r') { if (s.charAt(this.p) === '\n') this.p++; }
      else if (n !== '\n') out += n;
    } else if (ch === '(') { depth++; out += ch; }
    else if (ch === ')') { if (depth === 0) break; depth--; out += ch; }
    else out += ch;
  }
  return out;
};
Lexer.prototype.hex = function () {
  var s = this.s;
  this.p++;
  var end = s.indexOf('>', this.p);
  if (end < 0) end = s.length;
  var h = s.slice(this.p, end).replace(/[^0-9a-fA-F]/g, '');
  this.p = end + 1;
  if (h.length % 2) h += '0';
  var out = '';
  for (var i = 0; i < h.length; i += 2) out += String.fromCharCode(parseInt(h.substr(i, 2), 16));
  return out;
};

/** A token → its value (arrays and dictionaries read on; refs "n g R" only where refs is set). */
function parse(lx, tok, refs, depth) {
  if (!tok) return null;
  if ((depth || 0) > 64) throw new Error('deep');
  var d = (depth || 0) + 1;
  switch (tok.t) {
    case 'num': {
      if (refs && Number.isInteger(tok.v) && tok.v >= 0) {
        var save = lx.p;
        var t2 = lx.token();
        if (t2 && t2.t === 'num' && Number.isInteger(t2.v)) {
          var t3 = lx.token();
          if (t3 && t3.t === 'kw' && t3.v === 'R') return new Ref(tok.v);
        }
        lx.p = save;
      }
      return tok.v;
    }
    case 'name': return new Name(tok.v);
    case 'str': return new Str(tok.v);
    case '[': {
      var arr = [];
      for (;;) {
        var t = lx.token();
        if (!t || t.t === ']') return arr;
        arr.push(parse(lx, t, refs, d));
      }
    }
    case '<<': {
      var dict = Object.create(null);
      for (;;) {
        var k = lx.token();
        if (!k || k.t === '>>') return dict;
        if (k.t !== 'name') continue;
        var vt = lx.token();
        if (!vt || vt.t === '>>') return dict;
        dict[k.v] = parse(lx, vt, refs, d);
      }
    }
    case 'kw':
      if (tok.v === 'true') return true;
      if (tok.v === 'false') return false;
      if (tok.v === 'null') return null;
      return new Op(tok.v);
    default: return new Op(tok.t);
  }
}

// ── filters ──────────────────────────────────────────────

function concat(chunks, total) {
  var out = new Uint8Array(total);
  var at = 0;
  chunks.forEach(function (c) { out.set(c, at); at += c.length; });
  return out;
}

/** zlib (or raw) deflate → bytes; what came out before an error (junk after the end) is kept. */
function inflate(bytes, raw) {
  var DS = DecompressionStream;
  if (typeof DS !== 'function') return Promise.resolve(null);
  var ds;
  try { ds = new DS(raw ? 'deflate-raw' : 'deflate'); } catch (e) { return Promise.resolve(null); }
  var writer = ds.writable.getWriter();
  var reader = ds.readable.getReader();
  var chunks = [];
  var total = 0;
  writer.write(bytes).catch(function () {});
  writer.close().catch(function () {});
  function pump() {
    return reader.read().then(function (r) {
      if (r.done) return null;
      chunks.push(r.value);
      total += r.value.length;
      if (total > MAX_DECODED) throw new Error('too_large');
      return pump();
    });
  }
  return pump().catch(function (e) { if (e && e.message === 'too_large') throw e; }).then(function () { return total ? concat(chunks, total) : null; });
}

function asciiHex(b) {
  var h = binary(b).replace(/>[\s\S]*$/, '').replace(/[^0-9a-fA-F]/g, '');
  if (h.length % 2) h += '0';
  var out = new Uint8Array(h.length / 2);
  for (var i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

function ascii85(b) {
  var s = binary(b).replace(/~>[\s\S]*$/, '').replace(/^<~/, '').replace(/\s+/g, '');
  var out = [];
  var group = [];
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c === 122 && !group.length) { out.push(0, 0, 0, 0); continue; }
    if (c < 33 || c > 117) continue;
    group.push(c - 33);
    if (group.length === 5) {
      var v = (((group[0] * 85 + group[1]) * 85 + group[2]) * 85 + group[3]) * 85 + group[4];
      out.push((v >>> 24) & 255, (v >>> 16) & 255, (v >>> 8) & 255, v & 255);
      group = [];
    }
  }
  if (group.length > 1) {
    var n = group.length;
    while (group.length < 5) group.push(84);
    var w = (((group[0] * 85 + group[1]) * 85 + group[2]) * 85 + group[3]) * 85 + group[4];
    var tail = [(w >>> 24) & 255, (w >>> 16) & 255, (w >>> 8) & 255, w & 255];
    for (var k = 0; k < n - 1; k++) out.push(tail[k]);
  }
  return Uint8Array.from(out);
}

/** PNG predictors (10–15) of a FlateDecode stream (object streams written with them). */
function unpredict(b, parms) {
  var pred = parms && typeof parms.Predictor === 'number' ? parms.Predictor : 1;
  if (pred < 10) return b;
  var colors = typeof parms.Colors === 'number' ? parms.Colors : 1;
  var bpc = typeof parms.BitsPerComponent === 'number' ? parms.BitsPerComponent : 8;
  var cols = typeof parms.Columns === 'number' ? parms.Columns : 1;
  var bpp = Math.max(1, Math.ceil(colors * bpc / 8));
  var row = Math.ceil(colors * bpc * cols / 8);
  var out = new Uint8Array(Math.floor(b.length / (row + 1)) * row);
  var prev = new Uint8Array(row);
  for (var r = 0, at = 0; at + row + 1 <= b.length; r++) {
    var type = b[at++];
    var cur = b.subarray(at, at + row);
    var dst = out.subarray(r * row, r * row + row);
    for (var i = 0; i < row; i++) {
      var left = i >= bpp ? dst[i - bpp] : 0;
      var up = prev[i];
      var ul = i >= bpp ? prev[i - bpp] : 0;
      var v = cur[i];
      if (type === 1) v += left;
      else if (type === 2) v += up;
      else if (type === 3) v += (left + up) >> 1;
      else if (type === 4) {
        var p = left + up - ul;
        var pa = Math.abs(p - left);
        var pb = Math.abs(p - up);
        var pc = Math.abs(p - ul);
        v += pa <= pb && pa <= pc ? left : pb <= pc ? up : ul;
      }
      dst[i] = v & 255;
    }
    prev = dst;
    at += row;
  }
  return out;
}

// ── the file ─────────────────────────────────────────────

function Doc(bytes) {
  this.bytes = bytes;
  this.s = binary(bytes);
  this.objects = new Map();   // num → { value, stream: { dict, start, end } | null }
  this.trailer = Object.create(null);
  this.decoded = new Map();   // num → Uint8Array | null
}

Doc.prototype.scan = function () {
  var s = this.s;
  var re = /(\d+)\s+(\d+)\s+obj\b/g;
  var m;
  while ((m = re.exec(s))) {
    var num = Number(m[1]);
    var lx = new Lexer(s, re.lastIndex);
    var value;
    try { value = parse(lx, lx.token(), true); } catch (e) { continue; }
    var stream = null;
    var after = lx.p;
    lx.skip();
    if (isDict(value) && s.substr(lx.p, 6) === 'stream') {
      var start = lx.p + 6;
      if (s.charAt(start) === '\r') start++;
      if (s.charAt(start) === '\n') start++;
      var len = typeof value.Length === 'number' ? value.Length : -1;
      var end = -1;
      if (len >= 0 && start + len <= s.length && /^\s*endstream/.test(s.substr(start + len, 24))) end = start + len;
      else {
        var e = s.indexOf('endstream', start);
        if (e < 0) e = s.length;
        end = e;
        if (s.charAt(end - 1) === '\n') end--;
        if (s.charAt(end - 1) === '\r') end--;
      }
      stream = { dict: value, start: start, end: end };
      after = end;
    }
    this.objects.set(num, { value: value, stream: stream });
    if (isDict(value) && isName(value.Type, 'XRef')) this.mergeTrailer(value);
    re.lastIndex = Math.max(re.lastIndex, after);
  }
  var at = 0;
  while ((at = s.indexOf('trailer', at)) >= 0) {
    var tl = new Lexer(s, at + 7);
    try {
      var t = parse(tl, tl.token(), true);
      if (isDict(t)) this.mergeTrailer(t);
    } catch (e2) { /* a broken trailer */ }
    at += 7;
  }
};
Doc.prototype.mergeTrailer = function (t) {
  var self = this;
  ['Root', 'Encrypt', 'Info'].forEach(function (k) { if (t[k] !== undefined) self.trailer[k] = t[k]; });
};

Doc.prototype.get = function (v) {
  var guard = 0;
  while (v instanceof Ref && guard++ < 16) {
    var o = this.objects.get(v.num);
    v = o ? o.value : null;
  }
  return v === undefined ? null : v;
};

/** The decoded bytes of a stream object (by its number), or null. */
Doc.prototype.stream = function (num) {
  var self = this;
  if (this.decoded.has(num)) return Promise.resolve(this.decoded.get(num));
  var o = this.objects.get(num);
  if (!o || !o.stream) return Promise.resolve(null);
  var dict = o.stream.dict;
  var filters = this.get(dict.Filter);
  var parms = this.get(dict.DecodeParms);
  var fl = filters == null ? [] : Array.isArray(filters) ? filters.map(function (f) { return self.get(f); }) : [filters];
  var pl = Array.isArray(parms) ? parms.map(function (p) { return self.get(p); }) : [parms];
  var data = this.bytes.subarray(o.stream.start, o.stream.end);
  var chain = Promise.resolve(data);
  fl.forEach(function (f, i) {
    chain = chain.then(function (b) {
      if (!b) return null;
      var n = f instanceof Name ? f.n : '';
      var p = isDict(pl[i]) ? pl[i] : null;
      if (n === 'FlateDecode' || n === 'Fl') {
        return inflate(b, false).then(function (x) { return x || inflate(b, true); }).then(function (x) { return x ? unpredict(x, p) : null; });
      }
      if (n === 'ASCIIHexDecode' || n === 'AHx') return asciiHex(b);
      if (n === 'ASCII85Decode' || n === 'A85') return ascii85(b);
      return null;
    });
  });
  return chain.then(function (b) { self.decoded.set(num, b); return b; }, function (e) { self.decoded.set(num, null); throw e; });
};

/** Objects inside object streams (PDF 1.5) that no plain object defines. */
Doc.prototype.expand = function () {
  var self = this;
  var list = [];
  this.objects.forEach(function (o, num) { if (o.stream && isName(o.stream.dict.Type, 'ObjStm')) list.push(num); });
  return list.reduce(function (p, num) {
    return p.then(function () {
      return self.stream(num).then(function (b) {
        if (!b) return;
        var dict = self.objects.get(num).stream.dict;
        var n = self.get(dict.N);
        var first = self.get(dict.First);
        if (typeof n !== 'number' || typeof first !== 'number') return;
        var s = binary(b);
        var lx = new Lexer(s, 0);
        var pairs = [];
        for (var i = 0; i < n; i++) {
          var a = lx.token();
          var c = lx.token();
          if (!a || !c || a.t !== 'num' || c.t !== 'num') break;
          pairs.push([a.v, c.v]);
        }
        pairs.forEach(function (pr) {
          if (self.objects.has(pr[0])) return;
          try {
            var ol = new Lexer(s, first + pr[1]);
            self.objects.set(pr[0], { value: parse(ol, ol.token(), true), stream: null });
          } catch (e) { /* skip it */ }
        });
        self.decoded.delete(num);
      });
    });
  }, Promise.resolve());
};

/** The pages in order: [{ dict, resources }] (inherited Resources). */
Doc.prototype.pages = function () {
  var self = this;
  var out = [];
  var seen = new Set();
  function walk(ref, inherited, depth) {
    if (out.length >= MAX_PAGES || depth > 32) return;
    if (ref instanceof Ref) { if (seen.has(ref.num)) return; seen.add(ref.num); }
    var node = self.get(ref);
    if (!isDict(node)) return;
    var res = node.Resources !== undefined ? node.Resources : inherited;
    var kids = self.get(node.Kids);
    if (Array.isArray(kids) && !isName(node.Type, 'Page')) { kids.forEach(function (k) { walk(k, res, depth + 1); }); return; }
    if (isName(node.Type, 'Page') || node.Contents !== undefined) out.push({ dict: node, resources: self.get(res) });
  }
  var root = this.get(this.trailer.Root);
  if (!isDict(root)) {
    this.objects.forEach(function (o) { if (!isDict(root) && isDict(o.value) && isName(o.value.Type, 'Catalog')) root = o.value; });
  }
  if (isDict(root)) walk(root.Pages, null, 0);
  if (!out.length) {
    var nums = Array.from(this.objects.keys()).sort(function (a, b) { return a - b; });
    nums.forEach(function (n) { var v = self.objects.get(n).value; if (out.length < MAX_PAGES && isDict(v) && isName(v.Type, 'Page')) out.push({ dict: v, resources: self.get(v.Resources) }); });
  }
  return out;
};

// ── fonts ────────────────────────────────────────────────

// Windows-1252 at 0x80–0x9F (the rest of WinAnsi is Latin-1)
var CP1252 = '\u20ac\ufffd\u201a\u0192\u201e\u2026\u2020\u2021\u02c6\u2030\u0160\u2039\u0152\ufffd\u017d\ufffd\ufffd\u2018\u2019\u201c\u201d\u2022\u2013\u2014\u02dc\u2122\u0161\u203a\u0153\ufffd\u017e\u0178';
var winAnsi = function (code) { return code >= 0x80 && code <= 0x9f ? CP1252.charAt(code - 0x80) : String.fromCharCode(code); };
var GLYPHS = {
  space: ' ', zero: '0', one: '1', two: '2', three: '3', four: '4', five: '5', six: '6', seven: '7', eight: '8', nine: '9',
  period: '.', comma: ',', colon: ':', semicolon: ';', hyphen: '-', minus: '-', endash: '\u2013', emdash: '\u2014', slash: '/',
  parenleft: '(', parenright: ')', bracketleft: '[', bracketright: ']', braceleft: '{', braceright: '}', at: '@', numbersign: '#',
  asterisk: '*', plus: '+', equal: '=', underscore: '_', quotesingle: "'", quotedbl: '"', quoteright: '\u2019', quoteleft: '\u2018',
  quotedblleft: '\u201c', quotedblright: '\u201d', question: '?', exclam: '!', ampersand: '&', percent: '%', dollar: '$',
  bullet: '\u2022', periodcentered: '\u00b7', less: '<', greater: '>', bar: '|', backslash: '\\', asciitilde: '~', grave: '`',
  adieresis: '\u00e4', odieresis: '\u00f6', udieresis: '\u00fc', Adieresis: '\u00c4', Odieresis: '\u00d6', Udieresis: '\u00dc',
  germandbls: '\u00df', eacute: '\u00e9', egrave: '\u00e8', agrave: '\u00e0', ccedilla: '\u00e7', section: '\u00a7', degree: '\u00b0',
  nbspace: ' ', uni00A0: ' ', check: '\u2713', checkmark: '\u2713', a20: '\u2714', a19: '\u2713',
};
function glyphUnicode(name) {
  if (!name) return null;
  var n = name.split('.')[0];
  if (/^[A-Za-z]$/.test(n)) return n;
  if (Object.prototype.hasOwnProperty.call(GLYPHS, n)) return GLYPHS[n];
  var m = /^uni((?:[0-9A-F]{4})+)$/.exec(n);
  if (m) return m[1].match(/.{4}/g).map(function (h) { return String.fromCharCode(parseInt(h, 16)); }).join('');
  m = /^u([0-9A-F]{4,6})$/.exec(n);
  if (m) { var cp = parseInt(m[1], 16); return cp <= 0x10ffff ? String.fromCodePoint(cp) : null; }
  return null;
}

/** A ToUnicode CMap's text → { bytes, map: Map(code → text) }. */
function parseCMap(s) {
  var lx = new Lexer(s, 0);
  var map = new Map();
  var lens = {};
  var utf16 = function (h) {
    var out = '';
    for (var i = 0; i + 1 < h.length; i += 2) out += String.fromCharCode((h.charCodeAt(i) << 8) | h.charCodeAt(i + 1));
    if (h.length === 1) out = String.fromCharCode(h.charCodeAt(0));
    return out;
  };
  var num = function (h) { var v = 0; for (var i = 0; i < h.length; i++) v = v * 256 + h.charCodeAt(i); return v; };
  var tok;
  var guard = 0;
  while ((tok = lx.token()) && guard++ < 200000) {
    if (tok.t !== 'kw') continue;
    var t;
    if (tok.v === 'begincodespacerange') {
      while ((t = lx.token()) && !(t.t === 'kw' && t.v === 'endcodespacerange')) {
        if (t.t === 'str') { lens[t.v.length] = (lens[t.v.length] || 0) + 1; lx.token(); }
      }
    } else if (tok.v === 'beginbfchar') {
      while ((t = lx.token()) && !(t.t === 'kw' && t.v === 'endbfchar')) {
        if (t.t !== 'str') continue;
        var dst = lx.token();
        lens[t.v.length] = lens[t.v.length] || 0;
        if (dst && dst.t === 'str') map.set(num(t.v), utf16(dst.v));
        else if (dst && dst.t === 'name') map.set(num(t.v), glyphUnicode(dst.v) || '');
      }
    } else if (tok.v === 'beginbfrange') {
      while ((t = lx.token()) && !(t.t === 'kw' && t.v === 'endbfrange')) {
        if (t.t !== 'str') continue;
        var hi = lx.token();
        var d = lx.token();
        if (!hi || hi.t !== 'str' || !d) continue;
        var lo = num(t.v);
        var top = Math.min(num(hi.v), lo + 65535);
        lens[t.v.length] = lens[t.v.length] || 0;
        if (d.t === 'str') {
          var base = utf16(d.v);
          var last = base.charCodeAt(base.length - 1);
          for (var c = lo; c <= top; c++) map.set(c, base.slice(0, -1) + String.fromCharCode(last + (c - lo)));
        } else if (d.t === '[') {
          var arr = parse(lx, d, false);
          for (var k = 0; k < arr.length && lo + k <= top; k++) if (arr[k] instanceof Str) map.set(lo + k, utf16(arr[k].s));
        }
      }
    }
  }
  var keys = Object.keys(lens).map(Number);
  var bytes = keys.length ? keys.sort(function (a, b) { return (lens[b] - lens[a]) || (b - a); })[0] : 0;
  return { bytes: bytes, map: map };
}

/** A font dictionary → { bytes, text(code), width(code) } (width in text space units per 1 of font size). */
Doc.prototype.font = function (ref, cache) {
  var self = this;
  var key = ref instanceof Ref ? 'r' + ref.num : null;
  if (key && cache.has(key)) return Promise.resolve(cache.get(key));
  var f = this.get(ref);
  if (!isDict(f)) return Promise.resolve(null);
  var sub = isName(f.Subtype) ? f.Subtype.n : '';
  var type0 = sub === 'Type0';
  var tu = f.ToUnicode instanceof Ref ? this.stream(f.ToUnicode.num) : Promise.resolve(null);
  return tu.then(function (b) {
    var cmap = b ? parseCMap(binary(b)) : null;
    var font = { bytes: type0 ? 2 : 1, map: cmap ? cmap.map : null, enc: null, widths: null, dw: type0 ? 1000 : 500, scale: 0.001 };
    if (cmap && cmap.bytes && (type0 || cmap.bytes === 1)) font.bytes = type0 ? cmap.bytes : 1;
    if (type0) {
      var desc = self.get(f.DescendantFonts);
      var cid = Array.isArray(desc) ? self.get(desc[0]) : null;
      if (isDict(cid)) {
        if (typeof self.get(cid.DW) === 'number') font.dw = self.get(cid.DW);
        var w = self.get(cid.W);
        if (Array.isArray(w)) {
          var widths = new Map();
          for (var i = 0; i < w.length && widths.size < 70000;) {
            var first = self.get(w[i]);
            var next = self.get(w[i + 1]);
            if (Array.isArray(next)) { next.forEach(function (x, j) { widths.set(first + j, self.get(x)); }); i += 2; }
            else { var wv = self.get(w[i + 2]); for (var c = first; c <= next && c - first < 70000; c++) widths.set(c, wv); i += 3; }
          }
          font.widths = widths;
        }
      }
    } else {
      var fc = self.get(f.FirstChar);
      var ws = self.get(f.Widths);
      if (typeof fc === 'number' && Array.isArray(ws)) {
        var wm = new Map();
        ws.forEach(function (x, j) { wm.set(fc + j, self.get(x)); });
        font.widths = wm;
      }
      var fd = self.get(f.FontDescriptor);
      if (isDict(fd) && typeof self.get(fd.MissingWidth) === 'number') font.dw = self.get(fd.MissingWidth);
      if (sub === 'Type3') {
        var fm = self.get(f.FontMatrix);
        if (Array.isArray(fm) && typeof fm[0] === 'number') font.scale = fm[0];
      }
      var enc = self.get(f.Encoding);
      var diffs = isDict(enc) ? self.get(enc.Differences) : null;
      if (Array.isArray(diffs)) {
        var table = new Map();
        var code = 0;
        diffs.forEach(function (x) {
          var v = self.get(x);
          if (typeof v === 'number') code = v;
          else if (v instanceof Name) { var u = glyphUnicode(v.n); if (u !== null) table.set(code, u); code++; }
        });
        font.enc = table;
      }
    }
    if (key) cache.set(key, font);
    return font;
  });
};

function fontText(font, code) {
  if (font.map && font.map.has(code)) return font.map.get(code);
  if (font.bytes === 1) {
    if (font.enc && font.enc.has(code)) return font.enc.get(code);
    return code < 32 ? '' : winAnsi(code);
  }
  return '\ufffd';
}
function fontWidth(font, code) {
  var w = font.widths && font.widths.has(code) ? font.widths.get(code) : font.dw;
  return (typeof w === 'number' ? w : font.dw) * font.scale;
}

// ── content streams ──────────────────────────────────────

var mul = function (m, n) {
  return [m[0] * n[0] + m[1] * n[2], m[0] * n[1] + m[1] * n[3], m[2] * n[0] + m[3] * n[2], m[2] * n[1] + m[3] * n[3], m[4] * n[0] + m[5] * n[2] + n[4], m[4] * n[1] + m[5] * n[3] + n[5]];
};
var ID = [1, 0, 0, 1, 0, 0];

/** Fonts and Form XObjects a page draws (decoded ahead, so the content runs without waiting). */
Doc.prototype.prepare = function (resources, cache, depth) {
  var self = this;
  var res = this.get(resources);
  if (!isDict(res) || depth > 4) return Promise.resolve();
  var fonts = this.get(res.Font);
  var xobjs = this.get(res.XObject);
  var jobs = [];
  if (isDict(fonts)) Object.keys(fonts).forEach(function (k) { jobs.push(self.font(fonts[k], cache)); });
  if (isDict(xobjs)) {
    Object.keys(xobjs).forEach(function (k) {
      var r = xobjs[k];
      if (!(r instanceof Ref)) return;
      var o = self.objects.get(r.num);
      if (!o || !o.stream || !isName(o.stream.dict.Subtype, 'Form') || cache.has('x' + r.num)) return;
      cache.set('x' + r.num, null);
      jobs.push(self.stream(r.num).then(function (b) {
        cache.set('x' + r.num, b);
        return self.prepare(o.stream.dict.Resources !== undefined ? o.stream.dict.Resources : res, cache, depth + 1);
      }));
    });
  }
  return Promise.all(jobs).then(function () {});
};

/** Runs a content stream → pushes text items. */
Doc.prototype.run = function (content, resources, ctm0, page, cache, out, depth) {
  var self = this;
  var res = this.get(resources);
  var fonts = isDict(res) ? this.get(res.Font) : null;
  var xobjs = isDict(res) ? this.get(res.XObject) : null;
  var gs = { ctm: ctm0.slice(), font: null, fs: 0, tc: 0, tw: 0, th: 1, tl: 0, rise: 0 };
  var stack = [];
  var tm = ID.slice();
  var tlm = ID.slice();
  var lx = new Lexer(content, 0);
  var args = [];
  var count = 0;
  function td(tx, ty) { tlm = mul([1, 0, 0, 1, tx, ty], tlm); tm = tlm.slice(); }
  function origin() {
    var m = mul([gs.fs * gs.th, 0, 0, gs.fs, 0, gs.rise], mul(tm, gs.ctm));
    return { x: m[4], y: m[5] };
  }
  var item = null;
  function flush() {
    if (item && item.str.trim() && out.length < MAX_ITEMS) {
      var end = origin();
      var m = mul(tm, gs.ctm);
      out.push({ str: item.str, x: item.x, y: item.y, w: Math.abs(end.x - item.x), h: Math.abs(gs.fs) * Math.hypot(m[2], m[3]) || Math.abs(gs.fs), page: page });
    }
    item = null;
  }
  function show(bytes) {
    var f = gs.font;
    if (!f) return;
    if (!item) { var o = origin(); item = { str: '', x: o.x, y: o.y }; }
    var n = f.bytes || 1;
    for (var i = 0; i + n <= bytes.length; i += n) {
      var code = 0;
      for (var j = 0; j < n; j++) code = code * 256 + bytes.charCodeAt(i + j);
      item.str += fontText(f, code);
      var tx = (fontWidth(f, code) * gs.fs + gs.tc + (n === 1 && code === 32 ? gs.tw : 0)) * gs.th;
      tm = mul([1, 0, 0, 1, tx, 0], tm);
    }
  }
  function adjust(v) {
    var em = -v / 1000;
    // a gap of a blank or more: a new item (VaultLogic.pdfText makes a blank or a new column of it)
    if (em >= 0.15) flush();
    tm = mul([1, 0, 0, 1, em * gs.fs * gs.th, 0], tm);
  }
  var tok;
  while ((tok = lx.token())) {
    if (++count > MAX_OPS) break;
    var v = parse(lx, tok, false);
    if (!(v instanceof Op)) { args.push(v); if (args.length > 64) args.shift(); continue; }
    var a = args;
    args = [];
    var num = function (i) { return typeof a[i] === 'number' ? a[i] : 0; };
    switch (v.op) {
      case 'q': stack.push({ ctm: gs.ctm.slice(), font: gs.font, fs: gs.fs, tc: gs.tc, tw: gs.tw, th: gs.th, tl: gs.tl, rise: gs.rise }); break;
      case 'Q': flush(); if (stack.length) gs = stack.pop(); break;
      case 'cm': if (a.length >= 6) gs.ctm = mul([num(0), num(1), num(2), num(3), num(4), num(5)], gs.ctm); break;
      case 'BT': flush(); tm = ID.slice(); tlm = ID.slice(); break;
      case 'ET': flush(); break;
      case 'Tf': {
        flush();
        var fr = isDict(fonts) && a[0] instanceof Name ? fonts[a[0].n] : null;
        gs.font = fr instanceof Ref ? cache.get('r' + fr.num) || null : null;
        gs.fs = num(1);
        break;
      }
      case 'Tc': gs.tc = num(0); break;
      case 'Tw': gs.tw = num(0); break;
      case 'Tz': gs.th = num(0) / 100; break;
      case 'TL': gs.tl = num(0); break;
      case 'Ts': gs.rise = num(0); break;
      case 'Td': flush(); td(num(0), num(1)); break;
      case 'TD': flush(); gs.tl = -num(1); td(num(0), num(1)); break;
      case 'Tm': flush(); tlm = [num(0), num(1), num(2), num(3), num(4), num(5)]; tm = tlm.slice(); break;
      case 'T*': flush(); td(0, -gs.tl); break;
      case 'Tj': if (a[0] instanceof Str) show(a[0].s); break;
      case "'": flush(); td(0, -gs.tl); if (a[0] instanceof Str) show(a[0].s); break;
      case '"': flush(); gs.tw = num(0); gs.tc = num(1); td(0, -gs.tl); if (a[2] instanceof Str) show(a[2].s); break;
      case 'TJ':
        (Array.isArray(a[0]) ? a[0] : []).forEach(function (x) {
          if (x instanceof Str) show(x.s);
          else if (typeof x === 'number') adjust(x);
        });
        break;
      case 'Do': {
        flush();
        var xr = isDict(xobjs) && a[0] instanceof Name ? xobjs[a[0].n] : null;
        var data = xr instanceof Ref ? cache.get('x' + xr.num) : null;
        if (data && depth < 4) {
          var xo = self.objects.get(xr.num).stream.dict;
          var mx = self.get(xo.Matrix);
          var m6 = Array.isArray(mx) && mx.length === 6 ? mx.map(function (x) { return typeof x === 'number' ? x : 0; }) : ID;
          self.run(binary(data), xo.Resources !== undefined ? xo.Resources : resources, mul(m6, gs.ctm), page, cache, out, depth + 1);
        }
        break;
      }
      case 'ID': {
        // an inline picture: its bytes up to "EI"
        var s = lx.s;
        var p = lx.p + 1;
        var re = /\sEI(?=[\s]|$)/g;
        re.lastIndex = p;
        var hit = re.exec(s);
        lx.p = hit ? hit.index + 3 : s.length;
        break;
      }
      default: break;
    }
  }
  flush();
};

/**
 * bytes (Uint8Array / ArrayBuffer) → Promise<{ items: [{ str, x, y, w, h, page }], pages }> or { error: 'not_pdf' |
 * 'too_large' | 'encrypted' | 'unreadable' }. No items: no text layer (a scan).
 */
function textItems(input) {
  var bytes = input instanceof Uint8Array ? input : new Uint8Array(input || 0);
  if (bytes.length > MAX_BYTES) return Promise.resolve({ error: 'too_large' });
  if (binary(bytes.subarray(0, 1024)).indexOf('%PDF-') < 0) return Promise.resolve({ error: 'not_pdf' });
  var doc = new Doc(bytes);
  return Promise.resolve().then(function () {
    doc.scan();
    if (doc.trailer.Encrypt !== undefined && doc.trailer.Encrypt !== null) return { error: 'encrypted' };
    return doc.expand().then(function () {
      var pages = doc.pages();
      var cache = new Map();
      var items = [];
      return pages.reduce(function (p, pg, i) {
        return p.then(function () {
          return doc.prepare(pg.resources, cache, 0).then(function () {
            var contents = doc.get(pg.dict.Contents);
            var refs = Array.isArray(contents) ? contents : [pg.dict.Contents];
            return Promise.all(refs.map(function (r) { return r instanceof Ref ? doc.stream(r.num) : Promise.resolve(null); })).then(function (parts) {
              var text = parts.filter(Boolean).map(binary).join('\n');
              doc.run(text, pg.resources, ID, i + 1, cache, items, 0);
            });
          });
        });
      }, Promise.resolve()).then(function () { return { items: items, pages: pages.length }; });
    });
  }).catch(function (e) {
    return { error: e && e.message === 'too_large' ? 'too_large' : 'unreadable' };
  }).finally(function () {
    doc.decoded.clear();
    doc.objects.clear();
    doc.s = '';
  });
}

module.exports = { textItems, MAX_BYTES };
