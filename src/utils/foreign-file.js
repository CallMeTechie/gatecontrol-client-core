'use strict';

/**
 * GateControl – files that come from others (GateDrop, Mail, Chats, Notizen, Drive): names, types, the mark
 *
 *   stripHidden(name)          a name to save under: without characters that turn the writing direction or that nobody sees
 *   visibleName(name)          the same name to show: each of those characters as „�“
 *   unsafeToOpen(name, mime)   true: the app shows such a file in its folder or saves it, but does not open it
 *   openForeign(shell, file) the one way such a file is opened: checks the type of the very file handed on
 *   openFolder(shell, dir)     a folder in the Explorer, never a file
 *   shorten(name, max)         cut to a length without giving the name another ending
 *   openMarked(file)           a file for writing, marked „from the internet“ before the first byte → FileHandle
 *   markedStream(file)         the same as a writable stream
 *   fileStream(file)           a writable stream without the mark. All of them open the file first: what does not open rejects
 *                              here, instead of an 'error' on a stream nobody listens to yet
 *   closed(stream)             ends such a stream and waits until its file is closed: Windows renames and removes no open file
 *   writeMarked(file, data)    the same in one go
 *   markInternet(file)         a file that is already there
 *
 * The mark is Windows' Zone.Identifier (as browsers set it); it travels with a renamed file. File systems without
 * alternate streams (FAT, some shares) have no place for it: the file is written all the same.
 */

const fs = require('fs');
const path = require('path');

// ─── names ───

// C1 controls, soft hyphen, combining grapheme joiner, U+061C, fillers, zero width, direction marks / overrides / isolates,
// line and paragraph separators, invisible operators, BOM, interlinear marks, tags, lone surrogates. Not among them:
// U+200C / U+200D and the variation selectors, which Persian, Hindi and emoji need.
const HIDDEN = '[\\u0080-\\u009f\\u00ad\\u034f\\u061c\\u115f\\u1160\\u17b4\\u17b5\\u180e\\u200b\\u200e\\u200f\\u2028-\\u202e\\u2060-\\u206f\\u3164\\ufeff\\uffa0\\ufff9-\\ufffb\\u{e0000}-\\u{e007f}\\p{Cs}]';
// the flags of England, Scotland, Wales are a black flag and tags: these stay
const HIDDEN_RE = new RegExp(`(\\u{1f3f4}[\\u{e0030}-\\u{e0039}\\u{e0061}-\\u{e007a}]{2,6}\\u{e007f})|${HIDDEN}`, 'gu');

/** Also without the „�“ of visibleName(): the page hands back the name it shows. */
const stripHidden = (name) => String(name === null || name === undefined ? '' : name).replace(HIDDEN_RE, '$1').replace(/\ufffd/g, '');

/** For showing only; null and '' stay as they are. */
const visibleName = (name) => (typeof name === 'string' ? name.replace(HIDDEN_RE, (_, flag) => flag || '\ufffd') : name);

/**
 * A name in at most `max` units. A short ending stays; one that is too long to be one goes with every other dot, so that
 * nothing before it becomes the ending.
 */
function shorten(name, max) {
  if (name.length <= max) return name;
  const at = name.lastIndexOf('.');
  const end = at > 0 && name.length - at <= 20 ? name.slice(at) : '';
  const cut = name.slice(0, max - end.length).replace(/[\ud800-\udbff]$/, '');
  return end ? cut + end : cut.replace(/\./g, '_').trimEnd();
}

// ─── types ───

const words = (s) => s.trim().split(/\s+/);

const UNSAFE_EXT = new Set([
  // programs, installers, libraries
  ...words(`exe com bat cmd pif scr cpl msi msp mst msu msix msixbundle appx appxbundle appinstaller application appref-ms
    gadget dll sys drv ocx jar jnlp xbap xap air vsix ppkg diagcab diagcfg diagpkg msc msrcincident job
    eappx eappxbundle emsix emsixbundle app wcx cab webpnp printerexport`),
  // scripts
  ...words(`ps1 ps1xml ps2 ps2xml psm1 psd1 psc1 psc2 pssc psrc cdxml msh msh1 msh2 mshxml msh1xml msh2xml vb vbs vbe vbscript
    js jse mjs cjs ws wsf wsc wsh sct shb shs hta htc bas csx fsx py pyc pyo pyw pyz pyzw rb rbw pl pm sh bash zsh ksh csh fish
    command lua tcl php ahk au3 a3x`),
  // links, folders that are none, settings, connections
  ...words(`lnk url website webloc desklink mydocs mapimail zfsendtotarget scf library-ms search-ms searchconnector-ms
    settingcontent-ms theme themepack deskthemepack contact group reg inf ins isp udl rdp rdg ica wsb local manifest osd xrm-ms
    appcontent-ms asx prf pcd ops xnk`),
  // help and pages with script
  ...words('chm chw hlp html htm xhtml xht shtml mht mhtml svg svgz xml xsl xslt xaml swf'),
  // certificates: opening offers to install them
  ...words('cer crt der p7b pfx p12'),
  // disk images
  ...words('iso img vhd vhdx vhdset avhd avhdx udf isz vfd vmdk wim esd'),
  // Office with macros, add-ins, data connections, Access, OneNote
  ...words(`docm dotm wbk wll wiz xlsm xltm xlam xlsb xla xll xlm slk iqy oqy dqy rqy odc pptm potm ppam ppsm sldm ppa
    accda accdb accde accdr accdt accdu ade adp adn mda mdb mde mdn mdt mdw mdz maf mag mam maq mar mas mat mau mav maw one onepkg
    vsdm vssm vstm vsmacros pub oft`),
  // projects that run commands when they are opened
  ...words('sln csproj vbproj vcxproj fsproj jsproj sqlproj proj msbuild code-workspace'),
]);

const CLSID_RE = /\.\{[0-9a-f-]{36}\}$/i;

/** The ending Windows would go by, lower case ('' when none): „a.EXE. “, „.bat“ and „a.exe<invisible>“ count too. */
function endingOf(name) {
  // the end counts, however long the name; ZWJ, ZWNJ and variation selectors would hide an ending as well
  const s = stripHidden(name).replace(/[\u0000-\u001f\u007f\u200c\u200d\ufe00-\ufe0f]/g, '').replace(/^.*[\\/]/s, '');
  let end = s.length;
  while (end > 0 && (s[end - 1] === '.' || !s[end - 1].trim())) end -= 1;
  const at = s.lastIndexOf('.', end - 1);
  return at >= 0 && end > 0 ? s.slice(at + 1, end).trim().toLowerCase() : '';
}

const UNSAFE_MIME = new Set([
  'application/x-msdownload', 'application/x-ms-installer', 'text/html', 'image/svg+xml', 'application/javascript', 'text/javascript', 'application/hta',
]);

/** True when a file must not be opened directly (only saved or shown in its folder). */
function unsafeToOpen(fileName, mime) {
  if (UNSAFE_EXT.has(endingOf(fileName)) || CLSID_RE.test(stripHidden(fileName).trim())) return true;
  return UNSAFE_MIME.has(String(mime || '').toLowerCase());
}

// ─── opening ───

/**
 * Hands a file from others to its program → { ok: true } | { ok: false, code: 'unsafe' | 'open_failed', error }.
 * The type is checked on the path that is handed on, whatever was checked before.
 */
async function openForeign(shell, file, { mime = null } = {}) {
  // win32: both separators count
  if (unsafeToOpen(path.win32.basename(file), mime)) return { ok: false, code: 'unsafe', error: 'file type is not opened directly' };
  const err = await shell.openPath(file);
  return err ? { ok: false, code: 'open_failed', error: String(err) } : { ok: true };
}

/** A folder in the Explorer → { ok: true } | { ok: false, code: 'open_failed', error }. */
async function openFolder(shell, dir) {
  const st = await fs.promises.stat(dir).catch(() => null);
  if (!st || !st.isDirectory()) return { ok: false, code: 'open_failed', error: 'not a folder' };
  const err = await shell.openPath(dir);
  return err ? { ok: false, code: 'open_failed', error: String(err) } : { ok: true };
}

// ─── the mark ───

const ZONE = '[ZoneTransfer]\r\nZoneId=3\r\n'; // 3: internet. Neither address nor name of the server in it

/** The system the files lie on; tests set it. */
const host = { platform: process.platform };

/** Marks a file that is there → was it possible. A missing one is not created. */
async function markInternet(file) {
  if (host.platform !== 'win32') return false;
  try {
    await fs.promises.access(file);
    await fs.promises.writeFile(`${file}:Zone.Identifier`, ZONE);
    return true;
  } catch { return false; }
}

/** Opened first, marked then: creating over an existing file drops its alternate streams. */
async function openMarked(file, flags = 'w') {
  const h = await fs.promises.open(file, flags);
  await markInternet(file);
  return h;
}

/** Writable stream of a marked file; it owns the handle and closes it. */
async function markedStream(file, flags = 'w') {
  return (await openMarked(file, flags)).createWriteStream();
}

async function fileStream(file, flags = 'w') {
  return (await fs.promises.open(file, flags)).createWriteStream();
}

/** @param {import('stream').Writable} stream - written completely, or given up */
function closed(stream) {
  if (stream.closed) return Promise.resolve();
  return new Promise((r) => { stream.once('close', r).on('error', () => {}).destroy(); });
}

async function writeMarked(file, data) {
  const h = await openMarked(file);
  try { await h.writeFile(data); } finally { await h.close(); }
}

module.exports = { stripHidden, visibleName, shorten, unsafeToOpen, openForeign, openFolder, endingOf, UNSAFE_EXT, markInternet, openMarked, markedStream, fileStream, closed, writeMarked, ZONE, host };
