'use strict';

/**
 * GateControl – names of files from a device, made harmless for Windows (no network, no access to the disk)
 *
 *   windowsName(name)          → { name, changed }: always one single name, never a path
 *   fitName(name, max, extra)  the name in at most `max` units, its ending stays; extra („ (2)“) goes before the ending
 */

const NAME_MAX = 255; // UTF-16 units, NTFS
// what Windows forbids, what nobody sees and what turns the writing direction (photo<turn>gpj.exe)
const BAD_RE = /[<>:"/\\|?*]|[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}\ufff9-\ufffb]/gu;
// device names count with every ending, also „CON .txt“
const DEVICE_RE = /^(?:CON|PRN|AUX|NUL|CLOCK\$|CONIN\$|CONOUT\$|COM[0-9¹²³]|LPT[0-9¹²³])[ ]*(?:\.|$)/i;
// the Explorer acts on these when it only shows the folder (icons and libraries of other computers), or a click on them
// opens another place, installs something or changes the look without the question a program gets
const SHELL_RE = /\.(?:lnk|url|website|scf|local|library-ms|searchconnector-ms|search-ms|settingcontent-ms|appref-ms|application|theme|themepack|deskthemepack|pif|\{[0-9a-f-]{36}\})$/i;

/** Cut to `max` units without halving a character. */
function cut(s, max) {
  if (s.length <= max) return s;
  let out = s.slice(0, Math.max(0, max));
  if (/[\ud800-\udbff]$/.test(out)) out = out.slice(0, -1);
  return out;
}

/** The ending with its dot („.gz“), or ''. A name that only begins with a dot has none. */
function endingOf(name) {
  const at = name.lastIndexOf('.');
  return at > 0 && name.length - at <= 21 && !name.slice(at).includes(' ') ? name.slice(at) : '';
}

/** Dots and spaces at the end: Windows would drop them, and the name would be another one. */
const closeEnd = (s) => {
  let n = s.length;
  while (n > 0 && (s[n - 1] === '.' || s[n - 1] === ' ')) n -= 1;
  return s.slice(0, n) + '_'.repeat(s.length - n);
};

function fitName(name, max, extra = '') {
  const end = endingOf(name);
  const base = name.slice(0, name.length - end.length);
  const room = max - extra.length - end.length;
  if (base.length <= room) return base + extra + end;
  if (room < 1) return cut(base, Math.max(1, max - extra.length)) + extra;
  const short = cut(base, room);
  return (end || extra ? short : closeEnd(short)) + extra + end;
}

function windowsName(raw) {
  const given = typeof raw === 'string' ? raw : '';
  let s = closeEnd(given.replace(BAD_RE, '_'));
  if (!s.trim()) s = '_';
  if (DEVICE_RE.test(s)) s = '_' + s;
  if (SHELL_RE.test(s) || /^desktop\.ini$/i.test(s)) s += '.download';
  s = fitName(s, NAME_MAX);
  return { name: s, changed: s !== given };
}

module.exports = { windowsName, fitName, NAME_MAX };
