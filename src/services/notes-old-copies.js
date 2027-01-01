'use strict';

const fs = require('fs');
const path = require('path');
const { removeTree } = require('../utils/remove-tree');

/**
 * Notizen: versions before kept the opened attachments of Tresor notebooks beside the ordinary ones, each in a folder
 * „a<number>-<random>“ of the temp folder. This removes the ones of a Tresor, and only those for which everything fits: the
 * server says that this very attachment is encrypted, its name and size are those of the file, and nobody has changed the file
 * since it was made. What is not certain stays.
 *
 * @param {object} o
 * @param {string} o.dir - the temp folder of Notizen
 * @param {(id: number) => Promise<object>} o.attachment - as the server has it
 * @param {() => Promise<{ id: string, keys: Map|null }[]>} o.vaults - the Tresore of the person; keys null: locked
 * @param {() => boolean} o.same - have the Tresore not been locked since this began? Else nothing more is decided
 * @param {(keys: Map, vaultId: string, cipher: string) => string} o.decryptName
 * @param {(size: number) => number} o.cipherSize - what a file of this size takes on the server
 * @param {(name: string|null) => string} o.fileName - the name the copy got
 * @returns {Promise<{ removed: number, left: number, open: number }>} left: nobody can say what they are (ordinary ones are
 *   not counted); open: not answered yet (no connection, locked), ask again later
 */
const NAME_RE = /^a([1-9]\d{0,14})-[0-9a-f]{8}$/;
const SLACK_MS = 10 * 1000; // from making the file to its last byte

async function clearOldCopies({ dir, attachment, vaults, same, decryptName, cipherSize, fileName }) {
  const out = { removed: 0, left: 0, open: 0 };
  let names = [];
  try { if (fs.lstatSync(dir).isDirectory()) names = fs.readdirSync(dir).filter((n) => NAME_RE.test(n)); } catch { /* there is none */ }
  let all = null;
  for (const name of names) {
    let a;
    try { a = await attachment(Number(NAME_RE.exec(name)[1])); } catch (err) {
      if (err && (err.status === 404 || err.status === 410)) out.left++; else out.open++;
      continue;
    }
    if (!a) { out.left++; continue; }
    if (a.encrypted === false) continue; // an ordinary one
    const file = onlyFile(path.join(dir, name));
    if (!file || a.encrypted !== true || !a.nameCipher || !(a.bytes > 0) || cipherSize(file.size) !== a.bytes || !unchanged(file)) { out.left++; continue; }

    let shown;
    let locked = false;
    try { all = all || await vaults(); } catch { out.open++; continue; }
    for (const v of all) {
      if (!v.keys) { locked = true; continue; }
      try { shown = decryptName(v.keys, v.id, a.nameCipher); break; } catch { /* of another one */ }
    }
    if (shown === undefined) { if (locked || !same()) out.open++; else out.left++; continue; }
    if (fileName(shown) !== file.name) { out.left++; continue; }
    // once more: asking took a while
    const now = onlyFile(path.join(dir, name));
    if (!now || now.size !== file.size || now.mtimeMs !== file.mtimeMs || now.ino !== file.ino) { out.left++; continue; }
    if (removeTree(path.dirname(dir), [path.basename(dir), name])) out.removed++; else out.open++; // a program holds it
  }
  return out;
}

/** The one file in this folder, when there is nothing else in it and neither is a link. */
function onlyFile(folder) {
  try {
    if (!fs.lstatSync(folder).isDirectory()) return null;
    const names = fs.readdirSync(folder);
    if (names.length !== 1) return null;
    const st = fs.lstatSync(path.join(folder, names[0]));
    return st.isFile() ? { name: names[0], size: st.size, ino: st.ino, mtimeMs: st.mtimeMs, birthtimeMs: st.birthtimeMs } : null;
  } catch { return null; }
}

const unchanged = ({ mtimeMs, birthtimeMs }) => birthtimeMs > 0 && mtimeMs <= birthtimeMs + SLACK_MS;

module.exports = { clearOldCopies };
