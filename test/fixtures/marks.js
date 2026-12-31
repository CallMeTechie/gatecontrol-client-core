'use strict';

// The mark „from the internet“ (utils/foreign-file.js): on Windows the real stream, elsewhere a file beside it
// („x.pdf:Zone.Identifier“). watchMarks() notes how large a file was when it got its mark.

const fs = require('node:fs');
const foreign = require('../../src/utils/foreign-file');

function watchMarks(cleanup) {
  const seen = [];
  const { writeFile } = fs.promises;
  const { platform } = foreign.host;
  foreign.host.platform = 'win32';
  fs.promises.writeFile = async (file, ...rest) => {
    if (typeof file === 'string' && file.endsWith(':Zone.Identifier')) {
      const own = file.slice(0, -':Zone.Identifier'.length);
      seen.push({ file: own, size: fs.statSync(own).size, text: String(rest[0]) });
      if (process.platform !== 'win32') return undefined; // no litter: tests count the files of a folder
    }
    return writeFile.call(fs.promises, file, ...rest);
  };
  cleanup.push(() => { fs.promises.writeFile = writeFile; foreign.host.platform = platform; });
  return seen;
}

/** Real Windows: the final file carries the mark. */
const reallyMarked = (file) => process.platform !== 'win32' || fs.readFileSync(`${file}:Zone.Identifier`, 'utf8') === foreign.ZONE;

module.exports = { watchMarks, reallyMarked };
