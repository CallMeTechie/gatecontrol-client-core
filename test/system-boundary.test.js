'use strict';

// What needs administrator rights goes through src/system. This test turns red when code elsewhere starts a program, changes
// firewall, routes, name resolution or the tunnel itself, or loads a module of src/system other than its entrance.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

const SRC = path.join(__dirname, '..', 'src');

// Not moved yet. Every step takes some away; none is added.
const TO_MOVE = [];
// Start programs, but change nothing for the whole PC.
const STAYS = {
  'services/editions.js': 'reads: is the other edition installed, does it run',
  'services/media-external.js': 'reads where VLC is, starts it',
  'services/user-files.js': 'its helper runs with the rights of the person',
  'support/collector.js': 'reads for the support bundle',
  'utils/machine-id.js': 'reads',
  'utils/reveal.js': 'the Explorer',
};
const NAMES_ONLY = {
  'services/remote-host.js': 'a word in its report to the server',
  'utils/autostart-task.js': 'the task of the app, started by the app',
};

// Exported as before until both apps use createSystem.
const UNTIL_THE_APPS = ['index.js: ./system/gatedrop-firewall', 'services/dns-policy.js: ../system/dns-policy', 'services/killswitch.js: ../system/killswitch',
  'services/rdp-allow.js: ../system/rdp-allow', 'services/rdp-session-firewall.js: ../system/rdp-session-firewall', 'services/updater.js: ../system/updater', 'services/windows-rdp-info.js: ../system/windows-rdp-info', 'services/wireguard-native.js: ../system/wireguard-native'];

const STARTS = /require\(\s*['"](?:node:)?child_process['"]\s*\)/;
const CHANGES = /\b(?:advfirewall|netsh|schtasks)\b|Net(?:Firewall|Route|IPAddress)|DnsClient|CreateIpForward|SetIpForward|WireGuard(?:Create|Set|Open)|Fwpm/;
const SYSTEM = /require\(\s*['"]((?:\.{1,2}\/)+(?:[\w-]+\/)*system(?:\/[\w./-]*)?)['"]\s*\)/g;

/** Without comments: what is said about a command is not a command. */
const code = (text) => text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');

function files(dir) {
  return fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => (e.isDirectory() ? files(path.join(dir, e.name)) : e.name.endsWith('.js') ? [path.join(dir, e.name)] : []));
}

const all = files(SRC).map((f) => ({ name: path.relative(SRC, f).split(path.sep).join('/'), text: code(fs.readFileSync(f, 'utf8')) }));
const outside = all.filter((f) => !f.name.startsWith('system/'));

describe('src/system is the only way to what needs administrator rights', () => {
  it('nothing else starts programs or changes the PC', () => {
    const known = new Set([...TO_MOVE, ...Object.keys(STAYS), ...Object.keys(NAMES_ONLY)]);
    assert.deepEqual(outside.filter((f) => STARTS.test(f.text) || CHANGES.test(f.text)).map((f) => f.name).filter((n) => !known.has(n)), []);
    assert.deepEqual(outside.filter((f) => f.name in STAYS && CHANGES.test(f.text)).map((f) => f.name), [], 'these only start programs');
    assert.deepEqual(outside.filter((f) => f.name in NAMES_ONLY && STARTS.test(f.text)).map((f) => f.name), [], 'these start nothing');
  });

  it('the lists name nothing that is gone', () => {
    const hit = new Set(outside.filter((f) => STARTS.test(f.text) || CHANGES.test(f.text)).map((f) => f.name));
    assert.deepEqual([...TO_MOVE, ...Object.keys(STAYS), ...Object.keys(NAMES_ONLY)].filter((n) => !hit.has(n)), []);
  });

  it('the modules of src/system are loaded only there', () => {
    const inner = outside.flatMap((f) => [...f.text.matchAll(SYSTEM)].filter((m) => !/(?:^|\/)system(?:\/index(?:\.js)?)?\/?$/.test(m[1])).map((m) => `${f.name}: ${m[1]}`));
    assert.deepEqual(inner.sort(), UNTIL_THE_APPS);
  });

  it('the patterns find what they are for', () => {
    for (const t of ["require('child_process')", 'require("node:child_process")']) assert.match(t, STARTS);
    for (const t of ["run('netsh', [])", 'New-NetFirewallRule', "Add-DnsClientNrptRule", 'WireGuardCreateAdapter']) assert.match(t, CHANGES);
    assert.equal([..."require('../system/lan-route')".matchAll(SYSTEM)].length, 1);
    assert.equal(code('/* netsh */ a // netsh\nb').includes('netsh'), false);
  });
});
