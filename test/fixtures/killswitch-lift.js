'use strict';

// The way out of test/killswitch.win.test.js: sets the firewall policy back and removes the rules of the kill switch, with
// commands of its own and nothing of the code under test.
//
//   node killswitch-lift.js <seconds> <policy>   waits, then lifts; <policy>: {"domain":"blockinbound,allowoutbound",…}

const { spawnSync } = require('node:child_process');

function lift(policy) {
  const run = (file, args) => spawnSync(file, args, { encoding: 'utf8', windowsHide: true, timeout: 60000 });
  for (const [profile, value] of Object.entries(policy)) run('netsh', ['advfirewall', 'set', `${profile}profile`, 'firewallpolicy', value]);
  run('powershell', ['-NoProfile', '-NonInteractive', '-Command', "Get-NetFirewallRule -DisplayName 'GateControl_*KS_*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule"]);
}

module.exports = { lift };

if (require.main === module) {
  const [seconds, policy] = process.argv.slice(2);
  setTimeout(() => lift(JSON.parse(policy)), Number(seconds) * 1000);
}
