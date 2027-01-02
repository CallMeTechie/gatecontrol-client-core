'use strict';

// Beside test/vpn-service.win.test.js: its kill switch test shuts the whole machine in. Should the test hang just then, the runner
// is cut off as well, and nobody hears why. So a process of its own opens it again in any case: after a while (it then says what was
// running, and ends the test), or as soon as the test is gone.
//   node vpn-watchdog.js <pid of the test> <gc-vpn-probe.exe> <ms>

const { spawnSync } = require('node:child_process');

const [pid, probe, ms] = process.argv.slice(2);
const run = (exe, args) => { const r = spawnSync(exe, args, { encoding: 'utf8', timeout: 30000, windowsHide: true }); return `${r.stdout || ''}${r.stderr || ''}`.trim() || String(r.error?.code ?? r.status); };

/** Nothing stays shut, whoever is still there: the service first, or it would shut it again */
function open() {
  spawnSync('taskkill', ['/f', '/im', 'gc-vpn-service.exe'], { timeout: 30000 });
  console.log(`watchdog: ${run(probe, ['rescue'])}`);
}

// A test that ends in order ends this first. Gone without that: it was broken off, perhaps while everything was shut.
setInterval(() => {
  try { process.kill(Number(pid), 0); } catch {
    console.log('watchdog: the test is gone');
    open();
    process.exit(1);
  }
}, 2000);

setTimeout(() => {
  console.log(`watchdog: still running after ${ms} ms`);
  console.log(`watchdog: ${run(probe, ['rescue'])}`);
  // only programs the test starts
  console.log(run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', "Get-CimInstance Win32_Process | Where-Object { $_.Name -match '^(gc-vpn|wg-peer|netsh|sc|powershell|node)' } | ForEach-Object { '{0} {1} {2}' -f $_.ProcessId, $_.CreationDate, $_.CommandLine.Substring(0, [Math]::Min(300, $_.CommandLine.Length)) }"]));
  try { process.kill(Number(pid)); } catch { /* it has just ended */ }
  open();
  process.exit(1);
}, Number(ms));
