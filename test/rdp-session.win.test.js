'use strict';

// The rules of the sessions on a real Windows firewall (CI job "Kill-Switch (Windows-Firewall)", elevated runner): what "closed"
// means there. The rules let in only an address that is for documentation (192.0.2.1).

const { describe, it, after } = require('node:test');
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const RdpSessionFirewall = require('../src/system/rdp-session-firewall');

const skip = process.platform !== 'win32' ? 'Windows only' : process.env.GC_KS_REAL !== '1' ? 'set GC_KS_REAL=1 (elevated: adds and removes firewall rules)' : false;
const [A, B] = ['fw_abcdefghijklmnop', 'fw_bcdefghijklmnopq'];
const there = (key) => { try { execFileSync('netsh', ['advfirewall', 'firewall', 'show', 'rule', `name=GateControl RDP ${key}`]); return true; } catch { return false; } };

describe('the rules of the sessions, real firewall', { skip, timeout: 180000 }, () => {
  after(async () => { await new RdpSessionFirewall().closeAll(); });

  it('closed is closed, and one that is gone already is no error', async () => {
    const fw = new RdpSessionFirewall();
    await fw.open(A, '192.0.2.1');
    assert.equal(there(A), true);
    await fw.close(A);
    assert.equal(there(A), false);
    await fw.close(A);
    assert.equal(await fw.closeAll(), 0);
    await fw.open(A, '192.0.2.1');
    await fw.open(B, '192.0.2.1');
    assert.equal(await fw.closeAll(), 2);
    assert.deepEqual([there(A), there(B)], [false, false]);
  });

  it('what could not be removed is said', async () => {
    const real = new RdpSessionFirewall();
    await real.open(A, '192.0.2.1');
    const fw = new RdpSessionFirewall({
      netsh: async (args) => { if (args[2] === 'delete') throw Object.assign(new Error('no'), { code: 1 }); return real._netsh(args); },
      powershell: (script) => real._ps(script.replace('Remove-NetFirewallRule -Name $r.Name', '$null = $r.Name')),
    });
    await assert.rejects(fw.close(A), /still there/);
    await fw.close(B); // there is none of it
    assert.equal(await fw.closeAll(), null);
    await real.close(A);
    assert.equal(await real.closeAll(), 0);
  });
});
