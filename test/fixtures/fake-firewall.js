'use strict';

// A Windows firewall in memory behind netsh advfirewall: for the kill-switch tests.

const assert = require('node:assert/strict');

const PROFILE_LABEL = { domain: 'Domain', private: 'Private', public: 'Public' };
const pretty = (v) => v.split(',').map(s => s
  .replace('blockinboundalways', 'BlockInboundAlways')
  .replace('blockinbound', 'BlockInbound')
  .replace('allowinbound', 'AllowInbound')
  .replace('allowoutbound', 'AllowOutbound')
  .replace('blockoutbound', 'BlockOutbound')
  .replace('notconfigured', 'NotConfigured')).join(',');

// Minimal netsh advfirewall simulator
class FakeFirewall {
  constructor(policy) {
    this.policy = { ...policy };
    this.rules = []; // { name, dir, args, off? }
    this.calls = [];
    this.failOn = null; // (args) => Error|null
  }

  netsh = async (args) => {
    this.calls.push(args);
    if (this.failOn) {
      const err = this.failOn(args);
      if (err) throw err;
    }
    const [ctx, verb, a, b, c] = args;
    assert.equal(ctx, 'advfirewall');
    if (verb === 'show' && a.endsWith('profile') && b === 'firewallpolicy') {
      const profile = a.replace('profile', '');
      return { stdout: `\n${PROFILE_LABEL[profile]} Profile Settings:\n----------------------------------------------------------------------\nFirewall Policy                       ${pretty(this.policy[profile])}\nOk.\n\n` };
    }
    if (verb === 'set' && a.endsWith('profile') && b === 'firewallpolicy') {
      this.policy[a.replace('profile', '')] = c;
      return { stdout: 'Ok.\n' };
    }
    if (verb === 'firewall' && a === 'add' && b === 'rule') {
      const name = args.find(x => x.startsWith('name=')).slice(5);
      const dir = args.find(x => x.startsWith('dir=')).slice(4);
      this.rules.push({ name, dir, args });
      return { stdout: 'Ok.\n' };
    }
    if (verb === 'firewall' && a === 'set' && b === 'rule') {
      const found = this.rules.filter(r => r.name === c.slice(5) && `dir=${r.dir}` === args[5]);
      assert.ok(found.length > 0 && args[6] === 'new' && args[7].startsWith('remoteip='), args.join(' '));
      for (const r of found) r.args = r.args.map(x => (x.startsWith('remoteip=') ? args[7] : x));
      return { stdout: 'Ok.\n' };
    }
    if (verb === 'firewall' && a === 'delete' && b === 'rule') {
      const name = c.slice(5);
      const before = this.rules.length;
      this.rules = this.rules.filter(r => r.name !== name);
      if (before === this.rules.length) {
        const err = new Error('No rules match the specified criteria.');
        err.stdout = '\nNo rules match the specified criteria.\n';
        throw err;
      }
      return { stdout: `\nDeleted ${before - this.rules.length} rule(s).\nOk.\n` };
    }
    if (verb === 'firewall' && a === 'show' && b === 'rule') {
      const sel = c.slice(5);
      const shown = sel === 'all' ? [
        { name: 'Core Networking - DHCP (DHCP-In)', dir: 'in' },
        ...this.rules,
      ] : this.rules.filter(r => r.name === sel);
      if (shown.length === 0) {
        const err = new Error('No rules match');
        err.stdout = 'No rules match the specified criteria.';
        throw err;
      }
      return { stdout: shown.map(r => `\nRule Name:                            ${r.name}\n----------------------------------------------------------------------\nEnabled:                              ${r.off ? 'No' : 'Yes'}\nDirection:                            ${r.dir === 'in' ? 'In' : 'Out'}\n`).join('') };
    }
    throw new Error(`unexpected netsh call: ${args.join(' ')}`);
  };

  ksRules() { return this.rules.filter(r => r.name.startsWith('GateControl_Pro_KS_')); }
}

module.exports = { FakeFirewall };
