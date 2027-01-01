'use strict';

// What the kill switch tells Windows from switching on to cleaning up after a crash. test/killswitch-system.test.js runs it
// through src/system and compares with killswitch-calls.json. That file was written by running this scenario with the class
// as it was before src/system; change it only when the commands are meant to change. Since then: „enable again“ looks
// whether policy and rules are still as set.

const { FakeFirewall } = require('./fake-firewall');

const USER_POLICY = { domain: 'blockinbound,allowoutbound', private: 'allowinbound,allowoutbound', public: 'blockinboundalways,allowoutbound' };
const config = (endpoint) => `[Interface]\nPrivateKey = aaaa\nAddress = 10.8.0.5/32\nDNS = 10.8.0.1\n\n[Peer]\nPublicKey = bbbb\nEndpoint = ${endpoint}\nAllowedIPs = 0.0.0.0/0\n`;
const parts = {
  otherEditionPresent: async () => false,
  networkInterfaces: () => ({ Ethernet: [{ address: '198.51.100.7', netmask: '255.255.255.0', family: 'IPv4', internal: false }] }),
  dnsLookup: async () => [{ address: '203.0.113.10', family: 4 }, { address: '203.0.113.11', family: 4 }],
};

/** @param {(edition: string, netsh: Function, config: string) => { enable, disable, recover }} make - a new app each time */
async function scenario(make) {
  const all = {};
  for (const [edition, endpoint] of [['pro', '203.0.113.10:51820'], ['community', 'vpn.example.com:443']]) {
    const fw = new FakeFirewall(USER_POLICY);
    const take = (name) => { all[`${edition}: ${name}`] = fw.calls.splice(0).map((c) => c.join(' ')); };
    const first = make(edition, fw.netsh, config(endpoint));
    await first.recover(false);
    take('start');
    await first.enable();
    take('enable');
    await first.enable();
    take('enable again');
    await first.disable();
    take('disable');
    await first.enable();
    fw.calls.length = 0;
    const second = make(edition, fw.netsh, config(endpoint)); // the first is gone without a word
    await second.recover(false);
    take('start after a crash');
    await second.disable();
    take('disable, nothing active');
  }
  return all;
}

module.exports = { scenario, parts };
