'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { networkAddresses } = require('../src/utils/network-addresses');

test('the networks of the PC, without the tunnel and without addresses that lead nowhere', () => {
  const interfaces = () => ({
    WLAN: [{ address: '192.0.2.10', internal: false }, { address: 'fe80::1', internal: false }],
    Ethernet: [{ address: '169.254.3.4', internal: false }],
    GateControl0: [{ address: '198.51.100.2', internal: false }],
    Loopback: [{ address: '127.0.0.1', internal: true }],
  });
  assert.deepEqual(networkAddresses({ interfaces }), ['WLAN 192.0.2.10']);
  assert.deepEqual(networkAddresses({ interfaces: () => null }), []);
});
