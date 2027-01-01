'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const ServerAddress = require('../src/system/server-address');
const KillSwitch = require('../src/system/killswitch');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const answer = (...ips) => async () => ips.map((address) => ({ address, family: 4 }));
const silent = () => new Promise(() => {});
const broken = async () => { throw Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' }); };

describe('the addresses of the VPN server', () => {
  it('asked anew each time; without an answer the last ones of this name count', async () => {
    const a = new ServerAddress({ log, file: null, limitMs: 20, lookup: answer('203.0.113.10') });
    assert.deepEqual(await a.of('vpn.example.com'), ['203.0.113.10']);
    a.lookup = answer('203.0.113.11', '203.0.113.12');
    assert.deepEqual(await a.of('vpn.example.com'), ['203.0.113.11', '203.0.113.12']);
    for (const lookup of [broken, silent]) {
      a.lookup = lookup;
      assert.deepEqual(await a.of('vpn.example.com'), ['203.0.113.11', '203.0.113.12']);
    }
    a.lookup = broken;
    await assert.rejects(a.of('other.example.com'), { code: 'ENOTFOUND' });
  });

  it('kept over a restart; a broken file and impossible addresses do not count', async () => {
    const file = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-addr-')), 'server-address.json');
    await new ServerAddress({ log, file, lookup: answer('203.0.113.10') }).of('vpn.example.com');
    assert.deepEqual(await new ServerAddress({ log, file, lookup: broken }).of('vpn.example.com'), ['203.0.113.10']);
    for (const text of ['{', 'null', '{"host":"vpn.example.com","ips":["1.2.3.4 remoteip=any"]}', '{"host":"vpn.example.com","ips":[]}', '{"host":"vpn.example.com","ips":["0.0.0.0"]}']) {
      fs.writeFileSync(file, text);
      await assert.rejects(new ServerAddress({ log, file, lookup: broken }).of('vpn.example.com'), { code: 'ENOTFOUND' }, text);
    }
    const a = new ServerAddress({ log, file: path.join(file, 'no', 'folder'), lookup: answer('203.0.113.10') });
    assert.deepEqual(await a.of('vpn.example.com'), ['203.0.113.10']);
  });

  it('the kill switch uses them: it can block before there is a network', async () => {
    const addresses = new ServerAddress({ log, file: null, lookup: answer('203.0.113.10') });
    const ks = new KillSwitch(log, { edition: 'pro', stateFile: null, addresses });
    await addresses.of('vpn.example.com');
    addresses.lookup = broken;
    assert.deepEqual(await ks._resolveEndpoint({ host: 'vpn.example.com', port: '51820', needsResolve: true }), ['203.0.113.10']);
  });
});
