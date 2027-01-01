'use strict';

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const ServerAddress = require('../src/system/server-address');
const KillSwitch = require('../src/system/killswitch');

const log = { info() {}, warn() {}, debug() {}, error() {} };
const HOST = 'vpn.example.com';
const answer = (...ips) => async () => ips.map((address) => ({ address, family: 4 }));
const silent = () => new Promise(() => {});
const broken = async () => { throw Object.assign(new Error('getaddrinfo ENOTFOUND'), { code: 'ENOTFOUND' }); };
const make = (o) => new ServerAddress({ log, file: null, limitMs: 20, ...o });
const tempFile = () => path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'gc-addr-')), 'server-address.json');
/** One connect: the kill switch lets addresses through, the tunnel takes one. → [let through, taken] */
const connect = async (a) => { const open = await a.all(HOST); const ip = await a.choose(HOST); assert.ok(open.includes(ip), `${ip} is let through`); return [open, ip]; };

describe('the address of the VPN server', () => {
  it('asked anew for each connect; the one it answered at stays beside the new ones', async () => {
    const a = make({ lookup: answer('203.0.113.10') });
    assert.deepEqual(await connect(a), [['203.0.113.10'], '203.0.113.10']);
    await a.answered();
    a.lookup = answer('198.51.100.7');
    assert.deepEqual(await connect(a), [['198.51.100.7', '203.0.113.10'], '198.51.100.7']);
    assert.equal(a.onlyOld, false);
  });

  it('an address that was not confirmed never takes the place of the good one, and both are tried in turn', async () => {
    const file = tempFile();
    const a = make({ file, lookup: answer('203.0.113.10') });
    await connect(a);
    await a.answered();
    a.lookup = answer('10.1.1.1'); // a foreign network
    assert.deepEqual([(await connect(a))[1], (await connect(a))[1], (await connect(a))[1]], ['10.1.1.1', '203.0.113.10', '10.1.1.1']);
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { host: HOST, ip: '203.0.113.10' });
    a.lookup = broken;
    await connect(a);
    await a.answered();
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { host: HOST, ip: '203.0.113.10' });
  });

  it('without an answer the ones from before count, also after a restart; of another server none', async () => {
    const file = tempFile();
    const a = make({ file, lookup: answer('203.0.113.10') });
    await connect(a);
    assert.equal(fs.existsSync(file), false); // nobody has answered there yet
    await a.answered();
    for (const lookup of [broken, silent]) {
      const b = make({ file, lookup });
      assert.deepEqual(await connect(b), [['203.0.113.10'], '203.0.113.10']);
      assert.equal(b.onlyOld, true);
      b.lookup = broken;
      await assert.rejects(b.all('other.example.com'), { code: 'ENOTFOUND' });
    }
  });

  it('special addresses do not count, from the name server or the file; private ones do; only a few', async () => {
    const special = ['0.0.0.0', '0.1.2.3', '127.0.0.1', '224.0.0.1', '239.1.1.1', '240.0.0.1', '255.255.255.255', '1.2.3.999', '1.2.3.4 remoteip=any'];
    for (const ip of special) {
      const file = tempFile();
      fs.writeFileSync(file, JSON.stringify({ host: HOST, ip }));
      await assert.rejects(make({ file, lookup: answer(ip) }).all(HOST), { reason: 'bad_config' }, ip);
      fs.writeFileSync(file, JSON.stringify({ host: HOST, ip: '203.0.113.10' }));
      assert.deepEqual(await make({ file, lookup: answer(ip) }).all(HOST), ['203.0.113.10']);
    }
    for (const ip of ['192.168.178.20', '10.0.0.5', '172.16.1.1']) assert.deepEqual(await make({ lookup: answer(ip) }).all(HOST), [ip]);
    assert.equal((await make({ lookup: answer(...Array.from({ length: 40 }, (_, i) => `203.0.113.${i + 1}`)) }).all(HOST)).length, 4);
  });

  it('says at which one it has answered', async () => {
    const told = [];
    const a = make({ lookup: answer('203.0.113.10', '203.0.113.11') });
    a.onAnswered = (ip) => told.push(ip);
    await connect(a);
    await a.answered();
    await a.answered();
    assert.deepEqual(told, ['203.0.113.10']);
  });

  it('a broken file, and one that cannot be written, do no harm', async () => {
    const file = tempFile();
    for (const text of ['{', 'null', '[]', '{"host":7,"ip":"1.2.3.4"}', '{"host":"vpn.example.com"}']) {
      fs.writeFileSync(file, text);
      await assert.rejects(make({ file, lookup: broken }).all(HOST), { code: 'ENOTFOUND' }, text);
    }
    const a = make({ file: path.join(file, 'no', 'folder'), lookup: answer('203.0.113.10') });
    await connect(a);
    await a.answered();
    a.lookup = broken;
    assert.deepEqual(await a.all(HOST), ['203.0.113.10']);
  });

  it('the tunnel takes what the kill switch has just let through, although the name server cannot be asked any more', async () => {
    const a = make({ lookup: answer('198.51.100.7') });
    await a.all(HOST);
    let asked = 0;
    a.lookup = async () => { asked += 1; return broken(); };
    assert.equal(await a.choose(HOST), '198.51.100.7');
    assert.equal(asked, 0);
  });

  it('the server has moved while it blocks: only the old address; cancelled and connected again it is found', async () => {
    const file = tempFile();
    fs.writeFileSync(file, JSON.stringify({ host: HOST, ip: '203.0.113.10' }));
    let blocks = false;
    let network = false;
    const a = make({ file, lookup: async () => (network && !blocks ? answer('198.51.100.7')() : broken()) });
    const ks = new KillSwitch(log, { edition: 'pro', stateFile: null, addresses: a });
    const attempt = async () => {
      const open = await ks._resolveEndpoint({ host: HOST, port: '51820', needsResolve: true });
      blocks = true;
      const ip = await a.choose(HOST);
      assert.ok(open.includes(ip));
      return ip === '198.51.100.7';
    };
    assert.equal(await attempt(), false); // the PC has just started
    network = true;
    assert.equal(await attempt(), false);
    assert.equal(a.onlyOld, true);
    blocks = false; // cancelled
    assert.equal(await attempt(), true);
    await a.answered();
    assert.deepEqual(JSON.parse(fs.readFileSync(file, 'utf8')), { host: HOST, ip: '198.51.100.7' });
  });
});
