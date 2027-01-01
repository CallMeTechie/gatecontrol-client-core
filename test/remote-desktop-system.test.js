'use strict';

// The area remoteDesktop of src/system, and the app's side of it (services/remote-desktop-control.js): the same commands as
// ever, fixed codes, nothing but plain data. Windows is replaced by test/fixtures/remote-desktop-scenario.js.

const { describe, it } = require('node:test');
const assert = require('node:assert/strict');

const { createSystem } = require('../src/system');
const { remoteDesktopControl } = require('../src/services/remote-desktop-control');
const { scenario, programs, CONFIG, KEY } = require('./fixtures/remote-desktop-scenario');

function make(p, config, platform = 'win32') {
  return createSystem({ edition: 'pro', source: { config }, parts: { remoteDesktop: { ...p, platform, otherEditionPresent: async () => false } } }).remoteDesktop;
}

describe('remoteDesktop through src/system', () => {
  it('the same commands as ever, in the same order', async () => {
    const p = programs();
    let text = CONFIG;
    const { allow, sessions, windows } = remoteDesktopControl(make(p, async () => text));
    const calls = await scenario({ allow, firewall: sessions, info: windows }, p, (t) => { text = t; });
    assert.deepEqual(calls, require('./fixtures/remote-desktop-calls.json'));
  });

  it('a session: only a key of the plugin and one IPv4 address; anything else does nothing', async () => {
    const p = programs();
    const area = make(p, async () => CONFIG);
    for (const [key, address] of [['x', '10.8.0.1'], ['fw_Abc-123_xyz name=any', '10.8.0.1'], [KEY, 'any'], [KEY, '10.8.0.0/16'], [KEY, '10.8.0.1,10.8.0.2'], [KEY, '::1'], [KEY, '']]) {
      assert.deepEqual(await area.openSession({ key, address }), { ok: false, code: 'invalid' }, `${key} ${address}`);
    }
    assert.deepEqual(await area.openSession({ key: KEY, address: '10.8.0.1', port: 22 }), { ok: false, code: 'invalid' });
    assert.deepEqual(await area.closeSession({ key: '*' }), { ok: false, code: 'invalid' });
    assert.deepEqual(p.log, []);
  });

  it('fixed codes; the app keeps what is so', async () => {
    const { allow, windows } = remoteDesktopControl(make(programs(), () => { throw new Error('C:\\Users\\a'); }));
    await assert.rejects(allow.enable(), (e) => e.code === 'firewall' && !/Users/.test(e.message));
    assert.equal(allow.enabled, false);
    const ok = remoteDesktopControl(make(programs(), async () => CONFIG)).allow;
    await ok.enable();
    assert.equal(ok.enabled, true);
    assert.equal(typeof (await windows.detect()).osUser, 'string');
    assert.equal((await make(programs(), null, 'linux').turnOn()).code, 'unsupported');
  });
});
