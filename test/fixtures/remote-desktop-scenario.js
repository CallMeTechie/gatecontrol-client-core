'use strict';

// Everything the apps do with Remote Desktop, once, against recorded programs: the commands Windows gets have to stay the same
// (remote-desktop-calls.json was recorded with the classes the apps used before).

const CONFIG = '[Interface]\nPrivateKey = x\nAddress = 10.8.0.5/32\n\n[Peer]\nEndpoint = vpn.example.com:51820\n';
const KEY = 'fw_Abc-123_xyz';

/** Programs that answer as Windows does and write down what they were asked. */
function programs() {
  const log = [];
  const rules = new Set(['GateControl_RDP_Allow_In_3389']);
  const fails = new Set();
  const say = (what, stdout = '') => { log.push(what); if ([...fails].some((f) => what.includes(f))) throw new Error('Command failed'); return { stdout }; };
  return {
    log,
    rules,
    fails,
    netsh: async (args) => {
      const name = (args.find((a) => a.startsWith('name=')) || '').slice(5);
      const r = say(`netsh ${args.join(' ')}`);
      if (args[2] === 'show') { if (!rules.has(name)) throw new Error('exit 1'); return { stdout: `Rule Name: ${name}` }; }
      if (args[2] === 'add') rules.add(name); else rules.delete(name);
      return r;
    },
    powershell: async (script) => say(`powershell ${/Remove-NetFirewallRule/.test(script) ? 'close all' : 'built in'} ${script.length}`, '2'),
    reg: async (args) => say(`reg ${args.join(' ')}`, /EditionID/.test(args.join(' ')) ? '    EditionID    REG_SZ    Professional' : '    fDenyTSConnections    REG_DWORD    0x1'),
  };
}

/** @param {{ allow, firewall, info }} app - the three parts as the apps use them; `p`: programs(); `config`: () → sets what the configuration is */
async function scenario({ allow, firewall, info }, p, config) {
  const all = {};
  const take = (name) => { all[name] = p.log.splice(0); };
  const attempt = async (f) => { try { const r = await f(); if (r !== undefined) p.log.push(`→ ${JSON.stringify(r)}`); } catch (e) { p.log.push(`! ${e.message}`); } };
  await attempt(() => allow.enable());
  take('allow, with the old shared rule there');
  await attempt(() => allow.enable());
  take('allow again');
  await attempt(() => allow.disable());
  take('no longer');
  for (const [name, there, wanted] of [['left behind, not wanted', true, false], ['there and wanted', true, true], ['wanted, not there', false, true], ['neither', false, false]]) {
    await allow.disable();
    p.log.length = 0;
    p.rules.clear();
    if (there) p.rules.add('GateControl_Pro_RDP_Allow_In_3389');
    await attempt(() => allow.reconcile({ wanted }));
    take(`start: ${name}`);
  }
  p.rules.clear();
  await attempt(() => allow.disable());
  p.log.length = 0;
  config('[Interface]\nPrivateKey = x\n');
  await attempt(() => allow.enable());
  config(CONFIG);
  p.fails.add('add rule');
  await attempt(() => allow.enable());
  p.fails.clear();
  take('allow fails: no network in the configuration, netsh');
  await attempt(() => firewall.open(KEY, '10.8.0.1', 3389));
  await attempt(() => firewall.close(KEY));
  await attempt(() => firewall.closeAll());
  await attempt(() => firewall.builtInOpen());
  take('a session');
  await attempt(async () => { const { osUser, ...d } = await info.detect(); return d; });
  await attempt(() => info.enable());
  take('Windows');
  return all;
}

module.exports = { scenario, programs, CONFIG, KEY };
