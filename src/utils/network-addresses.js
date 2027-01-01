'use strict';

const os = require('os');

/**
 * The addresses this PC has in its networks, without the tunnel's own and without those that lead nowhere (169.254…, fe80…).
 * Only for comparing: is there a network that was not there before?
 *
 * @param {object} [o]
 * @param {string[]} [o.without] - names of adapters that do not count
 * @returns {string[]}
 */
function networkAddresses({ without = ['gatecontrol0'], interfaces = os.networkInterfaces } = {}) {
  const own = new Set(without.map((n) => n.toLowerCase()));
  return Object.entries(interfaces() || {})
    .filter(([name]) => !own.has(name.toLowerCase()))
    .flatMap(([name, list]) => (list || [])
      .filter((a) => !a.internal && !/^(169\.254\.|fe80:)/i.test(a.address))
      .map((a) => `${name} ${a.address}`));
}

module.exports = { networkAddresses };
