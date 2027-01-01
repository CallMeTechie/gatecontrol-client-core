'use strict';

// An "app" of its own for test/killswitch.win.test.js: switches the kill switch on, says so and stays, until it is ended
// without a word. argv: the state file, the text of the configuration.

const { createSystem } = require('../../src/system');

const [stateFile, config] = process.argv.slice(2);
const { killSwitch } = createSystem({ edition: 'pro', source: { config: () => config }, parts: { killSwitch: { stateFile } } });
killSwitch.enable().then((answer) => process.send(answer));
setInterval(() => {}, 1000);
