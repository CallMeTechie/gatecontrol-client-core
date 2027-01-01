'use strict';

// As before until both apps use createSystem (area names) and utils/dns-rules.js.
const DnsPolicy = require('../system/dns-policy');
const { rulesFor, ruleFor } = require('../utils/dns-rules');

module.exports = Object.assign(DnsPolicy, { rulesFor, ruleFor });
