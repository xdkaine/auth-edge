'use strict';
const { isIP } = require('node:net');
const { httpsUrl } = require('./instance.cjs');

function windowsSettings(value, issuer) {
  if (!value || value.issuer !== issuer || !/^[a-f0-9]{64}$/.test(value.proof_key) ||
      !Number.isSafeInteger(value.expires) || !isIP(value.client_ip) ||
      !Array.isArray(value.routine_clients) || !value.routine_clients.length ||
      !value.routine_clients.every(id => typeof id === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(id)) ||
      !Array.isArray(value.identities) || !value.identities.length ||
      !value.identities.every(identity => identity && ['username','principal','guid','accountId'].every(
        key => typeof identity[key] === 'string' && identity[key].trim() && identity[key].length <= 256))) {
    throw new Error('Invalid Windows sign-in settings');
  }
  const start = httpsUrl(value.start);
  const audience = httpsUrl(value.audience);
  if (audience.origin !== value.audience || start.origin !== audience.origin || start.search) {
    throw new Error('Windows sign-in start must belong to its audience');
  }
  httpsUrl(value.exchange);
  return value;
}

module.exports = { windowsSettings };
