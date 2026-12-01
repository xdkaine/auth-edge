'use strict';
const { loadConfig } = require('../runtime/config');
const { prisma } = require('../runtime/db');
const { manage } = require('./local-accounts.cjs');
const [command, username, displayName] = process.argv.slice(2);
manage(loadConfig(), command, username, displayName, process.env.AUTH_MFA_OPERATOR)
  .then(token => console.log(token ? 'One-time enrollment code (15 minutes): ' + token : 'Local account disabled.'))
  .catch(() => { console.error('Local account operation failed. Check mode, operator, email and current account status.'); process.exitCode = 1; })
  .finally(() => prisma.$disconnect());
