'use strict';

const { randomBytes } = require('node:crypto');
const { prisma, withSessionAdvisoryLock } = require('../runtime/db');
const { digest, opaqueToken } = require('../runtime/mfa-crypto');

function localMode(config) {
  return config.enabledProviders?.includes('local') === true;
}

async function identityState(config, username) {
  if (!localMode(config)) return require('../runtime/ldap').loadAdAdminState(config, username);
  const account = await prisma.authLocalIdentity.findUnique({ where: { username } });
  if (!account || !account.enabled) return { ok: false };
  return { ok: true, directoryId: account.id, mail: account.username, displayName: account.displayName, memberOf: [] };
}

// Local usernames are operator-attested email addresses. The immutable random ID
// binds the credential even if an operator later edits descriptive attributes.
async function manage(config, command, input, name, actor) {
  const username = input?.trim().toLowerCase();
  if (!localMode(config) || !actor?.trim() || actor.length > 100 || !['invite','disable'].includes(command)
      || !username || username.length > 104 || !/^[a-z0-9._+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(username)
      || (name && (name.length > 100 || /[\x00-\x1f]/.test(name)))) {
    throw new Error('Use invite or disable with an email address, optionally a display name. Set AUTH_MFA_OPERATOR.');
  }
  const { principalId } = require('../runtime/mfa');
  if (require('../runtime/clone-safety').isProductionCloneReadOnly()) throw new Error('Read-only clone');
  const attestation = await prisma.$queryRawUnsafe("SELECT current_setting('uar.clone_attestation', true) AS value");
  if (attestation[0]?.value) throw new Error('Read-only clone');
  return withSessionAdvisoryLock('local-account:' + username, async () => {
    const existing = await prisma.authLocalIdentity.findUnique({ where: { username } });
    if (command === 'disable' && !existing) throw new Error('Unknown local account');
    if (command === 'invite' && existing && !existing.enabled) throw new Error('Account is disabled');
    const id = existing?.id || randomBytes(16).toString('hex');
    const owner = principalId(config, id);
    return withSessionAdvisoryLock('mfa-enrollment:' + owner, () => prisma.$transaction(async db => {
      if (!existing) await db.authLocalIdentity.create({ data: { id, username, displayName: name || username } });
      await db.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username }, update: {} });
      await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
      let token;
      if (command === 'invite') {
        token = opaqueToken();
        await db.mfaEnrollmentGrant.create({ data: { tokenHash: digest(token), principalId: owner,
          createdBy: 'local-operator:' + actor, expiresAt: new Date(Date.now() + 900000) } });
      } else {
        await db.authLocalIdentity.update({ where: { id }, data: { enabled: false } });
        await db.mfaPrincipal.update({ where: { id: owner }, data: { version: { increment: 1 } } });
        await db.mfaFactor.updateMany({ where: { principalId: owner, revokedAt: null }, data: { revokedAt: new Date() } });
      }
      await db.auditLog.create({ data: { action: command === 'invite' ? 'LOCAL_ACCOUNT_INVITED' : 'LOCAL_ACCOUNT_DISABLED',
        category: 'authentication', username: actor, subjectUsername: username, actorType: 'admin', success: true } });
      return token;
    }));
  });
}

module.exports = { localMode, identityState, manage };
