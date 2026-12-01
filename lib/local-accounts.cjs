'use strict';

const { randomBytes } = require('node:crypto');
const { digest, opaqueToken } = require('../runtime/mfa-crypto');

function localMode(config) {
  return config.enabledProviders?.includes('local') === true || Boolean(config.upstream);
}

function validEmail(value) {
  return typeof value === 'string' && value.length <= 104 && /^[a-z0-9._+-]+@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(value);
}

async function identityState(config, username) {
  if (!localMode(config)) return require('../runtime/ldap').loadAdAdminState(config, username);
  const { prisma } = require('../runtime/db');
  const account = await prisma.authLocalIdentity.findUnique({ where: { username } });
  if (!account || !account.enabled) return { ok: false };
  return { ok: true, directoryId: account.id, mail: account.username, displayName: account.displayName, memberOf: [] };
}

// Local usernames are operator-attested email addresses. The immutable random ID
// binds the credential even if an operator later edits descriptive attributes.
async function manage(config, command, input, name, actor) {
  const username = input?.trim().toLowerCase();
  if (!localMode(config) || !actor?.trim() || actor.length > 100 || !['invite','disable','recover'].includes(command)
      || !validEmail(username)
      || (name && (name.length > 100 || /[\x00-\x1f]/.test(name)))) {
    throw new Error('Use invite, recover or disable with an email address, optionally a display name. Set AUTH_MFA_OPERATOR.');
  }
  const { principalId } = require('../runtime/mfa');
  const { prisma } = require('../runtime/db');
  if (require('../runtime/clone-safety').isProductionCloneReadOnly()) throw new Error('Read-only clone');
  const attestation = await prisma.$queryRawUnsafe("SELECT current_setting('uar.clone_attestation', true) AS value");
  if (attestation[0]?.value) throw new Error('Read-only clone');
  return prisma.$transaction(async db => {
    // Serialize account creation by username and credential changes with WebAuthn verification.
    await db.$queryRaw`SELECT 1::int FROM pg_advisory_xact_lock(hashtextextended(${'local-account:' + username}, 0))`;
    const existing = await db.authLocalIdentity.findUnique({ where: { username } });
    if (command !== 'invite' && !existing) throw new Error('Unknown local account');
    if (command !== 'disable' && existing && !existing.enabled) throw new Error('Account is disabled');
    const id = existing?.id || randomBytes(16).toString('hex');
    const owner = principalId(config, id);
    await db.$queryRaw`SELECT 1::int FROM pg_advisory_xact_lock(hashtextextended(${'mfa-enrollment:' + owner}, 0))`;
    if (!existing) await db.authLocalIdentity.create({ data: { id, username, displayName: name || username } });
    await db.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username }, update: {} });
    await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
    let token;
    if (command === 'disable' || command === 'recover') {
      await db.mfaPrincipal.update({ where: { id: owner }, data: { version: { increment: 1 } } });
      await db.mfaFactor.updateMany({ where: { principalId: owner, revokedAt: null }, data: { revokedAt: new Date() } });
    }
    if (command === 'disable') {
      await db.authLocalIdentity.update({ where: { id }, data: { enabled: false } });
    } else {
      token = opaqueToken();
      await db.mfaEnrollmentGrant.create({ data: { tokenHash: digest(token), principalId: owner,
        createdBy: 'local-operator:' + actor, expiresAt: new Date(Date.now() + 900000) } });
    }
    const actions = { invite: 'LOCAL_ACCOUNT_INVITED', recover: 'LOCAL_ACCOUNT_RECOVERY_STARTED', disable: 'LOCAL_ACCOUNT_DISABLED' };
    await db.auditLog.create({ data: { action: actions[command],
      category: 'authentication', username: actor, subjectUsername: username, actorType: 'admin', success: true } });
    return token;
  });
}

module.exports = { localMode, validEmail, identityState, manage };
