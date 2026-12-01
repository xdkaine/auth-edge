"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MfaManagementError = void 0;
exports.manageUserMfa = manageUserMfa;
const db_1 = require("./db");
const ldap_1 = require("./ldap");
const mfa_1 = require("./mfa");
const mfa_crypto_1 = require("./mfa-crypto");
const clone_safety_1 = require("./clone-safety");
class MfaManagementError extends Error {
    status;
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}
exports.MfaManagementError = MfaManagementError;
/** Called only behind the router's live admin-session and MFA verification. */
async function manageUserMfa(config, actor, username, action, factorId, recovery) {
    if (!config.mfa?.required || actor.authMethod !== 'ad' || (0, clone_safety_1.isProductionCloneReadOnly)()) {
        throw new MfaManagementError(403, 'MFA management requires an MFA-protected directory admin session.');
    }
    if (config.allowInvalidCertificates || config.allowInsecureTransport)
        throw new MfaManagementError(503, 'Verified directory access is required.');
    const rows = await db_1.prisma.$queryRawUnsafe("SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation");
    if (rows[0]?.attestation)
        throw new MfaManagementError(403, 'MFA management is disabled on database clones.');
    const ad = await (0, ldap_1.loadAdAdminState)(config, username);
    if (!ad.ok || !ad.directoryId)
        throw new MfaManagementError(404, 'Directory identity could not be verified.');
    const owner = (0, mfa_1.principalId)(config, ad.directoryId);
    const operator = await (0, ldap_1.loadAdAdminState)(config, actor.username);
    if (!operator.ok || !operator.directoryId || operator.disabled || operator.locked || operator.expired)
        throw new MfaManagementError(403, 'Active directory administrator required.');
    const self = owner === (0, mfa_1.principalId)(config, operator.directoryId);
    const active = !ad.disabled && !ad.locked && !ad.expired;
    return (0, db_1.withSessionAdvisoryLock)(`mfa-enrollment:${owner}`, async () => {
        if (action === 'list') {
            const factors = await db_1.prisma.mfaFactor.findMany({ where: { principalId: owner }, select: {
                    id: true, kind: true, label: true, createdAt: true, revokedAt: true, lastUsedAt: true,
                }, orderBy: { createdAt: 'desc' } });
            const latest = await db_1.prisma.auditLog.findFirst({ where: { action: { in: ['MFA_ADMIN_RECOVERY_REQUESTED', 'MFA_ADMIN_GRANT', 'MFA_ADMIN_RESET'] }, details: { contains: owner }, createdAt: { gt: new Date(Date.now() - 24 * 3600 * 1000) } }, orderBy: { createdAt: 'desc' }, select: { action: true, createdAt: true } });
            const recoveryRequestedAt = latest?.action === 'MFA_ADMIN_RECOVERY_REQUESTED' ? latest.createdAt.toISOString() : null;
            return { username, factors, recoveryRequestedAt, canEnroll: active, canRevoke: true, canReset: active && !self, self };
        }
        if ((action === 'grant' || action === 'reset') && !active)
            throw new MfaManagementError(409, 'Enable or unlock the directory account before enrollment.');
        if (action === 'reset' && self)
            throw new MfaManagementError(409, 'Ask another administrator to approve account recovery.');
        if (action === 'revoke' && (!factorId || factorId.length > 128))
            throw new MfaManagementError(400, 'Select a valid verification method.');
        if (action === 'reset') {
            if (typeof recovery?.reason !== 'string' || !['replacement', 'lost-device', 'suspected-compromise'].includes(recovery.reason) || recovery?.identityVerified !== true) {
                throw new MfaManagementError(400, 'Select a recovery reason and verify the user identity through a trusted channel.');
            }
            if (recovery.reason === 'replacement' && (!factorId || factorId.length > 128))
                throw new MfaManagementError(400, 'Select the method being replaced.');
            if (typeof recovery.adminPassword !== 'string' || !recovery.adminPassword || recovery.adminPassword.length > 256)
                throw new MfaManagementError(400, 'Enter your administrator password again.');
            const verified = await (0, ldap_1.authenticateAd)(config, actor.username, recovery.adminPassword, { withProfile: true });
            if (!verified.success || verified.profile?.directoryId !== operator.directoryId)
                throw new MfaManagementError(403, 'Administrator password could not be verified.');
        }
        const token = action === 'grant' || action === 'reset' ? (0, mfa_crypto_1.opaqueToken)() : undefined;
        const expiresAt = new Date(Date.now() + 15 * 60 * 1000);
        await db_1.prisma.$transaction(async (db) => {
            await db.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username }, update: { username } });
            if (action === 'grant') {
                // Only the newest outstanding code remains usable for this identity.
                await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
                await db.mfaEnrollmentGrant.create({ data: { tokenHash: (0, mfa_crypto_1.digest)(token), principalId: owner, createdBy: actor.username, expiresAt } });
            }
            else {
                const changed = await db.mfaFactor.updateMany({ where: { principalId: owner, revokedAt: null,
                        ...(action === 'revoke' || (action === 'reset' && recovery?.reason === 'replacement') ? { id: factorId } : {}) }, data: { revokedAt: new Date() } });
                if ((action === 'revoke' || (action === 'reset' && recovery?.reason === 'replacement')) && changed.count !== 1)
                    throw new MfaManagementError(404, 'Active verification method not found for this user.');
                if (action === 'reset' && changed.count === 0)
                    throw new MfaManagementError(409, 'No active methods to reset. Issue an enrollment code instead.');
                await db.mfaPrincipal.update({ where: { id: owner }, data: { version: { increment: 1 } } });
                await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
            }
            if (action === 'reset')
                await db.mfaEnrollmentGrant.create({ data: { tokenHash: (0, mfa_crypto_1.digest)(token), principalId: owner, createdBy: actor.username, expiresAt } });
            await db.auditLog.create({ data: { action: `MFA_ADMIN_${action.toUpperCase().replace('-', '_')}`, category: 'authentication',
                    username: actor.username, subjectUsername: username, actorType: 'admin', eventKind: 'security', outcome: 'success', success: true,
                    details: JSON.stringify({ principalId: owner, ...(factorId ? { factorId } : {}), ...(action === 'reset' ? { reason: recovery?.reason, identityVerified: true } : {}) }) } });
        });
        return action === 'grant' || action === 'reset' ? { code: token, expiresAt: expiresAt.toISOString() } : { updated: true };
    });
}
//# sourceMappingURL=admin-mfa.js.map