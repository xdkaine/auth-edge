"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.createRecoveryCodes = createRecoveryCodes;
exports.remainingRecoveryCodes = remainingRecoveryCodes;
const ldap_1 = require("./ldap");
const db_1 = require("./db");
const mfa_1 = require("./mfa");
const mfa_crypto_1 = require("./mfa-crypto");
const backup_code_1 = require("./backup-code");
const clone_safety_1 = require("./clone-safety");
/** Caller must first validate the account MFA receipt and rate-limit this request. */
async function createRecoveryCodes(config, username, directoryId, password, verifyMfa) {
    if (!config.mfa?.required || config.allowInsecureTransport || config.allowInvalidCertificates || (0, clone_safety_1.isProductionCloneReadOnly)())
        throw new Error('Recovery code management unavailable');
    if (typeof password !== 'string' || !password || password.length > 256)
        throw new Error('Confirm your current AD password');
    const ad = await (0, ldap_1.loadAdAdminState)(config, username);
    if (!ad.ok || ad.directoryId !== directoryId || ad.disabled || ad.locked || ad.expired)
        throw new Error('Active directory identity required');
    const verified = await (0, ldap_1.authenticateAd)(config, username, password, { withProfile: true });
    if (!verified.success || verified.profile?.directoryId !== directoryId)
        throw new Error('Password verification failed');
    const owner = (0, mfa_1.principalId)(config, directoryId);
    const codes = Array.from({ length: 10 }, backup_code_1.newBackupCode);
    await (0, db_1.withSessionAdvisoryLock)(`mfa-enrollment:${owner}`, async () => {
        if (!await verifyMfa())
            throw new Error('MFA verification expired');
        return db_1.prisma.$transaction(async (db) => {
            const rows = await db.$queryRawUnsafe("SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation");
            if (rows[0]?.attestation)
                throw new Error('Recovery code management unavailable on clones');
            await db.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username }, update: { username } });
            await db.mfaFactor.updateMany({ where: { principalId: owner, kind: 'recovery-code', revokedAt: null }, data: { revokedAt: new Date() } });
            await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
            for (const code of codes)
                await db.mfaFactor.create({ data: { principalId: owner, kind: 'recovery-code', label: 'Offline recovery code', credentialId: `recovery:${(0, mfa_crypto_1.digest)((0, backup_code_1.normalizeBackupCode)(code))}` } });
            await db.auditLog.create({ data: { action: 'MFA_RECOVERY_CODES_CREATED', category: 'authentication', username, subjectUsername: username, actorType: 'user', eventKind: 'security', outcome: 'success', success: true } });
        });
    });
    return codes;
}
/** Only call after validating the account session receipt. Never return code hashes. */
async function remainingRecoveryCodes(config, directoryId) {
    return db_1.prisma.mfaFactor.count({ where: { principalId: (0, mfa_1.principalId)(config, directoryId), kind: 'recovery-code', revokedAt: null } });
}
