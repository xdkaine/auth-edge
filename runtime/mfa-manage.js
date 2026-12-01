"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const config_1 = require("./config");
const db_1 = require("./db");
const ldap_1 = require("./ldap");
const mfa_1 = require("./mfa");
const mfa_crypto_1 = require("./mfa-crypto");
/** Operator-only process: requires database and directory credentials, never exposed over HTTP. */
async function main() {
    const [command, rawUsername, argument] = process.argv.slice(2);
    if (!['grant', 'list', 'revoke', 'revoke-all', 'duo-enroll'].includes(command) || !rawUsername)
        throw new Error('Usage: mfa:manage -- grant|list|revoke|revoke-all|duo-enroll username [factor-id|Duo-user-id]');
    const config = (0, config_1.loadConfig)();
    if (config.allowInvalidCertificates || config.allowInsecureTransport)
        throw new Error('Verified LDAPS required');
    const username = rawUsername.trim().toLowerCase();
    const ad = await require('../lib/local-accounts.cjs').identityState(config, username);
    if (!ad.ok || !ad.directoryId || ad.disabled || ad.locked || ad.expired)
        throw new Error('Active directory identity could not be verified');
    const owner = (0, mfa_1.principalId)(config, ad.directoryId);
    const actor = process.env.AUTH_MFA_OPERATOR?.trim();
    if (!actor || actor.length > 100)
        throw new Error('Set AUTH_MFA_OPERATOR to the responsible operator identity');
    await db_1.prisma.$connect();
    try {
        const rows = await db_1.prisma.$queryRawUnsafe("SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation");
        if (rows[0]?.attestation)
            throw new Error('MFA administration disabled on attested database clones');
        await (0, db_1.withSessionAdvisoryLock)(`mfa-enrollment:${owner}`, async () => {
            if (command === 'list') {
                const factors = await db_1.prisma.mfaFactor.findMany({ where: { principalId: owner }, select: { id: true, kind: true, label: true, createdAt: true, revokedAt: true, lastUsedAt: true } });
                process.stdout.write(JSON.stringify(factors, null, 2) + '\n');
                return;
            }
            const token = (0, mfa_crypto_1.opaqueToken)();
            await db_1.prisma.$transaction(async (db) => {
                await db.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username }, update: { username } });
                if (command === 'grant') {
                    await db.mfaEnrollmentGrant.create({ data: { tokenHash: (0, mfa_crypto_1.digest)(token), principalId: owner, createdBy: actor, expiresAt: new Date(Date.now() + 15 * 60 * 1000) } });
                }
                else if (command === 'duo-enroll') {
                    if (!config.mfa?.duo || !/^DU[A-Z0-9]{18}$/.test(argument ?? ''))
                        throw new Error('Configure Duo and supply its permanent user ID');
                    await db.mfaFactor.create({ data: { principalId: owner, kind: 'duo', label: 'Duo Verified Push', credentialId: `duo:${config.mfa.duo.host}:${argument}` } });
                }
                else {
                    if (command === 'revoke' && !argument)
                        throw new Error('Supply a factor ID');
                    const update = await db.mfaFactor.updateMany({ where: { principalId: owner, revokedAt: null, ...(command === 'revoke' ? { id: argument } : {}) }, data: { revokedAt: new Date() } });
                    if (command === 'revoke' && update.count !== 1)
                        throw new Error('Active factor not found for this identity');
                    await db.mfaPrincipal.update({ where: { id: owner }, data: { version: { increment: 1 } } });
                    await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
                }
                await db.auditLog.create({ data: { action: `MFA_OPERATOR_${command.toUpperCase().replace('-', '_')}`, category: 'authentication', username: actor, subjectUsername: username, actorType: 'admin', eventKind: 'security', outcome: 'success', success: true, details: JSON.stringify({ principalId: owner }) } });
            });
            process.stdout.write(command === 'grant' ? `One-time enrollment code (15 minutes): ${token}\n` : 'MFA configuration updated.\n');
        });
    }
    finally {
        await db_1.prisma.$disconnect();
    }
}
void main().catch(() => { console.error('MFA administration failed. Check command arguments, directory access, configuration and database availability.'); process.exitCode = 1; });
//# sourceMappingURL=mfa-manage.js.map