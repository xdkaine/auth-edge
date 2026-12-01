"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const config_1 = require("./config");
const ldap_1 = require("./ldap");
const db_1 = require("./db");
const redis_1 = require("redis");
const admin_auth_1 = require("./admin-auth");
const admin_sessions_1 = require("./admin-sessions");
const mfa_1 = require("./mfa");
/** Canary check; never starts an HTTP listener or uses the operator's password. */
async function main() {
    const config = (0, config_1.loadConfig)();
    const username = process.env.AUTH_CHECK_ADMIN?.trim().toLowerCase();
    if (!username || !config.mfa?.required || !config.adminUsernames.includes(username))
        throw new Error('Required admin MFA policy missing');
    const state = await (0, ldap_1.loadAdAdminState)(config, username);
    if (!state.ok || !state.directoryId || state.disabled || state.locked || state.expired)
        throw new Error('Active immutable AD identity unavailable');
    const redis = (0, redis_1.createClient)({ url: config.redisUrl });
    await redis.connect();
    try {
        await db_1.prisma.mfaPrincipal.count();
        await db_1.prisma.mfaFactor.count();
        await db_1.prisma.mfaEnrollmentGrant.count();
        const session = await (0, admin_sessions_1.mintAdminSessionRecord)(redis);
        try {
            const token = (0, admin_auth_1.signAdminSession)(username, config.cookieKeys[0], Date.now(), false, session);
            const mfa = new mfa_1.MfaService(config, redis);
            const result = await (0, admin_auth_1.adminPrincipalFromRequest)({ headers: { cookie: `auth_admin_session=${token}` } }, config, redis, (receipt, user, target) => mfa.validateReceipt(receipt, user, target));
            if (result)
                throw new Error('Password-only admin session was accepted');
        }
        finally {
            await (0, admin_sessions_1.revokeAdminSession)(redis, session);
        }
        console.log(JSON.stringify({ revision: process.env.APP_REVISION, mfaRequired: true, activeAdminVerified: true, directoryGuidRead: true, schemaReady: true, legacyAdminSessionDenied: true }));
    }
    finally {
        await redis.quit();
        await db_1.prisma.$disconnect();
    }
}
void main().catch(() => { console.error('Auth candidate validation failed; no credentials logged'); process.exitCode = 1; });
//# sourceMappingURL=deployment-check.js.map