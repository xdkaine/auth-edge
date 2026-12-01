"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
const promises_1 = require("node:fs/promises");
const node_path_1 = require("node:path");
const config_1 = require("./config");
const db_1 = require("./db");
const admin_recovery_1 = require("./admin-recovery");
/** Run once as an operator job, with the password supplied by a mounted secret file. */
async function main() {
    const config = (0, config_1.loadConfig)();
    if (config.enabledProviders.includes('ad') || !config.adminLocalRecoveryEnabled) {
        throw new Error('Recovery bootstrap requires AD disabled and local recovery enabled');
    }
    const username = (0, admin_recovery_1.normalizeRecoveryUsername)(process.env.AUTH_BOOTSTRAP_USERNAME);
    const passwordFile = process.env.AUTH_BOOTSTRAP_PASSWORD_FILE;
    if (!username || !passwordFile || !(0, node_path_1.isAbsolute)(passwordFile)) {
        throw new Error('Set a valid AUTH_BOOTSTRAP_USERNAME and absolute AUTH_BOOTSTRAP_PASSWORD_FILE');
    }
    await db_1.prisma.$connect();
    try {
        const cloneRows = await db_1.prisma.$queryRawUnsafe("SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation");
        if (cloneRows[0]?.attestation)
            throw new Error('Recovery bootstrap is disabled on an attested database clone');
        await (0, db_1.withSessionAdvisoryLock)('auth-recovery-bootstrap', async () => {
            const existing = await db_1.prisma.authAdminLocalAccount.count();
            if (existing !== 0)
                throw new Error('A recovery operator already exists; use Auth Manager to manage the roster');
            const file = await (0, promises_1.stat)(passwordFile);
            if (!file.isFile() || file.size < 16 || file.size > 512)
                throw new Error('Invalid recovery password file');
            const password = (await (0, promises_1.readFile)(passwordFile, 'utf8')).replace(/\r?\n$/u, '');
            if (!(0, admin_recovery_1.validateRecoveryPassword)(password))
                throw new Error('Invalid recovery password');
            await (0, admin_recovery_1.createRecoveryAccount)({ username, password, actor: 'recovery-bootstrap' });
        });
        process.stdout.write('Recovery operator created. Remove the bootstrap password secret from the job.\n');
    }
    finally {
        await db_1.prisma.$disconnect();
    }
}
void main().catch((error) => {
    console.error('[auth] recovery bootstrap failed:', error instanceof Error ? error.message : 'unknown error');
    process.exitCode = 1;
});
//# sourceMappingURL=bootstrap-recovery.js.map