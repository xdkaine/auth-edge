"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.prisma = void 0;
exports.withSessionAdvisoryLock = withSessionAdvisoryLock;
const client_1 = require("@prisma/client");
const pg_1 = require("pg");
const adapter_pg_1 = require("@prisma/adapter-pg");
const request_observability_1 = require("./request-observability");
// Shared database connection for the auth service. Only auth-owned tables
// are written (including AuthAdminLocalAccount) plus login audit rows in
// AuditLog (ADR-0012). The portal-owned LocalAccount table is never accessed.
const pool = new pg_1.Pool({ connectionString: process.env.DATABASE_URL });
// Advisory locks must never consume Prisma's query capacity. A separate,
// deliberately small pool bounds concurrent client mutations while leaving
// the main pool free for the Prisma work performed inside each lock.
const lockPool = new pg_1.Pool({
    connectionString: process.env.DATABASE_URL,
    max: 4,
    connectionTimeoutMillis: 5_000,
    idleTimeoutMillis: 30_000,
});
const adapter = new adapter_pg_1.PrismaPg(pool);
exports.prisma = new client_1.PrismaClient({
    adapter,
    log: ['error', 'warn'],
    // Cold query planning and enrollment writes need a bounded budget on slow hosts.
    transactionOptions: { maxWait: 10_000, timeout: 30_000 },
}).$extends({ name: 'auth-request-audit', query: { auditLog: { async create({ args, query }) { args.data = (0, request_observability_1.enrichAuditData)(args.data); try {
                const result = await query(args);
                (0, request_observability_1.noteAuditWrite)(true, args.data.action);
                return result;
            }
            catch (error) {
                (0, request_observability_1.noteAuditWrite)(false, args.data.action);
                throw error;
            } } } } });
/**
 * Non-expiring, cross-process operation lock held by one PostgreSQL session.
 * It spans Prisma transactions and Redis mirror work, which neither database
 * isolation nor a leased Redis mutex can safely serialize on its own.
 */
async function withSessionAdvisoryLock(key, work) {
    const client = await lockPool.connect();
    let locked = false;
    let releaseWithError = false;
    const deadline = Date.now() + 5_000;
    try {
        while (!locked) {
            const result = await client.query('SELECT pg_try_advisory_lock(hashtextextended($1, 0)) AS locked', [key]);
            locked = result.rows[0]?.locked === true;
            if (!locked) {
                if (Date.now() >= deadline)
                    throw new Error('Timed out waiting for client operation lock');
                await new Promise((resolve) => setTimeout(resolve, 25));
            }
        }
        return await work();
    }
    finally {
        if (locked) {
            try {
                await client.query('SELECT pg_advisory_unlock(hashtextextended($1, 0))', [key]);
            }
            catch (error) {
                releaseWithError = true;
                console.error('[auth] failed to release database client operation lock', error);
            }
        }
        client.release(releaseWithError);
    }
}
