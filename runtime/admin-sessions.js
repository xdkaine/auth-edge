"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ADMIN_SESSION_TTL_SECONDS = exports.ADMIN_SESSION_PREFIX = void 0;
exports.isAdminSessionId = isAdminSessionId;
exports.mintAdminSessionRecord = mintAdminSessionRecord;
exports.isAdminSessionLive = isAdminSessionLive;
exports.revokeAdminSession = revokeAdminSession;
const node_crypto_1 = require("node:crypto");
/**
 * Server-tracked liveness records for /admin console cookies. The cookie
 * carries a random session id inside its HMAC-signed payload; EVERY console
 * request requires a matching Redis record whose TTL mirrors the cookie
 * Max-Age. Deleting one record revokes exactly that console session
 * instantly - other admins and all provider sessions are untouched - and a
 * rejected id fails with the same generic shape as any invalid cookie.
 */
exports.ADMIN_SESSION_PREFIX = 'authsvc:adminsess:';
/** Must equal SESSION_TTL_SECONDS in admin-auth.ts (the cookie Max-Age). */
exports.ADMIN_SESSION_TTL_SECONDS = require('./signin-lifetime.cjs').SIGNIN_SECONDS;
function isAdminSessionId(value) {
    return typeof value === 'string' && /^[A-Za-z0-9_-]{16,128}$/.test(value);
}
function recordKey(id) {
    return `${exports.ADMIN_SESSION_PREFIX}${id}`;
}
/** Mints a tracked session id and stores it with TTL == cookie Max-Age. */
async function mintAdminSessionRecord(redis) {
    const id = (0, node_crypto_1.randomBytes)(24).toString('base64url');
    await redis.set(recordKey(id), '1', { EX: exports.ADMIN_SESSION_TTL_SECONDS });
    return id;
}
/** Fail-closed liveness probe: Redis errors deny the request. */
async function isAdminSessionLive(redis, id) {
    if (!isAdminSessionId(id))
        return false;
    try {
        return (await redis.get(recordKey(id))) !== null;
    }
    catch {
        return false;
    }
}
/** Removes exactly this identifier; false when it was absent or unusable. */
async function revokeAdminSession(redis, id) {
    if (!isAdminSessionId(id))
        return false;
    return Number(await redis.del(recordKey(id))) > 0;
}
//# sourceMappingURL=admin-sessions.js.map