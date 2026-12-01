"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PENDING_CHANGE_TTL_SECONDS = void 0;
exports.bindPendingPasswordChange = bindPendingPasswordChange;
exports.boundPendingChangeAccount = boundPendingChangeAccount;
exports.clearPendingPasswordChange = clearPendingPasswordChange;
exports.isBoundChangeRequest = isBoundChangeRequest;
/**
 * Server-side binding between a live interaction uid and the account whose
 * credentials triggered the forced password change. Without it, anyone
 * holding ANY live interaction uid could aim /interaction/<uid>/change-password
 * at arbitrary accounts (semi-open AD credential oracle). The binding is
 * written only by the login POST after AD reports password_change_required /
 * password_expired, and is read back before the change endpoint touches AD.
 */
const PENDING_CHANGE_PREFIX = 'authsvc:cpw:';
/** Outlives the interaction record (600 s) so the flow never lapses first. */
exports.PENDING_CHANGE_TTL_SECONDS = 15 * 60;
function pendingChangeKey(uid) {
    return `${PENDING_CHANGE_PREFIX}${uid}`;
}
/** Bind the authenticated-in-progress account to this interaction uid. */
async function bindPendingPasswordChange(redis, uid, username) {
    const normalized = username.trim().toLowerCase();
    if (!uid || !normalized)
        return;
    await redis.set(pendingChangeKey(uid), normalized, {
        EX: exports.PENDING_CHANGE_TTL_SECONDS,
    }).catch(() => undefined);
}
/** The single account allowed to change its password via this uid, if any. */
async function boundPendingChangeAccount(redis, uid) {
    if (!uid)
        return null;
    try {
        const raw = await redis.get(pendingChangeKey(uid));
        return raw ? raw : null;
    }
    catch {
        return null;
    }
}
async function clearPendingPasswordChange(redis, uid) {
    if (!uid)
        return;
    await redis.del(pendingChangeKey(uid)).catch(() => undefined);
}
/**
 * Whether the submitted username matches the account that authenticated into
 * this interaction. Unbound uids and mismatches both fail closed.
 */
function isBoundChangeRequest(bound, submitted) {
    return bound !== null && bound === submitted.trim().toLowerCase();
}
//# sourceMappingURL=interaction-state.js.map