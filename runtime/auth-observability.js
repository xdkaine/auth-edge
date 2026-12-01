"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.recordAuthorizationObservation = recordAuthorizationObservation;
exports.summarizeCoverage = summarizeCoverage;
exports.recordGrantFailure = recordGrantFailure;
const session_store_1 = require("./session-store");
const request_observability_1 = require("./request-observability");
const valid = (v) => typeof v === 'string' && /^[A-Za-z0-9._-]{1,200}$/.test(v) ? v : undefined;
/** Observed activity never masquerades as the original login's source. */
async function recordAuthorizationObservation(context, redis, db) {
    const ctx = context;
    const session = ctx.oidc?.session;
    const jti = valid(session?.jti), accountId = valid(session?.accountId), clientId = valid(ctx.oidc?.client?.clientId ?? ctx.oidc?.params?.client_id);
    if (!jti || !accountId || !clientId)
        return;
    (0, request_observability_1.setAuditClient)(clientId);
    const now = Math.floor(Date.now() / 1000), ttl = typeof session?.exp === 'number' ? Math.max(1, Math.min(session.exp - now, 31 * 86400)) : require('./signin-lifetime.cjs').SIGNIN_SECONDS;
    const interactionUid = valid(ctx.oidc?.entities?.Interaction?.uid);
    if (interactionUid)
        await (0, session_store_1.attachLoginContext)(redis, accountId, jti, ttl, interactionUid);
    // The provider changes its cookie identifier during consent/resume. Keep
    // first-login evidence bound to its stable random session uid, never a user.
    const uid = valid(session?.uid);
    if (uid) {
        const current = await redis.get('authsvc:sessmeta:' + jti);
        if (current)
            await redis.set('authsvc:sessorigin:' + uid, JSON.stringify({ accountId, context: JSON.parse(current) }), { EX: ttl });
        else {
            const origin = await redis.get('authsvc:sessorigin:' + uid);
            if (origin) {
                const saved = JSON.parse(origin);
                if (saved.accountId === accountId && saved.context)
                    await redis.set('authsvc:sessmeta:' + jti, JSON.stringify(saved.context), { EX: ttl });
            }
        }
    }
    const request = (0, request_observability_1.currentRequestEvidence)();
    if (request)
        await redis.set('authsvc:sessactivity:' + jti, JSON.stringify({ clientId, ip: request.ip, userAgent: request.userAgent, deviceCookieId: request.deviceCookieId, ts: now }), { EX: ttl });
    let username = accountId;
    try {
        const raw = await redis.get('authsvc:claims:' + accountId);
        if (raw) {
            const claims = JSON.parse(raw);
            username = valid(claims.preferredUsername ?? claims.preferred_username) ?? accountId;
        }
    }
    catch { /* The stable account remains available even if the descriptive cache is absent. */ }
    await db.auditLog.create({ data: (0, request_observability_1.enrichAuditData)({ action: 'OIDC_AUTHORIZATION_SUCCESS', category: 'authentication', username, subjectUsername: username, actorType: 'user', eventKind: 'security', outcome: 'success', success: true, clientId, providerSid: session?.authorizations?.[clientId]?.sid, details: JSON.stringify({ stage: 'application_authorization', originalLoginCaptured: Boolean(await redis.get('authsvc:sessmeta:' + jti)) }) }) });
}
function summarizeCoverage(rows) {
    return { total: rows.length, missingIp: rows.filter(x => !x.ipAddress || x.ipAddress === 'unknown').length, missingAgent: rows.filter(x => !x.userAgent).length, riskAssessed: rows.filter(x => Boolean(x.riskLevel)).length };
}
async function recordGrantFailure(context, code, db) {
    const ctx = context;
    // Error paths may contain unvalidated query parameters. Only the client
    // object resolved by the provider is attributable to an application.
    const clientId = valid(ctx.oidc?.client?.clientId);
    if (clientId)
        (0, request_observability_1.setAuditClient)(clientId);
    await db.auditLog.create({ data: (0, request_observability_1.enrichAuditData)({ action: 'OIDC_GRANT_FAILED', category: 'authentication', username: 'anonymous', actorType: 'anonymous', eventKind: 'security', outcome: 'denied', success: false, clientId, details: JSON.stringify({ stage: 'oidc_grant', error: code }) }) });
}
