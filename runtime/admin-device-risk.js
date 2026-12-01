"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.riskReasons = riskReasons;
exports.failedSignInBursts = failedSignInBursts;
exports.queryDeviceRisk = queryDeviceRisk;
const db_1 = require("./db");
const request_observability_1 = require("./request-observability");
const device_risk_runtime_1 = require("./device-risk-runtime");
const labels = { first_observation: 'First observed browser for this account', recognized_device_cookie: 'Recognized browser cookie', recognized_fingerprint_new_cookie: 'Similar browser evidence with a new cookie', new_device_evidence: 'New browser cookie', network_changed: 'Network changed', browser_family_changed: 'Browser family changed', device_evidence_missing: 'Browser cookie missing; device cannot be recognized' };
const failedActions = ['LOGIN_FAILED', 'PASSKEY_SIGNIN_FAILED', 'MFA_VERIFICATION_FAILED', 'ADMIN_LOGIN_FAILED', 'ACCOUNT_LOGIN_FAILED'];
function riskReasons(value) { return Array.isArray(value) ? value.filter((v) => typeof v === 'string').map(v => labels[v] ?? 'Unrecognized risk signal') : []; }
function failedSignInBursts(rows) {
    const groups = new Map();
    for (const row of rows) {
        // MFA pending and application-policy denials are not bad credential attempts.
        if (!failedActions.includes(row.action))
            continue;
        if (!row.ipAddress || row.ipAddress === 'unknown')
            continue;
        const key = row.ipAddress;
        const group = groups.get(key) ?? [];
        group.push(row);
        groups.set(key, group);
    }
    return [...groups].filter(([, items]) => items.length >= 5).map(([ip, items]) => ({ ip, attempts: items.length, claimedUsernames: [...new Set(items.map(x => x.username))].slice(0, 10), lastAt: items[0].createdAt.toISOString(), agent: (0, request_observability_1.describeAgent)(items[0].userAgent), reason: 'At least five failed sign-in attempts from this address in 15 minutes. Shared networks can include several people.' })).sort((a, b) => b.attempts - a.attempts).slice(0, 50);
}
async function queryDeviceRisk(params, config) {
    const now = new Date(), since = new Date(now.getTime() - 86400000), failureSince = new Date(now.getTime() - 900000);
    const username = (params.get('username') ?? '').trim().toLowerCase().slice(0, 104);
    const view = params.get('view') ?? 'all';
    const requested = Number.parseInt(params.get('limit') ?? '50', 10), limit = Number.isFinite(requested) ? Math.max(1, Math.min(100, requested)) : 50;
    const days = Math.max(1, Math.min(365, Number.parseInt(params.get('days') ?? '7', 10) || 7));
    const cursor = params.get('cursor');
    let page;
    if (cursor) {
        try {
            const v = JSON.parse(Buffer.from(cursor, 'base64url').toString());
            const date = new Date(v.at);
            if (!Number.isFinite(date.getTime()) || !/^c[a-z0-9]{10,40}$/.test(v.id))
                throw Error();
            page = { OR: [{ observedAt: { lt: date } }, { observedAt: date, id: { lt: v.id } }] };
        }
        catch {
            throw new Error('Invalid device activity cursor');
        }
    }
    const base = { expiresAt: { gt: now }, ...(username ? { username } : {}) };
    const flagged = { OR: [{ riskReasons: { array_contains: ['first_observation'] } }, { riskReasons: { array_contains: ['new_device_evidence'] } }, { riskReasons: { array_contains: ['recognized_fingerprint_new_cookie'] } }] };
    const where = { AND: [base, { observedAt: { gte: new Date(now.getTime() - days * 86400000) } }, ...(view === 'new' ? [flagged] : view === 'review' ? [{ riskScore: { gte: 55 } }] : []), ...(page ? [page] : [])] };
    const failuresWhere = { category: 'authentication', success: false, action: { in: failedActions }, createdAt: { gte: failureSince }, ...(username ? { username } : {}) };
    const [rows, total, newBrowsers, review, failures, failureCount] = await Promise.all([
        db_1.prisma.deviceObservation.findMany({ where, orderBy: [{ observedAt: 'desc' }, { id: 'desc' }], take: limit + 1, select: { id: true, username: true, clientId: true, ipAddress: true, userAgent: true, riskScore: true, riskLevel: true, riskReasons: true, signals: true, observedAt: true, expiresAt: true } }),
        db_1.prisma.deviceObservation.count({ where: { ...base, observedAt: { gte: since } } }),
        db_1.prisma.deviceObservation.count({ where: { AND: [base, { observedAt: { gte: since } }, flagged] } }),
        db_1.prisma.deviceObservation.count({ where: { ...base, observedAt: { gte: since }, riskScore: { gte: 55 } } }),
        db_1.prisma.auditLog.findMany({ where: failuresWhere, orderBy: { createdAt: 'desc' }, take: 2000, select: { username: true, ipAddress: true, createdAt: true, action: true, clientId: true, userAgent: true } }),
        db_1.prisma.auditLog.count({ where: failuresWhere }),
    ]);
    const visible = rows.slice(0, limit), last = visible.at(-1);
    return { mode: config.deviceRiskMode, generatedAt: now.toISOString(), retentionDays: 365, summary: { windowHours: 24, observations: total, newBrowsers, review }, collection: (0, device_risk_runtime_1.deviceCollectionStatus)(), events: visible.map(row => { const signals = row.signals; return { id: row.id, username: row.username, clientId: row.clientId, ipAddress: row.ipAddress, agent: (0, request_observability_1.describeAgent)(row.userAgent), score: row.riskScore, level: row.riskLevel, reasons: riskReasons(row.riskReasons), newBrowser: Array.isArray(row.riskReasons) && row.riskReasons.some(x => ['first_observation', 'new_device_evidence', 'recognized_fingerprint_new_cookie'].includes(String(x))), needsReview: row.riskScore >= 55, observedAt: row.observedAt.toISOString(), expiresAt: row.expiresAt.toISOString(), destination: signals?.destination ?? 'oidc', authMethod: signals?.authMethod ?? 'Not captured', cookiePresent: signals?.cookiePresent === true, requestId: signals?.requestId ?? null }; }), nextCursor: rows.length > limit && last ? Buffer.from(JSON.stringify({ at: last.observedAt.toISOString(), id: last.id })).toString('base64url') : null, failureWindowMinutes: 15, failedAttempts: failureCount, failuresTruncated: failureCount > failures.length, failureBursts: failedSignInBursts(failures) };
}
