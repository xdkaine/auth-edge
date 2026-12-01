"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildObservabilitySummary = buildObservabilitySummary;
const db_1 = require("./db");
const session_store_1 = require("./session-store");
const request_observability_1 = require("./request-observability");
async function buildObservabilitySummary(redis, config) {
    const since = new Date(Date.now() - 86400000);
    const where = { createdAt: { gte: since }, category: 'authentication' };
    const [total, missingIp, missingAgent, failed, authorizations, sessions] = await Promise.all([
        db_1.prisma.auditLog.count({ where }),
        db_1.prisma.auditLog.count({ where: { ...where, OR: [{ ipAddress: null }, { ipAddress: '' }, { ipAddress: 'unknown' }] } }),
        db_1.prisma.auditLog.count({ where: { ...where, OR: [{ userAgent: null }, { userAgent: '' }] } }),
        db_1.prisma.auditLog.count({ where: { ...where, success: false } }),
        db_1.prisma.auditLog.count({ where: { ...where, action: 'OIDC_AUTHORIZATION_SUCCESS' } }),
        (0, session_store_1.listActiveSessions)(redis),
    ]);
    return { generatedAt: new Date().toISOString(), windowStart: since.toISOString(), audit: { total, missingIp, missingAgent, failed, authorizations }, sessions: { total: sessions.sessions.length, missingLoginSource: sessions.sessions.filter(x => !x.context?.ip || !x.context?.userAgent).length, observedActivity: sessions.sessions.filter(x => x.lastSeen?.ip && x.lastSeen?.userAgent).length }, runtime: (0, request_observability_1.observabilityCounters)(), collection: { requestContext: 'enabled', proxyHeaders: config.trustProxyHeaders ? 'trusted_ingress' : 'socket', deviceRisk: config.deviceRiskMode, deviceDescription: 'Browser-reported evidence; hardware model and ownership are not verified.' } };
}
