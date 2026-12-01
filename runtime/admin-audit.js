"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.MAX_AUDIT_RANGE_DAYS = exports.MAX_AUDIT_EXPORT_ROWS = exports.MAX_AUDIT_PAGE = void 0;
exports.parseAuditFilters = parseAuditFilters;
exports.queryAuditEvents = queryAuditEvents;
exports.exportAuditEvents = exportAuditEvents;
exports.auditRowsToCsv = auditRowsToCsv;
exports.auditRowsToNdjson = auditRowsToNdjson;
const db_1 = require("./db");
const request_observability_1 = require("./request-observability");
exports.MAX_AUDIT_PAGE = 200;
exports.MAX_AUDIT_EXPORT_ROWS = 100_000;
exports.MAX_AUDIT_RANGE_DAYS = 365;
function boundedText(value, max = 120) {
    if (typeof value !== 'string')
        return undefined;
    const trimmed = value.trim();
    return trimmed ? trimmed.slice(0, max) : undefined;
}
function dateValue(value) {
    const text = boundedText(value, 40);
    if (!text)
        return undefined;
    const date = new Date(text);
    return Number.isNaN(date.getTime()) ? undefined : date;
}
function parseAuditFilters(input) {
    const get = (key) => input instanceof URLSearchParams ? input.get(key) : input[key];
    return {
        from: dateValue(get('from')) ?? new Date(Date.now()-86400000),
        to: dateValue(get('to')) ?? new Date(),
        action: boundedText(get('action')),
        category: boundedText(get('category')),
        outcome: boundedText(get('outcome')),
        username: boundedText(get('username')),
        clientId: boundedText(get('clientId')),
        riskLevel: boundedText(get('riskLevel'), 16),
        ip: boundedText(get('ip'), 64),
        query: boundedText(get('q'), 160),
        evidence: get('evidence') === 'missing' ? 'missing' : get('evidence') === 'complete' ? 'complete' : undefined,
    };
}
function whereFor(filters) {
    const where = {};
    if (filters.from || filters.to) {
        where.createdAt = { ...(filters.from ? { gte: filters.from } : {}), ...(filters.to ? { lte: filters.to } : {}) };
    }
    if (filters.action)
        where.action = { contains: filters.action, mode: 'insensitive' };
    if (filters.category)
        where.category = filters.category;
    if (filters.outcome)
        where.outcome = filters.outcome;
    if (filters.clientId)
        where.clientId = filters.clientId;
    if (filters.riskLevel)
        where.riskLevel = filters.riskLevel;
    if (filters.ip)
        where.ipAddress = { contains: filters.ip };
    if (filters.evidence) {
        const condition = filters.evidence === 'missing' ? { OR: [{ ipAddress: null }, { ipAddress: '' }, { ipAddress: 'unknown' }, { userAgent: null }, { userAgent: '' }] } : { AND: [{ ipAddress: { not: null, notIn: ['', 'unknown'] } }, { userAgent: { not: null, notIn: [''] } }] };
        where.AND = [...(Array.isArray(where.AND) ? where.AND : []), condition];
    }
    if (filters.username) {
        where.OR = [
            { username: { contains: filters.username, mode: 'insensitive' } },
            { subjectUsername: { contains: filters.username, mode: 'insensitive' } },
        ];
    }
    if (filters.query) {
        const search = [
            { action: { contains: filters.query, mode: 'insensitive' } },
            { details: { contains: filters.query, mode: 'insensitive' } },
            { username: { contains: filters.query, mode: 'insensitive' } },
            { subjectUsername: { contains: filters.query, mode: 'insensitive' } },
        ];
        where.AND = [...(Array.isArray(where.AND) ? where.AND : []), { OR: search }];
    }
    return where;
}
async function queryAuditEvents(filters, options = {}) {
    const limit = Math.min(Math.max(options.limit ?? 50, 1), exports.MAX_AUDIT_PAGE);
    const rows = await db_1.prisma.auditLog.findMany({
        where: whereFor(filters),
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        take: limit + 1,
        ...(options.cursor ? { cursor: { id: options.cursor }, skip: 1 } : {}),
        select: {
            id: true, createdAt: true, action: true, category: true, username: true,
            actorType: true, subjectUsername: true, eventKind: true, outcome: true,
            targetId: true, clientId: true, providerSid: true, riskLevel: true,
            details: true, ipAddress: true, userAgent: true, success: true,
        },
    });
    const hasMore = rows.length > limit;
    const events = hasMore ? rows.slice(0, limit) : rows;
    return { events: events.map(row => {
            let applicationStatus = 'not_recorded';
            try {
                const details = row.details ? JSON.parse(row.details) : null;
                if (details?.observability?.application === 'not_applicable')
                    applicationStatus = 'not_applicable';
            }
            catch { /* Retain old text details without inventing context. */ }
            return ({ ...row, applicationStatus, agent: (0, request_observability_1.describeAgent)(row.userAgent), missingEvidence: [...(!row.ipAddress || row.ipAddress === 'unknown' ? ['IP address'] : []), ...(!row.userAgent ? ['Browser / device'] : [])] });
        }), nextCursor: hasMore ? events.at(-1)?.id ?? null : null };
}
async function exportAuditEvents(filters) {
    const from = filters.from ?? new Date(Date.now() - 24 * 60 * 60 * 1000);
    const to = filters.to ?? new Date();
    if (to.getTime() < from.getTime() || to.getTime() - from.getTime() > exports.MAX_AUDIT_RANGE_DAYS * 86_400_000) {
        throw new Error(`export range must be between 0 and ${exports.MAX_AUDIT_RANGE_DAYS} days`);
    }
    const rows = await db_1.prisma.auditLog.findMany({
        where: whereFor({ ...filters, from, to }),
        orderBy: [{ createdAt: 'desc' }, { id: 'desc' }],
        take: exports.MAX_AUDIT_EXPORT_ROWS + 1,
        select: {
            id: true, createdAt: true, action: true, category: true, username: true,
            actorType: true, subjectUsername: true, eventKind: true, outcome: true,
            targetId: true, clientId: true, providerSid: true, riskLevel: true,
            details: true, ipAddress: true, userAgent: true, success: true,
        },
    });
    if (rows.length > exports.MAX_AUDIT_EXPORT_ROWS)
        throw new Error('export exceeds 100000 rows; narrow the filters');
    return rows;
}
const EXPORT_FIELDS = [
    'id', 'createdAt', 'action', 'category', 'username', 'actorType', 'subjectUsername',
    'eventKind', 'outcome', 'targetId', 'clientId', 'providerSid', 'riskLevel',
    'ipAddress', 'userAgent', 'success', 'details',
];
function cell(value) {
    let text = value instanceof Date ? value.toISOString() : String(value ?? '');
    // Spreadsheet engines may ignore leading whitespace/control bytes before
    // interpreting a formula. Prefix every such cell before RFC quoting.
    if (/^[\u0000-\u0020]*[=+\-@]/.test(text))
        text = `'${text}`;
    return `"${text.replaceAll('"', '""')}"`;
}
function auditRowsToCsv(rows) {
    const header = EXPORT_FIELDS.map(cell).join(',');
    const body = rows.map((row) => EXPORT_FIELDS.map((field) => cell(row[field])).join(',')).join('\r\n');
    return `${header}\r\n${body}${body ? '\r\n' : ''}`;
}
function auditRowsToNdjson(rows) {
    return rows.map((row) => JSON.stringify(row)).join('\n') + (rows.length ? '\n' : '');
}
