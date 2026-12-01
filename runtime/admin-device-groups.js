"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.deviceSignIn = deviceSignIn;
exports.queryDeviceGroups = queryDeviceGroups;
exports.queryDeviceHistory = queryDeviceHistory;
const client_1 = require("@prisma/client");
const db_1 = require("./db");
const admin_device_risk_1 = require("./admin-device-risk");
const request_observability_1 = require("./request-observability");
const validId = (v) => typeof v === 'string' && /^c[a-z0-9]{10,40}$/.test(v);
const signalsOf = (v) => v && typeof v === 'object' && !Array.isArray(v) ? v : {};
const dateText = (value) => new Date(value).toISOString();
function deviceSignIn(row, applications = new Map()) {
    const signals = signalsOf(row.signals);
    const destination = signals.destination === 'admin' ? 'Auth Manager' : signals.destination === 'account' ? 'Account security' : row.clientId ? applications.get(row.clientId) ?? 'Application sign-in' : 'Application sign-in';
    const method = signals.authMethod === 'passkey' || signals.authMethod === 'urn:home:amr:webauthn' ? 'Passkey' : signals.authMethod === 'otp' ? 'Password + authenticator' : signals.authMethod === 'urn:home:amr:webpush' ? 'Password + phone approval' : typeof signals.authMethod === 'string' ? signals.authMethod : 'Not captured';
    return { id: row.id, username: row.username, clientId: row.clientId, destination, authMethod: method, ipAddress: row.ipAddress, agent: (0, request_observability_1.describeAgent)(row.userAgent), score: row.riskScore, level: row.riskLevel, reasons: (0, admin_device_risk_1.riskReasons)(row.riskReasons), observedAt: dateText(row.observedAt), expiresAt: dateText(row.expiresAt), cookiePresent: signals.cookiePresent === true, requestId: typeof signals.requestId === 'string' ? signals.requestId : null };
}
function parseCursor(value) {
    if (!value)
        return null;
    try {
        if (value.length > 1024)
            throw Error();
        const c = JSON.parse(Buffer.from(value, 'base64url').toString());
        if (!validId(c.id) || !Number.isFinite(Date.parse(c.at)) || !Number.isFinite(Date.parse(c.snapshot)) || Date.parse(c.at) > Date.parse(c.snapshot) || Date.parse(c.snapshot) > Date.now() + 1000)
            throw Error();
        return c;
    }
    catch {
        throw new Error('Invalid device activity cursor');
    }
}
function encodeCursor(row, snapshot) { return Buffer.from(JSON.stringify({ at: dateText(row.observedAt), id: row.id, snapshot: snapshot.toISOString() })).toString('base64url'); }
function windowFor(params) {
    const cursor = parseCursor(params.get('cursor'));
    const raw = params.get('snapshot');
    if (raw && (!Number.isFinite(Date.parse(raw)) || Date.parse(raw) > Date.now() + 1000))
        throw new Error('Invalid device activity cursor');
    const snapshot = cursor ? new Date(cursor.snapshot) : raw ? new Date(raw) : new Date();
    const days = Math.max(1, Math.min(365, Number.parseInt(params.get('days') ?? '7', 10) || 7));
    return { cursor, snapshot, since: new Date(snapshot.getTime() - days * 86400000) };
}
async function applicationNames(ids, store) {
    const clientIds = [...new Set(ids.filter((x) => Boolean(x)))];
    if (!clientIds.length)
        return new Map();
    const rows = await store.oidcClient.findMany({ where: { clientId: { in: clientIds } }, select: { clientId: true, name: true } });
    return new Map(rows.map(x => [x.clientId, x.name]));
}
/** Groups use only account-scoped, verified-identity browser-cookie evidence.
 * Missing identity/cookie rows remain individual observations. IP or agent
 * similarity never merges devices. Raw evidence hashes never leave this module.
 */
async function queryDeviceGroups(params, config, store = db_1.prisma) {
    if (params.has('historyFor'))
        return queryDeviceHistory(params, store);
    const { cursor, snapshot, since } = windowFor(params), now = new Date();
    const username = (params.get('username') ?? '').trim().toLowerCase().slice(0, 104);
    const parsed = Number.parseInt(params.get('limit') ?? '25', 10), limit = Number.isFinite(parsed) ? Math.max(1, Math.min(50, parsed)) : 25;
    const view = params.get('view');
    const cte = client_1.Prisma.sql `WITH scoped AS (
  SELECT *, COALESCE(NULLIF("signals"->>'principalKey',''),"id") AS principal_scope,
   CASE WHEN NULLIF("signals"->>'principalKey','') IS NOT NULL AND NULLIF("deviceCookieHash",'') IS NOT NULL THEN "deviceCookieHash" ELSE "id" END AS browser_scope
  FROM "DeviceObservation" WHERE "expiresAt">${now} AND "observedAt">=${since} AND "observedAt"<=${snapshot} ${username ? client_1.Prisma.sql `AND "username"=${username}` : client_1.Prisma.empty}
 ), ranked AS (
  SELECT *, row_number() OVER (PARTITION BY "username",principal_scope,browser_scope ORDER BY "observedAt" DESC,"id" DESC) AS position,
   min("observedAt") OVER browser_window AS "firstAt", count(*) OVER browser_window AS "signIns",max("riskScore") OVER browser_window AS "peakScore",
   bool_or("riskReasons" @> '["first_observation"]'::jsonb OR "riskReasons" @> '["new_device_evidence"]'::jsonb OR "riskReasons" @> '["recognized_fingerprint_new_cookie"]'::jsonb) OVER browser_window AS "isNew"
  FROM scoped WINDOW browser_window AS (PARTITION BY "username",principal_scope,browser_scope)
 )`;
    const filter = view === 'new' ? client_1.Prisma.sql `AND r."isNew"=true` : view === 'review' ? client_1.Prisma.sql `AND r."peakScore">=55` : client_1.Prisma.empty;
    const after = cursor ? client_1.Prisma.sql `AND (r."observedAt"<${new Date(cursor.at)} OR (r."observedAt"=${new Date(cursor.at)} AND r."id"<${cursor.id}))` : client_1.Prisma.empty;
    const summaryParams = new URLSearchParams(params);
    summaryParams.delete('group');
    summaryParams.delete('cursor');
    summaryParams.delete('snapshot');
    summaryParams.set('limit', '1');
    const [rows, counts, summary] = await Promise.all([
        store.$queryRaw(client_1.Prisma.sql `${cte}
   SELECT r."id",r."username",r."clientId",r."ipAddress",r."userAgent",r."riskScore",r."riskLevel",r."riskReasons",r."signals",r."observedAt",r."expiresAt",r."firstAt",r."signIns",r."peakScore",r."isNew",(r.browser_scope<>r."id") AS identified,
    (SELECT jsonb_agg(to_jsonb(h) ORDER BY h."observedAt" DESC,h."id" DESC) FROM
     (SELECT s."id",s."username",s."clientId",s."ipAddress",s."userAgent",s."riskScore",s."riskLevel",s."riskReasons",s."signals",s."observedAt",s."expiresAt" FROM scoped s
      WHERE s."username"=r."username" AND s.principal_scope=r.principal_scope AND s.browser_scope=r.browser_scope ORDER BY s."observedAt" DESC,s."id" DESC LIMIT 5) h) AS history
   FROM ranked r WHERE r.position=1 ${filter} ${after} ORDER BY r."observedAt" DESC,r."id" DESC LIMIT ${limit + 1}`),
        store.$queryRaw(client_1.Prisma.sql `${cte} SELECT count(*) AS total,COALESCE(sum(r."signIns"),0)::bigint AS "signIns" FROM ranked r WHERE r.position=1 ${filter}`),
        (0, admin_device_risk_1.queryDeviceRisk)(summaryParams, config),
    ]);
    const visible = rows.slice(0, limit), last = visible.at(-1);
    const names = await applicationNames(visible.flatMap(row => [row.clientId, ...row.history.map(x => x.clientId)]), store);
    // Legacy event pagination stays available for existing API consumers.
    const { events: _events, nextCursor: _cursor, ...common } = summary;
    return { ...common, snapshot: snapshot.toISOString(), windowStart: since.toISOString(), totalDevices: Number(counts[0].total), matchingSignIns: Number(counts[0].signIns), devices: visible.map(row => {
            const history = row.history.map(item => deviceSignIn(item, names));
            return { id: row.id, username: row.username, identified: row.identified, agent: (0, request_observability_1.describeAgent)(row.userAgent), lastIp: row.ipAddress, firstSeen: dateText(row.firstAt), lastSeen: dateText(row.observedAt), signIns: Number(row.signIns), latestScore: row.riskScore, latestLevel: row.riskLevel, peakScore: row.peakScore, newBrowser: row.isNew, needsReview: row.peakScore >= 55, history, historyCursor: Number(row.signIns) > history.length ? encodeCursor(row.history.at(-1), snapshot) : null };
        }), nextCursor: rows.length > limit && last ? encodeCursor(last, snapshot) : null };
}
async function queryDeviceHistory(params, store = db_1.prisma) {
    const id = params.get('historyFor');
    if (!validId(id))
        throw new Error('Invalid device activity cursor');
    const { cursor, snapshot, since } = windowFor(params), now = new Date();
    const anchor = await store.deviceObservation.findUnique({ where: { id }, select: { id: true, username: true, deviceCookieHash: true, signals: true, observedAt: true, expiresAt: true } });
    if (!anchor || anchor.expiresAt <= now || anchor.observedAt < since || anchor.observedAt > snapshot)
        throw new Error('Invalid device activity cursor');
    const signals = signalsOf(anchor.signals), principal = typeof signals.principalKey === 'string' ? signals.principalKey : null;
    const scope = principal && anchor.deviceCookieHash ? { username: anchor.username, deviceCookieHash: anchor.deviceCookieHash, signals: { path: ['principalKey'], equals: principal } } : { id: anchor.id };
    const after = cursor ? { OR: [{ observedAt: { lt: new Date(cursor.at) } }, { observedAt: new Date(cursor.at), id: { lt: cursor.id } }] } : null;
    const rows = await store.deviceObservation.findMany({ where: { AND: [scope, { expiresAt: { gt: now }, observedAt: { gte: since, lte: snapshot } }, ...(after ? [after] : [])] }, orderBy: [{ observedAt: 'desc' }, { id: 'desc' }], take: 26 });
    const visible = rows.slice(0, 25), last = visible.at(-1), names = await applicationNames(visible.map(x => x.clientId), store);
    return { history: visible.map(x => deviceSignIn(x, names)), snapshot: snapshot.toISOString(), nextCursor: rows.length > 25 && last ? encodeCursor(last, snapshot) : null };
}
