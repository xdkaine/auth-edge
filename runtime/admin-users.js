"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DIRECTORY_SEARCH_LIMIT = void 0;
exports.escapeLdapFilter = escapeLdapFilter;
exports.directorySearchConfigured = directorySearchConfigured;
exports.searchDirectoryUsers = searchDirectoryUsers;
exports.loadDirectoryUser = loadDirectoryUser;
exports.recentSignInsFor = recentSignInsFor;
exports.recentAuditEvents = recentAuditEvents;
const ldapts_1 = require("ldapts");
const ldap_failover_1 = require("./ldap-failover");
const ldap_1 = require("./ldap");
const db_1 = require("./db");
/**
 * Read-only directory facade for the Auth Manager console (ADR-0012
 * follow-up). Operators get AD lookups WITHOUT the portal: profile, groups,
 * lockout state, and sign-in history over the shared AuditLog.
 *
 * Posture: reads only; bounded result sets; LDAP filter escaping; the
 * configured service bind (LDAP_BIND_DN + LDAP_BIND_PASSWORD), never an
 * anonymous bind or an end-user password; identical TLS discipline to
 * sign-in (ldaps://, verification on unless the explicit escape hatch). No
 * attribute is ever written.
 */
exports.DIRECTORY_SEARCH_LIMIT = 20;
const MIN_QUERY_LENGTH = 2;
const LDAP_TIMEOUT_MS = 10_000;
/** RFC 4515 filter escaping for user-supplied search input. */
function escapeLdapFilter(value) {
    return value
        .replace(/\\/g, '\\5c')
        .replace(/\*/g, '\\2a')
        .replace(/\(/g, '\\28')
        .replace(/\)/g, '\\29')
        .replace(/\0/g, '\\00');
}
function directorySearchConfigured(config) {
    return Boolean(config.ldapBindDn && config.ldapBindPassword && config.ldapSearchBase);
}
const USER_ACCOUNT_CONTROL_DISABLED = 0x2;
const USER_ACCOUNT_CONTROL_LOCKOUT = 0x10;
function groupCn(dn) {
    const match = /^CN=([^,]+)/i.exec(dn);
    return match?.[1] ?? dn;
}
function toView(entry) {
    const username = typeof entry.sAMAccountName === 'string' ? entry.sAMAccountName : '';
    if (!username)
        return null;
    const uacRaw = entry.userAccountControl;
    const uac = typeof uacRaw === 'string'
        ? Number.parseInt(uacRaw, 10)
        : typeof uacRaw === 'number'
            ? uacRaw
            : 0;
    const memberOfRaw = entry.memberOf;
    const memberOf = Array.isArray(memberOfRaw)
        ? memberOfRaw
        : typeof memberOfRaw === 'string'
            ? [memberOfRaw]
            : [];
    return {
        username,
        displayName: typeof entry.displayName === 'string' ? entry.displayName : undefined,
        mail: typeof entry.mail === 'string' ? entry.mail : undefined,
        disabled: (uac & USER_ACCOUNT_CONTROL_DISABLED) !== 0,
        lockedOut: (Number(entry['msDS-User-Account-Control-Computed'] || 0) & USER_ACCOUNT_CONTROL_LOCKOUT) !== 0,
        groups: memberOf.map(groupCn),
        groupCount: memberOf.length,
    };
}
async function withSearchClient(config, fn) {
    const client = (0, ldap_failover_1.createDirectoryClient)(config, { url: config.ldapUrl, tlsOptions: (0, ldap_1.tlsOptions)(config) });
    try {
        if (!directorySearchConfigured(config))
            return null;
        await client.bind(config.ldapBindDn, config.ldapBindPassword);
        return await fn(client);
    }
    catch (error) {
        console.error('[auth] directory search failed', error);
        return null;
    }
    finally {
        await client.unbind().catch(() => { });
    }
}
const USER_ATTRIBUTES = ['sAMAccountName', 'displayName', 'mail', 'memberOf', 'userAccountControl', 'msDS-User-Account-Control-Computed'];
async function searchDirectoryUsers(config, rawQuery) {
    const query = rawQuery.trim();
    if (query.length < MIN_QUERY_LENGTH)
        return [];
    const safe = escapeLdapFilter(query);
    return withSearchClient(config, async (client) => {
        const { searchEntries } = await withTimeout(client.search(config.ldapSearchBase, {
            scope: 'sub',
            filter: `(&(objectCategory=person)(|(sAMAccountName=${safe}*)` +
                `(displayName=${safe}*)(mail=${safe}*)))`,
            attributes: USER_ATTRIBUTES,
            sizeLimit: exports.DIRECTORY_SEARCH_LIMIT,
        }));
        return searchEntries
            .map((entry) => toView(entry))
            .filter((entry) => entry !== null);
    });
}
async function loadDirectoryUser(config, rawUsername) {
    const username = rawUsername.trim();
    if (!username || username.length > 104)
        return null;
    const safe = escapeLdapFilter(username);
    return withSearchClient(config, async (client) => {
        const { searchEntries } = await withTimeout(client.search(config.ldapSearchBase, {
            scope: 'sub',
            filter: `(&(objectCategory=person)(sAMAccountName=${safe}))`,
            attributes: USER_ATTRIBUTES,
            sizeLimit: 1,
        }));
        const entry = searchEntries[0];
        return entry ? toView(entry) : null;
    });
}
function withTimeout(promise, ms = LDAP_TIMEOUT_MS) {
    return new Promise((resolve, reject) => {
        const timer = setTimeout(() => reject(new Error('timed out')), ms);
        promise.then((value) => {
            clearTimeout(timer);
            resolve(value);
        }, (error) => {
            clearTimeout(timer);
            reject(error);
        });
    });
}
/** Durable sign-in trail over the shared AuditLog (ADR-0014 posture). */
async function recentSignInsFor(username, take = 20) {
    if (!username || take < 1 || take > 100)
        return [];
    const rows = await db_1.prisma.auditLog.findMany({
        where: {
            action: { in: ['LOGIN_SUCCESS', 'LOGIN_FAILED', 'LOGIN_MFA_PENDING', 'MFA_VERIFIED', 'MFA_VERIFICATION_FAILED', 'PASSKEY_SIGNIN_VERIFIED', 'PASSKEY_SIGNIN_FAILED', 'OIDC_AUTHORIZATION_SUCCESS', 'LOGOUT', 'SESSION_FORCE_LOGOUT'] },
            OR: [{ username }, { subjectUsername: username }],
        },
        orderBy: { createdAt: 'desc' },
        take,
        select: {
            action: true,
            outcome: true,
            success: true,
            ipAddress: true,
            userAgent: true,
            createdAt: true,
        },
    });
    return rows.map((row) => ({
        action: row.action,
        outcome: row.outcome,
        success: row.success,
        ip: row.ipAddress,
        userAgent: row.userAgent,
        createdAt: row.createdAt,
    }));
}
/** Console audit feed over the shared AuditLog. */
async function recentAuditEvents(take = 50) {
    const bounded = Math.min(Math.max(take, 1), 100);
    const rows = await db_1.prisma.auditLog.findMany({
        orderBy: { createdAt: 'desc' },
        take: bounded,
        select: {
            id: true,
            action: true,
            username: true,
            actorType: true,
            outcome: true,
            category: true,
            createdAt: true,
        },
    });
    return rows;
}
