"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.tlsOptions = tlsOptions;
exports.authenticateAd = authenticateAd;
exports.changeAdPasswordWithCurrent = changeAdPasswordWithCurrent;
exports.loadAdGroupMembership = loadAdGroupMembership;
exports.loadAdAdminState = loadAdAdminState;
exports.readAdPicture = readAdPicture;
const {adGuid}=require('./ad-identity');
const tls_1 = __importDefault(require("tls"));
const ldapts_1 = require("ldapts");
const ldap_failover_1 = require("./ldap-failover");
const clone_safety_1 = require("./clone-safety");
const LDAP_TIMEOUT_MS = 15_000;
function tlsOptions(config) {
    if (config.allowInvalidCertificates) {
        console.warn('[auth] LDAP certificate verification is DISABLED (LDAP_ALLOW_INVALID_CERTS=true); connections are vulnerable to interception');
        return { rejectUnauthorized: false };
    }
    return { rejectUnauthorized: true };
}
async function probeTlsReachable(config) {
    let parsed;
    try {
        parsed = new URL(config.ldapUrl);
    }
    catch {
        return false;
    }
    const host = parsed.hostname;
    const port = parsed.port ? Number.parseInt(parsed.port, 10) : 636;
    return new Promise((resolve) => {
        const socket = tls_1.default.connect({ host, port, ...tlsOptions(config), timeout: 2500 });
        const finish = (result) => {
            socket.destroy();
            resolve(result);
        };
        socket.once('secureConnect', () => finish(true));
        socket.once('error', () => finish(false));
        socket.once('timeout', () => finish(false));
    });
}
function diagnosticCode(message) {
    const match = message.match(/data\s+([0-9a-f]{3,})/i);
    return match?.[1]?.toLowerCase() ?? null;
}
/** Authenticate a user principal against AD by binding AS the user. */
async function authenticateAd(config, username, password, options) {
    if (!config.mfa?.required || !options?.withProfile)
        return authenticateAdCredentials(config, username, password, options);
    // Serialize first-factor verification with password resets. Reading the
    // version after an unlocked bind would upgrade an old password's proof.
    const directory = await loadAdAdminState(config, username);
    if (!directory.ok || !directory.directoryId || directory.disabled || directory.locked || directory.expired) {
        return { success: false, status: 'invalid_credentials' };
    }
    const { prisma, withSessionAdvisoryLock } = await import('./db.js');
    const { principalId } = await import('./mfa.js');
    const owner = principalId(config, directory.directoryId);
    return withSessionAdvisoryLock(`mfa-enrollment:${owner}`, async () => {
        const principal = await prisma.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username }, update: {} });
        const result = await authenticateAdCredentials(config, username, password, options);
        if (result.success && result.profile?.directoryId !== directory.directoryId)
            return { success: false, status: 'invalid_credentials' };
        return { ...result, credentialVersion: principal.version };
    });
}
async function authenticateAdCredentials(config, username, password, options) {
    if (!username || !password) {
        return { success: false, status: 'invalid_credentials', error: 'Username and password are required' };
    }
    const upn = username.includes('@') ? username : `${username}@${config.ldapDomain}`;
    const client = (0, ldap_failover_1.createDirectoryClient)(config, { url: config.ldapUrl, tlsOptions: tlsOptions(config) });
    try {
        await withTimeout(client.bind(upn, password));
        // Optional same-connection profile read (ADR-0012 amendment): one bind,
        // one extra search - no second credential round-trip.
        let profile;
        if (options?.withProfile) {
            profile = await readSelfProfile(client, config, username);
        }
        return { success: true, status: 'authenticated', ...(profile ? { profile } : {}) };
    }
    catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (message.includes('timed out')) {
            return { success: false, status: 'timeout', error: 'LDAP authentication timeout' };
        }
        const code = diagnosticCode(message);
        switch (code) {
            case '52e':
                return { success: false, status: 'invalid_credentials', error: 'Invalid credentials' };
            case '773':
                return { success: false, status: 'password_change_required', error: 'Password change required' };
            case '532':
                return { success: false, status: 'password_expired', error: 'Password expired' };
            case '533':
                return { success: false, status: 'account_disabled', error: 'Account disabled' };
            case '775':
                return { success: false, status: 'account_locked', error: 'Account locked' };
            case '701':
                return { success: false, status: 'account_expired', error: 'Account expired' };
            case '531':
                return { success: false, status: 'account_restricted', error: 'Account logon restricted' };
            default:
                // Distinguish transport failure for accurate operational reporting.
                const reachable = await probeTlsReachable(config);
                if (!reachable) {
                    return { success: false, status: 'timeout', error: 'Directory unreachable' };
                }
                return { success: false, status: 'unknown_error', error: 'Authentication failed' };
        }
    }
    finally {
        try {
            await client.unbind();
        }
        catch {
            // ignore
        }
    }
}
/**
 * Self-service password change using the CURRENT password (delete+add on
 * unicodePwd), then a confirmation bind with the NEW password.
 *
 * The `error` field is USER-FACING (rendered verbatim by the interaction
 * page) and stays generic for unexpected failures; `detail` preserves the
 * raw directory message for server-side audit logging only.
 */
async function changeAdPasswordWithCurrent(config, username, currentPassword, newPassword) {
    if ((0, clone_safety_1.isProductionCloneReadOnly)()) {
        return {
            ok: false,
            error: 'Password changes are disabled in this production-clone environment.',
        };
    }
    const upn = username.includes('@') ? username : `${username}@${config.ldapDomain}`;
    const client = (0, ldap_failover_1.createDirectoryClient)(config, { url: config.ldapUrl, tlsOptions: tlsOptions(config) });
    let stage = 'bind';
    try {
        await withTimeout(client.bind(upn, currentPassword));
        // Resolve the user's DN via the rootDSE naming context + sAMAccountName search
        const root = await withTimeout(client.search('', { scope: 'base', filter: '(objectClass=*)', attributes: ['defaultNamingContext'] }));
        const namingContext = root.searchEntries?.[0]?.defaultNamingContext;
        if (!namingContext) {
            return { ok: false, error: 'Could not resolve directory naming context' };
        }
        const sanitizedUser = username.replace(/[^a-zA-Z0-9 _.-]/g, '');
        const search = await withTimeout(client.search(namingContext, {
            scope: 'sub',
            filter: `(sAMAccountName=${sanitizedUser})`,
            attributes: ['dn'],
            sizeLimit: 1,
        }));
        const dn = search.searchEntries?.[0]?.dn;
        if (!dn) {
            return { ok: false, error: 'User not found in directory' };
        }
        stage = 'modify';
        const changes = [
            new ldapts_1.Change({
                operation: 'delete',
                modification: new ldapts_1.Attribute({
                    type: 'unicodePwd',
                    values: [Buffer.from(`"${currentPassword}"`, 'utf16le')],
                }),
            }),
            new ldapts_1.Change({
                operation: 'add',
                modification: new ldapts_1.Attribute({
                    type: 'unicodePwd',
                    values: [Buffer.from(`"${newPassword}"`, 'utf16le')],
                }),
            }),
        ];
        await withTimeout(client.modify(dn, changes));
        return { ok: true };
    }
    catch (error) {
        const err = error;
        const message = err.message || '';
        if (stage === 'bind' || message.includes('data 52e')) {
            return { ok: false, error: 'Current password was not accepted by Active Directory.' };
        }
        if (err.code === 19 ||
            err.code === 53 ||
            message.includes('WILL_NOT_PERFORM') ||
            message.includes('constraint violation')) {
            return {
                ok: false,
                error: 'Active Directory rejected the new password. It may not meet complexity requirements or may match a previous password.',
            };
        }
        // Generic user-facing copy: raw directory messages must never reach the
        // browser. The structured detail rides along for audit logging only.
        const detail = message || 'Unknown error';
        return {
            ok: false,
            error: 'Unable to complete password change. Contact your administrator.',
            detail,
        };
    }
    finally {
        try {
            await client.unbind();
        }
        catch {
            // ignore
        }
    }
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
/** Same-connection self search used by authenticateAd({ withProfile }). */
async function readSelfProfile(client, config, username) {
    try {
        const { searchEntries } = await withTimeout(client.search(config.ldapSearchBase, {
            scope: 'sub',
            filter: directoryUserFilter(username),
            attributes: ['displayName', 'mail', 'userPrincipalName', 'memberOf', 'objectGUID'],
            explicitBufferAttributes: ['objectGUID'],
            sizeLimit: 1,
        }));
        const entry = searchEntries[0];
        if (!entry)
            return undefined;
        const memberOfRaw = entry.memberOf;
        const memberOf = Array.isArray(memberOfRaw)
            ? memberOfRaw
            : typeof memberOfRaw === 'string'
                ? [memberOfRaw]
                : [];
        return {
            ...directoryIdentity(entry),
            displayName: typeof entry.displayName === 'string' && entry.displayName.trim()
                ? entry.displayName.trim()
                : undefined,
            mail: [entry.mail, entry.userPrincipalName]
                .find((value) => typeof value === 'string' && value.includes('@'))?.trim(),
            memberOf,
        };
    }
    catch {
        return undefined;
    }
}
/**
 * Group-membership probe for the admin console (ADR-0014). Binds AS the user
 * with the same TLS policy as sign-in, then reads memberOf from the user's
 * directory entry. Transport failures surface as 'timeout' so callers can
 * retain exact failure semantics.
 */
async function loadAdGroupMembership(config, username, password) {
    const upn = username.includes('@') ? username : `${username}@${config.ldapDomain}`;
    const client = (0, ldap_failover_1.createDirectoryClient)(config, { url: config.ldapUrl, tlsOptions: tlsOptions(config) });
    try {
        await client.bind(upn, password);
        const { searchEntries } = await client.search(config.ldapSearchBase, {
            scope: 'sub',
            filter: directoryUserFilter(username),
            attributes: ['memberOf'],
        });
        const raw = searchEntries[0]?.memberOf;
        const memberOf = Array.isArray(raw) ? raw : typeof raw === 'string' ? [raw] : [];
        return { ok: true, memberOf };
    }
    catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (/invalid credential|data 532|data 773|data 775/i.test(message)) {
            return { ok: false, reason: 'invalid' };
        }
        return { ok: false, reason: 'timeout' };
    }
    finally {
        await client.unbind().catch(() => { });
    }
}
function escapeFilterValue(value) {
    return value
        .replace(/\\/g, '\\5c')
        .replace(/\*/g, '\\2a')
        .replace(/\(/g, '\\28')
        .replace(/\)/g, '\\29')
        .replace(/\0/g, '\\00');
}
/** Live privileged-request check using the read-only directory service bind. */
async function loadAdAdminState(config, username, groupDns = []) {
    if (!config.ldapBindDn || !config.ldapBindPassword || !config.ldapSearchBase) {
        return { ok: false, reason: 'unconfigured' };
    }
    const client = (0, ldap_failover_1.createDirectoryClient)(config, { url: config.ldapUrl, tlsOptions: tlsOptions(config) });
    try {
        await withTimeout(client.bind(config.ldapBindDn, config.ldapBindPassword));
        const { searchEntries } = await withTimeout(client.search(config.ldapSearchBase, {
            scope: 'sub',
            filter: adminDirectoryFilter(config,username),
            attributes: ['memberOf', 'userAccountControl', 'lockoutTime', 'objectGUID', 'accountExpires', 'adminCount', 'displayName', 'mail', 'userPrincipalName'],
            explicitBufferAttributes: ['objectGUID'],
            sizeLimit: 1,
        }));
        const entry = searchEntries[0];
        if (!entry)
            return { ok: false, reason: 'not_found' };
        const rawGroups = entry.memberOf;
        const memberOf = Array.isArray(rawGroups)
            ? rawGroups
            : typeof rawGroups === 'string' ? [rawGroups] : [];
        // Dex uses AD's transitive matching rule. Preserve nested group access
        // while checking only the group DNs configured on this OIDC client.
        const direct = new Set(memberOf.map((dn) => dn.toLowerCase()));
        for (const groupDn of [...new Set(groupDns)]) {
            if (direct.has(groupDn.toLowerCase()))
                continue;
            const nested = await withTimeout(client.search(config.ldapSearchBase, {
                scope: 'sub',
                filter: adminDirectoryFilter(config,username,groupDn),
                attributes: ['dn'],
                sizeLimit: 1,
            }));
            if (nested.searchEntries.length > 0)
                memberOf.push(groupDn);
        }
        if (config.mfa?.required && (entry.userAccountControl === undefined || !/^\d+$/.test(String(entry.userAccountControl))))
            return { ok: false, reason: 'unavailable' };
        const uac = Number.parseInt(String(entry.userAccountControl ?? '0'), 10) || 0;
        const lockoutTime = Number.parseInt(String(entry.lockoutTime ?? '0'), 10) || 0;
        return {
            ok: true,
            ...directoryIdentity(entry),
            protectedAccount: String(Array.isArray(entry.adminCount) && entry.adminCount.length === 0 ? '0' : entry.adminCount ?? '0') !== '0',
            displayName: typeof entry.displayName === 'string' ? entry.displayName.trim() : undefined,
            mail: typeof entry.mail === 'string' ? entry.mail.trim() : undefined,
            userPrincipalName:typeof entry.userPrincipalName==='string'?entry.userPrincipalName.trim():undefined,
            ...(entry.accountExpires ? { expired: adExpired(String(entry.accountExpires)) } : {}),
            disabled: (uac & 0x2) !== 0,
            locked: (uac & 0x10) !== 0 || lockoutTime > 0,
            memberOf,
        };
    }
    catch {
        return { ok: false, reason: 'unavailable' };
    }
    finally {
        await client.unbind().catch(() => { });
    }
}
/** Namespace the binary AD GUID by directory; never bind factors by display name or mail. */
function directoryIdentity(entry) {
    const guid = entry.objectGUID;
    return Buffer.isBuffer(guid) && guid.length === 16 ? { directoryId: guid.toString('hex') } : {};
}
function directoryUserFilter(username) {
    return `(${username.includes('@') ? 'userPrincipalName' : 'sAMAccountName'}=${escapeFilterValue(username)})`;
}
function adExpired(value) {
    try {
        const ticks = BigInt(value);
        return ticks !== 0n && ticks !== 9223372036854775807n && ticks / 10000n - 11644473600000n <= BigInt(Date.now());
    }
    catch {
        return true;
    }
}

async function readAdPicture(config, subject) {
    // Resolve only a verified, namespaced GUID. Photo access uses the read-only service bind.
    adGuid(config, subject);
    const client = (0, ldap_failover_1.createDirectoryClient)(config, {
        url: config.ldapUrl, tlsOptions: tlsOptions(config), timeout: 3000, connectTimeout: 2000,
    });
    try {
        await client.bind(config.ldapBindDn, config.ldapBindPassword);
        const { searchEntries } = await client.search(config.ldapSearchBase, {
            scope: 'sub', filter: adminDirectoryFilter(config, subject),
            attributes: ['thumbnailPhoto'], explicitBufferAttributes: ['thumbnailPhoto'], sizeLimit: 1,
        });
        const photo = searchEntries[0]?.thumbnailPhoto;
        return Buffer.isBuffer(photo) && photo.length <= 102400 ? photo : null;
    } finally {
        await client.unbind().catch(() => {});
    }
}

function adminDirectoryFilter(config,subject,groupDn){
    if(!subject.startsWith('ad-guid:'))return `(&(objectCategory=person)${directoryUserFilter(subject)}${groupDn?`(memberOf:1.2.840.113556.1.4.1941:=${escapeFilterValue(groupDn)})`:''})`;
    return new ldapts_1.AndFilter({filters:[
        new ldapts_1.EqualityFilter({attribute:'objectCategory',value:'person'}),
        new ldapts_1.EqualityFilter({attribute:'objectGUID',value:Buffer.from(adGuid(config,subject),'hex')}),
        ...(groupDn?[new ldapts_1.ExtensibleFilter({matchType:'memberOf',rule:'1.2.840.113556.1.4.1941',value:groupDn})]:[])
    ]});
}
