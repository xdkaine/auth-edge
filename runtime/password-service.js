"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PasswordHistoryControl = exports.PasswordError = void 0;
exports.validateNewPassword = validateNewPassword;
exports.guidDn = guidDn;
exports.passwordResetCapability = passwordResetCapability;
exports.updateDirectoryPassword = updateDirectoryPassword;
const ldapts_1 = require("ldapts");
const ldap_failover_1 = require("./ldap-failover");
const db_1 = require("./db");
const mfa_1 = require("./mfa");
const clone_safety_1 = require("./clone-safety");
const admin_users_1 = require("./admin-users");
class PasswordError extends Error {
    status;
    code;
    constructor(status, message, code) {
        super(message);
        this.status = status;
        this.code = code;
    }
}
exports.PasswordError = PasswordError;
function validateNewPassword(value) {
    if (typeof value !== 'string' || value.length < 14 || value.length > 256 || value.includes('\0')) {
        throw new PasswordError(400, 'Use a password between 14 and 256 characters. Active Directory also enforces its password policy.');
    }
}
function guidDn(hex) {
    if (!/^[a-f0-9]{32}$/.test(hex))
        throw new PasswordError(409, 'Directory identity unavailable.');
    const b = Buffer.from(hex, 'hex');
    const guid = `${b.readUInt32LE(0).toString(16).padStart(8, '0')}-${b.readUInt16LE(4).toString(16).padStart(4, '0')}-${b.readUInt16LE(6).toString(16).padStart(4, '0')}-${b.subarray(8, 10).toString('hex')}-${b.subarray(10).toString('hex')}`;
    return `<GUID=${guid}>`;
}
// AD policy-hints control enforces history for administrative password sets.
class PasswordHistoryControl extends ldapts_1.Control {
    constructor() { super('1.2.840.113556.1.4.2239', { critical: true }); }
    writeControl(writer) {
        writer.writeBuffer(Buffer.from('3003020101', 'hex'), 0x04);
    }
}
exports.PasswordHistoryControl = PasswordHistoryControl;
function client(config) {
    if (!config.ldapUrl.startsWith('ldaps://') || config.allowInvalidCertificates || config.allowInsecureTransport)
        throw new PasswordError(503, 'Verified LDAPS is required.');
    return (0, ldap_failover_1.createDirectoryClient)(config, { url: config.ldapUrl, timeout: 15000, connectTimeout: 10000, tlsOptions: { rejectUnauthorized: true } });
}
async function target(c, base, username) {
    const field = username.includes('@') ? 'userPrincipalName' : 'sAMAccountName';
    const { searchEntries } = await c.search(base, { scope: 'sub', filter: `(&(objectCategory=person)(objectClass=user)(${field}=${(0, admin_users_1.escapeLdapFilter)(username)}))`,
        attributes: ['objectGUID', 'adminCount', 'userAccountControl', 'accountExpires'], explicitBufferAttributes: ['objectGUID'], sizeLimit: 2 });
    if (searchEntries.length !== 1 || !Buffer.isBuffer(searchEntries[0].objectGUID) || searchEntries[0].objectGUID.length !== 16)
        throw new PasswordError(404, 'User is not available in the permitted directory scope.');
    return { entry: searchEntries[0], guid: searchEntries[0].objectGUID.toString('hex') };
}
async function ready(config) {
    if (!config.mfa?.required || (0, clone_safety_1.isProductionCloneReadOnly)())
        throw new PasswordError(403, 'Password management requires MFA and is unavailable in clone mode.');
    const rows = await db_1.prisma.$queryRawUnsafe("SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation");
    if (rows[0]?.attestation)
        throw new PasswordError(403, 'Password management is unavailable on a database clone.');
}
async function passwordResetCapability(config, username) {
    await ready(config);
    const settings = config.passwordReset;
    if (!settings)
        return { allowed: false, reason: 'Delegated password resets are not configured.' };
    const c = client(config);
    try {
        await c.bind(settings.bindDn, settings.bindPassword);
        const found = await target(c, settings.baseDn, username);
        if (String(found.entry.adminCount ?? '0') === '1')
            return { allowed: false, reason: 'Protected AD administrators must use their own password-change flow or directory recovery.' };
        if ((Number(found.entry.userAccountControl) & 2) !== 0)
            return { allowed: false, reason: 'This directory account is disabled.' };
        return { allowed: true, reason: '', directoryId: found.guid };
    }
    finally {
        await c.unbind().catch(() => { });
    }
}
/** Durable intent and proof invalidation happen BEFORE the non-transactional AD write. */
async function updateDirectoryPassword(config, actor, username, expectedGuid, password, options) {
    validateNewPassword(password);
    await ready(config);
    const c = client(config);
    const owner = (0, mfa_1.principalId)(config, expectedGuid);
    try {
        if (options.admin) {
            if (!config.passwordReset)
                throw new PasswordError(503, 'Delegated password resets are not configured.');
            await c.bind(config.passwordReset.bindDn, config.passwordReset.bindPassword);
        }
        else {
            if (!options.currentPassword || options.currentPassword.length > 256)
                throw new PasswordError(400, 'Enter your current password.');
            try {
                await c.bind(username.includes('@') ? username : `${username}@${config.ldapDomain}`, options.currentPassword);
            }
            catch (error) {
                const mustChange = /data (532|773)\b/i.test(String(error.message));
                if (!mustChange && (error.code === 49 || /data 52e\b/i.test(String(error.message)))) {
                    throw new PasswordError(401, 'Current password was not accepted by Active Directory.', 'invalid_current_password');
                }
                // AD refuses user binds for expired/temporary passwords. The delete+add
                // change still requires AD to validate the exact old password; never replace it.
                if (!/data (532|773)\b/i.test(String(error.message)))
                    throw error;
                await c.bind(config.ldapBindDn, config.ldapBindPassword);
            }
        }
        const found = await target(c, options.admin ? config.passwordReset.baseDn : config.ldapSearchBase, username);
        if (found.guid !== expectedGuid)
            throw new PasswordError(409, 'Directory identity changed. Start again.');
        if (options.admin && (String(found.entry.adminCount ?? '0') === '1' || (Number(found.entry.userAccountControl) & 2) !== 0))
            throw new PasswordError(403, 'Protected or disabled accounts cannot be reset here.');
        const action = options.admin ? 'ADMIN_PASSWORD_RESET' : 'SELF_PASSWORD_CHANGE';
        const audit = (outcome, success) => ({ action, category: 'authentication', actorType: options.admin ? 'admin' : 'user',
            username: actor, subjectUsername: username, eventKind: 'security', outcome, success, details: JSON.stringify({ principalId: owner, forceChange: options.forceChange === true }) });
        return await (0, db_1.withSessionAdvisoryLock)(`mfa-enrollment:${owner}`, async () => {
            if(options.verifyMfa&&!await options.verifyMfa())throw new PasswordError(401,'Your verification expired. Sign in again.');
            await db_1.prisma.$transaction(async (db) => {
                await db.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username, version: 1 }, update: { version: { increment: 1 } } });
                await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
                await db.auditLog.create({ data: audit('started', false) });
            });
            const encoded = Buffer.from(`"${password}"`, 'utf16le');
            const changes = options.admin ? [new ldapts_1.Change({ operation: 'replace', modification: new ldapts_1.Attribute({ type: 'unicodePwd', values: [encoded] }) })]
                : [new ldapts_1.Change({ operation: 'delete', modification: new ldapts_1.Attribute({ type: 'unicodePwd', values: [Buffer.from(`"${options.currentPassword}"`, 'utf16le')] }) }),
                    new ldapts_1.Change({ operation: 'add', modification: new ldapts_1.Attribute({ type: 'unicodePwd', values: [encoded] }) })];
            if (options.admin && options.forceChange)
                changes.push(new ldapts_1.Change({ operation: 'replace', modification: new ldapts_1.Attribute({ type: 'pwdLastSet', values: ['0'] }) }));
            try {
                await c.modify(guidDn(found.guid), changes, options.admin ? [new PasswordHistoryControl()] : undefined);
            }
            catch (error) {
                await db_1.prisma.auditLog.create({ data: audit('directory_write_failed_or_unknown', false) }).catch(() => { });
                const code = error.code;
                if (code === 19 || code === 53)
                    throw new PasswordError(409, 'AD rejected the password. Check complexity, history and minimum password age. Sign in again before retrying.');
                if (code === 50)
                    throw new PasswordError(403, 'The reset service does not have permission for this account.');
                throw new PasswordError(503, 'The directory result could not be confirmed. Do not retry automatically; verify the account with your administrator.');
            }
            try {
                await db_1.prisma.auditLog.create({ data: audit('success', true) });
            }
            catch {
                return { changed: true, warning: 'Password changed, but the completion audit could not be saved. The reset intent was recorded.' };
            }
            return { changed: true };
        });
    }
    catch (error) {
        if (error instanceof PasswordError)
            throw error;
        throw new PasswordError(400, 'Directory credentials were rejected or the directory is unavailable.');
    }
    finally {
        await c.unbind().catch(() => { });
    }
}
//# sourceMappingURL=password-service.js.map