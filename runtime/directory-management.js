"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DirectoryManagementError = void 0;
exports.directoryText = directoryText;
exports.directoryUsername = directoryUsername;
exports.directoryManagementView = directoryManagementView;
exports.manageDirectoryUser = manageDirectoryUser;
const ldapts_1 = require("ldapts");
const db_1 = require("./db");
const admin_users_1 = require("./admin-users");
const ldap_1 = require("./ldap");
const password_service_1 = require("./password-service");
const mfa_1 = require("./mfa");
const clone_safety_1 = require("./clone-safety");
class DirectoryManagementError extends Error {
    status;
    constructor(status, message) {
        super(message);
        this.status = status;
    }
}
exports.DirectoryManagementError = DirectoryManagementError;
function client(config) {
    if (!config.mfa?.required || !config.ldapUrl.startsWith('ldaps://') || config.allowInvalidCertificates || config.allowInsecureTransport || (0, clone_safety_1.isProductionCloneReadOnly)())
        throw new DirectoryManagementError(403, 'Directory management requires MFA and verified LDAPS.');
    return new ldapts_1.Client({ url: config.ldapUrl, timeout: 15000, connectTimeout: 10000, tlsOptions: { rejectUnauthorized: true } });
}
function directoryText(value, label, max = 256) {
    if (typeof value !== 'string' || value.length > max || /[\x00-\x1f\x7f]/.test(value))
        throw new DirectoryManagementError(400, 'Invalid ' + label + '.');
    return value.trim();
}
function directoryUsername(value) {
    const text = directoryText(value, 'username', 20);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$/.test(text))
        throw new DirectoryManagementError(400, 'Use a username of 1–20 letters, numbers, dots, underscores or hyphens.');
    return text;
}
async function ready(config) {
    const rows = await db_1.prisma.$queryRawUnsafe("SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation");
    if (rows[0]?.attestation)
        throw new DirectoryManagementError(403, 'Directory changes are unavailable on database clones.');
}
async function find(c, config, username) {
    const field = username.includes('@') ? 'userPrincipalName' : 'sAMAccountName';
    const { searchEntries } = await c.search(config.ldapSearchBase, { scope: 'sub', filter: `(&(objectCategory=person)(objectClass=user)(${field}=${(0, admin_users_1.escapeLdapFilter)(username)}))`, attributes: ['objectGUID', 'displayName', 'mail', 'givenName', 'sn', 'userAccountControl', 'adminCount', 'sAMAccountName', 'objectSid'], explicitBufferAttributes: ['objectGUID', 'objectSid'], sizeLimit: 2 });
    const row = searchEntries[0];
    if (searchEntries.length !== 1 || !Buffer.isBuffer(row.objectGUID) || row.objectGUID.length !== 16)
        throw new DirectoryManagementError(404, 'Directory account not found.');
    return { row, guid: row.objectGUID.toString('hex') };
}
async function containers(c, config) {
    const { searchEntries } = await c.search(config.ldapSearchBase, { scope: 'sub', filter: '(|(objectClass=organizationalUnit)(&(objectClass=container)(cn=Users)))', attributes: ['name'], sizeLimit: 150 });
    return searchEntries.map(x => ({ dn: x.dn, name: String(x.name ?? x.dn) })).sort((a, b) => Number(b.name === 'Users') - Number(a.name === 'Users') || a.dn.localeCompare(b.dn));
}
async function directoryManagementView(config, username) {
    const c = client(config);
    try {
        await c.bind(config.ldapBindDn, config.ldapBindPassword);
        if (!username)
            return { containers: await containers(c, config) };
        const { row, guid } = await find(c, config, username);
        return { directoryId: guid, distinguishedName: row.dn, displayName: String(row.displayName ?? ''), mail: String(row.mail ?? ''), givenName: String(row.givenName ?? ''), surname: String(row.sn ?? ''), disabled: (Number(row.userAccountControl) & 2) !== 0 };
    }
    finally {
        await c.unbind().catch(() => { });
    }
}
/** AD itself authorizes writes under the operator's credentials; no service-account privilege expansion. */
async function manageDirectoryUser(config, actor, username, action, body) {
    if (actor.authMethod !== 'ad')
        throw new DirectoryManagementError(403, 'Directory administrator required.');
    const c = client(config);
    await ready(config);
    const password = body.adminPassword;
    if (typeof password !== 'string' || !password || password.length > 256)
        throw new DirectoryManagementError(400, 'Enter your directory administrator password.');
    const operator = await (0, ldap_1.loadAdAdminState)(config, actor.username);
    if (!operator.ok || !operator.directoryId || operator.disabled || operator.locked || operator.expired)
        throw new DirectoryManagementError(403, 'Active directory administrator required.');
    let created = false;
    try {
        try {
            await c.bind(actor.username.includes('@') ? actor.username : `${actor.username}@${config.ldapDomain}`, password);
        }
        catch {
            throw new DirectoryManagementError(403, 'Directory administrator credentials were not accepted.');
        }
        const identity = await find(c, config, actor.username);
        if (identity.guid !== operator.directoryId)
            throw new DirectoryManagementError(409, 'Administrator identity changed.');
        const fields = action === 'create' || action === 'edit' ? { displayName: directoryText(body.displayName, 'display name'), mail: directoryText(body.mail, 'email'), givenName: directoryText(body.givenName, 'first name', 64), sn: directoryText(body.surname, 'surname', 64) } : null;
        if (fields?.mail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(fields.mail))
            throw new DirectoryManagementError(400, 'Enter a valid email address.');
        if (action === 'create') {
            username = directoryUsername(username);
            (0, password_service_1.validateNewPassword)(body.password);
            const destination = directoryText(body.containerDn, 'account location', 1024);
            const allowed = await containers(c, config);
            if (!allowed.some(x => x.dn.toLowerCase() === destination.toLowerCase()))
                throw new DirectoryManagementError(400, 'Choose a current directory account location.');
            const dn = `CN=${username},${destination}`;
            const audit = { action: 'DIRECTORY_USER_CREATE', category: 'directory', actorType: 'admin', username: actor.username, subjectUsername: username, eventKind: 'security', details: JSON.stringify({ containerDn: destination }) };
            await db_1.prisma.auditLog.create({ data: { ...audit, outcome: 'started', success: false } });
            await c.add(dn, { objectClass: ['top', 'person', 'organizationalPerson', 'user'], cn: username, sAMAccountName: username, userPrincipalName: `${username}@${config.ldapDomain}`, userAccountControl: '514', ...Object.fromEntries(Object.entries(fields).filter(([, v]) => v)) });
            created = true;
            // Leave a failed multi-stage creation disabled and report it explicitly; never auto-delete or retry.
            await c.modify(dn, [new ldapts_1.Change({ operation: 'replace', modification: new ldapts_1.Attribute({ type: 'unicodePwd', values: [Buffer.from(`"${body.password}"`, 'utf16le')] }) }), new ldapts_1.Change({ operation: 'replace', modification: new ldapts_1.Attribute({ type: 'pwdLastSet', values: ['0'] }) })]);
            await db_1.prisma.auditLog.create({ data: { ...audit, outcome: 'success', success: true } });
            return { created: true, disabled: true, username };
        }
        const found = await find(c, config, username);
        if (found.guid !== body.directoryId)
            throw new DirectoryManagementError(409, 'Directory identity changed. Reload this account.');
        if (!/^\d+$/.test(String(found.row.userAccountControl)))
            throw new DirectoryManagementError(409, 'Directory account state is unavailable. Reload before making changes.');
        if (action === 'delete' && body.confirmUsername !== username)
            throw new DirectoryManagementError(400, 'Type the exact username to confirm deletion.');
        if (action === 'state' && typeof body.disabled !== 'boolean')
            throw new DirectoryManagementError(400, 'Choose enable or disable.');
        const sid = found.row.objectSid;
        if (action === 'delete' && Buffer.isBuffer(sid) && sid.length >= 12 && sid.readUInt32LE(sid.length - 4) < 1000)
            throw new DirectoryManagementError(403, 'Built-in directory accounts cannot be deleted here.');
        const owner = (0, mfa_1.principalId)(config, found.guid);
        return await (0, db_1.withSessionAdvisoryLock)(`mfa-enrollment:${owner}`, async () => {
            const audit = { action: 'DIRECTORY_USER_' + action.toUpperCase(), category: 'directory', actorType: 'admin', username: actor.username, subjectUsername: username, eventKind: 'security', details: JSON.stringify({ directoryId: found.guid, ...(action === 'state' ? { disabled: body.disabled } : {}), ...(fields ? { attributes: Object.keys(fields) } : {}) }) };
            await db_1.prisma.auditLog.create({ data: { ...audit, outcome: 'started', success: false } });
            if (action === 'state' || action === 'delete') {
                await db_1.prisma.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username, version: 1 }, update: { version: { increment: 1 } } });
                await db_1.prisma.mfaEnrollmentGrant.deleteMany({ where: { principalId: owner } });
            }
            const dn = (0, password_service_1.guidDn)(found.guid);
            if (action === 'delete')
                await c.del(dn);
            else {
                const values = action === 'state' ? { userAccountControl: String(body.disabled ? (Number(found.row.userAccountControl) | 2) : (Number(found.row.userAccountControl) & ~2)) } : fields;
                await c.modify(dn, Object.entries(values).map(([type, value]) => new ldapts_1.Change({ operation: 'replace', modification: new ldapts_1.Attribute({ type, values: value ? [value] : [] }) })));
            }
            await db_1.prisma.auditLog.create({ data: { ...audit, outcome: 'success', success: true } });
            return { updated: true };
        });
    }
    catch (error) {
        if (error instanceof DirectoryManagementError)
            throw error;
        if (error instanceof password_service_1.PasswordError)
            throw new DirectoryManagementError(error.status, error.message);
        const code = error.code;
        if (created)
            throw new DirectoryManagementError(409, 'Account was created disabled, but setup did not finish. Reload it and reset its password before enabling it.');
        if (code === 50)
            throw new DirectoryManagementError(403, 'Your AD account does not have permission for this operation.');
        if (code === 68)
            throw new DirectoryManagementError(409, 'An account with this name already exists.');
        throw new DirectoryManagementError(503, 'Directory result could not be confirmed. Reload before retrying.');
    }
    finally {
        await c.unbind().catch(() => { });
    }
}
//# sourceMappingURL=directory-management.js.map