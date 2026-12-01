"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.clientSignInMethods = clientSignInMethods;
exports.validateAccessPolicy = validateAccessPolicy;
exports.evaluateApplicationAccess = evaluateApplicationAccess;
const db_1 = require("./db");
const ldap_1 = require("./ldap");
const broker_identity_1 = require("./broker-identity");
/** A client only offers methods its persisted policy can actually accept. */
function clientSignInMethods(policy, enabled) {
    if (!policy)
        return [];
    const allowed = policy.allowedMethods ?? (policy.restricted ? ['ad'] : ['ad','local','oidc']);
    return enabled.filter((method) => allowed.includes(method));
}
function record(value) {
    return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function exactKeys(value, keys) {
    return Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key));
}
// Require a full AD group DN. Keep its complete spelling for comparison rather
// than reducing it to a CN, which is not unique across directory containers.
function fullGroupDn(value) {
    if (typeof value !== 'string' || value.length > 2048 || value !== value.trim()
        || /[\u0000-\u001f\u007f]/u.test(value))
        return false;
    const components = value.match(/(?:\\[\s\S]|[^,\\])+/gu);
    if (!components || components.join(',') !== value || components.length < 2)
        return false;
    const componentPattern = /^(?:CN|OU|DC)=(?:\\(?:[0-9a-f]{2}|[,=+<>#;"\\ ])|[^,=+<>#;"\\\s](?:[^,=+<>#;"\\]|\\(?:[0-9a-f]{2}|[,=+<>#;"\\ ]))*)$/iu;
    return /^CN=/iu.test(components[0])
        && components.every((part) => componentPattern.test(part))
        && /^DC=/iu.test(components[components.length - 1]);
}
/** Invalid persisted policy is never interpreted as unrestricted access. */
function validateAccessPolicy(value) {
    if (!record(value) || Object.keys(value).some((key) => !['restricted', 'mappings', 'application', 'requiredGroupDns', 'allowedMethods', 'groupClaims'].includes(key))
        || typeof value.restricted !== 'boolean' || !Array.isArray(value.mappings)
        || value.mappings.length > 32)
        return null;
    if (Object.hasOwn(value, 'allowedMethods')) {
        const methods = value.allowedMethods;
        const groupClaims = value.groupClaims ?? [];
        const requiredGroupDns = value.requiredGroupDns ?? [];
        if (!value.restricted || !Array.isArray(methods) || methods.length < 1 || methods.length > 4
            || methods.some((method) => !['ad', 'steam', 'discord', 'oidc'].includes(method))
            || new Set(methods).size !== methods.length || value.mappings.length !== 0
            || Object.hasOwn(value, 'application')
            || !Array.isArray(groupClaims) || groupClaims.length > 32
            || !Array.isArray(requiredGroupDns) || requiredGroupDns.length > 32
            || requiredGroupDns.some((dn) => !fullGroupDn(dn))
            || new Set(requiredGroupDns.map((dn) => dn.toLowerCase())).size !== requiredGroupDns.length
            || ((groupClaims.length > 0 || requiredGroupDns.length > 0) && !methods.includes('ad')))
            return null;
        const seenClaims = new Set();
        for (const mapping of groupClaims) {
            if (!record(mapping) || !exactKeys(mapping, ['groupDn', 'claim'])
                || !fullGroupDn(mapping.groupDn) || typeof mapping.claim !== 'string'
                || !/^[a-z][a-z0-9:_-]{0,63}$/u.test(mapping.claim)
                || seenClaims.has(mapping.claim))
                return null;
            seenClaims.add(mapping.claim);
        }
        return {
            restricted: true, mappings: [], allowedMethods: methods,
            ...(Object.hasOwn(value, 'requiredGroupDns') ? { requiredGroupDns: requiredGroupDns } : {}),
            ...(Object.hasOwn(value, 'groupClaims') ? { groupClaims: groupClaims } : {}),
        };
    }
    if (Object.hasOwn(value, 'groupClaims'))
        return null;
    const application = value.application ?? (value.mappings.length ? 'k3s' : 'application');
    if (!(/^[a-z][a-z0-9-]{0,47}$/u.test(application))
        || (Object.hasOwn(value, 'application') && typeof value.application !== 'string'))
        return null;
    const requiredGroupDns = value.requiredGroupDns ?? [];
    if ((Object.hasOwn(value, 'requiredGroupDns') && !Array.isArray(value.requiredGroupDns))
        || !Array.isArray(requiredGroupDns) || requiredGroupDns.length > 32
        || requiredGroupDns.some((dn) => !fullGroupDn(dn))
        || new Set(requiredGroupDns.map((dn) => dn.toLowerCase())).size !== requiredGroupDns.length)
        return null;
    const normalRole = application === 'k3s' ? 'viewer' : 'user';
    const mappings = [];
    const seen = new Set();
    for (const mapping of value.mappings) {
        if (!record(mapping) || !exactKeys(mapping, ['groupDn', 'role'])
            || !fullGroupDn(mapping.groupDn)
            || (mapping.role !== normalRole && mapping.role !== 'administrator'))
            return null;
        const key = `${mapping.groupDn.toLowerCase()}\0${mapping.role}`;
        if (seen.has(key))
            return null;
        seen.add(key);
        mappings.push({ groupDn: mapping.groupDn, role: mapping.role });
    }
    return {
        restricted: value.restricted, mappings,
        ...(Object.hasOwn(value, 'application') ? { application: application } : {}),
        ...(Object.hasOwn(value, 'requiredGroupDns') ? { requiredGroupDns: requiredGroupDns } : {}),
    };
}
/** Bootstrap clients are exempted explicitly by the caller, never by DB failure. */
async function evaluateApplicationAccess(config, clientId, username, context) {
    const denied = { restricted: true, allowed: false, groups: [] };
    try {
        const row = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
        if (!row || row.enabled !== true)
            return denied;
        const policy = validateAccessPolicy(row.accessPolicy);
        if (!policy)
            return denied;
        if (!policy.restricted)
            return { restricted: false, allowed: true, groups: [] };
        if (policy.allowedMethods) {
            if (!context || !policy.allowedMethods.some((method) => context.methods.includes(method)))
                return denied;
            const methods = policy.allowedMethods.filter((method) => context.methods.includes(method));
            const matchedSubjects = await Promise.all(methods.map((method) => (0, broker_identity_1.providerSubjectForAccount)(context.accountId, method)));
            if (!matchedSubjects.some(Boolean))
                return denied;
            const required = policy.requiredGroupDns ?? [];
            const mappings = policy.groupClaims ?? [];
            if (required.length === 0 && mappings.length === 0) {
                return { restricted: true, allowed: true, groups: [], claimGroups: [] };
            }
            if (!methods.includes('ad') || !username.trim())
                return denied;
            const directory = await (0, ldap_1.loadAdAdminState)(config, username, [
                ...required, ...mappings.map((mapping) => mapping.groupDn),
            ]);
            if (!directory.ok || directory.disabled || directory.locked || directory.expired || !Array.isArray(directory.memberOf))
                return denied;
            const memberOf = new Set(directory.memberOf.map((group) => group.toLowerCase()));
            if (!required.every((dn) => memberOf.has(dn.toLowerCase())))
                return denied;
            const claimGroups = mappings.filter((mapping) => memberOf.has(mapping.groupDn.toLowerCase()))
                .map((mapping) => mapping.claim).sort();
            if (mappings.length > 0 && claimGroups.length === 0)
                return denied;
            return { restricted: true, allowed: true, groups: [], claimGroups };
        }
        if (!username.trim() || policy.mappings.length === 0)
            return denied;
        const directory = await (0, ldap_1.loadAdAdminState)(config, username);
        if (!directory.ok || directory.disabled || directory.locked || directory.expired
            || !Array.isArray(directory.memberOf)
            || directory.memberOf.some((group) => typeof group !== 'string'))
            return denied;
        const memberOf = new Set(directory.memberOf.map((group) => group.toLowerCase()));
        const requiredGroupDns = policy.requiredGroupDns ?? [];
        if (!requiredGroupDns.every((dn) => memberOf.has(dn.toLowerCase())))
            return denied;
        const application = policy.application ?? (policy.mappings.length ? 'k3s' : 'application');
        const groups = [...new Set(policy.mappings
                .filter((mapping) => memberOf.has(mapping.groupDn.toLowerCase()))
                .map((mapping) => `${application}:${mapping.role}`))].sort();
        if (groups.length > 0 && requiredGroupDns.length > 0)
            groups.push(`${application}:access`);
        return { restricted: true, allowed: groups.length > 0, groups: groups.sort() };
    }
    catch {
        return denied;
    }
}
//# sourceMappingURL=application-access.js.map