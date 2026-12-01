"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.parseAdminGroups = parseAdminGroups;
exports.groupsMatch = groupsMatch;
/** Full DNs use JSON arrays or semicolons; legacy bare CN lists remain supported. */
function parseAdminGroups(value) {
    const raw = value.trim();
    if (!raw)
        return [];
    const parsed = raw.startsWith('[') ? JSON.parse(raw)
        : raw.includes(';') ? raw.split(';')
            : /^cn=/i.test(raw) ? [raw] : raw.split(',');
    if (!Array.isArray(parsed) || parsed.length > 100 || parsed.some(item => typeof item !== 'string')) {
        throw new Error('AUTH_ADMIN_GROUPS must contain group names or full CN distinguished names');
    }
    const groups = parsed.map(item => item.trim()).filter(Boolean);
    if (groups.some(group => group.length > 2048 || /[\u0000-\u001f]/.test(group)
        || (group.includes('=') && !/^cn=.+/i.test(group)))) {
        throw new Error('AUTH_ADMIN_GROUPS cannot contain OU/DC fragments');
    }
    return groups;
}
/** Match complete DN or leading CN only, never an OU/domain suffix. */
function groupsMatch(memberOf, allowedGroups) {
    return allowedGroups.some(allowed => {
        const lower = allowed.trim().toLowerCase();
        if (!lower)
            return false;
        const cn = /^cn=((?:\\.|[^,\\+])+)$/.exec(lower)?.[1];
        const bare = !/[=,\\+;]/.test(lower) ? lower : undefined;
        return memberOf.some(value => {
            const dn = value.trim().toLowerCase();
            if (!dn.startsWith('cn='))
                return false;
            if (lower.startsWith('cn=') && dn === lower)
                return true;
            const first = /^cn=((?:\\.|[^,\\+])+)(?:,|$)/.exec(dn)?.[1];
            return first !== undefined && first === (cn ?? bare);
        });
    });
}
//# sourceMappingURL=admin-groups.js.map