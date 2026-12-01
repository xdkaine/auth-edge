"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.recoveryPolicy = recoveryPolicy;
const ldap_1 = require("./ldap");
const admin_groups_1 = require("./admin-groups");
/** Recovery authorization uses live directory identity, never the login spelling. */
async function recoveryPolicy(config, username) {
    const domainDn = config.ldapDomain.split('.').map(part => `DC=${part}`).join(',');
    const groups = [...(config.adminGroups ?? []), ...(config.mfa?.privilegedGroups ?? []),
        `CN=Domain Admins,CN=Users,${domainDn}`, `CN=Enterprise Admins,CN=Users,${domainDn}`,
        `CN=Schema Admins,CN=Users,${domainDn}`, `CN=Administrators,CN=Builtin,${domainDn}`];
    // Short group names cannot prove the absence of nested membership.
    if (groups.some(group => !/^cn=.+,/i.test(group)))
        throw new Error('Recovery classification requires full administrator group DNs');
    const ad = await (0, ldap_1.loadAdAdminState)(config, username, groups);
    if (!ad.ok || !ad.directoryId || ad.disabled || ad.locked || ad.expired || typeof ad.protectedAccount !== 'boolean')
        throw new Error('Recovery identity classification unavailable');
    let privileged = ad.protectedAccount || (0, admin_groups_1.groupsMatch)(ad.memberOf, groups);
    for (const name of config.adminUsernames ?? []) {
        const administrator = await (0, ldap_1.loadAdAdminState)(config, name);
        if (!administrator.ok || !administrator.directoryId)
            throw new Error('Administrator identity classification unavailable');
        if (administrator.directoryId === ad.directoryId)
            privileged = true;
    }
    return { directoryId: ad.directoryId, mode: privileged ? 'administrator' : 'mailbox' };
}
//# sourceMappingURL=recovery-policy.js.map