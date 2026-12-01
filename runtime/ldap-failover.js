"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.parseLdapFallbackUrls = parseLdapFallbackUrls;
exports.createDirectoryClient = createDirectoryClient;
const ldapts_1 = require("ldapts");
/** Only explicit replicas of the same directory belong in this list. */
function parseLdapFallbackUrls(primary, raw) {
    const urls = raw.split(',').map(value => value.trim()).filter(Boolean);
    if (urls.length > 3)
        throw new Error('LDAP_FALLBACK_URLS supports at most three replicas');
    for (const value of [primary, ...urls]) {
        if (!value)
            continue;
        let url;
        try {
            url = new URL(value);
        }
        catch {
            throw new Error('Invalid LDAP replica URL');
        }
        if (url.protocol !== 'ldaps:' || !url.hostname || url.username || url.password ||
            url.search || url.hash || (url.pathname && url.pathname !== '/')) {
            throw new Error('LDAP replicas require ldaps:// host URLs without credentials, paths or queries');
        }
    }
    return [...new Set(urls)].filter(value => value !== primary);
}
function transportFailure(error) {
    const e = error;
    // AD responses remain authoritative, including expired passwords and lockout.
    if (typeof e?.code === 'number' || /data\s+[0-9a-f]{3,}|invalid credential/i.test(e?.message ?? ''))
        return false;
    return /^(ECONNREFUSED|ECONNRESET|ECONNABORTED|ETIMEDOUT|EHOSTUNREACH|ENETUNREACH|ENOTFOUND|EAI_AGAIN|EPIPE|ERR_TLS_CERT_ALTNAME_INVALID|CERT_HAS_EXPIRED|UNABLE_TO_VERIFY_LEAF_SIGNATURE|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_GET_ISSUER_CERT_LOCALLY)$/.test(String(e?.code ?? '')) ||
        /timeout|timed out|socket.*closed|connection.*closed/i.test(e?.message ?? '');
}
/** Select only during the initial bind. Never replay a search or write.
 * Once bound, even rebinds stay on that controller. New clients try primary first.
 */
function createDirectoryClient(config, options = { url: config.ldapUrl,
    tlsOptions: { rejectUnauthorized: !config.allowInvalidCertificates } }) {
    const replicas = config.ldapFallbackUrls ?? [];
    if (!replicas.length)
        return new ldapts_1.Client(options);
    if (config.allowInvalidCertificates || config.allowInsecureTransport) {
        throw new Error('LDAP failover requires verified LDAPS on every controller');
    }
    const endpoints = [config.ldapUrl, ...parseLdapFallbackUrls(config.ldapUrl, replicas.join(','))];
    const make = (url) => new ldapts_1.Client({ ...options, url, timeout: 4000,
        connectTimeout: 2500, tlsOptions: { ...options?.tlsOptions, rejectUnauthorized: true } });
    let current = make(endpoints[0]);
    let bound = false;
    return new Proxy(current, {
        get(_target, property) {
            if (property === 'bind')
                return async (...args) => {
                    if (bound)
                        return current.bind(...args);
                    for (let index = 0; index < endpoints.length; index++) {
                        try {
                            const result = await current.bind(...args);
                            bound = true;
                            if (index)
                                console.warn(JSON.stringify({ event: 'ldap_replica_selected', endpoint: endpoints[index], primary: endpoints[0] }));
                            return result;
                        }
                        catch (error) {
                            if (!transportFailure(error)) {
                                bound = true;
                                throw error;
                            }
                            if (index === endpoints.length - 1)
                                throw error;
                            await current.unbind().catch(() => { });
                            current = make(endpoints[index + 1]);
                        }
                    }
                };
            const value = Reflect.get(current, property, current);
            return typeof value === 'function' ? value.bind(current) : value;
        },
    });
}
//# sourceMappingURL=ldap-failover.js.map