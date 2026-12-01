"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.backchannelLogoutUriFor = backchannelLogoutUriFor;
exports.loadConfig = loadConfig;
const password_config_1 = require("./password-config");
const ldap_failover_1 = require("./ldap-failover");
const admin_groups_1 = require("./admin-groups");
const mfa_config_1 = require("./mfa-config");
/**
 * Environment contract for the auth service (ADR-0012). Fail fast at boot:
 * an OIDC issuer that cannot reach its directory or database is useless.
 */
const jwks_1 = require("./jwks");
const clone_safety_1 = require("./clone-safety");
function required(name) {
    const value = process.env[name];
    if (!value || !value.trim()) {
        throw new Error(`Missing required environment variable: ${name}`);
    }
    return value.trim();
}
function optional(name, fallback = '') {
    const value = process.env[name];
    return value && value.trim() ? value.trim() : fallback;
}
function productionSecret(name) {
    const value = required(name);
    const normalized = value.toLowerCase();
    if ((process.env.NODE_ENV ?? '') === 'production'
        && (normalized.includes('replace_with')
            || normalized.includes('replace-me')
            || normalized.includes('changeme')
            || normalized.includes('example-secret')
            || normalized === 'password'
            || normalized === 'secret')) {
        throw new Error(`${name} must not use a known placeholder in production`);
    }
    return value;
}
/** Truthy env values ('1','true','yes', case-insensitive) for opt-in flags. */
function truthy(name) {
    const value = process.env[name];
    if (!value)
        return false;
    return ['1', 'true', 'yes'].includes(value.trim().toLowerCase());
}
function boundedInteger(name, fallback, minimum, maximum) {
    const raw = optional(name, String(fallback));
    const value = Number(raw);
    if (!Number.isInteger(value) || value < minimum || value > maximum) {
        throw new Error(`${name} must be an integer between ${minimum} and ${maximum}`);
    }
    return value;
}
/**
 * Back-channel logout URI for a relying party, derived from its first
 * registered callback origin. Falls back to the raw first URI when it cannot
 * be parsed (loadConfig has already validated the list is non-empty).
 */
function backchannelLogoutUriFor(redirectUris) {
    const first = redirectUris[0];
    if (!first)
        return '';
    try {
        return `${new URL(first).origin}/api/auth/oidc/backchannel-logout`;
    }
    catch {
        return first;
    }
}
function loadConfig() {
    (0, clone_safety_1.isProductionCloneReadOnly)();
    const requestedProviders = optional('AUTH_ENABLED_PROVIDERS', 'ad')
        .split(',').map((provider) => provider.trim().toLowerCase()).filter(Boolean);
    if (requestedProviders.length === 0 || new Set(requestedProviders).size !== requestedProviders.length
        || requestedProviders.some((provider) => !['ad', 'steam', 'discord', 'local', 'oidc'].includes(provider))) {
        throw new Error('AUTH_ENABLED_PROVIDERS must list unique values from ad,steam,discord,local,oidc');
    }
    const enabledProviders = requestedProviders;
    // Directory credentials are only required when AD sign-in is enabled.
    const ldapUrl = enabledProviders.includes('ad') ? required('LDAP_URL') : '';
    const allowInsecureTransport = truthy('LDAP_ALLOW_INSECURE_TRANSPORT');
    const fallbackSetting = optional('LDAP_FALLBACK_URLS', '');
    const ldapFallbackUrls = fallbackSetting ? (0, ldap_failover_1.parseLdapFallbackUrls)(ldapUrl, fallbackSetting) : [];
    if (ldapFallbackUrls.length && (!enabledProviders.includes('ad') || allowInsecureTransport || truthy('LDAP_ALLOW_INVALID_CERTS'))) throw new Error('LDAP failover requires AD and verified LDAPS');
    if (ldapUrl && !ldapUrl.toLowerCase().startsWith('ldaps://') && !allowInsecureTransport) {
        throw new Error('LDAP_URL must start with ldaps:// (credentials cross this connection). ' +
            'Set LDAP_ALLOW_INSECURE_TRANSPORT=true to override for lab use only.');
    }
    // Production must have stable signing identity. A restart with an ephemeral
    // key invalidates outstanding tokens and defeats planned key rotation.
    if ((process.env.NODE_ENV ?? '') === 'production' && !optional(jwks_1.AUTH_JWKS_ENV)) {
        throw new Error(`${jwks_1.AUTH_JWKS_ENV} is required in production`);
    }
    const deviceRiskModeValue = optional('AUTH_DEVICE_RISK_MODE', 'off').toLowerCase();
    if (deviceRiskModeValue !== 'off' && deviceRiskModeValue !== 'shadow') {
        throw new Error('AUTH_DEVICE_RISK_MODE must be off or shadow; enforcement is not enabled');
    }
    const deviceEvidenceKey = optional('AUTH_DEVICE_EVIDENCE_KEY');
    const deviceEvidencePreviousKeys = optional('AUTH_DEVICE_EVIDENCE_PREVIOUS_KEYS')
        .split(',')
        .map((key) => key.trim())
        .filter(Boolean);
    if (deviceRiskModeValue === 'shadow' && deviceEvidenceKey.length < 32) {
        throw new Error('AUTH_DEVICE_EVIDENCE_KEY must be at least 32 characters in shadow mode');
    }
    if (deviceEvidencePreviousKeys.some((key) => key.length < 32)) {
        throw new Error('Every AUTH_DEVICE_EVIDENCE_PREVIOUS_KEYS value must be at least 32 characters');
    }
    const discordClientId = enabledProviders.includes('discord') ? required('DISCORD_CLIENT_ID') : '';
    const discordClientSecret = enabledProviders.includes('discord') ? productionSecret('DISCORD_CLIENT_SECRET') : '';
    const turnstileEnabled = optional('AUTH_TURNSTILE_ENABLED', 'true').toLowerCase() !== 'false';
    const verificationRequired = turnstileEnabled &&
        (enabledProviders.includes('ad') || truthy('AUTH_ADMIN_LOCAL_RECOVERY_ENABLED'));
    const mfa = (0, mfa_config_1.loadMfaConfig)(required('AUTH_ISSUER'));
    const upstream = enabledProviders.includes('oidc') ? require('../lib/upstream-oidc.cjs').loadSettings(process.env, required('AUTH_ISSUER')) : undefined;
    if (upstream || enabledProviders.includes('local')) {
        const admins = optional('AUTH_ADMIN_USERNAMES').split(',').map(name => name.trim().toLowerCase());
        if (enabledProviders.length !== 1 || !mfa.required || truthy('AUTH_ADMIN_LOCAL_RECOVERY_ENABLED')
            || !admins.every(require('../lib/local-accounts.cjs').validEmail) || mfa.allowTotp || mfa.duo || mfa.webPush || optional('AUTH_SHARED_MFA_ROLE'))
            throw new Error('Local accounts require passkey-only sign-in and an administrator email in AUTH_ADMIN_USERNAMES');
    } else if (mfa.required && (enabledProviders.length !== 1 || enabledProviders[0] !== 'ad'
        || allowInsecureTransport || truthy('LDAP_ALLOW_INVALID_CERTS')
        || !optional('LDAP_BIND_DN') || !optional('LDAP_BIND_PASSWORD')
        || truthy('AUTH_ADMIN_LOCAL_RECOVERY_ENABLED'))) {
        throw new Error('MFA requires AD-only sign-in, verified LDAPS, service bind, and disabled password-only local recovery');
    }
    const bootstrap = require('../lib/optional-client.cjs').bootstrapClient(process.env);
    return {
        mfa,
        passwordReset: (0, password_config_1.loadPasswordResetConfig)(),
        issuer: required('AUTH_ISSUER'),
        port: Number.parseInt(optional('AUTH_PORT', '3003'), 10),
        databaseUrl: required('DATABASE_URL'),
        redisUrl: optional('REDIS_URL', 'redis://redis:6379'),
        cookieKeys: productionSecret('AUTH_COOKIE_KEYS')
            .split(',')
            .map((key) => key.trim())
            .filter(Boolean),
        enabledProviders, upstream,
        discordClientId,
        discordClientSecret,
        ...bootstrap,
        clientSecret: bootstrap.clientId ? productionSecret('OIDC_CLIENT_SECRET') : '',
        backchannelLogoutUri: backchannelLogoutUriFor(bootstrap.redirectUris),
        ldapDomain: enabledProviders.includes('ad') ? required('LDAP_DOMAIN') : '',
        ldapUrl,
        ldapFallbackUrls,
        ldapSearchBase: enabledProviders.includes('ad') ? required('LDAP_SEARCH_BASE') : '',
        ldapBindDn: optional('LDAP_BIND_DN', ''),
        ldapBindPassword: optional('LDAP_BIND_PASSWORD', ''),
        allowInvalidCertificates: optional('LDAP_ALLOW_INVALID_CERTS', 'false') === 'true',
        allowInsecureTransport,
        turnstileLocalBypassKey: optional('AUTH_TURNSTILE_LOCAL_BYPASS_KEY'),
        turnstileEnabled,
        turnstileSiteKey: verificationRequired ? required('NEXT_PUBLIC_TURNSTILE_SITE_KEY') : '',
        turnstileSecretKey: verificationRequired ? required('TURNSTILE_SECRET_KEY') : '',
        trustProxyHeaders: truthy('AUTH_TRUST_PROXY_HEADERS'),
        deviceRiskMode: deviceRiskModeValue,
        deviceEvidenceKey,
        deviceEvidencePreviousKeys,
        loginWindowMs: boundedInteger('AUTH_LOGIN_WINDOW_MS', 900000, 1000, 3600000),
        loginMaxAttempts: boundedInteger('AUTH_LOGIN_MAX_ATTEMPTS', 20, 1, 1000),
        accountLockWindowMs: boundedInteger('AUTH_ACCOUNT_LOCK_WINDOW_MS', 900000, 1000, 3600000),
        accountLockMaxAttempts: boundedInteger('AUTH_ACCOUNT_LOCK_MAX_ATTEMPTS', 5, 1, 100),
        internalBrandingToken: optional('AUTH_INTERNAL_BRANDING_TOKEN'),
        adminGroups: (0, admin_groups_1.parseAdminGroups)(optional('AUTH_ADMIN_GROUPS')),
        adminLocalRecoveryEnabled: truthy('AUTH_ADMIN_LOCAL_RECOVERY_ENABLED'),
        adminUsernames: optional('AUTH_ADMIN_USERNAMES')
            .split(',')
            .map((name) => name.trim().toLowerCase())
            .filter(Boolean),
    };
}
//# sourceMappingURL=config.js.map
