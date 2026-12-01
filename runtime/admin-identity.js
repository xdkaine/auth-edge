"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.buildIdentityConfiguration = buildIdentityConfiguration;
const oidc_clients_1 = require("./oidc-clients");
function safeDirectoryEndpoint(raw) {
    try {
        const parsed = new URL(raw);
        const port = parsed.port ? `:${parsed.port}` : '';
        return `${parsed.protocol}//${parsed.hostname}${port}`;
    }
    catch {
        return 'Invalid directory endpoint';
    }
}
function buildIdentityConfiguration(config, options = {}) {
    const secureTransport = config.ldapUrl.toLowerCase().startsWith('ldaps://');
    const adEnabled = (config.enabledProviders ?? ['ad']).includes('ad');
    return {
        generatedAt: (options.now ?? new Date()).toISOString(),
        enabledProviders: config.enabledProviders ?? ['ad'],
        source: {
            name: 'Active Directory',
            role: adEnabled ? 'primary' : 'disabled',
            endpoint: adEnabled ? safeDirectoryEndpoint(config.ldapUrl) : 'disabled',
            domain: adEnabled ? config.ldapDomain : 'disabled',
            searchBase: adEnabled ? config.ldapSearchBase : 'disabled',
            transport: adEnabled ? (secureTransport ? 'LDAPS' : 'LDAP') : 'disabled',
            certificateVerification: adEnabled && secureTransport
                ? (config.allowInvalidCertificates ? 'disabled' : 'required')
                : 'not applicable',
            directorySearch: adEnabled
                ? config.ldapBindDn && config.ldapBindPassword ? 'configured' : 'sign-in only'
                : 'disabled',
            managedBy: 'deployment',
        },
        recovery: {
            name: 'Auth Manager local recovery',
            role: 'admin console recovery',
            activation: 'explicit Auth Manager sign-in only',
            oidcEligible: false,
            managedBy: 'Auth Manager',
            enabled: Boolean(config.adminLocalRecoveryEnabled),
            accountCount: options.recoveryAccountCount ?? null,
        },
        safeguards: {
            turnstile: config.turnstileSiteKey ? 'required' : 'disabled',
            ipRateLimit: {
                attempts: config.loginMaxAttempts,
                windowMs: config.loginWindowMs,
            },
            accountLockout: {
                attempts: config.accountLockMaxAttempts,
                windowMs: config.accountLockWindowMs,
            },
            trustedProxyHeaders: config.trustProxyHeaders,
            deviceEvidence: config.deviceRiskMode,
        },
        federation: {
            issuer: config.issuer,
            protocol: 'OpenID Connect',
            flow: 'Authorization code + PKCE',
            signingAlgorithm: 'RS256',
            defaultSessionTtlSeconds: oidc_clients_1.DEFAULT_SESSION_TTL_SECONDS,
            allowedScopes: [...oidc_clients_1.ALLOWED_SCOPES],
            roleClaimsIncluded: false,
            backChannelLogout: true,
        },
        administration: {
            namedOperators: config.adminUsernames.length,
            allowedGroups: config.adminGroups.length,
            directoryVerification: 'every protected request',
            localRecoveryEnabled: Boolean(config.adminLocalRecoveryEnabled),
            localRecoveryVerification: 'active state and credential version on every protected request',
        },
    };
}
//# sourceMappingURL=admin-identity.js.map