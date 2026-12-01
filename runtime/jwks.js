"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.AUTH_JWKS_ENV = void 0;
exports.resolveProviderKeys = resolveProviderKeys;
exports.sharedProviderKeys = sharedProviderKeys;
const node_crypto_1 = require("node:crypto");
/**
 * Single source of truth for the provider signing keys. The resolved JWK Set
 * is handed to oidc-provider's `jwks` option AND reused to sign OIDC
 * Back-Channel Logout tokens, so relying parties verify both against the one
 * published /.well-known/jwks.json - there is never a second keypair.
 *
 * AUTH_JWKS (JSON JWK Set, RSA signing key with private material) pins the
 * keys across restarts. Production fails closed when it is missing; local and
 * test processes may still use an ephemeral key.
 */
exports.AUTH_JWKS_ENV = 'AUTH_JWKS';
const LOGOUT_TOKEN_ALG = 'RS256';
/** Private JWK members imported verbatim; everything else is stripped. */
const RSA_PRIVATE_MEMBERS = ['kty', 'n', 'e', 'd', 'p', 'q', 'dp', 'dq', 'qi'];
function isRecord(value) {
    return typeof value === 'object' && value !== null && !Array.isArray(value);
}
/** RFC 7638 SHA-256 thumbprint over the required RSA members, base64url. */
function rfc7638Thumbprint(jwk) {
    const canonical = JSON.stringify({ e: String(jwk.e), kty: 'RSA', n: String(jwk.n) });
    return (0, node_crypto_1.createHash)('sha256').update(canonical).digest('base64url');
}
function isRsaPrivateJwk(value) {
    if (!isRecord(value))
        return false;
    return (value.kty === 'RSA' &&
        typeof value.n === 'string' &&
        typeof value.e === 'string' &&
        typeof value.d === 'string');
}
function toSigningKey(jwk) {
    const minimal = {};
    for (const member of RSA_PRIVATE_MEMBERS) {
        const value = jwk[member];
        if (typeof value === 'string')
            minimal[member] = value;
    }
    const kid = jwk.kid ?? rfc7638Thumbprint(minimal);
    const privateKey = (0, node_crypto_1.createPrivateKey)({ key: minimal, format: 'jwk' });
    return { kid, privateKey };
}
/** Pure resolver: AUTH_JWKS when set, else a fresh per-call ephemeral RSA key. */
function resolveProviderKeys(env = process.env) {
    const raw = env[exports.AUTH_JWKS_ENV]?.trim();
    if (!raw) {
        if (env.NODE_ENV === 'production') {
            throw new Error(`${exports.AUTH_JWKS_ENV} is required in production`);
        }
        return generateEphemeral();
    }
    let parsed;
    try {
        parsed = JSON.parse(raw);
    }
    catch {
        throw new Error(`${exports.AUTH_JWKS_ENV} must be a JSON Web Key Set`);
    }
    const keys = isRecord(parsed) && Array.isArray(parsed.keys) ? parsed.keys : [];
    const signing = keys.find(isRsaPrivateJwk);
    if (!signing) {
        throw new Error(`${exports.AUTH_JWKS_ENV} must contain an RSA signing key with private material`);
    }
    return {
        jwks: {
            keys: keys.filter(isRecord).map((key) => isRsaPrivateJwk(key) && !key.kid ? { ...key, kid: rfc7638Thumbprint(key) } : key),
        },
        logout: toSigningKey(signing),
    };
}
function generateEphemeral() {
    const pair = node_crypto_1.generateKeyPairSync('rsa', {
        modulusLength: 2048,
        publicKeyEncoding: { type: 'spki', format: 'jwk' },
        privateKeyEncoding: { type: 'pkcs8', format: 'jwk' },
    });
    const kid = rfc7638Thumbprint(pair.publicKey);
    const fullPrivate = {
        kty: 'RSA',
        kid,
        use: 'sig',
        alg: LOGOUT_TOKEN_ALG,
        ...pair.publicKey,
        ...pair.privateKey,
    };
    return {
        jwks: { keys: [fullPrivate] },
        logout: {
            kid,
            privateKey: (0, node_crypto_1.createPrivateKey)({ key: fullPrivate, format: 'jwk' }),
        },
    };
}
let shared;
/** Resolve once per process; every consumer shares the same keys. */
function sharedProviderKeys() {
    if (!shared) {
        shared = resolveProviderKeys();
    }
    return shared;
}
//# sourceMappingURL=jwks.js.map