"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DELIVERY_TIMEOUT_MS = exports.BACKCHANNEL_LOGOUT_EVENT = void 0;
exports.mintBackchannelLogoutToken = mintBackchannelLogoutToken;
exports.pushBackchannelLogouts = pushBackchannelLogouts;
const node_crypto_1 = require("node:crypto");
const clone_safety_1 = require("./clone-safety");
/**
 * IdP-initiated OIDC Back-Channel Logout emitter (audit-only v1: no retry
 * queue). After admin destroy paths kill provider sessions, each destroyed
 * session's (clientId, sid) authorization gets a signed logout_token POSTed
 * to the RP's registered backchannel_logout_uri. Per-RP outcomes are always
 * returned so they can be durably audited on the IdP side; delivery failures
 * never fail the destruction that already succeeded.
 *
 * Tokens reuse the provider's own JWKS (see jwks.ts), so RPs verify them
 * against the published /.well-known/jwks.json. Per the Back-Channel Logout
 * spec, `nonce` is never included and `sub` is only present when known.
 */
exports.BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';
/** Parity with oidc-provider's own logout tokens (short-lived replay guard). */
const TOKEN_TTL_SECONDS = 120;
exports.DELIVERY_TIMEOUT_MS = 5000;
function b64u(value) {
    return Buffer.from(JSON.stringify(value), 'utf8').toString('base64url');
}
function mintBackchannelLogoutToken(signing, input, now = new Date()) {
    const iat = Math.floor(now.getTime() / 1000);
    const payload = {
        iss: input.issuer,
        aud: input.clientId,
        iat,
        exp: iat + TOKEN_TTL_SECONDS,
        jti: (0, node_crypto_1.randomUUID)(),
        events: { [exports.BACKCHANNEL_LOGOUT_EVENT]: {} },
    };
    if (input.subject)
        payload.sub = input.subject;
    payload.sid = input.sid;
    const header = { alg: 'RS256', typ: 'JWT' };
    if (signing.kid)
        header.kid = signing.kid;
    const signingInput = `${b64u(header)}.${b64u(payload)}`;
    const signature = (0, node_crypto_1.sign)('RSA-SHA256', Buffer.from(signingInput, 'ascii'), signing.privateKey);
    return `${signingInput}.${signature.toString('base64url')}`;
}
async function deliverLogoutToken(uri, token, fetchImpl, timeoutMs = exports.DELIVERY_TIMEOUT_MS) {
    try {
        const response = await fetchImpl(uri, {
            method: 'POST',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({ logout_token: token }).toString(),
            signal: AbortSignal.timeout(timeoutMs),
        });
        if (response.status >= 200 && response.status < 300) {
            return { outcome: 'delivered', status: response.status };
        }
        return { outcome: 'rejected', status: response.status };
    }
    catch {
        return { outcome: 'unreachable' };
    }
}
/**
 * Push a signed back-channel logout for every unique (clientId, sid) pair.
 * Pairs without a resolvable sid cannot carry a spec-valid session logout and
 * are skipped; unknown RPs report `unreachable` so the audit shows reality.
 */
async function pushBackchannelLogouts(options) {
    const fetchImpl = options.fetchImpl ?? globalThis.fetch;
    const targets = new Map();
    for (const pair of options.pairs) {
        if (!pair.sid)
            continue;
        targets.set(`${pair.clientId}|${pair.sid}`, pair);
    }
    if ((0, clone_safety_1.isProductionCloneReadOnly)()) {
        return [...targets.values()].map((pair) => ({
            clientId: pair.clientId,
            outcome: 'unreachable',
        }));
    }
    return Promise.all([...targets.values()].map(async (pair) => {
        const sid = pair.sid;
        try {
            const uri = await options.resolveUri(pair.clientId);
            if (!uri)
                return { clientId: pair.clientId, outcome: 'unreachable' };
            const token = mintBackchannelLogoutToken(options.signing, { issuer: options.issuer, clientId: pair.clientId, sid, subject: pair.subject }, options.now);
            const { outcome, status } = await deliverLogoutToken(uri, token, fetchImpl);
            return { clientId: pair.clientId, outcome, status };
        }
        catch (error) {
            console.error('[auth] back-channel logout push failed', error);
            return { clientId: pair.clientId, outcome: 'unreachable' };
        }
    }));
}
//# sourceMappingURL=logout-token.js.map