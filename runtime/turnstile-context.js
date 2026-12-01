"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.withTurnstileRequest = withTurnstileRequest;
exports.requestScopedAuthConfig = requestScopedAuthConfig;
exports.verifiedDirectoryAudience = verifiedDirectoryAudience;
const node_async_hooks_1 = require("node:async_hooks");
const node_crypto_1 = require("node:crypto");
const request_observability_1 = require("./request-observability");
const localRequest = new node_async_hooks_1.AsyncLocalStorage();
/** A private ingress credential, never a browser-supplied IP or failure fallback. */
function withTurnstileRequest(req, config, run) {
    const expected = config.turnstileLocalBypassKey ?? '';
    const supplied = req.headers['x-auth-local-verification'];
    const trusted = expected.length >= 32 && typeof supplied === 'string'
        && Buffer.byteLength(supplied) === Buffer.byteLength(expected)
        && (0, node_crypto_1.timingSafeEqual)(Buffer.from(supplied), Buffer.from(expected));
    return localRequest.run(trusted, () => (0, request_observability_1.withAuditRequest)(req, config, run));
}
/** Request-scoped view; concurrent public requests never inherit local exemptions. */
function requestScopedAuthConfig(config) {
    return new Proxy(config, {
        get(target, property, receiver) {
            if (localRequest.getStore() === true) {
                if (property === 'turnstileEnabled')
                    return false;
                if (property === 'turnstileSiteKey')
                    return '';
            }
            return Reflect.get(target, property, receiver);
        },
    });
}
/** Only the credential-verified edge may supply a directory audience. */
function verifiedDirectoryAudience(req) {
    if (localRequest.getStore() !== true)
        return 'public';
    const audience = req.headers['x-auth-directory-audience'];
    return audience === 'user' || audience === 'management' ? audience : 'public';
}
