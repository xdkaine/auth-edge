"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.oidcDiagnostic = oidcDiagnostic;
const node_crypto_1 = require("node:crypto");
// Never serialize provider contexts/errors: they contain credentials, cookies,
// authorization codes and user claims. Only these static reasons may be logged.
const REASONS = new Set([
    'authorization code not found', 'client mismatch', 'authorization code is expired',
    'grant not found', 'grant is expired', 'PKCE verification failed',
    'authorization code redirect_uri mismatch', 'authorization code already consumed',
    'authorization code invalid (referenced account not found)', 'accountId mismatch',
]);
function record(value) {
    return value !== null && typeof value === 'object' ? value : {};
}
function oidcDiagnostic(event, context, result) {
    const oidc = record(record(context).oidc);
    const output = record(result);
    const code = event === 'authorization.success' ? output.code : record(oidc.params).code;
    const client = record(oidc.client).clientId;
    const detail = output.error_detail;
    return JSON.stringify({
        event,
        // This is the resolved registry client, never an unvalidated request value.
        client: typeof client === 'string' && /^[a-zA-Z0-9._-]{1,128}$/.test(client) ? client : 'unknown',
        ...(typeof code === 'string' && code.length > 0 && code.length <= 4096
            ? { codeFingerprint: (0, node_crypto_1.createHash)('sha256').update(code).digest('hex').slice(0, 16) } : {}),
        ...(event === 'grant.error' ? {
            error: output.message === 'invalid_grant' ? 'invalid_grant' : 'token_exchange_failed',
            reason: typeof detail === 'string' && REASONS.has(detail) ? detail : 'unclassified',
        } : {}),
    });
}
//# sourceMappingURL=oidc-diagnostics.js.map