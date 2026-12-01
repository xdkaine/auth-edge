"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.verifyTurnstile = verifyTurnstile;
exports.checkLoginRateLimit = checkLoginRateLimit;
exports.endpointRateKey = endpointRateKey;
exports.checkEndpointRateLimit = checkEndpointRateLimit;
exports.checkAccountLockout = checkAccountLockout;
exports.recordAccountAuthFailure = recordAccountAuthFailure;
exports.resetAccountFailures = resetAccountFailures;
/**
 * Cloudflare Turnstile verification, ported from the portal: fails CLOSED
 * when the secret is unset or the verification call errors.
 */
async function verifyTurnstile(config, token, remoteIp) {
    // Internal, explicitly configured deployments may rely on the existing
    // Redis IP/account limits without a third-party challenge service.
    if (config.turnstileEnabled === false)
        return true;
    if (!token || token.length > 2048)
        return false;
    if (!config.turnstileSecretKey) {
        console.error('[auth] TURNSTILE_SECRET_KEY is not set; failing closed');
        return false;
    }
    try {
        const response = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
            method: 'POST',
            signal: AbortSignal.timeout(5000),
            redirect: 'error',
            headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
            body: new URLSearchParams({
                secret: config.turnstileSecretKey,
                response: token,
                ...(remoteIp ? { remoteip: remoteIp } : {}),
            }),
        });
        if (!response.ok)
            return false;
        const data = (await response.json());
        return data.success === true && data.hostname === new URL(config.issuer).hostname
            && data.action === 'auth';
    }
    catch (error) {
        console.error('[auth] Turnstile verification error', error);
        return false;
    }
}
/**
 * Counter+TTL in ONE atomic script: a crash between INCR and EXPIRE can never
 * leave an immortal (TTL-less) rate-limit key behind.
 */
const FIXED_WINDOW_LUA = `
local count = redis.call('INCR', KEYS[1])
if count == 1 then
  redis.call('EXPIRE', KEYS[1], ARGV[1])
end
return count`;
/** Atomically increment the window counter; sets its TTL on the first hit. */
async function incrFixedWindow(redis, key, windowSeconds) {
    const result = await redis.eval(FIXED_WINDOW_LUA, {
        keys: [key],
        arguments: [String(windowSeconds)],
    });
    const count = typeof result === 'number' ? result : /^\d+$/.test(String(result)) ? Number(result) : NaN;
    if (!Number.isSafeInteger(count) || count < 1)
        throw new Error('unexpected rate-limit counter reply');
    return count;
}
/**
 * Redis fixed-window rate limiter. Returns true when ALLOWED; a Redis outage
 * fails closed for login (same posture as the portal's login limiter).
 */
async function checkLoginRateLimit(redis, config, ip) {
    const count = await incrFixedWindow(redis, `authrl:login:${ip}:${Math.floor(Date.now() / config.loginWindowMs)}`, Math.ceil(config.loginWindowMs / 1000) + 1);
    return { allowed: count <= config.loginMaxAttempts };
}
/** Namespaced key for a shared-secret endpoint's per-window bucket. */
function endpointRateKey(scope, identifier, windowMs) {
    return `authrl:endpoint:${scope}:${identifier}:${Math.floor(Date.now() / windowMs)}`;
}
/**
 * Generic fixed-window endpoint limiter over the atomic primitive. THROWS on
 * Redis errors so callers can fail closed with 503 instead of confusing an
 * outage with a limit denial.
 */
async function checkEndpointRateLimit(redis, key, limit, windowSeconds) {
    const count = await incrFixedWindow(redis, key, windowSeconds);
    return { allowed: count <= limit };
}
/**
 * Per-account lockout alongside the per-IP limiter: repeated failed
 * attempts for ONE username engage a temporary lock regardless of source IP.
 * Fixed-window counter, released automatically when the window's key
 * expires. Callers MUST present lockouts with the same body/status as a
 * wrong-password response so account existence/state never leaks.
 */
function accountLockKey(config, username) {
    const bucket = Math.floor(Date.now() / Math.max(1, config.accountLockWindowMs));
    const lower = username.toLowerCase();
    const domainSuffix = config.ldapDomain ? `@${config.ldapDomain.toLowerCase()}` : '';
    // LDAP expands a short name to this exact UPN; both must share one budget.
    const identity = domainSuffix && lower.endsWith(domainSuffix)
        ? lower.slice(0, -domainSuffix.length) : lower;
    return `authrl:acctlock:${encodeURIComponent(identity)}:${bucket}`;
}
/**
 * Reserve one attempt before verifying credentials. A failed reservation throws;
 * no credential oracle may run while account-wide accounting is unavailable.
 * Successful authentication clears the budget. Concurrent attempts are counted
 * conservatively; failed attempts and their existing fixed-window TTL remain.
 */
async function checkAccountLockout(redis, config, username) {
    const count = await incrFixedWindow(redis, accountLockKey(config, username), Math.ceil(config.accountLockWindowMs / 1000) + 1);
    return count > config.accountLockMaxAttempts;
}
/** Compatibility for callers that record failure after the pre-auth reservation. */
async function recordAccountAuthFailure(_redis, _config, _username) {
    // The attempt is already durably counted by checkAccountLockout. Never double-count.
}
/** A successful sign-in must also have a confirmed counter reset. */
async function resetAccountFailures(redis, config, username) {
    await redis.del(accountLockKey(config, username));
}
//# sourceMappingURL=turnstile.js.map