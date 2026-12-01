"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.ADMIN_COOKIE_NAME = void 0;
exports.signAdminSession = signAdminSession;
exports.verifyAdminSession = verifyAdminSession;
exports.adminPrincipalFromRequest = adminPrincipalFromRequest;
exports.adminUsernameFromRequest = adminUsernameFromRequest;
exports.adminConsoleEnabled = adminConsoleEnabled;
exports.handleAdminLogin = handleAdminLogin;
exports.completeAdminLogin = completeAdminLogin;
exports.handleAdminLogout = handleAdminLogout;
exports.sameOriginRequest = sameOriginRequest;
exports.renderAdminLoginPage = renderAdminLoginPage;
const admin_action_1 = require("./admin-action");
const node_crypto_1 = require("node:crypto");
const ldap_1 = require("./ldap");
const turnstile_1 = require("./turnstile");
const httputil_1 = require("./httputil");
const render_1 = require("./render");
const audit_1 = require("./audit");
const admin_groups_1 = require("./admin-groups");
const admin_sessions_1 = require("./admin-sessions");
const admin_recovery_1 = require("./admin-recovery");
/**
 * First-party /admin console authentication (ADR-0012 follow-up). The auth
 * service owns its management surface: AD operators authenticate against a
 * strict allowlist, while separately configured recovery accounts authenticate
 * only this console. Both receive a short-lived HMAC-signed cookie with an
 * explicit credential authority. No portal involvement.
 *
 * Failure posture:
 *   - no AD allowlist/groups and local recovery disabled -> console returns 404
 *   - failed logins are rate-limited like interaction logins and audited
 */
exports.ADMIN_COOKIE_NAME = 'auth_admin_session';
const SESSION_TTL_SECONDS = require('./signin-lifetime.cjs').SIGNIN_SECONDS;
const SESSION_KEY_INFO = 'auth-admin-session-v1';
/**
 * Purpose-separated session signing key: the provider cookie keys are shared
 * infrastructure, so the admin session HMAC is derived from them with a fixed
 * info label instead of reusing the raw value. Compromise or misuse in one
 * role cannot forge cookies in the other.
 */
function derivedKey(rawKey) {
    return (0, node_crypto_1.createHmac)('sha256', rawKey).update(SESSION_KEY_INFO).digest('base64');
}
function base64url(input) {
    return Buffer.from(input).toString('base64url');
}
function hmac(payload, key) {
    return (0, node_crypto_1.createHmac)('sha256', key).update(payload).digest('base64url');
}
function constantTimeEquals(a, b) {
    const ha = Buffer.from(a);
    const hb = Buffer.from(b);
    if (ha.length !== hb.length) {
        // Still burn comparable time to avoid a trivial length oracle.
        (0, node_crypto_1.timingSafeEqual)(ha, ha);
        return false;
    }
    return (0, node_crypto_1.timingSafeEqual)(ha, hb);
}
function signAdminSession(username, cookieKey, now = Date.now(), viaGroup = false, sessionId = '', identity = { method: 'ad' }) {
    if (!(0, admin_sessions_1.isAdminSessionId)(sessionId)) {
        throw new Error('signAdminSession requires a tracked session id');
    }
    const payload = {
        u: username,
        exp: Math.floor(now / 1000) + SESSION_TTL_SECONDS,
        j: sessionId,
        m: identity.method,
        ...(['ad','local'].includes(identity.method) && identity.receipt ? { f: identity.receipt } : {}),
        ...(viaGroup ? { g: 1 } : {}),
        ...(identity.method === 'local_recovery'
            ? { a: identity.accountId, v: identity.credentialVersion }
            : {}),
    };
    const encoded = base64url(JSON.stringify(payload));
    return `${encoded}.${hmac(encoded, derivedKey(cookieKey))}`;
}
function verifyAdminSession(token, cookieKey, now = Date.now()) {
    if (!token)
        return null;
    const dot = token.lastIndexOf('.');
    if (dot <= 0)
        return null;
    const encoded = token.slice(0, dot);
    const signature = token.slice(dot + 1);
    if (!constantTimeEquals(signature, hmac(encoded, derivedKey(cookieKey))))
        return null;
    try {
        const payload = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'));
        if (typeof payload.u !== 'string' || typeof payload.exp !== 'number')
            return null;
        if (payload.exp <= Math.floor(now / 1000))
            return null;
        // Untracked (pre-revocation-era) cookies never verify.
        if (!(0, admin_sessions_1.isAdminSessionId)(payload.j))
            return null;
        if (!['ad','local','local_recovery'].includes(payload.m))
            return null;
        if (payload.m === 'local_recovery'
            && (typeof payload.a !== 'string' || typeof payload.v !== 'number' || !Number.isInteger(payload.v)))
            return null;
        return payload;
    }
    catch {
        return null;
    }
}
function readCookie(req, name) {
    const header = req.headers.cookie;
    if (!header)
        return undefined;
    for (const part of header.split(';')) {
        const [key, ...rest] = part.trim().split('=');
        if (key === name)
            return rest.join('=');
    }
    return undefined;
}
/**
 * Resolve the console identity behind a request: signature + expiry first,
 * then the server-tracked liveness record (fail-closed), then the current
 * identity authority. AD sessions recheck directory policy; local sessions
 * recheck the Auth Manager account's active state and credential version.
 */
async function adminPrincipalFromRequest(req, config, redis, validateMfa) {
    if (!adminConsoleEnabled(config))
        return null;
    const session = verifyAdminSession(readCookie(req, exports.ADMIN_COOKIE_NAME), config.cookieKeys[0]);
    if (!session)
        return null;
    const authority = require('../lib/local-accounts.cjs').localMode(config) ? 'local' : 'ad';
    if (config.mfa?.required && (session.m !== authority || !validateMfa || !await validateMfa(session.f, session.u, 'admin').catch(() => false)))
        return null;
    if (!(await (0, admin_sessions_1.isAdminSessionLive)(redis, session.j)))
        return null;
    const username = session.u.toLowerCase();
    if (session.m === 'local_recovery') {
        if (!config.adminLocalRecoveryEnabled || !session.a || session.v === undefined)
            return null;
        if (!(await (0, admin_recovery_1.recoveryCredentialIsCurrent)({
            id: session.a,
            username,
            credentialVersion: session.v,
        }).catch(() => false)))
            return null;
        return {
            username,
            authMethod: 'local_recovery',
            sessionId: session.j,
            viaGroup: false,
            localAccountId: session.a,
            credentialVersion: session.v,
        };
    }
    const directory = await require('../lib/local-accounts.cjs').identityState(config, username);
    if (!directory.ok || directory.disabled || directory.locked || directory.expired)
        return null;
    if (config.adminUsernames.includes(username)) {
        return { username, authMethod: authority, sessionId: session.j, viaGroup: false };
    }
    // The cookie marker identifies how the session was minted; current group
    // membership is still verified live on every privileged request.
    if ((config.adminGroups?.length ?? 0) > 0 &&
        session.g === 1 &&
        (0, admin_groups_1.groupsMatch)(directory.memberOf, config.adminGroups))
        return { username, authMethod: 'ad', sessionId: session.j, viaGroup: true };
    return null;
}
/** Compatibility helper for callers that only need the resolved username. */
async function adminUsernameFromRequest(req, config, redis) {
    return (await adminPrincipalFromRequest(req, config, redis))?.username ?? null;
}
function adminConsoleEnabled(config) {
    return ((config.adminUsernames.length > 0
        || (config.adminGroups?.length ?? 0) > 0
        || config.adminLocalRecoveryEnabled) &&
        config.cookieKeys.length > 0);
}
function secureCookies(config) {
    return config.issuer.startsWith('https://');
}
function sessionSetCookie(token, config) {
    const attributes = [
        `${exports.ADMIN_COOKIE_NAME}=${token}`,
        // Scope the cookie to the console so it never rides along on other
        // surfaces of the auth host.
        'Path=/admin',
        'HttpOnly',
        'SameSite=Lax',
        `Max-Age=${SESSION_TTL_SECONDS}`,
    ];
    if (secureCookies(config))
        attributes.push('Secure');
    return attributes.join('; ');
}
function clearedCookie(config) {
    const attributes = [`${exports.ADMIN_COOKIE_NAME}=`, 'Path=/admin', 'HttpOnly', 'SameSite=Lax', 'Max-Age=0'];
    if (secureCookies(config))
        attributes.push('Secure');
    return attributes.join('; ');
}
async function readForm(req) {
    const raw = await (0, httputil_1.readRawBody)(req, 16 * 1024);
    return Object.fromEntries(new URLSearchParams(raw));
}
/**
 * Handle POST /admin/login: allowlist gate first (so non-admins can never
 * reach an AD bind through this endpoint), then the same AD bind the
 * interaction login uses, under the same IP rate limit.
 */
async function handleAdminLogin(req, res, config, redis, beginMfa) {
    if (!adminConsoleEnabled(config)) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
        return;
    }
    if (config.mfa?.required && req.headers.origin !== config.mfa.origin) {
        res.writeHead(403).end();
        return;
    }
    const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders });
    const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null;
    let form;
    try {
        form = await readForm(req);
    }
    catch {
        res.writeHead(413, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_request' }));
        return;
    }
    const username = (form.username ?? '').trim().toLowerCase();
    const password = form.password ?? '';
    const deny = async (outcome, error) => {
        await (0, audit_1.auditAdminEvent)({
            action: 'ADMIN_LOGIN_FAILED',
            username,
            outcome,
            ip,
            userAgent,
            error,
        });
        // Rate limiting is reported honestly (429) so locked-out admins are not
        // told their password is wrong; all credential failures stay generic.
        const rateLimited = outcome === 'rate_limited';
        res.writeHead(rateLimited ? 429 : 401, {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store',
        });
        res.end(JSON.stringify({
            error: rateLimited
                ? 'Too many attempts. Please wait a few minutes and try again.'
                : 'Invalid credentials.',
        }));
    };
    const limit = await (0, turnstile_1.checkLoginRateLimit)(redis, config, ip).catch(() => ({ allowed: false }));
    if (!limit.allowed) {
        await deny('rate_limited');
        return;
    }
    if (!username || !password) {
        await deny('missing_credentials');
        return;
    }
    // Resolve exactly one credential authority before verification. A username
    // reserved by the recovery roster is never tried against AD, even when the
    // account is inactive or the password is wrong.
    let recovery = null;
    if (config.adminLocalRecoveryEnabled) {
        try {
            recovery = await (0, admin_recovery_1.findRecoveryCredential)(username);
        }
        catch {
            res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ error: 'recovery_store_unavailable' }));
            return;
        }
    }
    // Local allowlist gate BEFORE any external call: non-admins can never
    // reach an AD bind OR consume a Turnstile siteverify through this endpoint.
    const allowlisted = config.adminUsernames.includes(username);
    if (!recovery && !allowlisted && (config.adminGroups?.length ?? 0) === 0) {
        await deny('not_allowlisted');
        return;
    }
    // Same human-verification boundary as the user interaction login
    // (fail-closed when the secret is unset). Audited like every denial.
    if (!(await (0, turnstile_1.verifyTurnstile)(config, form['cf-turnstile-response'] ?? '', ip))) {
        await (0, audit_1.auditAdminEvent)({
            action: 'ADMIN_LOGIN_FAILED',
            username,
            outcome: 'turnstile_denied',
            ip,
            userAgent,
        });
        res.writeHead(401, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ error: 'Human verification failed or was not completed.' }));
        return;
    }
    // Per-account lockout alongside the IP limiter, checked before any AD
    // bind. Presented with the same generic body/status as wrong-password so
    // account state never leaks.
    if (await (0, turnstile_1.checkAccountLockout)(redis, config, username)) {
        await deny('account_lockout_engaged');
        return;
    }
    if (recovery) {
        if (config.mfa?.required) {
            await deny('mfa_required');
            return;
        }
        if (!recovery.isActive || !(0, admin_recovery_1.verifyRecoveryPassword)(password, recovery.passwordHash)) {
            await (0, turnstile_1.recordAccountAuthFailure)(redis, config, username);
            await deny('invalid_credentials');
            return;
        }
        if (!(await (0, admin_recovery_1.recordRecoveryUse)(recovery.id, recovery.credentialVersion, ip).catch(() => false))) {
            res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ error: 'recovery_store_unavailable' }));
            return;
        }
        await (0, turnstile_1.resetAccountFailures)(redis, config, username);
        await (0, audit_1.auditAdminEvent)({
            action: 'ADMIN_LOGIN_SUCCESS',
            username,
            outcome: 'success',
            ip,
            userAgent,
            details: { authentication_method: 'local_recovery' },
        });
        let sessionId;
        try {
            sessionId = await (0, admin_sessions_1.mintAdminSessionRecord)(redis);
        }
        catch {
            res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ error: 'session_store_unavailable' }));
            return;
        }
        const token = signAdminSession(username, config.cookieKeys[0], Date.now(), false, sessionId, {
            method: 'local_recovery',
            accountId: recovery.id,
            credentialVersion: recovery.credentialVersion,
        });
        await require('./admin-completion.cjs').captureAdminSession(redis, sessionId, { username, authority:'local_recovery', ip, userAgent }, config);
        const wantsJson = (req.headers.accept ?? '').includes('application/json');
        res.writeHead(wantsJson ? 200 : 303, {
            ...(wantsJson ? { 'Content-Type': 'application/json' } : { Location: '/admin' }),
            'Cache-Control': 'no-store',
            'Set-Cookie': [sessionSetCookie(token, config), '__Host-auth_admin_pause=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0'],
        });
        res.end(wantsJson ? JSON.stringify({ ok: true }) : undefined);
        return;
    }
    let viaGroup = false;
    if (!allowlisted) {
        // Group path: bind AS the user and check memberOf against the configured
        // groups. Invalid credentials here are definitive; transport errors fall
        // through to the AD bind below so its error taxonomy (and audit detail)
        // stays intact.
        const groupProbe = await (0, ldap_1.loadAdGroupMembership)(config, username, password).catch(() => ({ ok: false, reason: 'timeout' }));
        if (groupProbe.ok) {
            if (!groupProbe.memberOf.length || !(0, admin_groups_1.groupsMatch)(groupProbe.memberOf, config.adminGroups)) {
                await deny('not_in_admin_group');
                return;
            }
            viaGroup = true;
        }
        else if (groupProbe.reason === 'invalid') {
            await (0, turnstile_1.recordAccountAuthFailure)(redis, config, username);
            await deny('invalid_credentials');
            return;
        }
    }
    const adResult = await (0, ldap_1.authenticateAd)(config, username, password, ...(config.mfa?.required ? [{ withProfile: true }] : []));
    if (!adResult.success) {
        // Only definitive credential failures feed the per-account lockout;
        // policy denials and directory outages must not brute-force-lock the
        // account (same posture as the interaction login).
        if (adResult.status === 'invalid_credentials') {
            await (0, turnstile_1.recordAccountAuthFailure)(redis, config, username);
        }
        await deny(adResult.status === 'invalid_credentials' ? 'invalid_credentials' : 'ad_unavailable', adResult.error);
        return;
    }
    if (config.mfa?.required) {
        if (!beginMfa || !adResult.profile?.directoryId) {
            await deny('mfa_unavailable');
            return;
        }
        await beginMfa(username, adResult.profile.directoryId, viaGroup, adResult.credentialVersion);
        return;
    }
    await completeAdminLogin(req, res, config, redis, username, viaGroup);
}
async function completeAdminLogin(req, res, config, redis, username, viaGroup, receipt) {
    if (config.mfa?.required && !receipt)
        throw new Error('MFA evidence required');
    const authority = require('../lib/local-accounts.cjs').localMode(config) ? 'local' : 'ad';
    let reused = false;
    if (receipt) {
        const raw = await redis.get('authsvc:mfa:receipt:' + receipt);
        const proof = raw ? JSON.parse(raw) : null;
        reused = !!proof?.bridge;
        if (proof?.adminAction) {
            // The browser-bound MFA transaction supplies the session recorded by /admin/api/verify.
            // The /admin cookie deliberately does not accompany the /mfa callback.
            const session = { j: proof.adminAction.sessionId };
            if (proof.username !== username || proof.destination !== 'admin' || !await (0, admin_sessions_1.isAdminSessionLive)(redis, session.j))
                throw new Error('Administrator session changed during verification');
            if (!await (0, admin_action_1.approveAdminAction)(redis, proof.adminAction.id, session.j, username))
                throw new Error('Action verification expired');
            res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(JSON.stringify({ redirect: '/admin/api/verification?id=' + encodeURIComponent(proof.adminAction.id) }));
            return;
        }
    }
    const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders });
    const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null;
    await (0, turnstile_1.resetAccountFailures)(redis, config, username);
    await (0, audit_1.auditAdminEvent)({
        action: 'ADMIN_LOGIN_SUCCESS', username, outcome: 'success', ip, userAgent,
        details: { authentication_method: authority, ...await require('./admin-visibility.cjs').adminLoginEvidence(redis, receipt, username) },
    });
    // Mint the server-tracked session id BEFORE signing; a dead session store
    // fails the login closed rather than issuing a cookie that can never verify.
    let sessionId;
    try {
        sessionId = await (0, admin_sessions_1.mintAdminSessionRecord)(redis);
        if (config.mfa?.required && receipt && !reused)
            await (0, admin_action_1.recordFreshAdminMfa)(redis, sessionId, username);
    }
    catch {
        res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
        res.end(JSON.stringify({ error: 'session_store_unavailable' }));
        return;
    }
    const previous = verifyAdminSession(readCookie(req, exports.ADMIN_COOKIE_NAME), config.cookieKeys[0]);
    if (previous && previous.u === username)
        await (0, admin_sessions_1.revokeAdminSession)(redis, previous.j);
    const token = signAdminSession(username, config.cookieKeys[0], Date.now(), viaGroup, sessionId, { method: authority, receipt });
    await require('./admin-completion.cjs').captureAdminSession(redis, sessionId, { username, authority, receipt, ip, userAgent }, config);
    // Plain form posts navigate; send them to the console. Fetch callers that
    // explicitly accept JSON still get the machine-readable body.
    const wantsJson = (req.headers.accept ?? '').includes('application/json');
    if (wantsJson) {
        res.writeHead(200, {
            'Content-Type': 'application/json',
            'Cache-Control': 'no-store',
            'Set-Cookie': [sessionSetCookie(token, config), '__Host-auth_admin_pause=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0'],
        });
        res.end(JSON.stringify({ ok: true, redirect: '/admin' }));
        return;
    }
    res.writeHead(303, {
        Location: '/admin',
        'Cache-Control': 'no-store',
        'Set-Cookie': [sessionSetCookie(token, config), '__Host-auth_admin_pause=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0'],
    });
    res.end();
}
/** Handle POST /admin/logout. Revokes the tracked session, then clears the cookie. */
async function handleAdminLogout(req, res, config, redis) {
    if (req.headers.origin !== new URL(config.issuer).origin) { res.writeHead(403, {'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify({error:'Invalid request origin'})); return; }
    const session = verifyAdminSession(readCookie(req, exports.ADMIN_COOKIE_NAME), config.cookieKeys[0]);
    if (session) {
        try {
            await (0, admin_sessions_1.revokeAdminSession)(redis, session.j);
        }
        catch {
            res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ error: 'Session termination failed. Please retry.' }));
            return;
        }
        const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders });
        const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null;
        await (0, audit_1.auditAdminEvent)({ action: 'ADMIN_LOGOUT', username: session.u, outcome: 'success', ip, userAgent });
    }
    res.writeHead(204, {
        'Cache-Control': 'no-store',
        'Set-Cookie': [clearedCookie(config), '__Host-auth_admin_pause=1; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=604800'],
    });
    res.end();
}
/**
 * CSRF defense for state-changing /admin/api calls: SameSite=Lax already
 * blocks cross-site POSTs from attaching the cookie, but browsers that ignore
 * SameSite or older proxies make this belt-and-braces check worthwhile — the
 * Origin must match the issuer origin.
 */
function sameOriginRequest(req, config) {
    const origin = req.headers.origin;
    if (!origin)
        return true; // same-origin fetches may omit it; curl/tooling too
    try {
        return new URL(origin).origin === new URL(config.issuer).origin;
    }
    catch {
        return false;
    }
}
/**
 * Minimal login page served when the console is enabled but no session
 * exists. Carries the same Turnstile boundary as the interaction sign-in
 * (widget rendered only when a site key is configured) and the shared
 * light/dark theme bootstrap.
 */
function renderAdminLoginPage(turnstileSiteKey, message, policy) {
    const errorBox = message ? `<div class="error" role="alert">${(0, render_1.escapeHtml)(message)}</div>` : '';
    const turnstile = turnstileSiteKey
        ? `<div class="cf-turnstile" data-action="auth" data-sitekey="${(0, render_1.escapeHtml)(turnstileSiteKey)}" data-size="flexible"></div>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`
        : '';
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Auth Manager Sign-in</title>
<link rel="stylesheet" href="/admin/app.css">
<script src="/admin/theme.js"></script>
</head>
<body class="login-body">
<div class="login-route">
<div class="identity-login">
  <header class="login-top">
    <div class="provider-lockup">
      <div class="provider-name"><strong>Authentication</strong><span>IdP Admin</span></div>
    </div>
    <button id="btn-login-theme" class="theme-text" type="button" aria-label="Toggle color theme">Theme</button>
  </header>
  <main class="auth-card">
    <h1>Admin sign in</h1>
    <p class="sub">${policy ? (policy.localRecoveryEnabled ? 'Use an authorized directory account or an enabled console recovery account.' : 'Use an authorized directory administrator account. Local console recovery is disabled.') + (policy.mfaRequired ? ' Continue with your password, then verify with an enrolled MFA method.' : '') : 'Use an authorized administrator account.'}</p>
    ${errorBox}
    <form method="post" action="/admin/login">
      <label for="username">Username</label>
      <input type="text" id="username" name="username" autocomplete="username" required autofocus>
      <label for="password">Password</label>
      <input type="password" id="password" name="password" autocomplete="current-password" required>
      ${turnstile}
      <button type="submit">Sign in</button>
    </form>
    <p><a href="/recover">Account recovery options</a></p>
  </main>
</div>
</div>
</body>
</html>`;
}
//# sourceMappingURL=admin-auth.js.map
const originalAdminLogin = exports.renderAdminLoginPage;
exports.renderAdminLoginPage = (...args) => require('./admin-experience.cjs').login(originalAdminLogin(...args));
