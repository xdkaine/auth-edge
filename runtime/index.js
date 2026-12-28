"use strict";
const { displayName } = require('../lib/instance.cjs');
const pictures = require('../lib/profile-pictures.cjs');
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.attachAuthorizationSuccessContext = attachAuthorizationSuccessContext;
const { edgeDirectoryEntries } = require('./edge-directory');
const turnstile_context_1 = require("./turnstile-context");
const phone_push_1 = require("./phone-push");
const auth_observability_1 = require("./auth-observability");
const request_observability_1 = require("./request-observability");
const password_service_1 = require("./password-service");
const oidc_diagnostics_1 = require("./oidc-diagnostics");
const account_password_1 = require("./account-password");
const mfa_1 = require("./mfa");
const kubernetes_session_1 = require("./kubernetes-session");
const session_client_1 = require("./session-client");
const session_liveness_1 = require("./session-liveness");
const application_access_1 = require("./application-access");
const broker_identity_1 = require("./broker-identity");
const external_providers_1 = require("./external-providers");
const node_http_1 = __importDefault(require("node:http"));
const node_crypto_1 = require("node:crypto");
const redis_1 = require("redis");
const oidc_provider_1 = __importDefault(require("oidc-provider"));
const config_1 = require("./config");
const db_1 = require("./db");
const app_account_links = require("./application-account-links.cjs");
const clone_safety_1 = require("./clone-safety");
const adapter_1 = require("./adapter");
const ldap_1 = require("./ldap");
const turnstile_1 = require("./turnstile");
const branding_1 = require("./branding");
const branding_store_1 = require("./branding-store");
const render_1 = require("./render");
const internal_branding_1 = require("./internal-branding");
const admin_auth_1 = require("./admin-auth");
const admin_api_1 = require("./admin-api");
const admin_static_1 = require("./admin-static");
const admin_preview_1 = require("./admin-preview");
const ui_assets_1 = require("./ui-assets");
const application_catalog_1 = require("./application-catalog");
const public_ui_1 = require("./public-ui");
const device_risk_runtime_1 = require("./device-risk-runtime");
const httputil_1 = require("./httputil");
const backchannel_1 = require("./backchannel");
const session_store_1 = require("./session-store");
const interaction_state_1 = require("./interaction-state");
const provider_options_1 = require("./provider-options");
const jwks_1 = require("./jwks");
const oidc_clients_1 = require("./oidc-clients");
const ad_identity_1 = require('./ad-identity');
const config = (0, turnstile_context_1.requestScopedAuthConfig)((0, config_1.loadConfig)());
const interactionHeaders = (extra = {}) => (0, render_1.interactionHtmlHeaders)(extra, config.redirectUris);
// Assigned during main() startup before any request is served.
let provider;
const redis = (0, redis_1.createClient)({ url: config.redisUrl });
const federation = require('../lib/upstream-oidc.cjs');
const upstream = config.upstream && federation.createUpstream(config.upstream, config.issuer, redis);
const mfa = new mfa_1.MfaService(config, redis);
const {WindowsAuth}=require('./windows-auth');
const windows=new WindowsAuth(config,redis,{
 privateRequest:req=>(0,turnstile_context_1.verifiedDirectoryAudience)(req)!=='public',
 clientIp:req=>(0,httputil_1.clientIp)(req,{trustForwardedHeaders:config.trustProxyHeaders}),
 directory:username=>(0,ldap_1.loadAdAdminState)(config,username),
 principalId:guid=>(0,mfa_1.principalId)(config,guid),
 principal:id=>db_1.prisma.mfaPrincipal.findUnique({where:{id}}),
 account:async guid=>(await db_1.prisma.brokerIdentity.findUnique({where:{provider_subject:{provider:'ad',subject:ad_identity_1.adSubject(config,guid)}},select:{accountId:true}}))?.accountId,
 lock:(owner,work)=>db_1.withSessionAdvisoryLock('mfa-enrollment:'+owner,work),
 adEnabled:async clientId=>(await availableMethodsForClient(clientId)).includes('ad')
});
const forceWindowsMfa=details=>String(details.params.acr_values||'').split(' ').includes('urn:home:assurance:mfa');
async function sessionAssurance(accountId,uid,clientId,proof){if (upstream) return upstream.validate(accountId,uid); return await mfa.validateOidc(accountId,uid) || await windows.validate(accountId,uid,clientId,proof);}
async function finishWindows(req,res,details,identity,current){
 const clientId=String(details.params.client_id||'');const amr=['ad','kerberos'];
 if(!await enforceApplicationAccess(req,res,current.accountId,clientId,amr))return;
 const profile={...current.ad,directoryId:identity.guid};
 if(!windows.routine(clientId)||forceWindowsMfa(details)){
  await mfa.begin(req,res,{accountId:current.accountId,username:identity.username,directoryId:identity.guid,credentialVersion:current.version,destination:'oidc',context:{uid:details.uid,amr,meta:{},profile,extras:{preferredUsername:identity.username},windowsSignIn:true}});return;
 }
 await storeClaims(current.accountId,profile,identity.username);
 const receipt=await windows.mint(identity,current.version);
 await auditLogin({username:identity.username,success:true,outcome:'success',method:'kerberos',ip:(0,httputil_1.clientIp)(req,{trustForwardedHeaders:config.trustProxyHeaders}),userAgent:req.headers['user-agent']||null,clientId});
 await provider.interactionFinished(req,res,{login:{accountId:current.accountId,amr},meta:{windowsReceipt:receipt}},{mergeWithLastSubmission:true});
}
/**
 * Uniform wrong-password response copy: account lockouts and AD-side
 * disabled/locked states reuse it verbatim so no oracle distinguishes them.
 */
const INVALID_CREDENTIALS_MESSAGE = 'Invalid username or password.';
/**
 * First-party device-recognition cookie (ADR-0014): lets the sign-in trail
 * distinguish "same machine, new session" from "new device". It carries no
 * identity - only a random UUID - and is never read by third parties.
 */
const DEVICE_COOKIE_NAME = 'authsvc_did';
const DEVICE_COOKIE_MAX_AGE_SECONDS = 180 * 24 * 60 * 60;
function secureCookies() {
    try {
        return new URL(config.issuer).protocol === 'https:';
    }
    catch {
        return false;
    }
}
/** Read the existing device cookie or mint one; returns the Set-Cookie header when minted. */
function resolveDeviceCookie(req) {
    const existing = (0, httputil_1.parseCookies)(req)[DEVICE_COOKIE_NAME];
    if (existing && existing.length === 36) {
        return { value: existing, setCookieHeader: null };
    }
    const value = (0, node_crypto_1.randomUUID)();
    return {
        value,
        setCookieHeader: (0, httputil_1.cookieHeaderValue)(DEVICE_COOKIE_NAME, value, {
            maxAgeSeconds: DEVICE_COOKIE_MAX_AGE_SECONDS,
            httpOnly: true,
            sameSite: 'Lax',
            secure: secureCookies(),
        }),
    };
}
async function storeClaims(accountId, profile, preferredUsername, externalClaims) {
    // Descriptive directory attributes only (ADR-0012 amendment): no roles,
    // no elevation, no session state rides in the claims cache. Groups are
    // CNs (not DNs) so relying parties like Proxmox map them to local groups
    // by name, exactly as they would against a direct AD bind.
    const claims = externalClaims ?? {};
    if (preferredUsername)
        claims.preferredUsername = preferredUsername;
    if (profile?.displayName)
        claims.name = profile.displayName;
    const directoryEmail=[profile?.mail,profile?.userPrincipalName].find(value=>typeof value==='string'&&value.trim());
    if(directoryEmail)claims.email=directoryEmail.trim();
    if (profile?.memberOf?.length) {
        const seen = new Set();
        const cns = [];
        for (const dn of profile.memberOf) {
            const cn = /^CN=([^,]+)/i.exec(dn)?.[1];
            if (cn && !seen.has(cn)) {
                seen.add(cn);
                cns.push(cn);
            }
        }
        if (cns.length)
            claims.groups = cns;
    }
    await redis.set((0, provider_options_1.claimsKey)(accountId), JSON.stringify(claims), { EX: provider_options_1.CLAIM_TTL_SECONDS });
}
function deviceCookieIdFrom(req) {
    const value = (0, httputil_1.parseCookies)(req)[DEVICE_COOKIE_NAME];
    return value && value.length === 36 ? value : undefined;
}
/**
 * Stash the sign-in context (app, IP, user-agent, first-party device hints)
 * for the tracking adapter to bind to the provider session created moments
 * later by interactionFinished (ADR-0014). Best-effort by design.
 */
async function captureSignInContext(input) {
    (0, request_observability_1.setAuditClient)(input.clientId);
    try {
        await (0, session_store_1.captureLoginContext)(redis, input.accountId, {
            clientId: input.clientId,
            ip: (0, httputil_1.clientIp)(input.req, { trustForwardedHeaders: config.trustProxyHeaders }),
            userAgent: typeof input.req.headers['user-agent'] === 'string'
                ? String(input.req.headers['user-agent'])
                : undefined,
            deviceId: undefined,
            deviceCookieId: deviceCookieIdFrom(input.req),
        }, input.interactionUid);
    }
    catch (error) {
        console.error('[auth] sign-in context capture failed', error);
    }
}
async function attachAuthorizationSuccessContext(context) {
    await (0, auth_observability_1.recordAuthorizationObservation)(context, redis, db_1.prisma);
}

async function auditLogin(input) {
    await db_1.prisma.auditLog.create({
        data: {
            action: input.outcome === 'mfa_pending' ? 'LOGIN_MFA_PENDING' : input.success ? 'LOGIN_SUCCESS' : 'LOGIN_FAILED',
            category: 'authentication',
            username: input.username,
            actorType: 'user',
            subjectUsername: input.username,
            eventKind: 'security',
            outcome: input.outcome,
            clientId: input.clientId,
            riskLevel: input.riskLevel,
            details: JSON.stringify({
                method: input.method,
                mfaMethod: input.mfaMethod,
                flowId: input.flowId,
                error: input.error ?? undefined,
                detail: input.detail ?? undefined,
            }),
            ipAddress: input.ip,
            userAgent: input.userAgent,
            success: input.success,
        },
    });
}
/**
 * Error pages inherit the default profile's theme so a broken interaction
 * still looks like the deployment's sign-in surface. Falls back to the
 * built-in document when the database is unreachable (a common cause of
 * errors on this path).
 */
async function renderErrorPage(message) {
    let doc = (0, branding_1.defaultBrandingDoc)();
    try {
        doc = await (0, branding_store_1.loadBrandingDoc)(branding_1.DEFAULT_BRANDING_CLIENT_ID);
    }
    catch {
        // keep built-in default
    }
    return (0, render_1.renderBrandingPage)('error', doc, { errorMessage: message });
}
/**
 * Resolve the relying-party name from authoritative registration data. The
 * bootstrap portal is configured through provider metadata and intentionally
 * may not have an OidcClient row, so reuse the same presentation resolver as
 * the public application directory. Unknown clients stay unnamed; the
 * renderer omits destination context instead of inventing a placeholder.
 */
async function resolveRequestingApplication(clientId) {
    const client = await db_1.prisma.oidcClient.findUnique({
        where: { clientId },
        select: { name: true },
    }).catch(() => null);
    const registeredName = client?.name?.trim();
    if (registeredName)
        return registeredName;
    if (clientId !== config.clientId)
        return undefined;
    return (0, public_ui_1.configuredBootstrapApplication)(config.clientId, config.redirectUris)?.name;
}
async function availableMethodsForClient(clientId) {
    if (clientId === config.clientId)
        return config.enabledProviders;
    try {
        const row = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
        if (!row || !row.enabled)
            return [];
        return (0, application_access_1.clientSignInMethods)((0, application_access_1.validateAccessPolicy)(row.accessPolicy), config.enabledProviders);
    }
    catch {
        return [];
    }
}
function readBody(req) {
    return (0, httputil_1.readRawBody)(req, 64 * 1024).then((data) => Object.fromEntries(new URLSearchParams(data)));
}
/**
 * Best-effort client_id resolution for POST paths: interactionDetails reads
 * the interaction cookie, which survives the form submission. Failure keeps
 * the configured default so branding never blocks authentication.
 */
async function resolveInteractionContext(req, res) {
    try {
        const details = await provider.interactionDetails(req, res);
        const clientId = details.params.client_id;
        if (typeof clientId === 'string' && branding_1.CLIENT_ID_PATTERN.test(clientId)) {
            return { clientId, requestingApplication: await resolveRequestingApplication(clientId) };
        }
    }
    catch {
        // fall through to default
    }
    return { clientId: config.clientId };
}
async function handleInteractionGet(req, res, uid) {
    try {
        const details = await provider.interactionDetails(req, res);
        if (details.prompt.name === 'consent') {
            // First-party portal: no consent screen. The requested scopes are the
            // ones the single configured client may always receive. v8 REQUIRES the
            // consent result to reference a SAVED Grant id — a bare scope list is
            // never applied to the grant, so the policy re-prompts forever.
            const accountId = details.session?.accountId;
            if (!accountId) {
                res.writeHead(400, { 'Content-Type': 'text/html', ...interactionHeaders() });
                res.end(await renderErrorPage('This sign-in session has expired. Return to the portal and try again.'));
                return;
            }
            if (!await enforceApplicationAccess(req, res, accountId, String(details.params.client_id ?? ''), details.session?.amr ?? []))
                return;
            if (config.mfa?.required && !await sessionAssurance(accountId, details.session?.uid, String(details.params.client_id||''))) {
                await provider.interactionFinished(req, res, { error: 'access_denied', error_description: 'Multi-factor authentication is required' }, { mergeWithLastSubmission: false });
                return;
            }
            const grant = new provider.Grant({
                accountId,
                clientId: details.params.client_id || config.clientId,
            });
            grant.addOIDCScope(String(details.params.scope ?? 'openid'));
            const grantId = await grant.save();
            await provider.interactionFinished(req, res, { consent: { grantId } });
            return;
        }
        if (details.prompt.name !== 'login') {
            res.writeHead(400, { 'Content-Type': 'text/html', ...interactionHeaders() });
            res.end(await renderErrorPage('Unexpected authentication prompt'));
            return;
        }
        const clientId = typeof details.params.client_id === 'string' && branding_1.CLIENT_ID_PATTERN.test(details.params.client_id)
            ? details.params.client_id
            : config.clientId;
        const enabledProviders = await availableMethodsForClient(clientId);
        if (enabledProviders.length === 0) {
            res.writeHead(403, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...interactionHeaders() });
            res.end(await renderErrorPage('No sign-in method is available for this application.'));
            return;
        }
        if(windows.eligible(req) && enabledProviders.includes('ad') && new URL(req.url,config.issuer).searchParams.get('windows')!=='skip') {await windows.begin(req,res,details);return;}
        const doc = await (0, branding_store_1.loadBrandingDoc)(clientId);
        const html = (0, render_1.renderBrandingPage)('login', doc, {
            uid,
            requestingApplication: await resolveRequestingApplication(clientId),
            cancelUrl: '/',
            turnstileSiteKey: config.turnstileSiteKey,
            deviceEvidenceEnabled: false,
            enabledProviders, upstreamLabel: config.upstream?.label,
            passkeySignIn: config.mfa?.required === true,
        });
        const device = resolveDeviceCookie(req);
        const headers = {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            ...interactionHeaders(),
        };
        if (device.setCookieHeader)
            headers['Set-Cookie'] = device.setCookieHeader;
        res.writeHead(200, headers);
        res.end(html);
    }
    catch (error) {
        console.error('[auth] interactionDetails failed', error);
        res.writeHead(400, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('This sign-in session has expired. Return to the portal and try again.'));
    }
}
async function checkApplicationAccess(clientId, accountId, methods = []) {
    if (clientId === config.clientId)
        return { allowed: true, restricted: false, groups: [] };
    // A Steam or Discord account without a linked AD identity cannot inherit
    // an AD group policy. The directory check still runs live for linked AD.
    const adUsername = await (0, broker_identity_1.providerSubjectForAccount)(accountId, 'ad');
    const access = await (0, application_access_1.evaluateApplicationAccess)(config, clientId, adUsername ?? '', { accountId, methods });
    if (!access.allowed) {
        await db_1.prisma.auditLog.create({ data: {
                action: 'AUTH_APPLICATION_ACCESS_DENIED', category: 'authentication',
                username: accountId, subjectUsername: accountId, actorType: 'user', targetId: clientId,
                eventKind: 'security', outcome: 'denied', success: false,
                details: JSON.stringify({ surface: 'application_access', reason: 'application_policy_denied' }),
            } }).catch(() => console.error('[auth] application access denial audit could not be persisted'));
    }
    return access;
}
async function enforceApplicationAccess(req, res, accountId, clientId, methods = []) {
    if (clientId === config.clientId)
        return true;
    const access = await checkApplicationAccess(clientId, accountId, methods);
    if (access.allowed)
        return true;
    await provider.interactionFinished(req, res, {
        error: 'access_denied', error_description: 'Your account is not permitted to access this application',
    }, { mergeWithLastSubmission: false });
    return false;
}
async function finishLogin(req, res, accountId, amr, meta, profile, extras) {
    const details = await provider.interactionDetails(req, res);
    if (!await enforceApplicationAccess(req, res, accountId, String(details.params.client_id ?? ''), amr))
        return;
    if (config.mfa?.required) {
        if (!amr.includes('ad') || !profile?.directoryId || !extras?.preferredUsername)
            throw new Error('MFA requires a verified directory identity');
        await mfa.begin(req, res, { accountId, username: extras.preferredUsername, directoryId: profile.directoryId, credentialVersion: extras.credentialVersion, destination: 'oidc', context: { uid: details.uid, amr, meta, profile, extras } });
        return;
    }
    await storeClaims(accountId, profile, extras?.preferredUsername, extras?.claims);
    const sessionAmr = extras?.pwdChanged ? [...amr, 'pwd_changed'] : amr;
    await provider.interactionFinished(req, res, { login: { accountId, amr: sessionAmr }, meta }, { mergeWithLastSubmission: true });
}
async function handleInteractionPost(req, res, uid) {
    if (config.mfa?.required && req.headers.origin !== config.mfa.origin) {
        res.writeHead(403).end();
        return;
    }
    if (!config.enabledProviders.includes('ad')) {
        res.writeHead(405, { Allow: 'GET', 'Cache-Control': 'no-store' });
        res.end();
        return;
    }
    const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders });
    const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null;
    const interaction = await resolveInteractionContext(req, res);
    const clientId = interaction.clientId;
    if (!(await availableMethodsForClient(clientId)).includes('ad')) {
        res.writeHead(403, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    let form;
    try {
        form = await readBody(req);
    }
    catch {
        res.writeHead(413, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('Invalid request'));
        return;
    }
    const username = (form.username ?? '').trim().toLowerCase();
    const password = form.password ?? '';
    // Rate limit first, fail closed.
    const limit = await (0, turnstile_1.checkLoginRateLimit)(redis, config, ip).catch(() => ({ allowed: false }));
    if (!limit.allowed) {
        res.writeHead(429, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('Too many sign-in attempts. Please wait a few minutes and try again.'));
        return;
    }
    if (!(await (0, turnstile_1.verifyTurnstile)(config, form['cf-turnstile-response'] ?? '', ip))) {
        await auditLogin({ username, success: false, outcome: 'denied', method: 'turnstile', ip, userAgent, clientId });
        res.writeHead(401, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('Human verification failed or was not completed.'));
        return;
    }
    // Per-account lockout alongside the IP limiter. Locked accounts get the
    // exact same body/status as a wrong password - no oracle, no AD round-trip.
    if (await (0, turnstile_1.checkAccountLockout)(redis, config, username)) {
        await auditLogin({ username, success: false, outcome: 'account_lockout_engaged', method: 'ad', ip, userAgent, clientId });
        await sendWrongPasswordResponse(res, clientId, uid, username, interaction.requestingApplication);
        return;
    }
    // Same-connection profile read (ADR-0012 amendment): one bind, one extra
    // search; a failed read never blocks sign-in - claims fall back to defaults.
    const adResult = await (0, ldap_1.authenticateAd)(config, username, password, { withProfile: true });
    if (adResult.success) {
        await (0, turnstile_1.resetAccountFailures)(redis, config, username);
        const accountId = await (0, broker_identity_1.resolveOrCreateBrokerAccount)({
            provider: 'ad', subject: ad_identity_1.adSubject(config,adResult.profile?.directoryId), displayName: adResult.profile?.displayName,
            email: adResult.profile?.mail, emailVerified: Boolean(adResult.profile?.mail),
        });
        await captureSignInContext({ accountId, clientId, interactionUid: uid, form, req });
        
        await auditLogin({ username, success: !config.mfa?.required, outcome: config.mfa?.required ? 'mfa_pending' : 'success', method: 'ad', ip, userAgent, clientId });
        // Ordinary AD sign-in: no pwd_changed claim (ADR-0012 §2).
        await finishLogin(req, res, accountId, ['ad'], {}, adResult.profile, { preferredUsername: username, credentialVersion: adResult.credentialVersion });
        return;
    }
    if (adResult.status === 'password_change_required' ||
        adResult.status === 'password_expired') {
        // Pin the account whose credentials triggered the forced change to this
        // interaction uid; the change endpoint refuses any other username.
        await (0, interaction_state_1.bindPendingPasswordChange)(redis, uid, username);
        const doc = await (0, branding_store_1.loadBrandingDoc)(clientId);
        const html = (0, render_1.renderBrandingPage)('change-password', doc, {
            minimumPasswordLength: config.mfa?.required ? 14 : 8,
            uid,
            username,
            requestingApplication: interaction.requestingApplication,
            cancelUrl: '/',
            turnstileSiteKey: config.turnstileSiteKey,
            deviceEvidenceEnabled: false,
        });
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...interactionHeaders() });
        res.end(html);
        return;
    }
    if (!adResult.success && adResult.status !== 'invalid_credentials') {
        if (adResult.status === 'account_disabled' ||
            adResult.status === 'account_locked' ||
            adResult.status === 'account_expired' ||
            adResult.status === 'account_restricted') {
            // Policy denials are NOT credential failures: they must not increment
            // the per-account brute-force counter (only wrong passwords do).
            await auditLogin({
                username,
                success: false,
                outcome: adResult.status,
                method: 'ad',
                ip,
                userAgent,
                clientId,
                error: adResult.error,
            });
            // Generic response: never confirm account state to unauthenticated callers.
            res.writeHead(401, { 'Content-Type': 'text/html', ...interactionHeaders() });
            res.end(await renderErrorPage(INVALID_CREDENTIALS_MESSAGE));
            return;
        }
        await auditLogin({
            username,
            success: false,
            outcome: 'unavailable',
            method: 'ad',
            ip,
            userAgent,
            clientId,
            error: adResult.error,
        });
        res.writeHead(503, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('Sign-in is temporarily unavailable. Please try again shortly.'));
        return;
    }
    await (0, turnstile_1.recordAccountAuthFailure)(redis, config, username);
    await auditLogin({
        username,
        success: false,
        outcome: 'invalid_credentials',
        method: 'ad',
        ip,
        userAgent,
        clientId,
    });
    await sendWrongPasswordResponse(res, clientId, uid, username, interaction.requestingApplication);
}
/**
 * The wrong-password response for the login POST: branding login page with
 * the uniform message. Used for BOTH actual credential failures and engaged
 * per-account lockouts so they are indistinguishable on the wire.
 */
async function sendWrongPasswordResponse(res, clientId, uid, username, requestingApplication) {
    const doc = await (0, branding_store_1.loadBrandingDoc)(clientId);
    const html = (0, render_1.renderBrandingPage)('login', doc, {
        uid,
        username,
        requestingApplication,
        cancelUrl: '/',
        turnstileSiteKey: config.turnstileSiteKey,
        deviceEvidenceEnabled: false,
        enabledProviders: await availableMethodsForClient(clientId),
        errorMessage: INVALID_CREDENTIALS_MESSAGE,
    });
    // The body echoes the submitted username; never let intermediaries cache it.
    res.writeHead(401, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...interactionHeaders() });
    res.end(html);
}
/**
 * Uniform failure copy for the change-password endpoint. Identity-binding
 * violations reuse the validation-failure message verbatim: mismatched
 * username, unbound/expired interaction, and missing fields must be
 * indistinguishable to the caller.
 */
const CHANGE_PASSWORD_GENERIC_ERROR = 'All fields are required and the new password must be at least 8 characters.';
/** Exact AD rejection text that identifies a wrong CURRENT password. */
const WRONG_CURRENT_PASSWORD_ERROR = 'Current password was not accepted by Active Directory.';
async function handleChangePasswordPost(req, res, uid) {
    if (!config.enabledProviders.includes('ad')) {
        res.writeHead(404, { 'Cache-Control': 'no-store' });
        res.end();
        return;
    }
    // The change screen only exists inside a live login interaction; bind the
    // request to that uid and gate it like the login POST itself so this can
    // never become an unauthenticated AD password oracle.
    let clientId = config.clientId;
    let requestingApplication;
    try {
        const details = await provider.interactionDetails(req, res);
        if (details.prompt.name !== 'login') {
            res.writeHead(400, { 'Content-Type': 'text/html', ...interactionHeaders() });
            res.end(await renderErrorPage('This sign-in session has expired.'));
            return;
        }
        const paramsClientId = details.params.client_id;
        if (typeof paramsClientId === 'string' && branding_1.CLIENT_ID_PATTERN.test(paramsClientId)) {
            clientId = paramsClientId;
        }
        if (!(await availableMethodsForClient(clientId)).includes('ad')) {
            res.writeHead(403, { 'Cache-Control': 'no-store' }).end();
            return;
        }
        requestingApplication = await resolveRequestingApplication(clientId);
    }
    catch {
        res.writeHead(400, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('This sign-in session has expired.'));
        return;
    }
    const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders });
    const userAgent = typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null;
    const limit = await (0, turnstile_1.checkLoginRateLimit)(redis, config, ip).catch(() => ({ allowed: false }));
    if (!limit.allowed) {
        res.writeHead(429, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('Too many attempts. Please wait a few minutes and try again.'));
        return;
    }
    const form = await readBody(req).catch(() => ({}));
    if (!(await (0, turnstile_1.verifyTurnstile)(config, form['cf-turnstile-response'] ?? '', ip))) {
        res.writeHead(401, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('Human verification failed or was not completed.'));
        return;
    }
    const username = (form.username ?? '').trim().toLowerCase();
    const current = form.current ?? '';
    const next = form.next ?? '';
    const confirm = form.confirm ?? '';
    const brandingDoc = await (0, branding_store_1.loadBrandingDoc)(clientId);
    const fail = async (message) => {
        const html = (0, render_1.renderBrandingPage)('change-password', brandingDoc, {
            minimumPasswordLength: config.mfa?.required ? 14 : 8,
            uid,
            username,
            requestingApplication,
            cancelUrl: '/',
            turnstileSiteKey: config.turnstileSiteKey,
            deviceEvidenceEnabled: false,
            errorMessage: message,
        });
        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8', ...interactionHeaders() });
        res.end(html);
    };
    // Identity binding: only the account that authenticated into THIS
    // interaction may change its password through it. Unbound uids (expired
    // binding, direct navigation) and mismatches both fail closed here,
    // before any field validation or AD contact.
    const boundAccount = await (0, interaction_state_1.boundPendingChangeAccount)(redis, uid);
    if (!(0, interaction_state_1.isBoundChangeRequest)(boundAccount, username)) {
        await auditLogin({
            username,
            success: false,
            outcome: 'password_change_denied',
            method: 'ad',
            ip,
            userAgent,
            clientId,
        });
        await fail(CHANGE_PASSWORD_GENERIC_ERROR);
        return;
    }
    // Same per-account lockout posture as the login POST.
    if (await (0, turnstile_1.checkAccountLockout)(redis, config, username)) {
        await auditLogin({ username, success: false, outcome: 'account_lockout_engaged', method: 'ad', ip, userAgent, clientId });
        await fail(CHANGE_PASSWORD_GENERIC_ERROR);
        return;
    }
    if (!username || !current || next.length < 8) {
        await fail(CHANGE_PASSWORD_GENERIC_ERROR);
        return;
    }
    if (config.mfa?.required && (next.length < 14 || next.length > 256 || next.includes('\0'))) {
        await fail('Use a new password between 14 and 256 characters.');
        return;
    }
    if (next !== confirm) {
        await fail('The confirmation does not match the new password.');
        return;
    }
    const changed = config.mfa?.required ? await (async () => {
        try {
            const directory = await (0, ldap_1.loadAdAdminState)(config, username);
            if (!directory.ok || !directory.directoryId)
                throw new Error('Directory identity unavailable');
            await (0, password_service_1.updateDirectoryPassword)(config, username, username, directory.directoryId, next, { admin: false, currentPassword: current });
            return { ok: true, error: undefined, detail: undefined };
        }
        catch (error) {
            return { ok: false, error: error instanceof password_service_1.PasswordError ? error.message : 'Unable to complete password change. Contact your administrator.', detail: undefined };
        }
    })() : await (0, ldap_1.changeAdPasswordWithCurrent)(config, username, current, next);
    if (!changed.ok) {
        // A rejected current password is a credential failure: count it toward
        // the per-account lockout so this endpoint cannot bypass it.
        if (changed.error === WRONG_CURRENT_PASSWORD_ERROR) {
            await (0, turnstile_1.recordAccountAuthFailure)(redis, config, username);
        }
        await auditLogin({
            username,
            success: false,
            outcome: 'password_change_failed',
            method: 'ad',
            ip,
            userAgent,
            clientId,
            error: changed.error,
            detail: changed.detail,
        });
        // The rendered copy is generic; the structured directory detail stays in
        // the audit trail only.
        await fail(changed.error ?? 'Unable to complete password change. Contact your administrator.');
        return;
    }
    const recheck = await (0, ldap_1.authenticateAd)(config, username, next, { withProfile: true });
    if (!recheck.success) {
        await (0, interaction_state_1.clearPendingPasswordChange)(redis, uid);
        res.writeHead(503, { 'Content-Type': 'text/html', ...interactionHeaders() });
        res.end(await renderErrorPage('Password changed but sign-in could not complete. Please retry from the portal.'));
        return;
    }
    await (0, interaction_state_1.clearPendingPasswordChange)(redis, uid);
    await (0, turnstile_1.resetAccountFailures)(redis, config, username);
    const accountId = await (0, broker_identity_1.resolveOrCreateBrokerAccount)({
        provider: 'ad', subject: ad_identity_1.adSubject(config,recheck.profile?.directoryId), displayName: recheck.profile?.displayName,
        email: recheck.profile?.mail, emailVerified: Boolean(recheck.profile?.mail),
    });
    await captureSignInContext({ accountId, clientId, interactionUid: uid, form, req });
    
    await auditLogin({ username, success: true, outcome: 'password_changed', method: 'ad', ip, userAgent, clientId });
    // Forced-change completion is bound to this provider Session as an extra
    // authentication-method marker; no account-scoped cache can leak it into a
    // concurrent or later sign-in.
    await finishLogin(req, res, accountId, ['ad'], {}, recheck.profile, { pwdChanged: true, preferredUsername: username, credentialVersion: recheck.credentialVersion });
}
/**
 * Registry bodies are JSON-first and keep value TYPES (string[] for
 * redirectUris, booleans for enabled). Form-encoded callers get everything
 * coerced to strings.
 */
async function readJsonObjectBody(req) {
    const raw = await new Promise((resolve, reject) => {
        req.setEncoding('utf8');
        let data = '';
        req.on('data', (chunk) => {
            data += chunk;
            if (data.length > 64 * 1024) {
                reject(new Error('Request body too large'));
                req.destroy();
            }
        });
        req.on('end', () => resolve(data));
        req.on('error', reject);
    });
    const trimmed = raw.trim();
    if (trimmed.startsWith('{')) {
        try {
            const parsed = JSON.parse(trimmed);
            if (parsed && typeof parsed === 'object') {
                return parsed;
            }
        }
        catch {
            /* fall through */
        }
    }
    return Object.fromEntries(new URLSearchParams(trimmed));
}
/**
 * Portal-initiated full logout (ADR-0012 posture): the portal revokes its own
 * session, then calls here with the provider sid it recorded at callback time.
 * Authenticated with the OIDC client credentials over the trusted network.
 */
async function readJsonishBody(req) {
    // 64KB cap, then accept either application/json or url-encoded bodies:
    // internal callers are the portal's fetch (JSON) while ops curl tends to
    // default to form encoding - both must work.
    const raw = await new Promise((resolve, reject) => {
        req.setEncoding('utf8');
        let data = '';
        req.on('data', (chunk) => {
            data += chunk;
            if (data.length > 64 * 1024) {
                reject(new Error('Request body too large'));
                req.destroy();
            }
        });
        req.on('end', () => resolve(data));
        req.on('error', reject);
    });
    const trimmed = raw.trim();
    if (trimmed.startsWith('{')) {
        try {
            const parsed = JSON.parse(trimmed);
            return Object.fromEntries(Object.entries(parsed).map(([key, value]) => [key, String(value)]));
        }
        catch {
            /* fall through to form parsing */
        }
    }
    return Object.fromEntries(new URLSearchParams(trimmed));
}
async function handleBackchannelLogout(req, res) {
    if (req.method !== 'POST') {
        res.writeHead(405, { Allow: 'POST' }).end();
        return;
    }
    const deny = () => {
        res.writeHead(401, {
            'Content-Type': 'application/json',
            'WWW-Authenticate': 'Basic realm="auth-backchannel"',
        });
        res.end(JSON.stringify({ error: 'invalid_client' }));
    };
    // Shared-secret endpoints are rate-limited per source IP BEFORE the
    // credential check so the secret cannot be brute-forced online.
    let allowed;
    try {
        allowed = (await (0, turnstile_1.checkEndpointRateLimit)(redis, (0, turnstile_1.endpointRateKey)('backchannel-logout', (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders }), 60_000), 60, 60)).allowed;
    }
    catch {
        // Redis outage: fail closed with an explicit availability signal.
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'temporarily_unavailable' }));
        return;
    }
    if (!allowed) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
        res.end(JSON.stringify({ error: 'rate_limited' }));
        return;
    }
    let authenticatedClient;
    try {
        authenticatedClient = await (0, session_client_1.authenticateSessionClient)(req.headers.authorization, config);
    }
    catch {
        res.writeHead(503).end();
        return;
    }
    if (!authenticatedClient) {
        deny();
        return;
    }
    let body;
    try {
        body = await readJsonishBody(req);
    }
    catch {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_request' }));
        return;
    }
    const parsed = (0, backchannel_1.parseBackchannelBody)(body);
    if (!parsed) {
        res.writeHead(400, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'invalid_request' }));
        return;
    }
    let destroyed = false;
    try {
        // The portal sends the ID-token `sid` (authorizations.<client>.sid);
        // resolve it against live Session payloads rather than findByUid, whose
        // index is keyed by the session's internal payload.uid instead.
        destroyed = await (0, backchannel_1.destroySessionByClientSid)(redis, parsed.sid, authenticatedClient, new adapter_1.RedisAdapter('Session', redis));
    }
    catch (error) {
        console.error('[auth] backchannel logout failed to destroy session', error);
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'temporarily_unavailable' }));
        return;
    }
    await db_1.prisma.auditLog
        .create({
        data: {
            action: 'LOGOUT',
            category: 'authentication',
            // The provider session sid does not carry a username; audit rows
            // require one, so record the sentinel rather than weakening the row.
            username: 'unknown',
            actorType: 'system',
            eventKind: 'security',
            outcome: 'success',
            details: JSON.stringify({
                method: 'oidc_backchannel',
                sid: parsed.sid,
                sessionDestroyed: destroyed,
            }),
            success: true,
        },
    })
        .catch((error) => {
        console.error('[auth] backchannel logout audit write failed', error);
    });
    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify({ destroyed }));
}
/**
 * Internal client-registry API (Auth Manager). Same client-secret-basic
 * authentication as the backchannel endpoint. The portal proxies its admin
 * UI here; the registry mirrors mutations into the Redis Client store so
 * oidc-provider resolves new relying parties without restarts.
 */
async function handleInternalClients(req, res, method, id) {
    // Shared-secret endpoints are rate-limited per source IP BEFORE the
    // credential check so the secret cannot be brute-forced online.
    let allowed;
    try {
        allowed = (await (0, turnstile_1.checkEndpointRateLimit)(redis, (0, turnstile_1.endpointRateKey)('internal-clients', (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders }), 60_000), 120, 60)).allowed;
    }
    catch {
        res.writeHead(503, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'temporarily_unavailable' }));
        return;
    }
    if (!allowed) {
        res.writeHead(429, { 'Content-Type': 'application/json', 'Retry-After': '60' });
        res.end(JSON.stringify({ error: 'rate_limited' }));
        return;
    }
    if (!config.clientId || !(0, backchannel_1.verifyClientCredentials)(req.headers.authorization, config.clientId, config.clientSecret)) {
        res.writeHead(401, {
            'Content-Type': 'application/json',
            'WWW-Authenticate': 'Basic realm="auth-internal"',
        });
        res.end(JSON.stringify({ error: 'invalid_client' }));
        return;
    }
    const mirror = (0, oidc_clients_1.providerClientAdapter)(new adapter_1.RedisAdapter('Client', redis));
    try {
        if (method === 'GET' && !id) {
            const clients = await (0, oidc_clients_1.listOidcClients)();
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ clients }));
            return;
        }
        if (method === 'POST' && !id) {
            const body = await readJsonObjectBody(req);
            const redirectUris = body.redirectUris;
            const name = typeof body.name === 'string' ? body.name.trim() : '';
            if (!name || name.length > 120) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'invalid_request', detail: 'name required (max 120 chars)' }));
                return;
            }
            const validUris = (0, oidc_clients_1.validateRedirectUris)(redirectUris);
            if (!validUris) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    error: 'invalid_request',
                    detail: 'redirectUris must be a non-empty array of absolute https (or loopback http) URLs without fragments',
                }));
                return;
            }
            const postLogoutRedirectUris = (0, oidc_clients_1.validateOptionalRedirectUris)(body.postLogoutRedirectUris);
            const backchannelLogoutUri = (0, oidc_clients_1.validateBackchannelLogoutUri)(body.backchannelLogoutUri);
            if (postLogoutRedirectUris === null || backchannelLogoutUri === undefined) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'invalid_request', detail: 'logout URI metadata is invalid' }));
                return;
            }
            const scopeCheck = (0, oidc_clients_1.validateRequestedScope)(body.scope);
            if (!scopeCheck.ok) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'invalid_request', detail: scopeCheck.reason }));
                return;
            }
            if (!(0, oidc_clients_1.validateRequestedIdTokenAlg)(body.id_token_signed_response_alg)) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    error: 'invalid_request',
                    detail: 'id_token_signed_response_alg must be RS256',
                }));
                return;
            }
            const accessPolicy = body.accessPolicy === undefined
                ? undefined
                : (0, application_access_1.validateAccessPolicy)(body.accessPolicy);
            if (accessPolicy === null) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'invalid_request', detail: 'accessPolicy invalid' }));
                return;
            }
            const actor = typeof body.actor === 'string' ? body.actor.trim().slice(0, 120) : 'registry-api';
            const created = await (0, oidc_clients_1.createOidcClient)({
                name,
                redirectUris: validUris,
                postLogoutRedirectUris,
                backchannelLogoutUri,
                scope: typeof body.scope === 'string' ? scopeCheck.scope : undefined,
                ...(accessPolicy ? { accessPolicy } : {}),
                sessionTtlSeconds: body.sessionTtlSeconds === undefined
                    ? undefined
                    : ((0, oidc_clients_1.clampSessionTtlSeconds)(Number(body.sessionTtlSeconds)) ?? undefined),
                createdBy: actor,
            }, mirror, {
                action: 'AUTH_CLIENT_CREATED', actor,
                details: { redirectUris: validUris.length, scopes: scopeCheck.scope.split(' ') },
            });
            res.writeHead(201, { 'Content-Type': 'application/json' });
            // clientSecret is returned EXACTLY ONCE here; only the verbatim value is
            // stored server-side and it never appears in list/read responses.
            res.end(JSON.stringify({
                client: created.row,
                clientSecret: created.clientSecret,
                mirrorPending: created.mirrorPending,
            }));
            return;
        }
        if ((method === 'PATCH' || method === 'DELETE') && id) {
            if (id === config.clientId) {
                res.writeHead(400, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'invalid_request', detail: 'bootstrap client is immutable' }));
                return;
            }
            if (method === 'DELETE') {
                const removed = await (0, oidc_clients_1.deleteOidcClient)(id, mirror, {
                    action: 'AUTH_CLIENT_DELETED', actor: 'registry-api',
                });
                if (!removed) {
                    res.writeHead(404, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'not_found' }));
                    return;
                }
                res.writeHead(204).end();
                return;
            }
            const body = await readJsonObjectBody(req);
            const patch = {};
            if (body.accessPolicy !== undefined) {
                const accessPolicy = (0, application_access_1.validateAccessPolicy)(body.accessPolicy);
                if (!accessPolicy) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'invalid_request', detail: 'accessPolicy invalid' }));
                    return;
                }
                patch.accessPolicy = accessPolicy;
            }
            if (body.enabled !== undefined) {
                patch.enabled = body.enabled === true || body.enabled === 'true';
            }
            if (body.scope !== undefined) {
                const scopeCheck = (0, oidc_clients_1.validateRequestedScope)(body.scope);
                if (!scopeCheck.ok) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'invalid_request', detail: scopeCheck.reason }));
                    return;
                }
                if (!(0, oidc_clients_1.validateRequestedIdTokenAlg)(body.id_token_signed_response_alg)) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({
                        error: 'invalid_request',
                        detail: 'id_token_signed_response_alg must be RS256',
                    }));
                    return;
                }
                patch.scope = scopeCheck.scope;
            }
            if (Object.prototype.hasOwnProperty.call(body, 'sessionTtlSeconds')) {
                const rawTtl = body.sessionTtlSeconds;
                patch.sessionTtlSeconds =
                    rawTtl === null || rawTtl === '' ? null : (0, oidc_clients_1.clampSessionTtlSeconds)(Number(rawTtl));
            }
            if (body.redirectUris !== undefined) {
                const validUris = (0, oidc_clients_1.validateRedirectUris)(body.redirectUris);
                if (!validUris) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'invalid_request', detail: 'redirectUris invalid' }));
                    return;
                }
                patch.redirectUris = validUris;
            }
            if (body.postLogoutRedirectUris !== undefined) {
                const validUris = (0, oidc_clients_1.validateOptionalRedirectUris)(body.postLogoutRedirectUris);
                if (validUris === null) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'invalid_request', detail: 'postLogoutRedirectUris invalid' }));
                    return;
                }
                patch.postLogoutRedirectUris = validUris;
            }
            if (body.backchannelLogoutUri !== undefined) {
                const validUri = (0, oidc_clients_1.validateBackchannelLogoutUri)(body.backchannelLogoutUri);
                if (validUri === undefined) {
                    res.writeHead(400, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'invalid_request', detail: 'backchannelLogoutUri invalid' }));
                    return;
                }
                patch.backchannelLogoutUri = validUri;
            }
            const rotate = body.rotateSecret === true || body.rotateSecret === 'true';
            const actor = typeof body.actor === 'string' ? body.actor.trim().slice(0, 120) : 'registry-api';
            if (rotate) {
                const rotated = await (0, oidc_clients_1.rotateOidcClientSecret)(id, mirror, {
                    action: 'AUTH_CLIENT_SECRET_ROTATED', actor,
                });
                if (!rotated) {
                    res.writeHead(404, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'not_found' }));
                    return;
                }
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({
                    clientSecret: rotated.clientSecret,
                    mirrorPending: rotated.mirrorPending,
                }));
                return;
            }
            const updated = await (0, oidc_clients_1.updateOidcClient)(id, patch, mirror, {
                action: 'AUTH_CLIENT_UPDATED', actor, details: { fields: Object.keys(patch) },
            });
            if (!updated) {
                res.writeHead(404, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'not_found' }));
                return;
            }
            res.writeHead(200, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ client: updated }));
            return;
        }
        res.writeHead(405, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'method_not_allowed' }));
    }
    catch (error) {
        console.error('[auth] internal clients request failed', error);
        if (!res.writableEnded) {
            if (error instanceof oidc_clients_1.OidcClientInCatalogError) {
                res.writeHead(409, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ error: 'client_in_application_directory', detail: error.message }));
                return;
            }
            res.writeHead(500, { 'Content-Type': 'application/json' });
            res.end(JSON.stringify({ error: 'server_error' }));
        }
    }
}
/**
 * First-party admin console router. Static assets are served unauthenticated
 * (they are inert without API access); everything else requires an admin
 * session cookie. The whole surface 404s when no allowlist is configured.
 */
async function handleAdminRoutes(req, res, config, requestPath) {
    const notFound = () => {
        res.writeHead(404, { 'Content-Type': 'text/html; charset=utf-8' });
        res.end('<!DOCTYPE html><html lang="en"><body><h1>404</h1></body></html>');
    };
    if (!(0, admin_auth_1.adminConsoleEnabled)(config)) {
        notFound();
        return;
    }
    const method = req.method ?? 'GET';
    const jsonHeaders = { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' };
    // 'self' in frame-src: the console frames its own /admin/preview/:token
    // route (srcdoc would inherit frame-ancestors 'none' and render blank).
    const csp = "default-src 'none'; script-src 'self' https://challenges.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src https: data:; font-src 'self'; connect-src 'self'; frame-src 'self' https://challenges.cloudflare.com; form-action 'self'; frame-ancestors 'none'";
    // Console assets are shared by the login page and the editor.
    if (method === 'GET' && requestPath === '/admin/app.css') {
        res.writeHead(200, {
            'Content-Type': 'text/css; charset=utf-8',
            'Cache-Control': 'no-store',
            'Content-Security-Policy': "default-src 'none'",
        });
        res.end(admin_static_1.ADMIN_CSS);
        return;
    }
    if (method === 'GET' && requestPath === '/admin/app.js') {
        res.writeHead(200, {
            'Content-Type': 'text/javascript; charset=utf-8',
            'Cache-Control': 'no-store',
            'Content-Security-Policy': "default-src 'none'",
        });
        res.end(admin_static_1.ADMIN_JS);
        return;
    }
    if (method === 'GET' && requestPath === '/admin/theme.js') {
        res.writeHead(200, {
            'Content-Type': 'text/javascript; charset=utf-8',
            'Cache-Control': 'no-store',
            'Content-Security-Policy': "default-src 'none'",
        });
        res.end(admin_static_1.ADMIN_THEME_JS);
        return;
    }
    if (method === 'POST' && requestPath === '/admin/sso') {
        if (req.headers.origin !== new URL(config.issuer).origin) {
            res.writeHead(403, jsonHeaders).end(JSON.stringify({ error: 'Invalid request origin' }));
            return;
        }
        if (await require('./admin-sso.cjs').tryReuse(req, res, config, redis, mfa, provider, true))
            return;
        res.writeHead(303, {
            Location: '/admin',
            'Cache-Control': 'no-store',
            'Set-Cookie': '__Host-auth_admin_pause=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0',
        }).end();
        return;
    }
    // Rendered sign-in preview drafts. Own CSP: the ONLY surface allowed to be
    // framed (by the console itself); scripts stay disabled entirely because
    // preview pages are rendered script-free by design.
    const previewMatch = /^\/admin\/preview\/([A-Za-z0-9_-]{1,64})$/.exec(requestPath);
    if (previewMatch && method === 'GET') {
        const principal = await (0, admin_auth_1.adminPrincipalFromRequest)(req, config, redis, (receipt, accountId, destination) => mfa.validateReceipt(receipt, accountId, destination));
        if (!principal) {
            res.writeHead(401, jsonHeaders);
            res.end(JSON.stringify({ error: 'unauthenticated' }));
            return;
        }
        const html = (0, admin_preview_1.consumePreviewDraft)(previewMatch[1]);
        if (!html) {
            res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
            res.end('Preview expired. Render it again.');
            return;
        }
        res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            'Content-Security-Policy': "default-src 'none'; style-src 'unsafe-inline'; img-src https: data:; font-src 'self'; script-src 'none'; form-action 'none'; frame-ancestors 'self'",
            'Referrer-Policy': 'no-referrer',
        });
        res.end(html);
        return;
    }
    if (requestPath === '/admin/login' && method === 'POST') {
        await (0, admin_auth_1.handleAdminLogin)(req, res, config, redis, (username, directoryId, viaGroup, credentialVersion) => mfa.begin(req, res, { accountId: username, username, directoryId, credentialVersion, destination: 'admin', context: { viaGroup } }));
        return;
    }
    if (requestPath === '/admin/logout' && method === 'POST') {
        await (0, admin_auth_1.handleAdminLogout)(req, res, config, redis);
        return;
    }
    const principal = await (0, admin_auth_1.adminPrincipalFromRequest)(req, config, redis, (receipt, accountId, destination) => mfa.validateReceipt(receipt, accountId, destination));
    if (!principal) {
        if (method === 'GET' && ['/admin','/admin/','/admin/login'].includes(requestPath) && await require('./admin-sso.cjs').tryReuse(req,res,config,redis,mfa,provider)) return;
        if (requestPath.startsWith('/admin/api/')) {
            res.writeHead(401, jsonHeaders);
            res.end(JSON.stringify({ error: 'unauthenticated' }));
            return;
        }
        if (requestPath === '/admin' || requestPath === '/admin/' || requestPath === '/admin/login') {
            if (require('../lib/local-accounts.cjs').localMode(config)) {
                require('../lib/local-pages.cjs').page(res, 'Administrator sign-in', require('../lib/local-pages.cjs').signIn('/admin/passkey'));
                return;
            }
            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8',
                'Cache-Control': 'no-store',
                'Content-Security-Policy': csp,
                // Preserve Origin on native login form submissions.
                'Referrer-Policy': 'same-origin',
            });
            res.end((0, admin_auth_1.renderAdminLoginPage)(config.turnstileSiteKey, undefined, {localRecoveryEnabled:config.adminLocalRecoveryEnabled,mfaRequired:config.mfa?.required===true}));
            return;
        }
        res.writeHead(302, { Location: '/admin', 'Cache-Control': 'no-store' });
        res.end();
        return;
    }
    if (requestPath === '/admin' || requestPath === '/admin/') {
        res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8',
            'Cache-Control': 'no-store',
            'Content-Security-Policy': csp,
            'Referrer-Policy': 'no-referrer',
        });
        res.end(admin_static_1.ADMIN_EDITOR_HTML);
        return;
    }
    if (requestPath.startsWith('/admin/api/')) {
        await (0, admin_api_1.handleAdminApi)(req, res, requestPath.slice('/admin/api/'.length), principal, config, redis);
        return;
    }
    notFound();
}
function externalFlowKey(state) {
    return `authsvc:external-flow:${state}`;
}
async function handleExternalProviderStart(req, res, uid, method) {
    if (!config.enabledProviders.includes(method)) {
        res.writeHead(404, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    const details = await provider.interactionDetails(req, res);
    if (details.uid !== uid || details.prompt.name !== 'login') {
        res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    if (!(await availableMethodsForClient(String(details.params.client_id ?? ''))).includes(method)) {
        res.writeHead(403, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    const state = (0, node_crypto_1.randomBytes)(32).toString('base64url');
    const flow = {
        uid, provider: method, clientId: String(details.params.client_id ?? config.clientId),
    };
    const saved = await redis.set(externalFlowKey(state), JSON.stringify(flow), { EX: 600, NX: true });
    if (saved !== 'OK')
        throw new Error('Could not start external sign-in');
    const location = method === 'steam'
        ? (0, external_providers_1.steamAuthorizationUrl)(config.issuer, state)
        : (0, external_providers_1.discordAuthorizationUrl)(config.issuer, state, config.discordClientId);
    res.writeHead(303, { Location: location, 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' }).end();
}
async function handleExternalProviderCallback(req, res, url, method) {
    const seenQueryKeys = new Set();
    for (const [key] of url.searchParams) {
        if (seenQueryKeys.has(key)) {
            res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
            return;
        }
        seenQueryKeys.add(key);
    }
    const state = url.searchParams.get('state') ?? '';
    if (!/^[A-Za-z0-9_-]{43}$/u.test(state) || !config.enabledProviders.includes(method)) {
        res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    const raw = await redis.getDel(externalFlowKey(state));
    if (!raw) {
        res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    const flow = JSON.parse(raw);
    if (flow.provider !== method || !flow.uid || !flow.clientId) {
        res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    const details = await provider.interactionDetails(req, res);
    if (details.uid !== flow.uid || details.prompt.name !== 'login'
        || details.params.client_id !== flow.clientId) {
        res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
        return;
    }
    const identity = method === 'steam'
        ? await (0, external_providers_1.verifySteamAssertion)(url.searchParams, (() => {
            const callback = new URL((0, external_providers_1.externalCallbackUrl)(config.issuer, 'steam'));
            callback.searchParams.set('state', state);
            return callback.toString();
        })(), async (nonce) => (await redis.set(`authsvc:steam-nonce:${(0, node_crypto_1.createHash)('sha256').update(nonce).digest('hex')}`, '1', { EX: 600, NX: true })) === 'OK')
        : await (0, external_providers_1.exchangeDiscordCode)(url.searchParams.get('code') ?? '', config.issuer, config.discordClientId, config.discordClientSecret);
    const accountId = await (0, broker_identity_1.resolveOrCreateBrokerAccount)(identity);
    await captureSignInContext({ accountId, clientId: flow.clientId, interactionUid: flow.uid, form: {}, req });
    await auditLogin({
        username: accountId, success: true, outcome: 'success', method,
        ip: (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders }),
        userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : null,
        clientId: flow.clientId,
    });
    await finishLogin(req, res, accountId, [method], {}, undefined, {
        claims: {
            preferredUsername: identity.subject,
            ...(identity.displayName ? { name: identity.displayName.slice(0, 256) } : {}),
            ...(identity.emailVerified && identity.email ? { email: identity.email.slice(0, 320) } : {}),
            ...(identity.emailVerified && identity.email ? { emailVerified: true } : {}),
        },
    });
}
async function main() {
    await db_1.prisma.$connect().catch((error) => {
        console.error('[auth] database connection failed', error);
        throw error;
    });
    const cloneRows = await db_1.prisma.$queryRawUnsafe("SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation");
    (0, clone_safety_1.assertCloneModeForDatabaseAttestation)(cloneRows[0]?.attestation ?? null);
    await redis.connect();
    const instance = new oidc_provider_1.default(config.issuer, (0, provider_options_1.buildProviderOptions)(config, {
        redis,
        createAdapter: (name) => new adapter_1.RedisAdapter(name, redis),
        checkApplicationAccess,
        checkUpstream: upstream?.validate,
        checkMfa: (accountId, uid, proof) => mfa.validateOidc(accountId, uid, proof),
        checkWindows: (accountId,uid,clientId,proof)=>windows.validate(accountId,uid,clientId,proof),
        verifiedSubject: broker_identity_1.providerSubjectForAccount,
        picture: async id => pictures.urlFor(config.issuer, await pictures.currentPicture(pictures.pictureStore(config, redis), id)),
    }, 
    // One keypair for everything the provider signs AND for back-channel
    // logout tokens (admin destroy emitter); RPs verify both via jwks_uri.
    (0, jwks_1.sharedProviderKeys)().jwks));
    provider = instance;
    require('./session-controls.cjs').configureProvider(provider,config);
    require('./admin-completion.cjs').attachProviderLogoutTracking(instance, config);
    instance.on('grant.error', (context, error) => {
        (0, request_observability_1.markGrantFailure)(context, error);
        console.error('[auth] oidc', (0, oidc_diagnostics_1.oidcDiagnostic)('grant.error', context, error));
    });
    instance.on('authorization.success', (context, result) => {
        console.info('[auth] oidc', (0, oidc_diagnostics_1.oidcDiagnostic)('authorization.success', context, result));
        (0, request_observability_1.markAuthorizationContext)(context);
    });
    // Terminated by nginx on the deployment VM. oidc-provider exposes proxy
    // awareness ONLY via this instance setter (there is no constructor option):
    // without it the provider ignores X-Forwarded-Proto/Host, treats traffic
    // as plain HTTP against the HTTPS issuer, and emits http:// redirects.
    // GATED on AUTH_TRUST_PROXY_HEADERS: forwarding headers are only honored
    // when the deployment actually sits behind the trusted proxy, otherwise a
    // direct client could spoof proto/host via headers.
    instance.proxy = config.trustProxyHeaders;
    // Fail closed BEFORE serving anything: encrypted registry secrets that the
    // configured key cannot decrypt mean operator error, not a degraded mode.
    await (0, oidc_clients_1.assertClientSecretsDecryptable)();
    // Migrate legacy plaintext registry secrets to ciphertext at boot (count
    // logged only). No-op when no encryption key is configured.
    await (0, oidc_clients_1.reencryptPlaintextSecretsOnBoot)();
    // Mirror every enabled registered client into the Redis Client store so
    // adapter-based Client.find() resolves them for the running process, then
    // load the per-app session-TTL mirror used by the synchronous ttl callback.
    const clientMirror = (0, oidc_clients_1.providerClientAdapter)(new adapter_1.RedisAdapter('Client', redis));
    await (0, oidc_clients_1.syncAllClientsOnBoot)(clientMirror, redis, config.clientId ? [config.clientId] : []);
    await (0, oidc_clients_1.refreshSessionTtlCache)().catch((error) => {
        console.error('[auth] session ttl cache boot load failed', error);
    });
    (0, device_risk_runtime_1.startDeviceRetention)(config);
    const issuerHost = new URL(config.issuer).host;
    const server = node_http_1.default.createServer((req, res) => (0, turnstile_context_1.withTurnstileRequest)(req, config, async () => {
        (0, httputil_1.protectResponse)(res, config.issuer);
        if (!(0, httputil_1.useIssuerHost)(req, issuerHost)) {
            res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
            return;
        }
        res.setHeader('X-Request-ID', (0, request_observability_1.currentRequestEvidence)()?.requestId ?? (0, node_crypto_1.randomUUID)());
        try {
            let url;
            try {
                url = new URL(req.url ?? '/', config.issuer);
            }
            catch {
                res.writeHead(400, { 'Cache-Control': 'no-store' }).end();
                return;
            }
            const path = url.pathname;
            if (path.startsWith('/profile-pictures/')) {
                await pictures.serve(req, res, path, db_1.prisma.authProfilePicture);
                return;
            }
            if (require('../lib/local-accounts.cjs').localMode(config) &&
                await require('../lib/local-pages.cjs').handle(req, res, path, config, redis, mfa)) return;
            if(await windows.handle(req,res,provider,(details,identity,current)=>finishWindows(req,res,details,identity,current)))return;
            if (config.deviceRiskMode === 'shadow' && req.method === 'GET' && ['/account', '/account/login', '/recover', '/admin/login'].includes(path)) {
                const device = resolveDeviceCookie(req);
                if (device.setCookieHeader)
                    res.setHeader('Set-Cookie', device.setCookieHeader);
            }
            if (path.startsWith('/interaction/') && /\/(passkey|mfa)\//.test(path)) {
                try {
                    const details = await provider.interactionDetails(req, res);
                    (0, request_observability_1.setAuditClient)(details.params.client_id);
                }
                catch { /* Invalid interactions have no verified application attribution. */ }
            }
            if(await require('./session-controls.cjs').createHandler({
                config,redis,mfa,provider,
                clone:clone_safety_1.isProductionCloneReadOnly,
                methods:availableMethodsForClient,
                directory:username=>ldap_1.loadAdAdminState(config,username),
                principalId:directoryId=>mfa_1.principalId(config,directoryId),
                broker:directoryId=>broker_identity_1.resolveOrCreateBrokerAccount({provider:'ad',subject:ad_identity_1.adSubject(config,directoryId)}),
                access:enforceApplicationAccess,claims:storeClaims,capture:captureSignInContext,
                completeAccount:account_password_1.completeAccountLogin,
                renderAccount:account_password_1.renderSessionAccount,
                endProviderSession:id=>session_store_1.destroySessionBySid(redis,new adapter_1.RedisAdapter('Session',redis),id),
                rate:turnstile_1.checkEndpointRateLimit,readBody:httputil_1.readRawBody,
                ip:req=>httputil_1.clientIp(req,{trustForwardedHeaders:config.trustProxyHeaders}),
                audit:(username,action,details)=>db_1.prisma.auditLog.create({data:{action,category:'authentication',username,actorType:'user',eventKind:'security',outcome:'success',success:true,details:JSON.stringify(details)}})
            })(req,res))return;
            if(await require('./qr-signin.cjs').createHandler({
                config,redis,mfa,
                isClone:()=>clone_safety_1.isProductionCloneReadOnly(),
                cookies:httputil_1.parseCookies,readBody:httputil_1.readRawBody,
                ip:req=>httputil_1.clientIp(req,{trustForwardedHeaders:config.trustProxyHeaders}),
                rate:turnstile_1.checkEndpointRateLimit,
                qr:uri=>{const q=require('qrcode-generator')(0,'M');q.addData(uri,'Byte');q.make();return q.createDataURL(5,20)},
                audit:async(username,action,surface)=>{await db_1.prisma.auditLog.create({data:{action,category:'authentication',username,actorType:'user',eventKind:'security',outcome:'success',success:true,details:JSON.stringify({surface,method:'qr-phone'})}})},
                prepare:async(req,res,body)=>{
                    const path=new URL(req.url,config.issuer).pathname;
                    if(body.surface==='account'&&path==='/signin/qr/start')return {surface:'account',application:(displayName + ' Account security')};
                    if(body.surface!=='oidc')throw new Error('Invalid sign-in surface');
                    const d=await provider.interactionDetails(req,res),clientId=String(d.params.client_id||'');
                    if(d.prompt.name!=='login'||body.uid!==d.uid||path!==`/interaction/${d.uid}/qr/start`||!(await availableMethodsForClient(clientId)).includes('ad'))throw new Error('Interaction unavailable');
                    return {surface:'oidc',uid:d.uid,clientId,application:await resolveRequestingApplication(clientId)||(displayName + ' application')};
                },
                check:async(req,res,context)=>{
                    const path=new URL(req.url,config.issuer).pathname;
                    if(context.surface==='account'){if(!path.startsWith('/signin/qr/'))throw new Error('Surface mismatch');return}
                    const d=await provider.interactionDetails(req,res);
                    if(d.prompt.name!=='login'||d.uid!==context.uid||String(d.params.client_id||'')!==context.clientId||!path.startsWith(`/interaction/${d.uid}/qr/`)||!(await availableMethodsForClient(context.clientId)).includes('ad'))throw new Error('Interaction unavailable');
                },
                finish:async(req,res,context,phone,parent)=>{
                    const ad=await ldap_1.loadAdAdminState(config,phone.username);
                    if(!ad.ok||ad.disabled||ad.locked||ad.expired||ad.directoryId!==phone.directoryId)throw new Error('Directory identity unavailable');
                    const accountId=context.surface==='account'?phone.username:await broker_identity_1.resolveOrCreateBrokerAccount({provider:'ad',subject:ad_identity_1.adSubject(config,phone.directoryId)});
                    const amr=['ad','mfa',parent.method,'qr'];
                    if(context.surface==='oidc'&&!await enforceApplicationAccess(req,res,accountId,context.clientId,amr))return;
                    const tx={accountId,username:phone.username,directoryId:phone.directoryId,principalId:parent.principalId,credentialVersion:phone.credentialVersion,destination:context.surface==='account'?'account':'oidc',context:{qrVerifiedAt:phone.verifiedAt}};
                    await mfa.complete(tx,parent.factorId,parent.method);
                    if(!tx.receipt||!await mfa.validateReceipt(tx.receipt,accountId,tx.destination))throw new Error('Verification expired');
                    if(context.surface==='account'){
                        await db_1.prisma.auditLog.create({data:{action:'ACCOUNT_LOGIN_SUCCESS',category:'authentication',username:phone.username,actorType:'user',eventKind:'security',outcome:'success',success:true,details:JSON.stringify({surface:'account',method:'qr-phone'})}});
                        await device_risk_runtime_1.observeCompletedSignIn(config,req,{username:phone.username,principalId:phone.directoryId,destination:'account',authMethod:'qr-phone'});
                        tx.context.persistentSignIn=(await require('./session-controls.cjs').loginOptions(req,config)).remember;
                        await account_password_1.completeAccountLogin(res,redis,tx,tx.receipt);return;
                    }
                    await captureSignInContext({accountId,clientId:context.clientId,interactionUid:context.uid,form:{},req});
                    await storeClaims(accountId,ad,phone.username);
                    const risk=await device_risk_runtime_1.observeCompletedSignIn(config,req,{username:phone.username,principalId:phone.directoryId,clientId:context.clientId,destination:'oidc',authMethod:'qr-phone'});
                    await auditLogin({flowId:require('./admin-visibility.cjs').flowReference(tx.receipt),mfaMethod:parent.method,username:phone.username,success:true,outcome:'success',method:'qr-phone',ip:httputil_1.clientIp(req,{trustForwardedHeaders:config.trustProxyHeaders}),userAgent:req.headers['user-agent']||null,clientId:context.clientId,riskLevel:risk?.level});
                    const redirect=await provider.interactionResult(req,res,{login:{accountId,amr},meta:{mfaReceipt:tx.receipt}},{mergeWithLastSubmission:true});
                    res.writeHead(200,{'Content-Type':'application/json','Cache-Control':'no-store'}).end(JSON.stringify({redirect}));
                }
            })(req,res))return;
            if (await new phone_push_1.PhonePush(config, redis).handle(req, res, mfa))
                return;
            if (await mfa.handlePrimaryPasskey(req, res, async (username, directoryId, profile) => {
                const local = require('../lib/local-accounts.cjs').localMode(config);
                if (path.startsWith('/admin/')) {
                const ad = await require('../lib/local-accounts.cjs').identityState(config, username);
                const named = config.adminUsernames.includes(username.toLowerCase());
                const viaGroup = !named && require('./admin-groups').groupsMatch(ad.memberOf || [], config.adminGroups || []);
                if (!ad.ok || ad.disabled || ad.locked || ad.expired || ad.directoryId !== directoryId || (!named && !viaGroup)) throw new Error('Administrator access required');
                return {accountId:username, username, directoryId, destination:'admin', context:{viaGroup, passkeySignIn:true, allowEmailRecovery:false}};
            }
            if (path.startsWith('/account/'))
                    return { accountId: username, username, directoryId, destination: 'account', context: { passkeySignIn: true, allowEmailRecovery: false } };
                const details = await provider.interactionDetails(req, res);
                if (details.prompt.name !== 'login' || path !== `/interaction/${details.uid}/passkey/verify`)
                    throw new Error('Interaction mismatch');
                const clientId = String(details.params.client_id ?? '');
                const authority = local ? 'local' : 'ad';
                if (!(await availableMethodsForClient(clientId)).includes(authority)) throw new Error('Sign-in method unavailable');
                const accountId = await (0, broker_identity_1.resolveOrCreateBrokerAccount)({ provider: authority, subject: local ? directoryId : ad_identity_1.adSubject(config,directoryId) });
                await captureSignInContext({ accountId, clientId, interactionUid: details.uid, form: {}, req });
                return { accountId, username, directoryId, destination: 'oidc', context: { uid: details.uid, amr: [authority], meta: {}, profile: { ...profile, directoryId }, extras: { preferredUsername: username }, passkeySignIn: true } };
            }))
                return;
            if (await mfa.handle(req, res, async (login, receipt, method, target) => {
                const output = target ?? res;
                if (login.destination === 'account') {
                    login.context.persistentSignIn=(await require('./session-controls.cjs').loginOptions(req,config)).remember;
                    await (0, account_password_1.completeAccountLogin)(output, redis, login, receipt);
                    if (!login.context.previousSessionKey) await db_1.prisma.auditLog.create({data:{action:'ACCOUNT_LOGIN_SUCCESS',category:'authentication',username:login.username,actorType:'user',eventKind:'security',outcome:'success',success:true,details:JSON.stringify({surface:'account',method,flowId:require('./admin-visibility.cjs').flowReference(receipt)})}}).catch(()=>console.error('[auth] account sign-in audit write failed'));
                    if (!login.context.previousSessionKey)
                        await (0, device_risk_runtime_1.observeCompletedSignIn)(config, req, { username: login.username, principalId: login.directoryId, destination: 'account', authMethod: method });
                    return;
                }
                if (login.destination === 'admin') {
                    await (0, admin_auth_1.completeAdminLogin)(req, output, config, redis, login.username, login.context.viaGroup === true, receipt);
                    if (!login.context.adminAction)
                        await (0, device_risk_runtime_1.observeCompletedSignIn)(config, req, { username: login.username, principalId: login.directoryId, destination: 'admin', authMethod: method });
                    return;
                }
                const details = await provider.interactionDetails(req, output);
                if (details.uid !== login.context.uid)
                    throw new Error('Interaction mismatch');
                const amr = login.context.amr;
                if (!await enforceApplicationAccess(req, output, login.accountId, String(details.params.client_id ?? ''), amr))
                    return;
                const extras = login.context.extras;
                await storeClaims(login.accountId, login.context.profile, extras.preferredUsername, extras.claims);
                const risk = await (0, device_risk_runtime_1.observeCompletedSignIn)(config, req, { username: login.username, principalId: login.directoryId, clientId: String(details.params.client_id ?? ''), destination: 'oidc', authMethod: login.context.passkeySignIn ? 'passkey' : method });
                await auditLogin({ flowId: require('./admin-visibility.cjs').flowReference(receipt), mfaMethod: method, username: login.username, success: true, outcome: 'success', method: login.context.passkeySignIn ? 'passkey' : login.context.windowsSignIn ? 'kerberos+mfa' : 'ad+mfa', ip: (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders }), userAgent: req.headers['user-agent'] ?? null, clientId: String(details.params.client_id ?? ''), riskLevel: risk?.level });
                const redirect = await provider.interactionResult(req, output, { login: { accountId: login.accountId, amr: [...amr, ...((login.context.passkeySignIn || login.context.windowsSignIn) ? [] : ['pwd']), 'mfa', method, ...(extras.pwdChanged ? ['pwd_changed'] : [])] }, meta: { ...login.context.meta, mfaReceipt: receipt } }, { mergeWithLastSubmission: true });
                output.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(JSON.stringify({ redirect }));
            }))
                return;
            if (await (0, account_password_1.handleAccountPassword)(req, res, config, redis, mfa))
                return;
            if (path === '/healthz') {
                res.writeHead(200, { 'Content-Type': 'application/json' });
                res.end(JSON.stringify({ ok: true, revision: process.env.APP_REVISION ?? "local", mfaEnforced: !upstream && config.mfa?.required === true, ...(upstream ? {authenticationAuthority:'oidc'} : {}) }));
                return;
            }
            if ((req.method === 'GET' || req.method === 'HEAD') && path === '/') {
                if (edgeDirectoryEntries) {
                    const audience = (0, turnstile_context_1.verifiedDirectoryAudience)(req);
                    if (audience === 'public') {
                        res.writeHead(302, { Location: '/account', 'Cache-Control': 'no-store' });
                        res.end();
                    } else {
                        res.writeHead(200, public_ui_1.PUBLIC_UI_HEADERS);
                        res.end(req.method === 'HEAD' ? undefined : (0, public_ui_1.renderApplicationLanding)(edgeDirectoryEntries(audience), true));
                    }
                    return;
                }
                const entries = await (0, application_catalog_1.listPublishedCatalogEntries)().catch((error) => {
                    console.error('[auth] application catalog lookup failed', error);
                    return [];
                });
                const bootstrap = (0, public_ui_1.configuredBootstrapApplication)(config.clientId, config.redirectUris);
                if (bootstrap && !entries.some((entry) => entry.oidcClientId === config.clientId)) {
                    entries.unshift(bootstrap);
                }
                const body = (0, public_ui_1.renderApplicationLanding)(entries, config.mfa?.required === true);
                res.writeHead(200, public_ui_1.PUBLIC_UI_HEADERS);
                res.end(req.method === 'HEAD' ? undefined : body);
                return;
            }
            // A person opening the authorization endpoint directly did not start an
            // OIDC request. Send them to the application directory instead of the
            // provider's protocol-oriented invalid_request page.
            if (req.method === 'GET' && path === '/auth' && url.searchParams.size === 0) {
                res.writeHead(303, { Location: '/', 'Cache-Control': 'no-store' });
                res.end();
                return;
            }
            if (path.startsWith('/ui/fonts/')) {
                if (req.method !== 'GET') {
                    res.writeHead(405, { Allow: 'GET', 'Cache-Control': 'no-store' });
                    res.end();
                    return;
                }
                const font = (0, ui_assets_1.loadUiFont)(path);
                if (!font) {
                    res.writeHead(404, {
                        'Content-Type': 'text/plain; charset=utf-8',
                        'Cache-Control': 'no-store',
                        'X-Content-Type-Options': 'nosniff',
                    });
                    res.end('Not found');
                    return;
                }
                const body = await font;
                res.writeHead(200, {
                    'Content-Type': 'font/woff2',
                    'Content-Length': String(body.length),
                    'Cache-Control': 'public, max-age=31536000, immutable',
                    'Cross-Origin-Resource-Policy': 'same-origin',
                    'X-Content-Type-Options': 'nosniff',
                });
                res.end(body);
                return;
            }
            if (path === '/session/kubernetes-token-review') {
                const secret = process.env.KUBERNETES_WEBHOOK_SECRET;
                const clientId = process.env.KUBERNETES_OIDC_CLIENT_ID;
                const header = req.headers.authorization ?? '';
                if (req.method !== 'POST') {
                    res.writeHead(405).end();
                    return;
                }
                if (!secret || secret.length < 32 || !clientId || !(0, node_crypto_1.timingSafeEqual)((0, node_crypto_1.createHash)('sha256').update(header).digest(), (0, node_crypto_1.createHash)('sha256').update('Bearer ' + secret).digest())) {
                    res.writeHead(401).end();
                    return;
                }
                try {
                    const body = await readJsonObjectBody(req);
                    const result = await (0, kubernetes_session_1.reviewKubernetesToken)(body, { issuer: config.issuer, clientId,
                        checkMfa: config.mfa?.required ? (accountId, uid) => mfa.validateOidc(accountId, uid) : undefined,
                        jwks: (0, jwks_1.sharedProviderKeys)().jwks, redis });
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
                    res.end(JSON.stringify(result));
                }
                catch {
                    res.writeHead(503).end();
                }
                return;
            }
            if (path === '/session/status') {
                if (req.method !== 'POST') {
                    res.writeHead(405, { Allow: 'POST' }).end();
                    return;
                }
                try {
                    const id = await (0, session_client_1.authenticateSessionClient)(req.headers.authorization, config);
                    if (!id) {
                        res.writeHead(401).end();
                        return;
                    }
                    const body = await readJsonishBody(req);
                    const parsed = (0, backchannel_1.parseBackchannelBody)(body);
                    if (!parsed || typeof body.sub !== 'string' || !body.sub || body.sub.length > 512) {
                        res.writeHead(400).end();
                        return;
                    }
                    const active = await (0, session_liveness_1.isClientSessionLive)(redis, parsed.sid, id, body.sub, async (accountId,uid)=>{const current=await provider.Session.findByUid(uid);return current?.accountId===accountId && Array.isArray(current.amr) && (await checkApplicationAccess(id,accountId,current.amr)).allowed && (!config.mfa?.required || (body.require_mfa === 'true' ? await mfa.validateOidc(accountId,uid) : await sessionAssurance(accountId,uid,id)));});
                    res.writeHead(200, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
                    res.end(JSON.stringify({ active: active && await app_account_links.accountSessionCurrent(id, body.sub, app_account_links.normalizeSessionEvidence(body)) }));
                }
                catch {
                    res.writeHead(503).end();
                }
                return;
            }
            // Portal-initiated full logout: destroys the provider session the portal
            // recorded at callback time so a subsequent /auth cannot silently SSO.
            if (path === '/session/backchannel-logout') {
                await handleBackchannelLogout(req, res);
                return;
            }
            // Auth Manager client registry (portal admin proxy target).
            const clientsMatch = /^\/internal\/clients(?:\/([A-Za-z0-9_-]+))?$/.exec(path);
            if (clientsMatch) {
                await handleInternalClients(req, res, req.method ?? 'GET', clientsMatch[1]);
                return;
            }
            // First-party Auth Manager console. AD operators use the deployment
            // allowlist/groups; optional local recovery identities belong only here.
            if (path === '/admin' || path.startsWith('/admin/')) {
                try {
                    await handleAdminRoutes(req, res, config, path);
                }
                catch {
                    if (!res.headersSent)
                        res.writeHead(503, { 'Cache-Control': 'no-store', 'Content-Type': 'application/json' }).end(JSON.stringify({ error: 'Sign-in is temporarily unavailable. Retry shortly.' }));
                }
                return;
            }
            // Token-guarded internal branding API (compose network only; never
            // proxied publicly — see docs/deploy/nginx-auth.example.conf).
            const brandingMatch = internal_branding_1.INTERNAL_BRANDING_PATH_PATTERN.exec(path);
            if (brandingMatch) {
                await (0, internal_branding_1.handleInternalBrandingRequest)(req, res, brandingMatch[1] ?? '', config);
                return;
            }
            const upstreamRoute = /^\/interaction\/([A-Za-z0-9_-]+)\/provider\/oidc(?:\/(finish))?$/.exec(path);
            if (path === federation.callbackPath || upstreamRoute) {
                if (!upstream) { res.writeHead(404).end(); return; }
                if (req.method !== 'GET') { res.writeHead(405,{Allow:'GET'}).end(); return; }
                try {
                    if (path === federation.callbackPath) await upstream.callbackResponse(res,url);
                    else {
                        const details = await provider.interactionDetails(req,res);
                        const clientId = details.params.client_id;
                        if (details.uid !== upstreamRoute[1] || details.prompt.name !== 'login' ||
                            !(await availableMethodsForClient(clientId)).includes('oidc')) throw new Error('Unavailable interaction');
                        if (!upstreamRoute[2]) await upstream.start(res,details);
                        else {
                            const identity = await upstream.finish(details,url.searchParams.get('ticket'));
                            const accountId = await broker_identity_1.resolveOrCreateBrokerAccount(identity);
                            if (!await enforceApplicationAccess(req,res,accountId,clientId,['oidc'])) return;
                            await storeClaims(accountId,undefined,undefined,{name:identity.displayName,email:identity.email,emailVerified:identity.emailVerified});
                            await captureSignInContext({accountId,clientId,interactionUid:details.uid,form:{},req});
                            await auditLogin({username:accountId,success:true,outcome:'success',method:'oidc',clientId,
                                ip:httputil_1.clientIp(req,{trustForwardedHeaders:config.trustProxyHeaders}),userAgent:req.headers['user-agent']});
                            await provider.interactionFinished(req,res,{login:{accountId,amr:['oidc']},meta:{upstreamReceipt:await upstream.receipt(accountId)}},{mergeWithLastSubmission:true});
                        }
                    }
                } catch {
                    res.writeHead(400,{'Content-Type':'text/html; charset=utf-8',...interactionHeaders(),'Cache-Control':'no-store','Referrer-Policy':'no-referrer'});
                    res.end(await renderErrorPage('Upstream sign-in could not be completed. Return to the application and try again.'));
                }
                return;
            }
            const externalCallbackMatch = /^\/interaction\/provider\/(steam|discord)\/callback$/u.exec(path);
            if (externalCallbackMatch) {
                if (req.method !== 'GET') {
                    res.writeHead(405, { Allow: 'GET' }).end();
                    return;
                }
                try {
                    await handleExternalProviderCallback(req, res, url, externalCallbackMatch[1]);
                }
                catch (error) {
                    console.error('[auth] external sign-in failed', error);
                    if (!res.writableEnded) {
                        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...interactionHeaders() });
                        res.end(await renderErrorPage('This sign-in could not be completed. Please return to the application and try again.'));
                    }
                }
                return;
            }
            const externalStartMatch = /^\/interaction\/([A-Za-z0-9_-]+)\/provider\/(steam|discord)$/u.exec(path);
            if (externalStartMatch) {
                if (req.method !== 'GET') {
                    res.writeHead(405, { Allow: 'GET' }).end();
                    return;
                }
                try {
                    await handleExternalProviderStart(req, res, externalStartMatch[1], externalStartMatch[2]);
                }
                catch (error) {
                    console.error('[auth] external sign-in start failed', error);
                    if (!res.writableEnded) {
                        res.writeHead(400, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', ...interactionHeaders() });
                        res.end(await renderErrorPage('This sign-in session has expired. Return to the application and try again.'));
                    }
                }
                return;
            }
            const interactionMatch = /^\/interaction\/([A-Za-z0-9_-]+)(\/change-password)?$/.exec(path);
            if (interactionMatch) {
                const uid = interactionMatch[1] ?? '';
                const isChange = Boolean(interactionMatch[2]);
                try {
                    if (req.method === 'GET' && !isChange) {
                        await handleInteractionGet(req, res, uid);
                    }
                    else if (req.method === 'POST' && !isChange) {
                        await handleInteractionPost(req, res, uid);
                    }
                    else if (req.method === 'POST' && isChange) {
                        await handleChangePasswordPost(req, res, uid);
                    }
                    else {
                        res.writeHead(405).end();
                    }
                }
                catch (error) {
                    console.error('[auth] interaction handling failed', error);
                    if (!res.writableEnded) {
                        res.writeHead(500, { 'Content-Type': 'text/html', ...interactionHeaders() });
                        res.end(await renderErrorPage('An unexpected error occurred during sign-in.'));
                    }
                }
                return;
            }
            // oidc-provider owns an independent RP-initiated logout emitter. Never
            // delegate this path for an attested production clone because it can POST
            // to registered relying-party back-channel logout URIs.
            if (path === '/session/end_session' && (0, clone_safety_1.isProductionCloneReadOnly)()) {
                res.writeHead(403, {
                    'Content-Type': 'application/json',
                    'Cache-Control': 'no-store',
                });
                res.end(JSON.stringify({ error: 'disabled_in_clone_mode' }));
                return;
            }
            // provider.callback() is a FACTORY: it returns the node request handler.
            const handleProviderRequest = provider.callback();
            try {
                await handleProviderRequest(req, res);
            const observed = (0, request_observability_1.takeAuthorizationContext)();
            if (observed) await attachAuthorizationSuccessContext(observed).catch(request_observability_1.noteAuthorizationFailure);
            for (const failure of (0, request_observability_1.takeGrantFailures)()) await (0, auth_observability_1.recordGrantFailure)(failure.context, failure.code, db_1.prisma).catch(request_observability_1.noteAuthorizationFailure);
            }
            catch (error) {
                console.error('[auth] provider callback failed', error);
                if (!res.writableEnded) {
                    res.writeHead(500, { 'Content-Type': 'application/json' });
                    res.end(JSON.stringify({ error: 'server_error' }));
                }
            }
        }
        catch {
            // http.Server does not consume rejected async listener promises.
            // Never log request bodies, cookies, credentials or raw parser errors.
            console.error('[auth] request failed');
            if (res.writableEnded || res.destroyed)
                return;
            if (res.headersSent) {
                res.destroy();
                return;
            }
            res.writeHead(503, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' });
            res.end(JSON.stringify({ error: 'temporarily_unavailable' }));
        }
    }));
    require('./admin-operations.cjs').start(config, redis);
    server.listen(config.port, () => {
        console.log(`[auth] OIDC provider listening on port ${config.port} (issuer ${config.issuer})`);
    });
}
main().catch((error) => {
    console.error('[auth] fatal startup error', error);
    process.exit(1);
});
