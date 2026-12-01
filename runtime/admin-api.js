"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.handleAdminApi = handleAdminApi;
const mfa_1 = require("./mfa");
const admin_action_1 = require("./admin-action");
const node_crypto_1 = require("node:crypto");
const password_service_1 = require("./password-service");
const ldap_1 = require("./ldap");
const turnstile_1 = require("./turnstile");
const admin_mfa_1 = require("./admin-mfa");
const directory_management_1 = require("./directory-management");
const application_access_1 = require("./application-access");
const branding_1 = require("./branding");
const oidc_clients_1 = require("./oidc-clients");
const branding_store_1 = require("./branding-store");
const oidc_clients_2 = require("./oidc-clients");
const oidc_clients_3 = require("./oidc-clients");
const db_1 = require("./db");
const visibility = require("./admin-visibility.cjs");
const app_account_links = require("./application-account-links.cjs");
const render_1 = require("./render");
const config_1 = require("./config");
const jwks_1 = require("./jwks");
const logout_token_1 = require("./logout-token");
const httputil_1 = require("./httputil");
const admin_auth_1 = require("./admin-auth");
const admin_sessions_1 = require("./admin-sessions");
const admin_observability_1 = require("./admin-observability");
const admin_device_risk_1 = require("./admin-device-risk");
const admin_device_groups_1 = require("./admin-device-groups");
const adapter_1 = require("./adapter");
const session_store_1 = require("./session-store");
const admin_dashboard_1 = require("./admin-dashboard");
const admin_identity_1 = require("./admin-identity");
const admin_preview_1 = require("./admin-preview");
const admin_users_1 = require("./admin-users");
const admin_audit_1 = require("./admin-audit");
const application_catalog_1 = require("./application-catalog");
const admin_recovery_1 = require("./admin-recovery");
/**
 * Cookie-guarded JSON API behind the first-party /admin console. All state
 * changes require a valid admin session cookie (checked by the router in
 * index.ts), a matching Origin, and a JSON content type. Writes reuse
 * branding-store's validation + audit path.
 */
const MAX_JSON_BODY_BYTES = 128 * 1024;
function sendJson(res, status, payload) {
    res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
    res.end(JSON.stringify(payload));
}
const parsedBodies = new WeakMap();
async function readJsonBody(req) {
    const cached = parsedBodies.get(req);
    if (cached)
        return cached;
    const contentType = req.headers['content-type'] ?? '';
    if (!contentType.includes('application/json')) {
        throw new Error('Expected application/json');
    }
    const raw = await (0, httputil_1.readRawBody)(req, MAX_JSON_BODY_BYTES);
    const parsed = JSON.parse(raw);
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
        throw new Error('Invalid JSON body');
    }
    parsedBodies.set(req, parsed);
    return parsed;
}
/** Enabled OIDC clients for the profile selector; falls back to configured client when the registry is empty/absent. */
async function listClients(configuredClientId) {
    try {
        const rows = await db_1.prisma.oidcClient.findMany({
            where: { enabled: true },
            select: { clientId: true, name: true },
            orderBy: { clientId: 'asc' },
        });
        if (rows.length)
            return rows;
    }
    catch (error) {
        // Registry table may not exist yet (pre-migration deployments); the
        // configured client keeps the selector usable.
        console.error('[auth] oidc client listing failed', error);
    }
    return configuredClientId ? [{ clientId: configuredClientId, name: 'Configured relying party' }] : [];
}
/**
 * Back-channel logout target for a destroyed authorization: the registered
 * backchannel_logout_uri from the provider's Redis Client mirror (covers
 * registry apps), else derived from its redirect URIs; the bootstrap client
 * falls back to static config. Undefined => reported as unreachable.
 */
async function backchannelUriFor(redis, config, clientId) {
    try {
        const raw = await redis.get(`oidc:Client:${clientId}`);
        if (raw) {
            const payload = JSON.parse(raw);
            if (typeof payload.backchannel_logout_uri === 'string' && payload.backchannel_logout_uri) {
                return payload.backchannel_logout_uri;
            }
            const uris = Array.isArray(payload.redirect_uris)
                ? payload.redirect_uris.filter((uri) => typeof uri === 'string')
                : [];
            const derived = (0, config_1.backchannelLogoutUriFor)(uris);
            if (derived)
                return derived;
        }
    }
    catch {
        // Fall through to static bootstrap resolution.
    }
    if (clientId === config.clientId)
        return config.backchannelLogoutUri || undefined;
    return undefined;
}
/**
 * Best-effort IdP-initiated pushes for one destroy result. Never throws:
 * destruction already succeeded and must complete even when every RP is down.
 */
async function emitBackchannelLogouts(redis, config, pairs) {
    if (!pairs.length)
        return [];
    try {
        return await (0, logout_token_1.pushBackchannelLogouts)({
            pairs,
            issuer: config.issuer,
            signing: (0, jwks_1.sharedProviderKeys)().logout,
            resolveUri: (clientId) => backchannelUriFor(redis, config, clientId),
        });
    }
    catch (error) {
        console.error('[auth] back-channel logout emission failed', error);
        return [];
    }
}
async function handleAdminApi(req, res, subPath, principalInput, config, redis) {
    const method = req.method ?? 'GET';
    const principal = typeof principalInput === 'string'
        ? {
            username: principalInput,
            authMethod: 'ad',
            sessionId: 'compatibility-test-session',
            viaGroup: false,
        }
        : principalInput;
    const adminUsername = principal.username;
    if (method !== 'GET' && (!(0, admin_auth_1.sameOriginRequest)(req, config) || (config.mfa?.required && req.headers.origin !== config.mfa.origin))) {
        sendJson(res, 403, { error: 'cross_origin_blocked' });
        return;
    }
    try {
        if (config.mfa?.required && redis) {
            const store = redis;
            if (method === 'GET' && subPath === 'verification') {
                const id = new URL(req.url ?? '/', config.issuer).searchParams.get('id');
                const action = await (0, admin_action_1.loadAdminAction)(store, id);
                if (!action || action.sessionId !== principal.sessionId || action.username !== principal.username) {
                    sendJson(res, 403, { error: 'Action verification expired.' });
                    return;
                }
                const nonce = (0, node_crypto_1.randomBytes)(18).toString('base64url');
                res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'Content-Security-Policy': "default-src 'none'; script-src 'nonce-" + nonce + "'; frame-ancestors 'none'; base-uri 'none'" });
                res.end('<!doctype html><title>Verification completed</title><p>Verification completed. Return to the administration window.</p><script nonce="' + nonce + '">if(window.opener){window.opener.postMessage({type:"auth-action-verified",id:' + JSON.stringify(id) + '},' + JSON.stringify(new URL(config.issuer).origin) + ');window.close();}</script>');
                return;
            }
            if (method === 'POST' && subPath === 'verify') {
                const body = await readJsonBody(req);
                const action = await (0, admin_action_1.loadAdminAction)(store, body.intentId);
                if (!action || action.sessionId !== principal.sessionId || action.username !== principal.username || !['ad','local'].includes(principal.authMethod)) {
                    sendJson(res, 403, { error: 'Action verification expired.' });
                    return;
                }
                const ad = await require('../lib/local-accounts.cjs').identityState(config, principal.username);
                if (!ad.ok || !ad.directoryId || ad.disabled || ad.locked || ad.expired) {
                    sendJson(res, 403, { error: 'Active directory administrator required.' });
                    return;
                }
                const owner = await db_1.prisma.mfaPrincipal.findUnique({ where: { id: (0, mfa_1.principalId)(config, ad.directoryId) } });
                if (!owner) {
                    sendJson(res, 403, { error: 'Existing MFA enrollment required.' });
                    return;
                }
                await new mfa_1.MfaService(config, redis).begin(req, res, { accountId: principal.username, username: principal.username, directoryId: ad.directoryId, credentialVersion: owner.version, destination: 'admin', context: { viaGroup: principal.viaGroup, allowEmailRecovery: false, adminAction: { id: body.intentId, sessionId: principal.sessionId } } });
                return;
            }
            const sensitive = method !== 'GET' && !['dashboard/layout', 'preview', 'render', 'audit/export'].includes(subPath);
            if (sensitive) {
                const body = await readJsonBody(req);
                const binding = (0, admin_action_1.mutationBinding)(config.cookieKeys[0], method, subPath, body);
                if (!await (0, admin_action_1.hasFreshAdminMfa)(store, principal.sessionId, principal.username) && !await (0, admin_action_1.consumeAdminAction)(store, req.headers['x-auth-action'], principal.sessionId, principal.username, binding)) {
                    const intentId = await (0, admin_action_1.createAdminAction)(store, { sessionId: principal.sessionId, username: principal.username, binding });
                    sendJson(res, 428, { error: 'Verify this administrative action with your existing MFA method.', intentId });
                    return;
                }
            }
        }
        else if (config.mfa?.required && method !== 'GET') {
            sendJson(res, 503, { error: 'Action verification store unavailable.' });
            return;
        }
        if(await require('./session-controls.cjs').admin(req,res,subPath,principal,config,redis,readJsonBody))return;
        if (await require('./admin-operations.cjs').handle(req, res, subPath, principal, config, redis, readJsonBody)) return;
        if (await require('./admin-completion.cjs').handle(req, res, subPath, principal, config, redis, readJsonBody)) return;
        if (await visibility.handle(req, res, subPath, principal, config, redis, readJsonBody)) return;
        if (await app_account_links.handleAdmin(req, res, subPath, principal, config, readJsonBody)) return;
        if (method === 'GET' && subPath === 'device-risk') {
            try {
                const params = new URL(req.url ?? '/admin/api/device-risk', config.issuer).searchParams;
                sendJson(res, 200, await (params.get('group') === 'devices' || params.has('historyFor') ? (0, admin_device_groups_1.queryDeviceGroups)(params, config) : (0, admin_device_risk_1.queryDeviceRisk)(params, config)));
            }
            catch (error) {
                sendJson(res, error instanceof Error && error.message === 'Invalid device activity cursor' ? 400 : 503, { error: 'Device activity is unavailable. Refresh or reset the filters.' });
            }
            return;
        }
        if (method === 'GET' && subPath === 'observability') {
            if (!redis) {
                sendJson(res, 503, { error: 'observability_unavailable' });
                return;
            }
            try {
                sendJson(res, 200, await (0, admin_observability_1.buildObservabilitySummary)(redis, config));
            }
            catch {
                sendJson(res, 503, { error: 'Observability data is unavailable. Counts are not shown.' });
            }
            return;
        }
        if (method === 'GET' && subPath === 'session') {
            sendJson(res, 200, {
                username: adminUsername,
                issuer: config.issuer,
                authenticationMethod: principal.authMethod,
            });
            return;
        }
        const passwordUser = /^users\/([A-Za-z0-9._@-]{1,104})\/password$/.exec(subPath);
        if (passwordUser) {
            if (!config.mfa?.required || principal.authMethod !== 'ad') {
                sendJson(res, 403, { error: 'MFA-protected directory administrator required.' });
                return;
            }
            try {
                const username = passwordUser[1].toLowerCase();
                if (method === 'GET') {
                    sendJson(res, 200, await (0, password_service_1.passwordResetCapability)(config, username));
                    return;
                }
                if (method !== 'POST') {
                    sendJson(res, 405, { error: 'method_not_allowed' });
                    return;
                }
                if (req.headers.origin !== config.mfa.origin) {
                    sendJson(res, 403, { error: 'cross_origin_blocked' });
                    return;
                }
                if (!redis?.eval || !(await (0, turnstile_1.checkEndpointRateLimit)({ eval: redis.eval.bind(redis) }, 'authsvc:password-admin:' + principal.username, 3, 900)).allowed) {
                    sendJson(res, 429, { error: 'Too many reset attempts. Wait 15 minutes.' });
                    return;
                }
                const body = await readJsonBody(req);
                (0, password_service_1.validateNewPassword)(body.newPassword);
                if (body.newPassword !== body.confirmPassword || typeof body.adminPassword !== 'string' || body.adminPassword.length > 256 || typeof body.directoryId !== 'string' || typeof body.forceChange !== 'boolean') {
                    sendJson(res, 400, { error: 'Confirm the new password and enter your administrator password.' });
                    return;
                }
                const operator = await (0, ldap_1.loadAdAdminState)(config, principal.username);
                if (!operator.ok || !operator.directoryId || operator.disabled || operator.locked || operator.expired) {
                    sendJson(res, 403, { error: 'Active directory administrator required.' });
                    return;
                }
                if (operator.directoryId === body.directoryId) {
                    sendJson(res, 409, { error: 'Use Account security to change your own password.' });
                    return;
                }
                const verified = await (0, ldap_1.authenticateAd)(config, principal.username, body.adminPassword, { withProfile: true });
                if (!verified.success || verified.profile?.directoryId !== operator.directoryId) {
                    sendJson(res, 403, { error: 'Administrator password could not be verified.' });
                    return;
                }
                sendJson(res, 200, await (0, password_service_1.updateDirectoryPassword)(config, principal.username, username, body.directoryId, body.newPassword, { admin: true, forceChange: body.forceChange }));
            }
            catch (error) {
                sendJson(res, error instanceof password_service_1.PasswordError ? error.status : 503, { error: error instanceof password_service_1.PasswordError ? error.message : 'Password reset is unavailable. No automatic retry was made.' });
            }
            return;
        }
        const mfaUser = /^users\/([A-Za-z0-9._@-]{1,104})\/mfa$/.exec(subPath);
        if (mfaUser) {
            if (method !== 'GET' && method !== 'POST') {
                sendJson(res, 405, { error: 'method_not_allowed' });
                return;
            }
            if (method === 'POST' && req.headers.origin !== config.mfa?.origin) {
                sendJson(res, 403, { error: 'cross_origin_blocked' });
                return;
            }
            const body = method === 'POST' ? await readJsonBody(req) : {};
            const action = method === 'GET' ? 'list' : body.action;
            if (action !== 'list' && action !== 'grant' && action !== 'revoke' && action !== 'revoke-all' && action !== 'reset') {
                sendJson(res, 400, { error: 'Invalid MFA action.' });
                return;
            }
            try {
                if (action === 'reset' && (!redis?.eval || !(await (0, turnstile_1.checkEndpointRateLimit)({ eval: redis.eval.bind(redis) }, 'authsvc:mfa-reset:' + principal.username, 3, 900)).allowed)) {
                    sendJson(res, 429, { error: 'Too many reset attempts. Wait 15 minutes.' });
                    return;
                }
                sendJson(res, 200, await (0, admin_mfa_1.manageUserMfa)(config, principal, mfaUser[1].toLowerCase(), action, typeof body.factorId === 'string' ? body.factorId : undefined, { reason: body.reason, identityVerified: body.identityVerified, adminPassword: body.adminPassword }));
            }
            catch (error) {
                if (error instanceof admin_mfa_1.MfaManagementError) {
                    sendJson(res, error.status, { error: error.message });
                    return;
                }
                // Never include database errors or enrollment data in application logs.
                sendJson(res, 503, { error: 'MFA management is unavailable. Try again later.' });
            }
            return;
        }
        // ---- Public application catalog ---------------------------------------
        const catalogMatch = /^catalog\/([A-Za-z0-9_-]{1,64})$/.exec(subPath);
        if (method === 'GET' && subPath === 'catalog') {
            sendJson(res, 200, { entries: await (0, application_catalog_1.listCatalogEntries)() });
            return;
        }
        if (method === 'POST' && subPath === 'catalog') {
            const input = (0, application_catalog_1.validateCatalogEntry)(await readJsonBody(req));
            const entry = await (0, application_catalog_1.createCatalogEntry)(input, adminUsername);
            sendJson(res, 201, { entry });
            return;
        }
        if (catalogMatch && method === 'PATCH') {
            const input = (0, application_catalog_1.validateCatalogEntry)(await readJsonBody(req));
            const entry = await (0, application_catalog_1.updateCatalogEntry)(catalogMatch[1], input, adminUsername);
            if (!entry) {
                sendJson(res, 404, { error: 'not_found' });
                return;
            }
            sendJson(res, 200, { entry });
            return;
        }
        if (catalogMatch && method === 'DELETE') {
            const removed = await (0, application_catalog_1.deleteCatalogEntry)(catalogMatch[1], adminUsername);
            if (!removed) {
                sendJson(res, 404, { error: 'not_found' });
                return;
            }
            sendJson(res, 204);
            return;
        }
        // ---- Client registry (Auth Manager) ------------------------------------
        const registryMatch = /^registry\/([A-Za-z0-9_-]+)$/.exec(subPath);
        if (subPath === 'registry' || registryMatch) {
            if (!redis) {
                sendJson(res, 503, { error: 'registry_unavailable' });
                return;
            }
            const mirror = (0, oidc_clients_2.providerClientAdapter)(new adapter_1.RedisAdapter('Client', redis));
            const id = registryMatch?.[1];
            if (method === 'GET' && !id) {
                // ttlBounds exposes the EFFECTIVE session-lifetime ceiling so the
                // console can show/edit values the adapter will actually honor.
                sendJson(res, 200, {
                    clients: (await (0, oidc_clients_2.listOidcClients)()).map(client => ({...client, protocol: visibility.protocolFor(config, client)})),
                    canManageAccessPolicy: ['ad','local'].includes(principal.authMethod)
                        || (!(config.enabledProviders ?? ['ad']).includes('ad') && principal.authMethod === 'local_recovery'),
                    ttlBounds: { min: oidc_clients_3.MIN_SESSION_TTL_SECONDS, max: oidc_clients_3.MAX_SESSION_TTL_SECONDS, default: oidc_clients_3.resolveSessionTtlSeconds() },
                });
                return;
            }
            if (method === 'POST' && !id) {
                const body = await readJsonBody(req);
                if (body.accessPolicy !== undefined && !['ad','local'].includes(principal.authMethod)
                    && ((config.enabledProviders ?? ['ad']).includes('ad') || principal.authMethod !== 'local_recovery')) {
                    sendJson(res, 403, { error: 'ad_admin_required' });
                    return;
                }
                const accessPolicy = body.accessPolicy === undefined
                    ? undefined
                    : (0, application_access_1.validateAccessPolicy)(body.accessPolicy);
                if (accessPolicy === null) {
                    sendJson(res, 400, { error: 'invalid_access_policy', detail: 'Use full AD group DNs and viewer or administrator roles.' });
                    return;
                }
                const name = typeof body.name === 'string' ? body.name.trim() : '';
                const uris = (0, oidc_clients_1.validateRedirectUris)(body.redirectUris);
                const postLogoutUris = (0, oidc_clients_1.validateOptionalRedirectUris)(body.postLogoutRedirectUris);
                const backchannelLogoutUri = (0, oidc_clients_1.validateBackchannelLogoutUri)(body.backchannelLogoutUri);
                if (!name || !uris || postLogoutUris === null || backchannelLogoutUri === undefined) {
                    sendJson(res, 400, { error: 'invalid_request', detail: 'name + valid redirectUris required' });
                    return;
                }
                const scopeCheck = (0, oidc_clients_1.validateRequestedScope)(body.scope);
                if (!scopeCheck.ok) {
                    sendJson(res, 400, { error: 'invalid_request', detail: scopeCheck.reason });
                    return;
                }
                if (!(0, oidc_clients_1.validateRequestedIdTokenAlg)(body.id_token_signed_response_alg)) {
                    sendJson(res, 400, {
                        error: 'invalid_request',
                        detail: 'id_token_signed_response_alg must be RS256',
                    });
                    return;
                }
                let sessionTtlSeconds;
                if (body.sessionTtlSeconds !== undefined && body.sessionTtlSeconds !== '') {
                    const ttl = (0, oidc_clients_3.clampSessionTtlSeconds)(Number(body.sessionTtlSeconds));
                    if (ttl === null) {
                        sendJson(res, 400, {
                            error: 'invalid_request',
                            detail: `sessionTtlSeconds must be ${oidc_clients_3.MIN_SESSION_TTL_SECONDS}-${oidc_clients_3.MAX_SESSION_TTL_SECONDS}`,
                        });
                        return;
                    }
                    sessionTtlSeconds = ttl;
                }
                const created = await (0, oidc_clients_2.createOidcClient)({
                    name,
                    redirectUris: uris,
                    postLogoutRedirectUris: postLogoutUris,
                    backchannelLogoutUri,
                    scope: typeof body.scope === 'string' ? scopeCheck.scope : undefined,
                    sessionTtlSeconds,
                    createdBy: adminUsername,
                    ...(accessPolicy !== undefined ? { accessPolicy } : {}),
                }, mirror, {
                    action: 'AUTH_CLIENT_CREATED', actor: adminUsername,
                    details: { redirectUris: uris.length, scopes: scopeCheck.scope.split(' ') },
                });
                sendJson(res, 201, {
                    client: created.row,
                    clientSecret: created.clientSecret,
                    mirrorPending: created.mirrorPending,
                });
                return;
            }
            // The bootstrap client backs the provider's own configuration; it can
            // never be rotated, patched, or deleted through the console (same
            // guard as the internal API).
            if ((method === 'PATCH' || method === 'DELETE') && id && id === config.clientId) {
                sendJson(res, 400, { error: 'invalid_request', detail: 'bootstrap client is immutable' });
                return;
            }
            if (id && method === 'PATCH') {
                const body = await readJsonBody(req);
                if (body.accessPolicy !== undefined && !['ad','local'].includes(principal.authMethod)
                    && ((config.enabledProviders ?? ['ad']).includes('ad') || principal.authMethod !== 'local_recovery')) {
                    sendJson(res, 403, { error: 'ad_admin_required' });
                    return;
                }
                const accessPolicy = body.accessPolicy === undefined
                    ? undefined
                    : (0, application_access_1.validateAccessPolicy)(body.accessPolicy);
                if (accessPolicy === null) {
                    sendJson(res, 400, { error: 'invalid_access_policy', detail: 'Use full AD group DNs and viewer or administrator roles.' });
                    return;
                }
                const scopeCheck = body.scope !== undefined ? (0, oidc_clients_1.validateRequestedScope)(body.scope) : undefined;
                if (scopeCheck && !scopeCheck.ok) {
                    sendJson(res, 400, { error: 'invalid_request', detail: scopeCheck.reason });
                    return;
                }
                if (!(0, oidc_clients_1.validateRequestedIdTokenAlg)(body.id_token_signed_response_alg)) {
                    sendJson(res, 400, {
                        error: 'invalid_request',
                        detail: 'id_token_signed_response_alg must be RS256',
                    });
                    return;
                }
                if (body.rotateSecret === true || body.rotateSecret === 'true') {
                    const rotated = await (0, oidc_clients_2.rotateOidcClientSecret)(id, mirror, {
                        action: 'AUTH_CLIENT_SECRET_ROTATED', actor: adminUsername,
                    });
                    if (!rotated) {
                        sendJson(res, 404, { error: 'not_found' });
                        return;
                    }
                    sendJson(res, 200, {
                        clientSecret: rotated.clientSecret,
                        mirrorPending: rotated.mirrorPending,
                    });
                    return;
                }
                // null clears the override; a number sets it; junk is rejected.
                let ttlPatch;
                if (body.sessionTtlSeconds !== undefined) {
                    if (body.sessionTtlSeconds === null || body.sessionTtlSeconds === '') {
                        ttlPatch = null;
                    }
                    else {
                        const clamped = (0, oidc_clients_3.clampSessionTtlSeconds)(Number(body.sessionTtlSeconds));
                        if (clamped === null) {
                            sendJson(res, 400, {
                                error: 'invalid_request',
                                detail: `sessionTtlSeconds must be ${oidc_clients_3.MIN_SESSION_TTL_SECONDS}-${oidc_clients_3.MAX_SESSION_TTL_SECONDS} or null`,
                            });
                            return;
                        }
                        ttlPatch = clamped;
                    }
                }
                const postLogoutUris = body.postLogoutRedirectUris === undefined
                    ? undefined
                    : (0, oidc_clients_1.validateOptionalRedirectUris)(body.postLogoutRedirectUris);
                const backchannelLogoutUri = body.backchannelLogoutUri === undefined
                    ? undefined
                    : (0, oidc_clients_1.validateBackchannelLogoutUri)(body.backchannelLogoutUri);
                if (postLogoutUris === null ||
                    (body.backchannelLogoutUri !== undefined && backchannelLogoutUri === undefined)) {
                    sendJson(res, 400, { error: 'invalid_request', detail: 'logout URI metadata is invalid' });
                    return;
                }
                let redirectUris;
                if (body.redirectUris !== undefined) {
                    const parsedRedirectUris = (0, oidc_clients_1.validateRedirectUris)(body.redirectUris);
                    if (parsedRedirectUris === null) {
                        sendJson(res, 400, { error: 'invalid_request', detail: 'redirectUris is invalid' });
                        return;
                    }
                    redirectUris = parsedRedirectUris;
                }
                const updated = await (0, oidc_clients_2.updateOidcClient)(id, {
                    ...(body.enabled !== undefined
                        ? { enabled: body.enabled === true || body.enabled === 'true' }
                        : {}),
                    ...(scopeCheck?.ok ? { scope: scopeCheck.scope } : {}),
                    ...(accessPolicy !== undefined ? { accessPolicy } : {}),
                    ...(ttlPatch !== undefined ? { sessionTtlSeconds: ttlPatch } : {}),
                    ...(redirectUris !== undefined ? { redirectUris } : {}),
                    ...(postLogoutUris !== undefined ? { postLogoutRedirectUris: postLogoutUris } : {}),
                    ...(backchannelLogoutUri !== undefined ? { backchannelLogoutUri } : {}),
                }, mirror, {
                    action: 'AUTH_CLIENT_UPDATED', actor: adminUsername,
                    details: { fields: Object.keys(body).filter((key) => key !== 'rotateSecret'),
                        ...(accessPolicy ? { restricted: accessPolicy.restricted, mappingCount: accessPolicy.mappings.length, roles: [...new Set(accessPolicy.mappings.map((mapping) => mapping.role))] } : {}),
                    },
                });
                if (!updated) {
                    sendJson(res, 404, { error: 'not_found' });
                    return;
                }
                sendJson(res, 200, { client: updated });
                return;
            }
            if (id && method === 'DELETE') {
                const removed = await (0, oidc_clients_2.deleteOidcClient)(id, mirror, {
                    action: 'AUTH_CLIENT_DELETED', actor: adminUsername,
                });
                if (!removed) {
                    sendJson(res, 404, { error: 'not_found' });
                    return;
                }
                sendJson(res, 204);
                return;
            }
        }
        // ---- Live sign-in sessions (ADR-0014) ----------------------------------
        if (method === 'GET' && subPath === 'sessions') {
            if (!redis) {
                sendJson(res, 503, { error: 'sessions_unavailable' });
                return;
            }
            const { sessions, aggregates } = await (0, session_store_1.listActiveSessions)(redis);
            sendJson(res, 200, { sessions, aggregates });
            return;
        }
        // Revoke exactly ONE admin console session by its tracked identifier.
        const consoleRevokeMatch = /^sessions\/console\/([A-Za-z0-9_-]+)$/.exec(subPath);
        if (consoleRevokeMatch && method === 'DELETE') {
            if (!redis) {
                sendJson(res, 503, { error: 'sessions_unavailable' });
                return;
            }
            const sessionId = consoleRevokeMatch[1];
            await db_1.prisma.auditLog.create({
                data: {
                    action: 'ADMIN_CONSOLE_SESSION_REVOKE_REQUESTED', category: 'authentication',
                    username: adminUsername, actorType: 'admin', eventKind: 'security', outcome: 'requested',
                    details: JSON.stringify({ sessionId }), success: true,
                },
            });
            const revoked = await (0, admin_sessions_1.revokeAdminSession)(redis, sessionId);
            await db_1.prisma.auditLog.create({
                data: {
                    action: 'ADMIN_CONSOLE_SESSION_REVOKED',
                    category: 'authentication',
                    username: adminUsername,
                    actorType: 'admin',
                    eventKind: 'security',
                    outcome: revoked ? 'success' : 'no_match',
                    details: JSON.stringify({ sessionId }),
                    success: revoked,
                },
            });
            if (!revoked) {
                sendJson(res, 404, { error: 'not_found' });
                return;
            }
            sendJson(res, 200, { revoked: true });
            return;
        }
        const destroyMatch = /^sessions\/destroy$/.exec(subPath);
        if (destroyMatch && method === 'POST') {
            if (!redis) {
                sendJson(res, 503, { error: 'sessions_unavailable' });
                return;
            }
            const body = await readJsonBody(req);
            const scope = typeof body.scope === 'string' ? body.scope : '';
            const target = typeof body.target === 'string' ? body.target.trim() : '';
            const adapter = new adapter_1.RedisAdapter('Session', redis);
            if (scope !== 'sid' && scope !== 'user' && scope !== 'client') {
                sendJson(res, 400, { error: 'invalid_request', detail: 'scope must be sid|user|client' });
                return;
            }
            await db_1.prisma.auditLog.create({
                data: {
                    action: 'SESSION_FORCE_LOGOUT_REQUESTED', category: 'authentication',
                    username: adminUsername, actorType: 'admin', eventKind: 'security', outcome: 'requested',
                    details: JSON.stringify({ scope, target }), success: true,
                },
            });
            let outcome;
            if (scope === 'sid') {
                outcome = await (0, session_store_1.destroySessionBySid)(redis, adapter, target);
            }
            else if (scope === 'user') {
                outcome = await (0, session_store_1.destroySessionsForUser)(redis, adapter, target);
            }
            else {
                outcome = await (0, session_store_1.destroySessionsForClient)(redis, adapter, target);
            }
            // Always recorded - including partial failures (destroyed>0 with
            // failed>0) and no-match sweeps - per identity-governance invariant:
            // every cross-system mutation records its real result. Back-channel
            // logout outcomes ride on the same row so the console shows reality.
            const deliveries = await emitBackchannelLogouts(redis, config, outcome.authorizations);
            const delivered = deliveries.filter((delivery) => delivery.outcome === 'delivered').length;
            const matched = outcome.destroyed + outcome.failed > 0;
            await db_1.prisma.auditLog.create({
                data: {
                    action: 'SESSION_FORCE_LOGOUT',
                    category: 'authentication',
                    username: adminUsername,
                    actorType: 'admin',
                    eventKind: 'security',
                    outcome: !matched ? 'no_match' : outcome.failed > 0 ? 'partial' : 'success',
                    details: JSON.stringify({
                        scope,
                        target,
                        destroyed: outcome.destroyed,
                        failed: outcome.failed,
                        authorizations: outcome.authorizations,
                        deliveries,
                        backchannelPushes: { delivered, failed: deliveries.length - delivered },
                    }),
                    success: matched && outcome.failed === 0,
                },
            });
            sendJson(res, 200, {
                scope,
                target,
                destroyed: outcome.destroyed,
                failed: outcome.failed,
                deliveries,
                pushed: { delivered, failed: deliveries.length - delivered },
            });
            return;
        }
        if (method === 'GET' && subPath === 'clients') {
            const clients = await listClients(config.clientId);
            const profiles = await db_1.prisma.authBrandingProfile.findMany({
                select: { clientId: true },
                orderBy: { clientId: 'asc' },
            });
            sendJson(res, 200, {
                clients: ['default', ...clients.map((client) => client.clientId)],
                profiles: profiles.map((profile) => profile.clientId),
            });
            return;
        }
        if (method === 'GET' && subPath === 'identity-configuration') {
            let recoveryAccountCount = null;
            try {
                recoveryAccountCount = await db_1.prisma.authAdminLocalAccount.count();
            }
            catch (error) {
                console.error('[auth] Auth Manager recovery account count unavailable', error);
            }
            sendJson(res, 200, visibility.enrichIdentity(config, (0, admin_identity_1.buildIdentityConfiguration)(config, { recoveryAccountCount })));
            return;
        }
        if (method === 'GET' && subPath === 'dashboard') {
            if (!redis) {
                sendJson(res, 503, { error: 'dashboard_unavailable' });
                return;
            }
            sendJson(res, 200, {
                layout: await (0, admin_dashboard_1.loadDashboardLayout)(db_1.prisma, adminUsername),
                data: await (0, admin_dashboard_1.buildDashboardData)(redis),
            });
            return;
        }
        if (subPath === 'dashboard/layout') {
            if (method === 'GET') {
                sendJson(res, 200, { widgets: await (0, admin_dashboard_1.loadDashboardLayout)(db_1.prisma, adminUsername) });
                return;
            }
            if (method === 'PUT') {
                const body = await readJsonBody(req);
                const parsed = (0, admin_dashboard_1.validateDashboardLayout)(body.widgets);
                if (!parsed.ok) {
                    sendJson(res, 400, {
                        error: 'invalid_request',
                        detail: 'widgets must be a unique ordered subset of the widget registry',
                    });
                    return;
                }
                await (0, admin_dashboard_1.saveDashboardLayout)(db_1.prisma, adminUsername, parsed.widgets);
                sendJson(res, 200, { widgets: parsed.widgets });
                return;
            }
        }
        if (method === 'GET' && subPath === 'users/containers') {
            try {
                sendJson(res, 200, await (0, directory_management_1.directoryManagementView)(config));
            }
            catch {
                sendJson(res, 503, { error: 'Directory account locations are unavailable.' });
            }
            return;
        }
        const managementMatch = /^users\/([A-Za-z0-9._@-]{1,104})\/management$/.exec(subPath);
        if (managementMatch || (method === 'POST' && subPath === 'users')) {
            try {
                if (method === 'GET' && managementMatch)
                    sendJson(res, 200, await (0, directory_management_1.directoryManagementView)(config, managementMatch[1]));
                else if (method === 'POST') {
                    const body = await readJsonBody(req);
                    const action = managementMatch ? body.action : 'create';
                    if (!['create', 'edit', 'state', 'delete'].includes(String(action)) || (managementMatch && action === 'create')) {
                        sendJson(res, 400, { error: 'Invalid directory operation.' });
                        return;
                    }
                    const username = managementMatch ? managementMatch[1] : body.username;
                    if (typeof username !== 'string') {
                        sendJson(res, 400, { error: 'Enter a username.' });
                        return;
                    }
                    sendJson(res, 200, await (0, directory_management_1.manageDirectoryUser)(config, principal, username, action, body));
                }
                else
                    sendJson(res, 405, { error: 'method_not_allowed' });
            }
            catch (error) {
                sendJson(res, error instanceof directory_management_1.DirectoryManagementError ? error.status : 503, { error: error instanceof directory_management_1.DirectoryManagementError ? error.message : 'Directory management is unavailable.' });
            }
            return;
        }
        // ---- Directory users --------------------------------------------------
        if (method === 'GET' && subPath === 'users') {
            if (!(0, admin_users_1.directorySearchConfigured)(config)) {
                sendJson(res, 503, {
                    error: 'directory_bind_unconfigured',
                    detail: 'LDAP_BIND_DN and LDAP_BIND_PASSWORD are required for directory search',
                });
                return;
            }
            const url = new URL(req.url ?? '/admin/api/users', config.issuer);
            const query = (url.searchParams.get('q') ?? '').slice(0, 64);
            const users = await (0, admin_users_1.searchDirectoryUsers)(config, query);
            if (users === null) {
                sendJson(res, 503, { error: 'directory_unavailable' });
                return;
            }
            sendJson(res, 200, { users, limit: admin_users_1.DIRECTORY_SEARCH_LIMIT });
            return;
        }
        const userMatch = /^users\/([A-Za-z0-9._@-]{1,104})$/.exec(subPath);
        if (userMatch && method === 'GET') {
            if (!(0, admin_users_1.directorySearchConfigured)(config)) {
                sendJson(res, 503, {
                    error: 'directory_bind_unconfigured',
                    detail: 'LDAP_BIND_DN and LDAP_BIND_PASSWORD are required for directory search',
                });
                return;
            }
            const username = userMatch[1];
            const [user, signIns] = await Promise.all([
                (0, admin_users_1.loadDirectoryUser)(config, username),
                (0, admin_users_1.recentSignInsFor)(username).catch(() => []),
            ]);
            if (!user) {
                sendJson(res, 404, { error: 'not_found' });
                return;
            }
            sendJson(res, 200, { user, signIns });
            return;
        }
        if (method === 'GET' && subPath === 'recovery-accounts') {
            sendJson(res, 200, {
                enabled: config.adminLocalRecoveryEnabled,
                accounts: await (0, admin_recovery_1.listRecoveryAccounts)(),
                capabilities: {
                    manageRoster: principal.authMethod === 'ad'
                        || (!(config.enabledProviders ?? ['ad']).includes('ad') && principal.authMethod === 'local_recovery'),
                    rotateOwn: principal.authMethod === 'local_recovery',
                    ownAccountId: principal.localAccountId ?? null,
                },
            });
            return;
        }
        if (method === 'POST' && subPath === 'recovery-accounts') {
            if (principal.authMethod !== 'ad'
                && ((config.enabledProviders ?? ['ad']).includes('ad') || principal.authMethod !== 'local_recovery')) {
                sendJson(res, 403, { error: 'ad_administrator_required' });
                return;
            }
            if (!config.adminLocalRecoveryEnabled) {
                sendJson(res, 409, { error: 'local_recovery_disabled' });
                return;
            }
            const body = await readJsonBody(req);
            const username = (0, admin_recovery_1.normalizeRecoveryUsername)(body.username);
            if (!username || !(0, admin_recovery_1.validateRecoveryPassword)(body.password)) {
                sendJson(res, 400, {
                    error: 'invalid_request',
                    detail: 'username must be 3-104 safe characters and password must be 16-256 characters without controls',
                });
                return;
            }
            const account = await (0, admin_recovery_1.createRecoveryAccount)({
                username,
                password: body.password,
                actor: adminUsername,
            });
            sendJson(res, 201, { account });
            return;
        }
        const recoveryMatch = /^recovery-accounts\/([A-Za-z0-9_-]{1,64})$/.exec(subPath);
        if (recoveryMatch && method === 'PATCH') {
            const body = await readJsonBody(req);
            const action = body.action;
            const id = recoveryMatch[1];
            if (action === 'rotate_password') {
                if (!(0, admin_recovery_1.validateRecoveryPassword)(body.password)) {
                    sendJson(res, 400, { error: 'invalid_password' });
                    return;
                }
                if (principal.authMethod === 'local_recovery'
                    && principal.localAccountId !== id) {
                    sendJson(res, 403, { error: 'own_password_only' });
                    return;
                }
                const account = await (0, admin_recovery_1.rotateRecoveryPassword)({
                    id,
                    password: body.password,
                    actor: adminUsername,
                });
                sendJson(res, 200, { account, sessionsInvalidated: true });
                return;
            }
            if (action === 'set_active') {
                if (principal.authMethod !== 'ad'
                    && ((config.enabledProviders ?? ['ad']).includes('ad') || principal.authMethod !== 'local_recovery')) {
                    sendJson(res, 403, { error: 'ad_administrator_required' });
                    return;
                }
                if (typeof body.active !== 'boolean') {
                    sendJson(res, 400, { error: 'invalid_active_state' });
                    return;
                }
                if (!body.active && principal.authMethod === 'local_recovery' && principal.localAccountId === id) {
                    sendJson(res, 409, { error: 'cannot_disable_current_operator' });
                    return;
                }
                if (body.active && !config.adminLocalRecoveryEnabled) {
                    sendJson(res, 409, { error: 'local_recovery_disabled' });
                    return;
                }
                const account = await (0, admin_recovery_1.setRecoveryAccountActive)({
                    id,
                    active: body.active,
                    actor: adminUsername,
                });
                sendJson(res, 200, { account, sessionsInvalidated: true });
                return;
            }
            sendJson(res, 400, { error: 'invalid_action' });
            return;
        }
        if (method === 'GET' && subPath === 'audit') {
            const url = new URL(req.url ?? '/admin/api/audit', config.issuer);
            const limit = Number.parseInt(url.searchParams.get('limit') ?? url.searchParams.get('take') ?? '50', 10);
            const result = await (0, admin_audit_1.queryAuditEvents)((0, admin_audit_1.parseAuditFilters)(url.searchParams), {
                limit: Number.isFinite(limit) ? limit : 50,
                cursor: url.searchParams.get('cursor') ?? undefined,
            });
            sendJson(res, 200, result);
            return;
        }
        if (method === 'POST' && subPath === 'audit/export') {
            const body = await readJsonBody(req);
            const format = body.format === 'ndjson' ? 'ndjson' : body.format === 'csv' ? 'csv' : null;
            if (!format) {
                sendJson(res, 400, { error: 'invalid_request', detail: 'format must be csv or ndjson' });
                return;
            }
            const filters = (0, admin_audit_1.parseAuditFilters)(typeof body.filters === 'object' && body.filters !== null && !Array.isArray(body.filters)
                ? body.filters
                : {});
            const rows = await (0, admin_audit_1.exportAuditEvents)(filters);
            const payload = format === 'csv' ? (0, admin_audit_1.auditRowsToCsv)(rows) : (0, admin_audit_1.auditRowsToNdjson)(rows);
            await db_1.prisma.auditLog.create({
                data: {
                    action: 'AUDIT_EXPORTED', category: 'security', username: adminUsername,
                    actorType: 'admin', eventKind: 'security', outcome: 'success', success: true,
                    details: JSON.stringify({ format, rows: rows.length, filters }),
                },
            });
            res.writeHead(200, {
                'Content-Type': format === 'csv' ? 'text/csv; charset=utf-8' : 'application/x-ndjson; charset=utf-8',
                'Content-Disposition': `attachment; filename="cal-poly-soc-idp-audit.${format === 'csv' ? 'csv' : 'ndjson'}"`,
                'Cache-Control': 'no-store',
                'X-Content-Type-Options': 'nosniff',
            });
            res.end(payload);
            return;
        }
        if (subPath === 'render' && method === 'POST') {
            const body = await readJsonBody(req);
            const parsed = (0, branding_1.validateBrandingDoc)(body.doc);
            if (!parsed.ok) {
                sendJson(res, 400, { error: 'invalid_branding_document', issues: parsed.issues });
                return;
            }
            // The preview is served from a dedicated framed route: srcdoc would
            // inherit this console's frame-ancestors 'none' and render blank.
            const completion = require('./admin-completion.cjs');
            let previewHtml, evidence;
            if (completion.PREVIEW_KINDS.includes(body.kind)) {
                const result = await completion.renderPreview(body, config, principal.username);
                previewHtml = result.html; evidence = result.evidence;
            } else if (['login','change-password','error'].includes(body.kind || 'login')) {
                previewHtml = (0, render_1.renderBrandingPage)(body.kind || 'login', parsed.value, {
                    uid: 'preview-interaction', turnstileSiteKey: config.turnstileSiteKey, preview: true,
                    errorMessage: body.kind === 'error' ? 'The sign-in link is incomplete or expired.' : undefined,
                });
            } else { sendJson(res, 400, {error:'Unsupported preview state'}); return; }
            const token = (0, admin_preview_1.createPreviewDraft)(previewHtml);
            sendJson(res, 200, {url: `/admin/preview/${token}`, evidence});
            return;
        }
        const profileMatch = /^profile\/([A-Za-z0-9_-]{1,64})$/.exec(subPath);
        const revisionListMatch = /^profile\/([A-Za-z0-9_-]{1,64})\/revisions$/.exec(subPath);
        const revisionRestoreMatch = /^profile\/([A-Za-z0-9_-]{1,64})\/revisions\/(\d+)\/restore$/.exec(subPath);
        if (revisionListMatch && method === 'GET') {
            sendJson(res, 200, { revisions: await (0, branding_store_1.listBrandingRevisions)(revisionListMatch[1]) });
            return;
        }
        if (revisionRestoreMatch && method === 'POST') {
            const restored = await (0, branding_store_1.restoreBrandingRevision)(revisionRestoreMatch[1], Number.parseInt(revisionRestoreMatch[2], 10), adminUsername);
            if (!restored) {
                sendJson(res, 404, { error: 'not_found' });
                return;
            }
            sendJson(res, 200, { restored: true });
            return;
        }
        if (profileMatch) {
            const clientId = decodeURIComponent(profileMatch[1]);
            if (clientId === 'render' || !oidc_clients_1.CLIENT_ID_PATTERN.test(clientId)) {
                sendJson(res, 404, { error: 'not_found' });
                return;
            }
            if (method === 'GET') {
                try {
                    const row = await db_1.prisma.authBrandingProfile.findUnique({
                        where: { clientId },
                        select: { doc: true },
                    });
                    if (!row) {
                        sendJson(res, 404, { error: 'not_found' });
                        return;
                    }
                    const parsed = (0, branding_1.validateBrandingDoc)(row.doc);
                    sendJson(res, 200, parsed.ok ? { doc: parsed.value } : { doc: (0, branding_1.defaultBrandingDoc)(), degraded: true });
                }
                catch (error) {
                    console.error('[auth] admin profile read failed', error);
                    sendJson(res, 503, { error: 'storage_unavailable' });
                }
                return;
            }
            if (method === 'PUT') {
                const body = await readJsonBody(req);
                const parsed = (0, branding_1.validateBrandingDoc)(body.doc);
                if (!parsed.ok) {
                    sendJson(res, 400, { error: 'invalid_branding_document', issues: parsed.issues });
                    return;
                }
                const doc = parsed.value;
                await (0, branding_store_1.saveBrandingDoc)(clientId, doc, adminUsername);
                sendJson(res, 200, { ok: true, clientId });
                return;
            }
        }
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ error: 'not_found' }));
    }
    catch (error) {
        if (error instanceof oidc_clients_1.OidcClientInCatalogError) {
            sendJson(res, 409, { error: 'client_in_application_directory', detail: error.message });
            return;
        }
        const message = error instanceof Error ? error.message : '';
        if (message === 'OIDC application must be enabled before it can be published') {
            sendJson(res, 409, { error: 'oidc_client_disabled', detail: message });
            return;
        }
        if (message.includes('body too large')) {
            sendJson(res, 413, { error: message });
            return;
        }
        if (message.includes('application/json') || message.includes('JSON')) {
            sendJson(res, 400, { error: message });
            return;
        }
        console.error('[auth] admin api failed', error);
        sendJson(res, 500, { error: 'server_error' });
    }
}
