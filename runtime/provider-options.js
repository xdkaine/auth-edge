"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CLAIM_TTL_SECONDS = void 0;
exports.claimsKey = claimsKey;
exports.parseCachedClaims = parseCachedClaims;
exports.buildProviderOptions = buildProviderOptions;
const oidc_provider_1 = require("oidc-provider");
const app_account_links = require("./application-account-links.cjs");
const oidc_clients_1 = require("./oidc-clients");
const public_ui_1 = require("./public-ui");
/**
 * oidc-provider construction options (extracted from index.ts so tests can
 * pin the security-critical knobs without booting Redis/Prisma).
 *
 * PKCE is pinned EXPLICITLY to required-for-every-client (including
 * confidential clients like the bootstrap portal client). The library
 * default happens to require PKCE today, but it is conditional and a
 * dependency upgrade could silently flip it; this pin cannot.
 */
exports.CLAIM_TTL_SECONDS = require('./signin-lifetime.cjs').SIGNIN_SECONDS; // matches provider session TTL
function claimsKey(accountId) {
    return `authsvc:claims:${accountId.toLowerCase()}`;
}
function providerInteractionPolicy(allowedMethods, requiredMfa, checkMfa, checkWindows, checkSession, checkUpstream) {
    const policy = oidc_provider_1.interactionPolicy.base();
    const loginPrompt = policy.get('login');
    if (!loginPrompt)
        throw new Error('oidc-provider login policy is unavailable');
    loginPrompt.checks.add(new oidc_provider_1.interactionPolicy.Check('missing_authentication_authority', 'The existing provider session has no enabled authentication authority', (ctx) => {
        const session = ctx?.oidc?.session;
        // The built-in no_session check owns unauthenticated requests. This
        // extra check only upgrades legacy or malformed authenticated sessions
        // to a fresh credential interaction instead of issuing an authority-less
        // ID token that the portal must reject.
        if (typeof session?.accountId !== 'string') {
            return oidc_provider_1.interactionPolicy.Check.NO_NEED_TO_PROMPT;
        }
        return Array.isArray(session.amr) && session.amr.some((method) => allowedMethods.includes(method))
            ? oidc_provider_1.interactionPolicy.Check.NO_NEED_TO_PROMPT
            : oidc_provider_1.interactionPolicy.Check.REQUEST_PROMPT;
    }));
    if (checkUpstream) {
        loginPrompt.checks.add(new oidc_provider_1.interactionPolicy.Check('upstream_authentication', 'Sign in with the configured identity provider', async ctx => {
            if (String(ctx.oidc.params?.acr_values || '').split(' ').includes('urn:home:assurance:mfa'))
                throw new oidc_provider_1.errors.AccessDenied('This client requires native MFA');
            const session = ctx.oidc.session;
            if (!session?.accountId) return oidc_provider_1.interactionPolicy.Check.NO_NEED_TO_PROMPT;
            return await verifiedUpstream(ctx, session, session.accountId, checkUpstream)
                ? oidc_provider_1.interactionPolicy.Check.NO_NEED_TO_PROMPT : oidc_provider_1.interactionPolicy.Check.REQUEST_PROMPT;
        }));
    } else if (requiredMfa)
        loginPrompt.checks.add(new oidc_provider_1.interactionPolicy.Check('mfa_required', 'Multi-factor authentication is required', async (ctx) => {
            const oidc = ctx?.oidc;
            if (typeof oidc?.session?.accountId !== 'string')
                return oidc_provider_1.interactionPolicy.Check.NO_NEED_TO_PROMPT;
            return ((checkMfa && await checkMfa(oidc.session.accountId, oidc.session.uid, loginProof(ctx, oidc.session.accountId))) || (!String(oidc.params?.acr_values||'').split(' ').includes('urn:home:assurance:mfa') && checkWindows && Array.isArray(oidc.session.amr) && oidc.session.amr.includes('kerberos') && await checkWindows(oidc.session.accountId,oidc.session.uid,oidc.client?.clientId,windowsProof(ctx,oidc.session.accountId))))
                ? oidc_provider_1.interactionPolicy.Check.NO_NEED_TO_PROMPT : oidc_provider_1.interactionPolicy.Check.REQUEST_PROMPT;
        }));
    if(checkSession)loginPrompt.checks.add(new oidc_provider_1.interactionPolicy.Check('recent_signin_expired','Your sign-in must be verified again',checkSession));
    return policy;
}
async function verifiedUpstream(ctx, session, accountId, check) {
    if (session?.accountId !== accountId || !session.amr?.includes('oidc')) return false;
    const result = ctx?.oidc?.result;
    const proof = result?.login?.accountId === accountId ? result.meta?.upstreamReceipt : undefined;
    return check(accountId,session.uid,proof);
}
function windowsProof(ctx,accountId){const result=ctx?.oidc?.result;return result?.login?.accountId===accountId?result.meta?.windowsReceipt:undefined;}
function loginProof(ctx, accountId) {
    const result = ctx?.oidc?.result;
    return result?.login?.accountId === accountId ? result.meta?.mfaReceipt : undefined;
}
function parseCachedClaims(raw) {
    if (!raw)
        return {};
    try {
        const parsed = JSON.parse(raw);
        if (typeof parsed !== 'object' || parsed === null)
            return {};
        return {
            name: typeof parsed.name === 'string' && parsed.name ? parsed.name : undefined,
            email: typeof parsed.email === 'string' && parsed.email ? parsed.email : undefined,
            emailVerified: parsed.emailVerified === true ? true : undefined,
            preferredUsername: typeof parsed.preferredUsername === 'string' && parsed.preferredUsername
                ? parsed.preferredUsername : undefined,
            groups: Array.isArray(parsed.groups)
                ? parsed.groups.filter((e) => typeof e === 'string')
                : undefined,
        };
    }
    catch {
        return {};
    }
}
function buildProviderOptions(config, deps, 
/** Shared signing JWK Set (jwks.ts) so logout tokens reuse the provider keys. */
jwks) {
    const legacyConfidentialClients = new Set((process.env.AUTH_OIDC_CONFIDENTIAL_NO_PKCE_CLIENTS ?? '').split(',').map(id => id.trim()).filter(Boolean));
    for (const id of legacyConfidentialClients) {
        if (!/^[a-z0-9][a-z0-9-]{2,62}[a-z0-9]$/.test(id) || id === config.clientId) throw new Error('Invalid legacy confidential OIDC client exception');
    }
    return {
        ...(jwks ? { jwks } : {}),
        renderError: public_ui_1.providerErrorRenderer,
        // K3s API and Infra read email/groups from the signed ID token. Keep
        // claims gated by each client's requested scopes while allowing those
        // claims in authorization-code ID tokens even with UserInfo enabled.
        conformIdTokenClaims: false,
        // Interactive tokens must die with the provider session, including refresh tokens.
        expiresWithSession: async () => true,
        // Every refresh exchanges its bearer credential; reused tokens cannot renew.
        rotateRefreshToken: true,
        // Headlamp requests offline_access without prompt=consent. OIDC correctly
        // removes that scope, but a confidential client explicitly registered for
        // renewal may still receive an OAuth refresh token bound to the live
        // interactive session. This does not grant offline access: session expiry,
        // logout, MFA revocation and application policy still gate every renewal.
        issueRefreshToken: async (_ctx, client, code) => {
            if (!client.grantTypeAllowed('refresh_token'))
                return false;
            if (code.scopes.has('offline_access'))
                return true;
            return ['client_secret_basic', 'client_secret_post'].includes(client.clientAuthMethod ?? '')
                && Boolean(client.scope?.split(/\s+/).includes('offline_access'))
                && code.scopes.has('openid') && typeof code.sessionUid === 'string' && code.sessionUid.length > 0;
        },
        clients: config.clientId ? [
            {
                client_id: config.clientId,
                client_secret: config.clientSecret,
                redirect_uris: config.redirectUris,
                post_logout_redirect_uris: config.postLogoutRedirects,
                // Required for Client.includeSid(): without these the provider omits
                // the `sid` claim from codes/ID tokens, the portal cannot record the
                // provider session, and its backchannel logout becomes a no-op
                // (silent SSO after portal logout). The provider only POSTs to this
                // URI from /session/end_session, which this deployment never uses.
                backchannel_logout_uri: config.backchannelLogoutUri,
                backchannel_logout_session_required: true,
                grant_types: ['authorization_code'],
                response_types: ['code'],
                token_endpoint_auth_method: 'client_secret_basic',
                // The provider signs with its RSA key only; pin the expected alg so
                // client-controlled metadata can never negotiate it down.
                id_token_signed_response_alg: 'RS256',
            },
        ] : [],
        claims: {
            // Authentication evidence is always available in the OpenID mask;
            // email and groups remain gated by their separately requested scopes.
            openid: ['sub', 'provider_session_expires_at', 'amr', 'k3s_groups', 'application_roles', 'app_user_id', 'app_link_version', 'app_policy_version'],
            email: ['email', 'email_verified'],
            profile: ['name', 'preferred_username', 'picture'],
            // amr is emitted by oidc-provider from the exact authenticated Session.
            // findAccount never synthesizes or defaults authentication authority.
            amr: ['amr'],
            // Opt-in directory group DNs (ADR-0012 amendment): lets relying parties
            // such as Proxmox map AD groups to local roles exactly as they would
            // against a direct LDAP bind. Still no roles/elevation in tokens.
            groups: ['groups'],
            steam: ['steam_id'],
            discord: ['discord_id'],
        },
        features: {
            devInteractions: { enabled: false },
            userinfo: { enabled: true },
            revocation: { enabled: true },
            // Recognizes backchannel_logout_uri / backchannel_logout_session_required
            // client metadata; without it Client.includeSid() is false and codes/ID
            // tokens omit the `sid` claim, breaking the portal's full logout.
            backchannelLogout: { enabled: true },
        },
        interactions: {
            policy: providerInteractionPolicy(config.enabledProviders ?? ['ad'], config.mfa?.required === true, deps.checkMfa, deps.checkWindows,ctx=>require('./session-controls.cjs').policyCheck(ctx,deps.redis,config),deps.checkUpstream),
        },
        pkce: {
            required: (_ctx, client) => !(client?.clientId && legacyConfidentialClients.has(client.clientId) && (client.clientAuthMethod === 'client_secret_basic' || (client.clientAuthMethod === 'client_secret_post' && (process.env.AUTH_OIDC_CLIENT_SECRET_POST_CLIENTS ?? '').split(',').includes(client.clientId)))),
        },
        ttl: {
            Interaction: 600,
            // Per-client session lifetime from the Auth Manager registry (synchronous
            // in-process mirror refreshed on boot + mutations), with the legacy env
            // override and 7-day default as fallbacks. See oidc-clients.ts (ADR-0014).
            Session: (ctx) => (0, oidc_clients_1.resolveSessionTtlSeconds)(ctx?.oidc?.client?.clientId),
            Grant: require('./signin-lifetime.cjs').SIGNIN_SECONDS,
            AccessToken: 60 * 60,
            IdToken: 10 * 60,
            RefreshToken: require('./signin-lifetime.cjs').SIGNIN_SECONDS,
        },
        cookies: {
            keys: config.cookieKeys,
            // Secure is pinned from the ISSUER scheme (the factory knows the
            // deployment's transport) rather than relying solely on runtime proto
            // detection: an https issuer must never mint non-Secure cookies even
            // if a misconfigured proxy reports plain http.
            long: { signed: true, httpOnly: true, path: '/', sameSite: 'lax', secure: config.issuer.startsWith('https://') },
            short: { signed: true, httpOnly: true, path: '/', sameSite: 'lax', secure: config.issuer.startsWith('https://') },
        },
        adapter: deps.createAdapter,
        findAccount: async (ctx, id, token) => {
            const contextClient = ctx?.oidc?.client?.clientId;
            const clientId = contextClient ?? token?.clientId;
            const oidcContext = ctx?.oidc;
            const tokenSessionUid = token?.sessionUid;
            const providerSession = oidcContext?.session
                ?? (typeof tokenSessionUid === 'string' && oidcContext?.provider?.Session
                    ? await oidcContext.provider.Session.findByUid(tokenSessionUid)
                    : undefined);
            const methods = providerSession?.accountId === id && Array.isArray(providerSession.amr)
                ? providerSession.amr.filter((method) => typeof method === 'string') : [];
            const checkAccess = async (interactiveLookup = false) => {
                if (!interactiveLookup && config.upstream) {
                    if (!deps.checkUpstream || !await verifiedUpstream(ctx,providerSession,id,deps.checkUpstream))
                        throw new oidc_provider_1.errors.AccessDenied('Verified upstream authentication is required');
                } else if (!interactiveLookup && config.mfa?.required && (providerSession?.accountId !== id || !((deps.checkMfa && await deps.checkMfa(id, providerSession?.uid, loginProof(ctx, id))) || (deps.checkWindows && methods.includes('kerberos') && await deps.checkWindows(id,providerSession?.uid,clientId,windowsProof(ctx,id))))))
                    throw new oidc_provider_1.errors.AccessDenied('Multi-factor authentication is required');
                if (!deps.checkApplicationAccess)
                    return { allowed: true, restricted: false, groups: [] };
                if (!clientId)
                    throw new oidc_provider_1.errors.AccessDenied('Application access could not be verified');
                const access = await deps.checkApplicationAccess(clientId, id, methods);
                if (!access.allowed)
                    throw new oidc_provider_1.errors.AccessDenied('Your account is not permitted to access this application');
                let appAccount;
                try { appAccount = await app_account_links.accountClaim(clientId, id); }
                catch (error) {
                    if (error instanceof app_account_links.AccountLinkError && error.status === 403)
                        throw new oidc_provider_1.errors.AccessDenied(error.message);
                    throw error;
                }
                return { ...access, appAccount };
            };
            // Let authorization reach the step-up prompt for legacy sessions.
            // Claims, token exchange, UserInfo and refresh always require live MFA.
            const route = ctx?.oidc?.route;
            await checkAccess(route === 'authorization' || route === 'resume');
            let cached = {};
            try {
                cached = parseCachedClaims(await deps.redis.get(claimsKey(id)));
            }
            catch {
                // Descriptive profile claims fall back to safe synthesized values.
            }
            const candidateExpiry = providerSession?.exp;
            const providerSessionExpiresAt = providerSession?.accountId === id
                && typeof candidateExpiry === 'number'
                && Number.isSafeInteger(candidateExpiry)
                && candidateExpiry > 0
                ? candidateExpiry
                : undefined;
            return {
                accountId: id,
                async claims(use, scope) {
                    const access = await checkAccess();
                    const picture = scope?.split(' ').includes('profile') && deps.picture
                        ? await deps.picture(id).catch(() => undefined) : undefined;
                    const [steamId, discordId] = deps.verifiedSubject
                        ? await Promise.all([
                            deps.verifiedSubject(id, 'steam'), deps.verifiedSubject(id, 'discord'),
                        ]) : [null, null];
                    return {
                        ...(access.restricted ? { application_roles: access.groups } : {}),
                        ...(access.restricted && access.groups.some((group) => group.startsWith('k3s:'))
                            ? { k3s_groups: access.groups.filter((group) => group.startsWith('k3s:')) } : {}),
                        sub: id,
                        ...(access.appAccount ?? {}),
                        ...(providerSessionExpiresAt ? { provider_session_expires_at: providerSessionExpiresAt } : {}),
                        preferred_username: cached.preferredUsername ?? id,
                        ...(picture ? { picture } : {}),
                        ...(cached.email ? { email: cached.email } : {}),
                        ...(cached.email && cached.emailVerified ? { email_verified: true } : {}),
                        ...(cached.name ? { name: cached.name } : {}),
                        ...((access.claimGroups ?? cached.groups)?.length ? { groups: access.claimGroups ?? cached.groups } : {}),
                        ...(steamId ? { steam_id: steamId } : {}),
                        ...(discordId ? { discord_id: discordId } : {}),
                    };
                },
            };
        },
    };
}
//# sourceMappingURL=provider-options.js.map