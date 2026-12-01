"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.externalCallbackUrl = externalCallbackUrl;
exports.steamAuthorizationUrl = steamAuthorizationUrl;
exports.discordAuthorizationUrl = discordAuthorizationUrl;
exports.verifySteamAssertion = verifySteamAssertion;
exports.exchangeDiscordCode = exchangeDiscordCode;
const STEAM_ENDPOINT = 'https://steamcommunity.com/openid/login';
const OPENID_NS = 'http://specs.openid.net/auth/2.0';
const OPENID_SELECT = `${OPENID_NS}/identifier_select`;
const DISCORD_AUTHORIZE = 'https://discord.com/oauth2/authorize';
const DISCORD_TOKEN = 'https://discord.com/api/oauth2/token';
const DISCORD_USER = 'https://discord.com/api/users/@me';
function externalCallbackUrl(issuer, provider) {
    return `${issuer.replace(/\/$/u, '')}/interaction/provider/${provider}/callback`;
}
function steamAuthorizationUrl(issuer, state) {
    const callback = new URL(externalCallbackUrl(issuer, 'steam'));
    callback.searchParams.set('state', state);
    const url = new URL(STEAM_ENDPOINT);
    url.searchParams.set('openid.ns', OPENID_NS);
    url.searchParams.set('openid.mode', 'checkid_setup');
    url.searchParams.set('openid.return_to', callback.toString());
    url.searchParams.set('openid.realm', new URL(issuer).origin);
    url.searchParams.set('openid.identity', OPENID_SELECT);
    url.searchParams.set('openid.claimed_id', OPENID_SELECT);
    return url.toString();
}
function discordAuthorizationUrl(issuer, state, clientId) {
    const url = new URL(DISCORD_AUTHORIZE);
    url.searchParams.set('response_type', 'code');
    url.searchParams.set('client_id', clientId);
    url.searchParams.set('redirect_uri', externalCallbackUrl(issuer, 'discord'));
    url.searchParams.set('scope', 'identify email');
    url.searchParams.set('state', state);
    return url.toString();
}
async function boundedText(response) {
    const body = await response.text();
    if (!response.ok || body.length > 64 * 1024)
        throw new Error('Provider verification failed');
    return body;
}
/** Steam's signed assertion is checked with its fixed OpenID endpoint. */
async function verifySteamAssertion(query, expectedReturnTo, markNonce, fetcher = fetch) {
    const seen = new Set();
    for (const [key] of query) {
        if (seen.has(key))
            throw new Error('Duplicate Steam assertion field');
        seen.add(key);
    }
    if (query.toString().length > 16 * 1024 || query.get('openid.ns') !== OPENID_NS
        || query.get('openid.mode') !== 'id_res'
        || query.get('openid.op_endpoint') !== STEAM_ENDPOINT
        || query.get('openid.return_to') !== expectedReturnTo) {
        throw new Error('Invalid Steam assertion');
    }
    const claimed = query.get('openid.claimed_id') ?? '';
    const identity = query.get('openid.identity') ?? '';
    const match = /^https?:\/\/steamcommunity\.com\/openid\/id\/(\d{17})$/u.exec(claimed);
    if (!match || identity !== claimed)
        throw new Error('Invalid Steam identity');
    const signed = new Set((query.get('openid.signed') ?? '').split(','));
    if (!['op_endpoint', 'return_to', 'response_nonce', 'assoc_handle', 'claimed_id', 'identity']
        .every((field) => signed.has(field)))
        throw new Error('Incomplete Steam assertion');
    const nonce = query.get('openid.response_nonce') ?? '';
    const timestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z/u.exec(nonce)?.[0];
    if (!timestamp || !Number.isFinite(Date.parse(timestamp))
        || Math.abs(Date.now() - Date.parse(timestamp)) > 10 * 60 * 1000) {
        throw new Error('Expired Steam assertion');
    }
    const verification = new URLSearchParams();
    for (const [key, value] of query)
        if (key.startsWith('openid.'))
            verification.set(key, value);
    verification.set('openid.mode', 'check_authentication');
    const response = await fetcher(STEAM_ENDPOINT, {
        method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: verification, redirect: 'error', signal: AbortSignal.timeout(8_000),
    });
    const body = await boundedText(response);
    if (!/(?:^|\n)is_valid:true(?:\r?\n|$)/u.test(body))
        throw new Error('Steam rejected assertion');
    if (!await markNonce(nonce))
        throw new Error('Replayed Steam assertion');
    return { provider: 'steam', subject: match[1] };
}
/** Discord user IDs come only from its authenticated `/users/@me` endpoint. */
async function exchangeDiscordCode(code, issuer, clientId, clientSecret, fetcher = fetch) {
    if (!code || code.length > 4096)
        throw new Error('Invalid Discord authorization code');
    const credentials = Buffer.from(`${clientId}:${clientSecret}`).toString('base64');
    const response = await fetcher(DISCORD_TOKEN, {
        method: 'POST',
        headers: { authorization: `Basic ${credentials}`, 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({
            grant_type: 'authorization_code', code, redirect_uri: externalCallbackUrl(issuer, 'discord'),
        }),
        redirect: 'error', signal: AbortSignal.timeout(8_000),
    });
    const token = JSON.parse(await boundedText(response));
    if (token.token_type !== 'Bearer' || typeof token.access_token !== 'string'
        || !token.access_token || token.access_token.length > 4096) {
        throw new Error('Invalid Discord token response');
    }
    const userResponse = await fetcher(DISCORD_USER, {
        headers: { authorization: `Bearer ${token.access_token}` },
        redirect: 'error', signal: AbortSignal.timeout(8_000),
    });
    const user = JSON.parse(await boundedText(userResponse));
    if (typeof user.id !== 'string' || !/^\d{17,20}$/u.test(user.id)) {
        throw new Error('Invalid Discord user identity');
    }
    const displayName = typeof user.global_name === 'string' && user.global_name.trim()
        ? user.global_name : typeof user.username === 'string' ? user.username : undefined;
    const email = user.verified === true && typeof user.email === 'string' ? user.email : undefined;
    return {
        provider: 'discord', subject: user.id,
        displayName, email, emailVerified: Boolean(email),
    };
}
//# sourceMappingURL=external-providers.js.map