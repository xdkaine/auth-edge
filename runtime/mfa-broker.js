"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.SharedMfa = void 0;
exports.loadSharedMfa = loadSharedMfa;
const node_crypto_1 = require("node:crypto");
const db_1 = require("./db");
const ldap_1 = require("./ldap");
const mfa_crypto_1 = require("./mfa-crypto");
const httputil_1 = require("./httputil");
const clone_safety_1 = require("./clone-safety");
const prefix = 'authsvc:shared-mfa:';
const valid = (s) => typeof s === 'string' && /^[A-Za-z0-9_-]{43}$/.test(s);
const challenge = (s) => (0, node_crypto_1.createHash)('sha256').update(s).digest('base64url');
const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };
function loadSharedMfa(env = process.env) {
    const role = env.AUTH_SHARED_MFA_ROLE;
    if (!role)
        return undefined;
    if (role !== 'client' && role !== 'authority')
        throw new Error('Invalid shared MFA role');
    const secret = env.AUTH_SHARED_MFA_SECRET ?? '';
    if (!/^[a-f0-9]{64}$/.test(secret))
        throw new Error('Shared MFA requires a dedicated 256-bit service credential');
    const origin = env.AUTH_SHARED_MFA_ORIGIN ?? '';
    const url = new URL(origin);
    if (url.protocol !== 'https:' || url.origin !== origin || url.username || url.password)
        throw new Error('Shared MFA requires an exact HTTPS origin');
    return role === 'client' ? { role, origin, secret } : { role, clientOrigin: origin, secret };
}
/** Private MFA delegation; no factor secrets or issuer sessions cross this interface. */
class SharedMfa {
    config;
    redis;
    settings;
    transport;
    constructor(config, redis, settings, transport = fetch) {
        this.config = config;
        this.redis = redis;
        this.settings = settings;
        this.transport = transport;
    }
    owner(guid) { return (0, mfa_crypto_1.digest)(`${this.config.ldapDomain.toLowerCase()}\0${this.config.ldapSearchBase.toLowerCase()}\0${guid}`); }
    async active(username, guid) {
        const ad = await (0, ldap_1.loadAdAdminState)(this.config, username);
        if (!ad.ok || ad.disabled || ad.locked || ad.expired || !ad.directoryId || ad.directoryId !== guid)
            throw new Error('Directory identity unavailable');
    }
    authenticated(req) {
        const supplied = req.headers.authorization ?? '';
        const expected = 'Bearer ' + this.settings.secret;
        return supplied.length === expected.length && (0, node_crypto_1.timingSafeEqual)(Buffer.from(supplied), Buffer.from(expected));
    }
    async call(action, body) {
        if (this.settings.role !== 'client')
            throw new Error('Not an MFA client');
        const r = await this.transport(this.settings.origin + '/internal/mfa-broker/' + action, {
            method: 'POST', redirect: 'error', signal: AbortSignal.timeout(10000),
            headers: { Authorization: 'Bearer ' + this.settings.secret, 'Content-Type': 'application/json' }, body: JSON.stringify(body),
        });
        if (!r.ok || !r.body)
            throw new Error('Shared verification unavailable');
        const reader = r.body.getReader();
        const parts = [];
        let length = 0;
        try {
            while (true) {
                const { value, done } = await reader.read();
                if (done)
                    break;
                length += value.length;
                if (length > 8192)
                    throw new Error('Invalid shared response');
                parts.push(value);
            }
        }
        finally {
            await reader.cancel();
        }
        return JSON.parse(Buffer.concat(parts).toString());
    }
    async start(login, callbackPath, verifier) {
        if (this.settings.role !== 'client')
            throw new Error('Not an MFA client');
        const result = await this.call('create', { username: login.username, directoryId: login.directoryId, callback: this.config.issuer + callbackPath, challenge: challenge(verifier), allowEmailRecovery: login.context.allowEmailRecovery !== false });
        if (!valid(result.launch))
            throw new Error('Invalid launch response');
        return this.settings.origin + '/mfa/shared/launch?request=' + result.launch;
    }
    async redeem(code, verifier, login) {
        const r = await this.call('redeem', { code, verifier, username: login.username, directoryId: login.directoryId });
        if (!valid(r.proof) || !['urn:home:amr:webauthn', 'otp', 'mca'].includes(String(r.method)))
            throw new Error('Invalid MFA result');
        return { proof: r.proof, method: String(r.method) };
    }
    async check(proof, username, directoryId) {
        try {
            return (await this.call('validate', { proof, username, directoryId })).valid === true;
        }
        catch {
            return false;
        }
    }
    async handle(req, res, mfa) {
        const url = new URL(req.url ?? '/', this.config.issuer);
        if (!url.pathname.startsWith('/internal/mfa-broker/') && url.pathname !== '/mfa/shared/launch')
            return false;
        const reply = (status, body) => res.writeHead(status, headers).end(JSON.stringify(body));
        if (this.settings.role !== 'authority' || (0, clone_safety_1.isProductionCloneReadOnly)()) {
            reply(404, { error: 'Not found' });
            return true;
        }
        try {
            if (url.pathname === '/mfa/shared/launch') {
                if (req.method !== 'GET' || !valid(url.searchParams.get('request')))
                    throw new Error('Invalid launch');
                const raw = await this.redis.getDel(prefix + 'launch:' + url.searchParams.get('request'));
                if (!raw)
                    throw new Error('Launch expired');
                const item = JSON.parse(raw);
                if (item.expires <= Date.now())
                    throw new Error('Launch expired');
                await this.active(item.username, item.directoryId);
                await mfa.begin(req, res, { accountId: item.username, username: item.username, directoryId: item.directoryId, credentialVersion: item.version, destination: 'account', context: { sharedRequest: item, allowEmailRecovery: item.allowEmailRecovery } });
                return true;
            }
            if (req.method !== 'POST' || !this.authenticated(req) || req.headers['content-type'] !== 'application/json') {
                reply(403, { error: 'Forbidden' });
                return true;
            }
            const body = JSON.parse(await (0, httputil_1.readRawBody)(req, 8192));
            if (typeof body.username !== 'string' || !/^[a-zA-Z0-9._@-]{1,104}$/.test(body.username) || !/^[a-f0-9]{32}$/.test(body.directoryId ?? ''))
                throw new Error('Invalid identity');
            const action = url.pathname.split('/').pop();
            if (action === 'create') {
                const target = new URL(String(body.callback));
                if (target.origin !== this.settings.clientOrigin || target.username || target.password || target.search || target.hash || !/^(?:\/interaction\/[A-Za-z0-9_-]{1,128})?\/mfa\/[A-Za-z0-9_-]{43}$/.test(target.pathname) || !valid(body.challenge))
                    throw new Error('Invalid callback');
                await this.active(body.username, body.directoryId);
                const owner = this.owner(body.directoryId);
                if (!await this.redis.set(prefix + 'create:' + owner, '1', { EX: 10, NX: true }))
                    throw new Error('Please wait');
                const version = await (0, db_1.withSessionAdvisoryLock)('mfa-enrollment:' + owner, async () => (await db_1.prisma.mfaPrincipal.upsert({ where: { id: owner }, create: { id: owner, username: body.username }, update: {} })).version);
                const launch = (0, mfa_crypto_1.opaqueToken)();
                const item = { username: body.username, directoryId: body.directoryId, callback: target.href, challenge: body.challenge, expires: Date.now() + 300000, version, allowEmailRecovery: body.allowEmailRecovery === true };
                await this.redis.set(prefix + 'launch:' + launch, JSON.stringify(item), { EX: 300 });
                reply(200, { launch });
                return true;
            }
            if (action === 'redeem') {
                if (!valid(body.code) || !valid(body.verifier))
                    throw new Error('Invalid result');
                // GETDEL is atomic: one result can complete at most one source transaction.
                const raw = await this.redis.getDel(prefix + 'code:' + body.code);
                if (!raw)
                    throw new Error('Result expired');
                const item = JSON.parse(raw);
                if (item.expires <= Date.now() || item.challenge !== challenge(body.verifier) || item.username !== body.username || item.directoryId !== body.directoryId || !await mfa.validateReceipt(item.receipt, item.username, 'account'))
                    throw new Error('Invalid proof');
                const proof = (0, mfa_crypto_1.opaqueToken)();
                await this.redis.set(prefix + 'proof:' + proof, JSON.stringify({ username: item.username, directoryId: item.directoryId, receipt: item.receipt, method: item.method }), { EX: Math.min(require('./signin-lifetime.cjs').SIGNIN_SECONDS, await this.redis.ttl('authsvc:mfa:receipt:' + item.receipt)) });
                reply(200, { proof, method: item.method });
                return true;
            }
            if (action === 'validate') {
                if (!valid(body.proof))
                    throw new Error('Invalid proof');
                const raw = await this.redis.get(prefix + 'proof:' + body.proof);
                const item = raw ? JSON.parse(raw) : null;
                reply(200, { valid: !!item && item.username === body.username && item.directoryId === body.directoryId && await mfa.validateReceipt(item.receipt, item.username, 'account') });
                return true;
            }
            reply(404, { error: 'Not found' });
        }
        catch {
            reply(400, { error: 'Shared verification failed or expired' });
        }
        return true;
    }
    async finish(login, receipt, method, res) {
        if (this.settings.role !== 'authority' || !login.context.sharedRequest)
            return false;
        const item = login.context.sharedRequest;
        if (item.expires <= Date.now() || item.username !== login.username || item.directoryId !== login.directoryId)
            throw new Error('Shared request expired');
        const code = (0, mfa_crypto_1.opaqueToken)();
        await this.redis.set(prefix + 'code:' + code, JSON.stringify({ ...item, receipt, method }), { EX: Math.max(1, Math.min(60, Math.ceil((item.expires - Date.now()) / 1000))) });
        res.writeHead(200, headers).end(JSON.stringify({ redirect: item.callback + '?shared_code=' + code }));
        return true;
    }
}
exports.SharedMfa = SharedMfa;
//# sourceMappingURL=mfa-broker.js.map