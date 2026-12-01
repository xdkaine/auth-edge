"use strict";
const { displayName } = require('../lib/instance.cjs');
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.PhonePush = exports.PhoneApprovalError = void 0;
exports.phonePublicKey = phonePublicKey;
exports.appleSubscription = appleSubscription;
const node_crypto_1 = require("node:crypto");
const web_push_1 = __importDefault(require("web-push"));
const server_1 = require("@simplewebauthn/server");
const db_1 = require("./db");
const mfa_crypto_1 = require("./mfa-crypto");
const httputil_1 = require("./httputil");
const turnstile_1 = require("./turnstile");
const clone_safety_1 = require("./clone-safety");
const phone_ui_1 = require("./phone-ui");
const PREFIX = 'authsvc:phone:';
const validId = (v) => typeof v === 'string' && /^[A-Za-z0-9_-]{43}$/.test(v);
function phonePublicKey(value) {
    const key = value;
    if (!key || key.kty !== 'EC' || key.crv !== 'P-256' || key.d !== undefined || typeof key.x !== 'string' || typeof key.y !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(key.x) || !/^[A-Za-z0-9_-]{43}$/.test(key.y))
        throw new Error('Invalid phone public key');
    const clean = { kty: 'EC', crv: 'P-256', x: key.x, y: key.y };
    (0, node_crypto_1.createPublicKey)({ key: clean, format: 'jwk' });
    return clean;
}
function deviceProof(origin, id, request, deviceId, nonce) {
    return JSON.stringify(['home-auth-phone-approval-v1', origin, id, request.owner, request.version, deviceId, request.codeHash, request.expires, nonce]);
}
function appleSubscription(value) {
    const s = value;
    if (!s || typeof s.endpoint !== 'string' || s.endpoint.length > 2048)
        throw new Error('Invalid subscription');
    const url = new URL(s.endpoint);
    if (url.protocol !== 'https:' || !/^(?:[a-z0-9-]+\.)+push\.apple\.com$/.test(url.hostname) || url.port || url.username || url.password || url.hash)
        throw new Error('Apple push endpoint required');
    if (!s.keys || !/^[A-Za-z0-9_-]{87}$/.test(s.keys.p256dh) || !/^[A-Za-z0-9_-]{22}$/.test(s.keys.auth) || Buffer.from(s.keys.p256dh, 'base64url')[0] !== 4)
        throw new Error('Invalid push keys');
    return { endpoint: url.toString(), keys: { p256dh: s.keys.p256dh, auth: s.keys.auth } };
}
class PhoneApprovalError extends Error {
}
exports.PhoneApprovalError = PhoneApprovalError;
class PhoneVerificationRequired extends PhoneApprovalError {
    action;
    target;
    constructor(action, target) {
        super('Verify this phone change once, then choose Trust this phone again.');
        this.action = action;
        this.target = target;
    }
}
class PhonePush {
    config;
    redis;
    constructor(config, redis) {
        this.config = config;
        this.redis = redis;
    }
    get settings() { const s = this.config.mfa; if (!s?.required || !s.webPush || (0, clone_safety_1.isProductionCloneReadOnly)())
        throw new Error('Phone approvals unavailable'); return s; }
    async start(owner) {
        const settings = this.settings;
        const principal = await db_1.prisma.mfaPrincipal.findUnique({ where: { id: owner } });
        const devices = await db_1.prisma.mfaFactor.findMany({ where: { principalId: owner, kind: 'webpush', revokedAt: null }, take: 5 });
        if (!principal || !devices.length)
            throw new PhoneApprovalError(('No phone is connected. Use your passkey to sign in, then set up ' + displayName + ' Authenticator' + ' in Account security.'));
        if (!await this.redis.set(PREFIX + 'cooldown:' + owner, '1', { EX: 60, NX: true }))
            throw new PhoneApprovalError('Wait one minute before requesting another notification.');
        const id = (0, mfa_crypto_1.opaqueToken)(), code = String((0, node_crypto_1.randomInt)(100000, 1000000));
        const request = { owner, version: principal.version, expires: Date.now() + 120000, codeHash: (0, mfa_crypto_1.digest)(code), deviceIds: devices.map(d => d.id), deviceVersions: Object.fromEntries(devices.map(d => [d.id, (0, mfa_crypto_1.digest)(d.encryptedSeed ?? '')])) };
        await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: 120 });
        const outcomes = await Promise.allSettled(devices.map(async (device) => {
            const subscription = appleSubscription(JSON.parse((0, mfa_crypto_1.openSeed)(device.encryptedSeed, owner, settings.encryptionKey)));
            try {
                await web_push_1.default.sendNotification(subscription, JSON.stringify({ request: id }), { vapidDetails: settings.webPush, TTL: 120, urgency: 'high', timeout: 10000 });
            }
            catch (error) {
                if ([404, 410].includes(Number(error.statusCode)))
                    await db_1.prisma.mfaFactor.updateMany({ where: { id: device.id, principalId: owner }, data: { revokedAt: new Date() } });
                throw new Error('Notification delivery failed');
            }
        }));
        if (!outcomes.some(r => r.status === 'fulfilled') && !await db_1.prisma.mfaFactor.count({ where: { id: { in: request.deviceIds }, principalId: owner, kind: 'webpush', revokedAt: null } })) {
            await this.redis.getDel(PREFIX + id);
            throw new PhoneApprovalError('The notification could not be delivered. Use your passkey or authenticator code, then check your phone setup.');
        }
        return { id, code };
    }
    async consume(id, owner) {
        return (0, db_1.withSessionAdvisoryLock)(PREFIX + id, async () => {
            const raw = await this.redis.get(PREFIX + id);
            if (!raw)
                throw new Error('Phone request expired');
            const request = JSON.parse(raw);
            const principal = await db_1.prisma.mfaPrincipal.findUnique({ where: { id: owner } });
            if (request.owner !== owner || request.expires <= Date.now() || request.version !== principal?.version)
                throw new Error('Phone request expired');
            if (!await db_1.prisma.mfaFactor.count({ where: { id: { in: request.deviceIds }, principalId: owner, kind: 'webpush', revokedAt: null } }))
                throw new Error('Phone registration revoked');
            if (!request.approvedFactor)
                return null;
            if (request.approvedDeviceKey) {
                const device = await db_1.prisma.mfaFactor.findUnique({ where: { id: request.approvedFactor } });
                if (!device || device.revokedAt || device.kind !== 'webpush' || device.principalId !== owner || !device.encryptedSeed)
                    throw new Error('Phone registration revoked');
                phonePublicKey(JSON.parse((0, mfa_crypto_1.openSeed)(device.encryptedSeed, owner, this.settings.encryptionKey)).approvalKey);
                if ((0, mfa_crypto_1.digest)(device.encryptedSeed) !== request.approvedDeviceKey)
                    throw new Error('Phone key changed');
            }
            await this.redis.getDel(PREFIX + id);
            return request.approvedFactor;
        });
    }
    async handle(req, res, mfa) {
        const path = new URL(req.url ?? '/', this.config.issuer).pathname;
        if (!path.startsWith('/phone/'))
            return false;
        const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; worker-src 'self'; manifest-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'" };
        const reply = (status, body) => res.writeHead(status, { ...headers, 'Content-Type': 'application/json' }).end(JSON.stringify(body));
        try {
            const settings = this.settings;
            const assets = {
                '/phone/': ['text/html; charset=utf-8', phone_ui_1.PHONE_HTML],
                '/phone/app.js': ['application/javascript', phone_ui_1.PHONE_JS],
                '/phone/sw.js': ['application/javascript', phone_ui_1.PHONE_SW],
                '/phone/manifest.json': ['application/manifest+json', JSON.stringify({ id: '/phone/', name: (displayName + ' Authenticator'), short_name: (displayName), start_url: '/phone/', scope: '/', display: 'standalone', background_color: '#ffffff', theme_color: '#18181b', icons: [{ src: '/phone/icon.svg', sizes: 'any', type: 'image/svg+xml', purpose: 'any' }] })],
                '/phone/icon.svg': ['image/svg+xml', '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 192 192"><rect width="192" height="192" rx="40" fill="#18181b"/><path d="M48 142V50h22v34h52V50h22v92h-22v-36H70v36z" fill="white"/></svg>'],
            };
            if (req.method === 'GET' && assets[path]) {
                res.writeHead(200, { ...headers, 'Content-Type': assets[path][0] }).end(assets[path][1]);
                return true;
            }
            if (req.method !== 'POST' || req.headers.origin !== settings.origin || req.headers['content-type']?.split(';')[0] !== 'application/json')
                throw new Error('Invalid request');
            const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: this.config.trustProxyHeaders });
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(this.redis, PREFIX + 'ip:' + (0, mfa_crypto_1.digest)(ip ?? 'unknown'), 60, 300)).allowed)
                throw new Error('Try again later');
            const body = JSON.parse(await (0, httputil_1.readRawBody)(req, 16384));
            if (['/phone/device', '/phone/devices', '/phone/remove', '/phone/config'].includes(path)) {
                const cookie = (0, httputil_1.parseCookies)(req)['__Host-auth_account'];
                const raw = validId(cookie) ? await this.redis.get('authsvc:account-password:' + (0, mfa_crypto_1.digest)(cookie)) : null;
                if (!raw) {
                    reply(401, { error: 'Sign in through Account security, then return here.' });
                    return true;
                }
                const session = JSON.parse(raw);
                if (!await mfa.validateReceipt(session.receipt, session.username, 'account'))
                    throw new Error('Account verification expired');
                const owner = (0, mfa_crypto_1.digest)(`${this.config.ldapDomain.toLowerCase()}\0${this.config.ldapSearchBase.toLowerCase()}\0${session.directoryId}`);
                if (path === '/phone/config') {
                    reply(200, { publicKey: settings.webPush.publicKey });
                    return true;
                }
                if (path === '/phone/devices') {
                    reply(200, { devices: await db_1.prisma.mfaFactor.findMany({ where: { principalId: owner, kind: 'webpush', revokedAt: null }, select: { id: true, label: true, createdAt: true } }) });
                    return true;
                }
                if (!(await (0, turnstile_1.checkEndpointRateLimit)(this.redis, PREFIX + 'enroll:' + owner, 10, 900)).allowed)
                    throw new Error('Try again later');
                const subscription = path === '/phone/device' ? appleSubscription(body.subscription) : undefined;
                const approvalKey = path === '/phone/device' && body.approvalKey !== undefined ? phonePublicKey(body.approvalKey) : undefined;
                const target = subscription ? (0, mfa_crypto_1.digest)(JSON.stringify([subscription.endpoint, approvalKey ?? null])) : String(body.id);
                const expectedApproval = JSON.stringify({ receipt: session.receipt, action: path, target });
                let deviceId;
                await (0, db_1.withSessionAdvisoryLock)('mfa-enrollment:' + owner, async () => {
                    if (!await mfa.validateReceipt(session.receipt, session.username, 'account'))
                        throw new Error('Account verification expired');
                    const approvalToken = 'authsvc:account-password:' + (0, mfa_crypto_1.digest)(cookie) + ':approval';
                    if (await this.redis.get(approvalToken) !== expectedApproval)
                        throw new PhoneVerificationRequired(path, target);
                    if (await this.redis.getDel(approvalToken) !== expectedApproval)
                        throw new Error('Another request used this verification');
                    if (path === '/phone/remove') {
                        await db_1.prisma.mfaFactor.updateMany({ where: { id: String(body.id), principalId: owner, kind: 'webpush', revokedAt: null }, data: { revokedAt: new Date() } });
                    }
                    else {
                        if (!await db_1.prisma.mfaFactor.count({ where: { principalId: owner, kind: { in: settings.allowTotp ? ['passkey', 'totp'] : ['passkey'] }, revokedAt: null } }))
                            throw new Error('Enroll a passkey or authenticator before enabling phone approvals');
                        const credentialId = 'webpush:' + (0, mfa_crypto_1.digest)(subscription.endpoint);
                        const existing = await db_1.prisma.mfaFactor.findUnique({ where: { credentialId } });
                        if (existing && existing.principalId !== owner)
                            throw new Error('This device belongs to another account');
                        if (!existing && await db_1.prisma.mfaFactor.count({ where: { principalId: owner, kind: 'webpush', revokedAt: null } }) >= 5)
                            throw new Error('Remove a phone before adding another');
                        const data = { label: 'Apple phone approval', encryptedSeed: (0, mfa_crypto_1.sealSeed)(JSON.stringify({ ...subscription, ...(approvalKey ? { approvalKey } : {}) }), owner, settings.encryptionKey), revokedAt: null };
                        const device = await db_1.prisma.mfaFactor.upsert({ where: { credentialId }, create: { ...data, principalId: owner, kind: 'webpush', credentialId }, update: data });
                        deviceId = device.id;
                    }
                    await db_1.prisma.auditLog.create({ data: { action: path === '/phone/remove' ? 'PHONE_DEVICE_REMOVED' : 'PHONE_DEVICE_ENROLLED', category: 'authentication', username: session.username, actorType: 'user', eventKind: 'security', success: true, outcome: 'success' } });
                });
                reply(200, { ok: true, ...(deviceId ? { deviceId } : {}) });
                return true;
            }
            if (!['/phone/options', '/phone/approve', '/phone/approve-totp', '/phone/device-options', '/phone/approve-device'].includes(path) || !validId(body.request))
                throw new Error('Invalid request');
            const id = body.request;
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(this.redis, PREFIX + 'attempt:' + id, 5, 120)).allowed) {
                await this.redis.getDel(PREFIX + id);
                throw new Error('Verification limit reached');
            }
            await (0, db_1.withSessionAdvisoryLock)(PREFIX + id, async () => {
                const raw = await this.redis.get(PREFIX + id);
                if (!raw)
                    throw new Error('Request expired');
                const request = JSON.parse(raw);
                const principal = await db_1.prisma.mfaPrincipal.findUnique({ where: { id: request.owner } });
                if (request.expires <= Date.now() || request.approvedFactor || principal?.version !== request.version)
                    throw new Error('Request expired');
                if (typeof body.code !== 'string' || (0, mfa_crypto_1.digest)(body.code) !== request.codeHash)
                    throw new Error('Code does not match');
                if (!await db_1.prisma.mfaFactor.count({ where: { id: { in: request.deviceIds }, principalId: request.owner, kind: 'webpush', revokedAt: null } }))
                    throw new Error('Phone registration revoked');
                if (path === '/phone/device-options' || path === '/phone/approve-device') {
                    if (typeof body.deviceId !== 'string' || !request.deviceIds.includes(body.deviceId))
                        throw new Error('Phone not registered for this request');
                    const device = await db_1.prisma.mfaFactor.findUnique({ where: { id: body.deviceId } });
                    if (!device || device.revokedAt || device.kind !== 'webpush' || device.principalId !== request.owner || !device.encryptedSeed)
                        throw new Error('Phone registration revoked');
                    const key = phonePublicKey(JSON.parse((0, mfa_crypto_1.openSeed)(device.encryptedSeed, request.owner, settings.encryptionKey)).approvalKey);
                    // Each authenticated re-enrollment has new encrypted material, even if the public key is reused.
                    const keyHash = (0, mfa_crypto_1.digest)(device.encryptedSeed);
                    if (request.deviceVersions?.[device.id] !== keyHash)
                        throw new Error('Phone enrollment changed');
                    if (path === '/phone/device-options') {
                        request.deviceChallenge = { nonce: (0, mfa_crypto_1.opaqueToken)(), deviceId: device.id, keyHash };
                        await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: Math.max(1, Math.ceil((request.expires - Date.now()) / 1000)) });
                        reply(200, { payload: deviceProof(settings.origin, id, request, device.id, request.deviceChallenge.nonce) });
                        return;
                    }
                    const challenge = request.deviceChallenge;
                    delete request.deviceChallenge;
                    await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: Math.max(1, Math.ceil((request.expires - Date.now()) / 1000)) });
                    if (!challenge || challenge.deviceId !== device.id || challenge.keyHash !== keyHash || typeof body.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(body.signature))
                        throw new Error('Restart phone approval');
                    const signature = Buffer.from(body.signature, 'base64url');
                    if (signature.length !== 64 || !(0, node_crypto_1.verify)('sha256', Buffer.from(deviceProof(settings.origin, id, request, device.id, challenge.nonce)), { key: (0, node_crypto_1.createPublicKey)({ key, format: 'jwk' }), dsaEncoding: 'ieee-p1363' }, signature))
                        throw new Error('Invalid phone signature');
                    const updated = await db_1.prisma.mfaFactor.updateMany({ where: { id: device.id, principalId: request.owner, kind: 'webpush', revokedAt: null, encryptedSeed: device.encryptedSeed }, data: { lastUsedAt: new Date() } });
                    if (updated.count !== 1 || request.expires <= Date.now())
                        throw new Error('Phone state changed');
                    request.approvedFactor = device.id;
                    request.approvedDeviceKey = keyHash;
                    delete request.challenge;
                    await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: Math.max(1, Math.ceil((request.expires - Date.now()) / 1000)) });
                    await db_1.prisma.auditLog.create({ data: { action: 'PHONE_SIGNIN_APPROVED_DEVICE', category: 'authentication', username: principal.username, actorType: 'user', eventKind: 'security', success: true, outcome: 'success' } });
                    reply(200, { ok: true });
                    return;
                }
                if (path === '/phone/approve-totp') {
                    if (!settings.allowTotp || typeof body.totp !== 'string' || !/^\d{6}$/.test(body.totp))
                        throw new Error('Authenticator unavailable');
                    const totps = await db_1.prisma.mfaFactor.findMany({ where: { principalId: request.owner, kind: 'totp', revokedAt: null } });
                    for (const factor of totps) {
                        if (!factor.encryptedSeed)
                            continue;
                        const step = (0, mfa_crypto_1.totpStep)((0, mfa_crypto_1.openSeed)(factor.encryptedSeed, request.owner, settings.encryptionKey), body.totp);
                        if (step === null || BigInt(step) <= factor.lastStep)
                            continue;
                        const updated = await db_1.prisma.mfaFactor.updateMany({ where: { id: factor.id, principalId: request.owner, revokedAt: null, lastStep: { lt: BigInt(step) } }, data: { lastStep: BigInt(step), lastUsedAt: new Date() } });
                        if (updated.count !== 1)
                            continue;
                        if (request.expires <= Date.now())
                            throw new Error('Request expired');
                        request.approvedFactor = factor.id;
                        delete request.challenge;
                        await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: Math.max(1, Math.ceil((request.expires - Date.now()) / 1000)) });
                        await db_1.prisma.auditLog.create({ data: { action: 'PHONE_SIGNIN_APPROVED_TOTP', category: 'authentication', username: principal.username, actorType: 'user', eventKind: 'security', success: true, outcome: 'success' } });
                        reply(200, { ok: true });
                        return;
                    }
                    throw new Error('Invalid or already used authenticator code');
                }
                const factors = await db_1.prisma.mfaFactor.findMany({ where: { principalId: request.owner, kind: 'passkey', revokedAt: null } });
                if (!factors.length)
                    throw new Error('A registered passkey is required');
                if (path === '/phone/options') {
                    const options = await (0, server_1.generateAuthenticationOptions)({ rpID: settings.rpId, userVerification: 'required', allowCredentials: factors.map(f => ({ id: f.credentialId, transports: f.transports })) });
                    request.challenge = options.challenge;
                    await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: Math.max(1, Math.ceil((request.expires - Date.now()) / 1000)) });
                    reply(200, options);
                    return;
                }
                const challenge = request.challenge;
                delete request.challenge;
                await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: Math.max(1, Math.ceil((request.expires - Date.now()) / 1000)) });
                const response = body.response;
                const factor = factors.find(f => f.credentialId === response?.id);
                if (!challenge || !factor?.publicKey)
                    throw new Error('Restart verification');
                const result = await (0, server_1.verifyAuthenticationResponse)({ response, expectedChallenge: challenge, expectedOrigin: settings.origin, expectedRPID: settings.rpId, requireUserVerification: true, credential: { id: factor.credentialId, publicKey: new Uint8Array(factor.publicKey), counter: Number(factor.counter), transports: factor.transports } });
                if (!result.verified || request.expires <= Date.now())
                    throw new Error('Verification failed');
                const updated = await db_1.prisma.mfaFactor.updateMany({ where: { id: factor.id, revokedAt: null, counter: factor.counter, lastUsedAt: factor.lastUsedAt }, data: { counter: BigInt(result.authenticationInfo.newCounter), lastUsedAt: new Date() } });
                if (updated.count !== 1)
                    throw new Error('Passkey state changed');
                request.approvedFactor = factor.id;
                await this.redis.set(PREFIX + id, JSON.stringify(request), { EX: Math.max(1, Math.ceil((request.expires - Date.now()) / 1000)) });
                await db_1.prisma.auditLog.create({ data: { action: 'PHONE_SIGNIN_APPROVED', category: 'authentication', username: principal.username, actorType: 'user', eventKind: 'security', success: true, outcome: 'success' } });
                reply(200, { ok: true });
            });
        }
        catch (error) {
            if (!res.headersSent) {
                if (error instanceof PhoneVerificationRequired)
                    reply(403, { error: error.message, verificationRequired: true, action: error.action, target: error.target });
                else
                    reply(400, { error: error instanceof PhoneApprovalError ? error.message : 'Unable to complete phone verification. Check the computer code, reconnect this phone through Account security, or use your passkey or authenticator fallback.' });
            }
        }
        return true;
    }
}
exports.PhonePush = PhonePush;