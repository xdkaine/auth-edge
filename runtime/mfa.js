"use strict";
const { displayName } = require('../lib/instance.cjs');
Object.defineProperty(exports, "__esModule", { value: true });
exports.MfaService = void 0;
exports.principalId = principalId;
const phone_push_1 = require("./phone-push");
const request_observability_1 = require("./request-observability");
const mfa_broker_1 = require("./mfa-broker");
const recovery_policy_1 = require("./recovery-policy");
const backup_code_1 = require("./backup-code");
const recovery_mail_1 = require("./recovery-mail");
const server_1 = require("@simplewebauthn/server");
const db_1 = require("./db");
const clone_safety_1 = require("./clone-safety");
const ldap_1 = require("./ldap");
const mfa_crypto_1 = require("./mfa-crypto");
const totp_qr_1 = require("./totp-qr");
const httputil_1 = require("./httputil");
const passkey_ui_1 = require("./passkey-ui");
const mfa_ui_1 = require("./mfa-ui");
const mfa_push_1 = require("./mfa-push");
const turnstile_1 = require("./turnstile");
const PREFIX = 'authsvc:mfa:';
const COOKIE = '__Host-auth_mfa';
const TTL = 300;
const RECEIPT_TTL = require('./signin-lifetime.cjs').SIGNIN_SECONDS;
const jsonHeaders = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer' };
const validId = (id) => typeof id === 'string' && /^[A-Za-z0-9_-]{43}$/.test(id);
function principalId(config, guid) {
    if (!/^[a-f0-9]{32}$/.test(guid))
        throw new Error('Stable AD identity unavailable');
    if (require('../lib/local-accounts.cjs').localMode(config))
        return (0, mfa_crypto_1.digest)('local-passkey\0' + config.issuer + '\0' + guid);
    return (0, mfa_crypto_1.digest)(`${config.ldapDomain.toLowerCase()}\0${config.ldapSearchBase.toLowerCase()}\0${guid}`);
}
class MfaService {
    config;
    redis;
    shared;
    constructor(config, redis) {
        this.config = config;
        this.redis = redis;
        const settings = (0, mfa_broker_1.loadSharedMfa)();
        if (settings) {
            if (!config.mfa?.required)
                throw new Error('Shared MFA requires enforced MFA');
            this.shared = new mfa_broker_1.SharedMfa(config, redis, settings);
        }
    }
    get settings() { if (!this.config.mfa?.required)
        throw new Error('MFA disabled'); return this.config.mfa; }
    async audit(tx, action, success) {
        await db_1.prisma.auditLog.create({ data: { action, category: 'authentication', eventKind: 'security', actorType: 'user', username: tx.username, subjectUsername: tx.username, outcome: success ? 'success' : 'denied', success, details: JSON.stringify({ surface: 'mfa', destination: tx.destination, method: tx.auditMethod || tx.method, flowId: tx.auditFlowId }) } });
    }
    /** Anonymous challenges can only prove an already enrolled, user-verified passkey. */
    async handlePrimaryPasskey(req, res, resolve) {
        const path = new URL(req.url ?? '/', this.config.issuer).pathname;
        if (path === '/mfa/passkey.js' && req.method === 'GET') {
            res.writeHead(200, { ...jsonHeaders, 'Content-Type': 'application/javascript', 'X-Content-Type-Options': 'nosniff' }).end(passkey_ui_1.PASSKEY_JS);
            return true;
        }
        const match = /^(\/interaction\/[^/]+\/passkey|\/account\/passkey|\/admin\/passkey)\/(options|verify)$/.exec(path);
        if (!match)
            return false;
        try {
            const settings = this.settings;
            if ((0, clone_safety_1.isProductionCloneReadOnly)() || this.shared?.settings.role === 'client')
                throw new Error('Passkey sign-in unavailable');
            if (req.method !== 'POST' || req.headers.origin !== settings.origin || req.headers['content-type']?.split(';')[0] !== 'application/json')
                throw new Error('Invalid request');
            const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: this.config.trustProxyHeaders });
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(this.redis, PREFIX + 'primary-ip:' + (0, mfa_crypto_1.digest)(ip ?? 'unknown'), 30, 300)).allowed)
                throw new Error('Sign-in limit reached');
            const body = JSON.parse(await (0, httputil_1.readRawBody)(req, 32768));
            if (match[2] === 'options') {
                const id = (0, mfa_crypto_1.opaqueToken)(), binding = (0, mfa_crypto_1.opaqueToken)();
                const options = await (0, server_1.generateAuthenticationOptions)({ rpID: settings.rpId, userVerification: 'required' });
                await this.redis.set(PREFIX + 'primary:' + id, JSON.stringify({ binding: (0, mfa_crypto_1.digest)(binding), base: match[1], challenge: options.challenge }), { EX: TTL });
                res.writeHead(200, { ...jsonHeaders, 'Set-Cookie': `${COOKIE}=${binding}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${TTL}` }).end(JSON.stringify({ id, options }));
                return true;
            }
            const binding = (0, httputil_1.parseCookies)(req)[COOKIE];
            if (!validId(body.id) || !validId(binding))
                throw new Error('Expired challenge');
            const key = PREFIX + 'primary:' + body.id, raw = await this.redis.get(key);
            if (!raw)
                throw new Error('Expired challenge');
            const state = JSON.parse(raw);
            if (state.binding !== (0, mfa_crypto_1.digest)(binding) || state.base !== match[1])
                throw new Error('Wrong browser or interaction');
            if (await this.redis.getDel(key) !== raw)
                throw new Error('Challenge consumed');
            const response = body.response;
            if (!response || typeof response.id !== 'string' || response.id.length > 2048)
                throw new Error('Invalid credential');
            const factor = await db_1.prisma.mfaFactor.findUnique({ where: { credentialId: response.id }, include: { principal: true } });
            if (!factor || factor.kind !== 'passkey' || factor.revokedAt || !factor.publicKey || !factor.principal.username)
                throw new Error('Passkey unavailable');
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(this.redis, PREFIX + 'attempt:' + factor.principalId, 10, 300)).allowed)
                throw new Error('Verification limit reached');
            // Registration uses this opaque principal ID as the discoverable user handle.
            if (!response.response?.userHandle || !Buffer.from(response.response.userHandle, 'base64url').equals(Buffer.from(factor.principalId, 'hex')))
                throw new Error('Passkey identity mismatch');
            await (0, db_1.withSessionAdvisoryLock)('mfa-enrollment:' + factor.principalId, async () => {
                const result = await (0, server_1.verifyAuthenticationResponse)({ response, expectedChallenge: state.challenge, expectedOrigin: settings.origin, expectedRPID: settings.rpId, requireUserVerification: true,
                    credential: { id: factor.credentialId, publicKey: new Uint8Array(factor.publicKey), counter: Number(factor.counter), transports: factor.transports } });
                if (!result.verified)
                    throw new Error('Passkey not verified');
                const ad = await require('../lib/local-accounts.cjs').identityState(this.config, factor.principal.username);
                if (!ad.ok || ad.disabled || ad.locked || ad.expired || !ad.directoryId || principalId(this.config, ad.directoryId) !== factor.principalId)
                    throw new Error('Directory identity unavailable');
                const login = await resolve(factor.principal.username, ad.directoryId, { memberOf: ad.memberOf, displayName: ad.displayName, mail: ad.mail });
                if (login.username !== factor.principal.username || login.directoryId !== ad.directoryId)
                    throw new Error('Identity mismatch');
                const tx = { ...login, context: { ...login.context, auditClientId: (0, request_observability_1.currentRequestEvidence)()?.clientId }, credentialVersion: factor.principal.version, binding: state.binding, principalId: factor.principalId, expires: Date.now() + TTL * 1000, operations: 0, attempts: 0 };
                await this.requireCurrentVersion(tx);
                const updated = await db_1.prisma.mfaFactor.updateMany({ where: { id: factor.id, revokedAt: null, counter: factor.counter, lastUsedAt: factor.lastUsedAt }, data: { counter: BigInt(result.authenticationInfo.newCounter), lastUsedAt: new Date() } });
                if (updated.count !== 1)
                    throw new Error('Passkey state changed');
                await this.complete(tx, factor.id, 'urn:home:amr:webauthn');
                await this.audit(tx, 'PASSKEY_SIGNIN_VERIFIED', true);
                const id = (0, mfa_crypto_1.opaqueToken)();
                await this.redis.set(PREFIX + 'tx:' + id, JSON.stringify(tx), { EX: TTL });
                const continuation = login.destination === 'oidc' ? `/interaction/${String(login.context.uid)}/mfa/${id}` : `/mfa/${id}`;
                res.writeHead(200, jsonHeaders).end(JSON.stringify({ continuation }));
            });
        }
        catch {
            await db_1.prisma.auditLog.create({ data: { action: 'PASSKEY_SIGNIN_FAILED', username: 'anonymous', category: 'authentication', eventKind: 'security', actorType: 'anonymous', outcome: 'denied', success: false } }).catch(() => { });
            if (!res.headersSent)
                res.writeHead(400, jsonHeaders).end(JSON.stringify({ error: 'Passkey sign-in could not be verified. Try again or use password and authenticator.' }));
        }
        return true;
    }
    async begin(req, res, login) {
        if (!this.config.mfa?.required)
            throw new Error('MFA disabled');
        if ((0, clone_safety_1.isProductionCloneReadOnly)())
            throw new Error('MFA enrollment and sign-in are disabled on read-only production clones');
        const id = (0, mfa_crypto_1.opaqueToken)(), binding = (0, mfa_crypto_1.opaqueToken)();
        const owner = principalId(this.config, login.directoryId);
        // Bound account cooldown prevents password holders from creating unlimited transactions.
        if (!await this.redis.set(`${PREFIX}begin:${owner}`, '1', { EX: 10, NX: true }))
            throw new Error('Please wait before restarting sign-in');
        const tx = { ...login, context: { ...login.context, auditClientId: (0, request_observability_1.currentRequestEvidence)()?.clientId }, principalId: owner, binding: (0, mfa_crypto_1.digest)(binding), expires: Date.now() + TTL * 1000, attempts: 0, operations: 0 };
        await (0, db_1.withSessionAdvisoryLock)(`mfa-enrollment:${owner}`, async () => {
            await this.requireCurrentVersion(tx);
            await this.redis.set(`${PREFIX}tx:${id}`, JSON.stringify(tx), { EX: TTL });
        });
        const base = login.destination === 'oidc' ? `/interaction/${String(login.context.uid)}/mfa` : '/mfa';
        res.writeHead(303, { Location: `${base}/${id}`, 'Cache-Control': 'no-store', 'Set-Cookie': `${COOKIE}=${binding}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${TTL}` }).end();
    }
    async validateReceipt(id, accountId, destination) {
        try {
            if (!validId(id))
                return false;
            const raw = await this.redis.get(`${PREFIX}receipt:${id}`);
            if (!raw)
                return false;
            const receipt = JSON.parse(raw);
            if (receipt.verifiedAt !== undefined && !require('./signin-lifetime.cjs').remainingSeconds(receipt.verifiedAt)) return false;
            if (receipt.accountId !== accountId || receipt.destination !== destination)
                return false;
            if(receipt.sessionReuseParent&&!await require('./session-controls.cjs').validateParent(this,receipt,this.redis))return false;
            if (receipt.bridge && !await require('./admin-sso.cjs').validateParent(this, receipt, this.redis)) return false;
            if (receipt.sharedProof) {
                if (!receipt.directoryId || this.shared?.settings.role !== 'client')
                    return false;
                const principal = await db_1.prisma.mfaPrincipal.findUnique({ where: { id: receipt.principalId } });
                if (!principal || principal.version !== receipt.version || principalId(this.config, receipt.directoryId) !== receipt.principalId)
                    return false;
                const ad = await require('../lib/local-accounts.cjs').identityState(this.config, receipt.username);
                if (!ad.ok || ad.disabled || ad.locked || ad.expired || ad.directoryId !== receipt.directoryId)
                    return false;
                return this.shared.check(receipt.sharedProof, receipt.username, receipt.directoryId);
            }
            const factor = await db_1.prisma.mfaFactor.findUnique({ where: { id: receipt.factorId }, include: { principal: true } });
            if (!factor || factor.revokedAt || factor.principalId !== receipt.principalId || factor.principal.version !== receipt.version)
                return false;
            if (factor.kind === 'totp' && !this.settings.allowTotp)
                return false;
            if (factor.kind === 'webpush' && (!this.settings.webPush || !factor.encryptedSeed || receipt.phoneFactorVersion !== (0, mfa_crypto_1.digest)(factor.encryptedSeed)))
                return false;
            if (factor.kind === 'duo' && (!this.settings.duo || !factor.credentialId?.startsWith(`duo:${this.settings.duo.host}:`)))
                return false;
            const ad = await require('../lib/local-accounts.cjs').identityState(this.config, receipt.username);
            return ad.ok && !ad.disabled && !ad.locked && !ad.expired && !!ad.directoryId && principalId(this.config, ad.directoryId) === receipt.principalId;
        }
        catch {
            return false;
        }
    }
    /** Proof stays server-side and is bound to the exact provider session, never account-wide. */
    async validateOidc(accountId, uid, proof) {
        try {
            if (typeof uid !== 'string' || !uid || uid.length > 128)
                return false;
            const key = `${PREFIX}session:${uid}`;
            if (validId(proof)) {
                if (!await this.validateReceipt(proof, accountId, 'oidc'))
                    return false;
                const ttl = Math.min(RECEIPT_TTL, await this.redis.ttl(`${PREFIX}receipt:${proof}`));
                if (!Number.isInteger(ttl) || ttl < 1) return false;
                const bound = `${PREFIX}receipt-session:${proof}`;
                await this.redis.set(bound, uid, { EX: ttl, NX: true });
                if (await this.redis.get(bound) !== uid)
                    return false;
                await this.redis.set(key, proof, { EX: ttl });
            }
            return await this.validateReceipt(await this.redis.get(key), accountId, 'oidc');
        }
        catch {
            return false;
        }
    }
    async factors(tx) {
        return db_1.prisma.mfaFactor.findMany({ where: { principalId: tx.principalId, revokedAt: null } });
    }
    async requireCurrentVersion(tx) {
        const principal = await db_1.prisma.mfaPrincipal.findUnique({ where: { id: tx.principalId } });
        if (!Number.isInteger(tx.credentialVersion) || !principal || principal.version !== tx.credentialVersion) {
            throw new Error('First-factor verification expired. Sign in again.');
        }
    }
    async checkGrant(tx, token) {
        if (!validId(token))
            throw new Error('A valid enrollment code from your operator is required');
        const hash = (0, mfa_crypto_1.digest)(token);
        const grant = await db_1.prisma.mfaEnrollmentGrant.findUnique({ where: { tokenHash: hash } });
        if (!grant || grant.principalId !== tx.principalId || grant.consumedAt || grant.expiresAt.getTime() <= Date.now())
            throw new Error('Enrollment code is invalid or expired');
        return hash;
    }
    async enroll(tx, grant, data) {
        const ad = await require('../lib/local-accounts.cjs').identityState(this.config, tx.username);
        if (!ad.ok || ad.disabled || ad.locked || ad.expired || !ad.directoryId || principalId(this.config, ad.directoryId) !== tx.principalId)
            throw new Error('Active directory identity required');
        // The request dispatcher holds the principal lock across this transaction.
        let recovered = false;
        const enrolled = await db_1.prisma.$transaction(async (db) => {
            const consumed = await db.mfaEnrollmentGrant.updateMany({ where: { tokenHash: grant, principalId: tx.principalId, consumedAt: null, expiresAt: { gt: new Date() } }, data: { consumedAt: new Date() } });
            if (consumed.count !== 1)
                throw new Error('Enrollment code is invalid or expired');
            await db.mfaPrincipal.upsert({ where: { id: tx.principalId }, create: { id: tx.principalId, username: tx.username }, update: { username: tx.username } });
            const record = await db.mfaEnrollmentGrant.findUnique({ where: { tokenHash: grant } });
            if (record?.createdBy?.startsWith('self-email:') || record?.createdBy?.startsWith('self-backup:')) {
                const policy = await (0, recovery_policy_1.recoveryPolicy)(this.config, tx.username);
                if ((record.createdBy.startsWith('self-email:') && policy.mode !== 'mailbox') || principalId(this.config, policy.directoryId) !== tx.principalId)
                    throw new Error('Administrator recovery approval required');
                const principal = await db.mfaPrincipal.findUnique({ where: { id: tx.principalId } });
                if (!principal || !['self-email:', 'self-backup:'].some(prefix => record.createdBy === prefix + principal.version))
                    throw new Error('Recovery was superseded');
                await db.mfaFactor.updateMany({ where: { principalId: tx.principalId, revokedAt: null }, data: { revokedAt: new Date() } });
                await db.mfaPrincipal.update({ where: { id: tx.principalId }, data: { version: { increment: 1 } } });
                recovered = true;
                await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: tx.principalId } });
                await db.auditLog.create({ data: { action: 'MFA_SELF_RECOVERY_COMPLETED', category: 'authentication', username: tx.username, actorType: 'user', eventKind: 'security', outcome: 'success', success: true } });
            }
            const factor = await db.mfaFactor.create({ data });
            await db.auditLog.create({ data: { action: 'MFA_FACTOR_ENROLLED', category: 'authentication', username: tx.username, actorType: 'user', eventKind: 'security', outcome: 'success', success: true, details: JSON.stringify({ kind: data.kind }) } });
            return factor;
        });
        // Only this successful recovery transaction may advance its own proof.
        if (recovered)
            tx.credentialVersion = tx.credentialVersion + 1;
        return enrolled;
    }
    async complete(tx, factorId, method) {
        const factor = await db_1.prisma.mfaFactor.findUnique({ where: { id: factorId }, include: { principal: true } });
        if (!factor || factor.revokedAt || factor.principalId !== tx.principalId || factor.principal.version !== tx.credentialVersion)
            throw new Error('Factor is unavailable');
        const receipt = { accountId: tx.accountId, username: tx.username, principalId: tx.principalId, factorId, version: factor.principal.version, method, destination: tx.destination, ...(tx.context.adminAction ? { adminAction: tx.context.adminAction } : {}) };
        if (factor.kind === 'webpush' && factor.encryptedSeed) receipt.phoneFactorVersion = (0, mfa_crypto_1.digest)(factor.encryptedSeed);
        const id = (0, mfa_crypto_1.opaqueToken)();
        receipt.verifiedAt=Number.isFinite(tx.context.qrVerifiedAt)?Math.min(tx.context.qrVerifiedAt,Date.now()):Date.now();
        receipt.directoryId=tx.directoryId;
        tx.auditMethod = method;
        tx.auditFlowId = require('./admin-visibility.cjs').flowReference(id);
        await this.audit(tx, 'MFA_VERIFIED', true);
        await this.redis.set(`${PREFIX}receipt:${id}`, JSON.stringify(receipt), { EX: require('./signin-lifetime.cjs').remainingSeconds(receipt.verifiedAt) });
        if (!await this.validateReceipt(id, tx.accountId, tx.destination))
            throw new Error('Directory access could not be verified');
        tx.receipt = id;
        tx.method = method;
        delete tx.challenge;
        delete tx.totp;
        delete tx.push;
        return { complete: true };
    }
    async operation(tx, action, body) {
        if (require('../lib/local-accounts.cjs').localMode(this.config) &&
            !['register-options','register-verify','passkey-options','passkey-verify'].includes(action))
            throw new Error('Local accounts use a passkey');
        const settings = this.settings;
        if((tx.context.action==='/account/passkeys/add'||tx.context.qrPhoneSignIn===true) && ['register-options','register-verify','totp-setup','totp-enroll','recovery-send','recovery-verify','recovery-backup','recovery-request-admin'].includes(action))throw new Error('Use an existing verification method to add a passkey.');
        if (tx.receipt)
            throw new Error('Sign-in is already verified');
        if (action === 'shared-start') {
            if (this.shared?.settings.role !== 'client' || typeof body.callbackPath !== 'string')
                throw new Error('Shared MFA unavailable');
            tx.sharedVerifier = (0, mfa_crypto_1.opaqueToken)();
            return { redirect: await this.shared.start(tx, body.callbackPath, tx.sharedVerifier) };
        }
        if (['passkey-verify', 'register-verify', 'totp-verify', 'totp-enroll', 'push-start', 'phone-start', 'recovery-send', 'recovery-verify', 'recovery-backup'].includes(action)) {
            const budget = await (0, turnstile_1.checkEndpointRateLimit)(this.redis, `${PREFIX}attempt:${tx.principalId}`, 10, 300);
            if (!budget.allowed)
                throw new Error('Verification limit reached');
        }
        if (action === 'recovery-backup') {
            const code = (0, backup_code_1.normalizeBackupCode)(body.code);
            if (tx.context.allowEmailRecovery === false || tx.context.passkeySignIn || tx.context.adminAction || !code)
                throw new Error('Current password and a saved recovery code required');
            const policy = await (0, recovery_policy_1.recoveryPolicy)(this.config, tx.username);
            if (principalId(this.config, policy.directoryId) !== tx.principalId)
                throw new Error('Directory identity changed');
            const token = (0, mfa_crypto_1.opaqueToken)();
            await db_1.prisma.$transaction(async (db) => {
                const principal = await db.mfaPrincipal.findUnique({ where: { id: tx.principalId } });
                if (!principal)
                    throw new Error('Recovery unavailable');
                const used = await db.mfaFactor.updateMany({ where: { principalId: tx.principalId, kind: 'recovery-code', credentialId: `recovery:${(0, mfa_crypto_1.digest)(code)}`, revokedAt: null }, data: { revokedAt: new Date(), lastUsedAt: new Date() } });
                if (used.count !== 1)
                    throw new Error('Invalid or previously used recovery code');
                await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: tx.principalId } });
                await db.mfaEnrollmentGrant.create({ data: { tokenHash: (0, mfa_crypto_1.digest)(token), principalId: tx.principalId, createdBy: `self-backup:${principal.version}`, expiresAt: new Date(tx.expires) } });
                await db.auditLog.create({ data: { action: 'MFA_BACKUP_RECOVERY_VERIFIED', category: 'authentication', username: tx.username, actorType: 'user', eventKind: 'security', outcome: 'success', success: true } });
            });
            tx.recoveryGrant = token;
            delete tx.emailRecovery;
            return { recoveryVerified: true };
        }
        if (action === 'recovery-policy' || action === 'recovery-request-admin') {
            if (tx.context.allowEmailRecovery === false)
                throw new Error('Current AD password required');
            const policy = await (0, recovery_policy_1.recoveryPolicy)(this.config, tx.username);
            if (principalId(this.config, policy.directoryId) !== tx.principalId)
                throw new Error('Directory identity changed');
            if (action === 'recovery-request-admin') {
                if (policy.mode !== 'administrator')
                    throw new Error('Administrator recovery request is not applicable');
                if (!(await (0, turnstile_1.checkEndpointRateLimit)(this.redis, `${PREFIX}recovery-request:${tx.principalId}`, 3, 900)).allowed)
                    throw new Error('Recovery request limit reached');
                await db_1.prisma.auditLog.create({ data: { action: 'MFA_ADMIN_RECOVERY_REQUESTED', category: 'authentication', username: tx.username, subjectUsername: tx.username, actorType: 'user', eventKind: 'security', outcome: 'pending', success: true, details: JSON.stringify({ principalId: tx.principalId }) } });
                return { requested: true };
            }
            return { mode: policy.mode, mailboxAvailable: policy.mode === 'mailbox' && !!settings.recoveryMail?.recipients[tx.principalId] };
        }
        if (action === 'recovery-send' || action === 'recovery-verify') {
            const policy = await (0, recovery_policy_1.recoveryPolicy)(this.config, tx.username);
            if (policy.mode !== 'mailbox' || principalId(this.config, policy.directoryId) !== tx.principalId)
                throw new Error('Administrator recovery approval required');
            const mail = settings.recoveryMail;
            if (tx.context.allowEmailRecovery === false || !mail?.recipients[tx.principalId])
                throw new Error('Recovery is unavailable');
            const ad = await require('../lib/local-accounts.cjs').identityState(this.config, tx.username);
            if (!ad.ok || ad.disabled || ad.locked || ad.expired || !ad.directoryId || principalId(this.config, ad.directoryId) !== tx.principalId)
                throw new Error('Active directory identity required');
            if (action === 'recovery-send') {
                if (!(await (0, turnstile_1.checkEndpointRateLimit)(this.redis, `${PREFIX}recovery-send:${tx.principalId}`, 3, 900)).allowed)
                    throw new Error('Recovery request limit reached');
                const principal = await db_1.prisma.mfaPrincipal.upsert({ where: { id: tx.principalId }, create: { id: tx.principalId, username: tx.username }, update: {} });
                const code = (0, mfa_crypto_1.opaqueToken)();
                delete tx.recoveryGrant;
                tx.emailRecovery = { hash: (0, mfa_crypto_1.digest)(code), version: principal.version };
                await this.audit(tx, 'MFA_SELF_RECOVERY_REQUESTED', true);
                await this.redis.set(`${PREFIX}recovery-latest:${tx.principalId}`, (0, mfa_crypto_1.digest)(code), { EX: TTL });
                await (0, recovery_mail_1.sendRecoveryMail)(mail, tx.principalId, code, settings.origin, tx.expires);
                return { sent: true, expiresAt: new Date(tx.expires).toISOString() };
            }
            const proof = tx.emailRecovery;
            if (!proof || !validId(body.code) || (0, mfa_crypto_1.digest)(body.code) !== proof.hash || await this.redis.get(`${PREFIX}recovery-latest:${tx.principalId}`) !== proof.hash)
                throw new Error('Invalid recovery code');
            const token = (0, mfa_crypto_1.opaqueToken)();
            await db_1.prisma.$transaction(async (db) => {
                const principal = await db.mfaPrincipal.findUnique({ where: { id: tx.principalId } });
                if (!principal || principal.version !== proof.version)
                    throw new Error('Recovery was superseded');
                await db.mfaEnrollmentGrant.deleteMany({ where: { principalId: tx.principalId } });
                await db.mfaEnrollmentGrant.create({ data: { tokenHash: (0, mfa_crypto_1.digest)(token), principalId: tx.principalId, createdBy: `self-email:${principal.version}`, expiresAt: new Date(tx.expires) } });
                await db.auditLog.create({ data: { action: 'MFA_SELF_RECOVERY_VERIFIED', category: 'authentication', username: tx.username, actorType: 'user', eventKind: 'security', outcome: 'success', success: true } });
            });
            delete tx.emailRecovery;
            tx.recoveryGrant = token;
            return { recoveryVerified: true };
        }
        const factors = await this.factors(tx);
        if (action === 'passkey-options') {
            const options = await (0, server_1.generateAuthenticationOptions)({ rpID: settings.rpId, userVerification: 'required', allowCredentials: factors.filter(f => f.kind === 'passkey').map(f => ({ id: f.credentialId, transports: f.transports })) });
            if (!options.allowCredentials?.length)
                throw new Error('Enroll a passkey first');
            tx.challenge = { kind: 'authenticate', value: options.challenge };
            return options;
        }
        if (action === 'passkey-verify') {
            const challenge = tx.challenge;
            delete tx.challenge;
            if (challenge?.kind !== 'authenticate')
                throw new Error('Start passkey verification again');
            const response = body.response;
            const factor = factors.find(f => f.kind === 'passkey' && f.credentialId === response?.id);
            if (!factor?.publicKey)
                throw new Error('Passkey unavailable');
            const result = await (0, server_1.verifyAuthenticationResponse)({ response, expectedChallenge: challenge.value, expectedOrigin: settings.origin, expectedRPID: settings.rpId, requireUserVerification: true, credential: { id: factor.credentialId, publicKey: new Uint8Array(factor.publicKey), counter: Number(factor.counter), transports: factor.transports } });
            if (!result.verified)
                throw new Error('Passkey was not verified');
            const updated = await db_1.prisma.mfaFactor.updateMany({ where: { id: factor.id, revokedAt: null, counter: factor.counter, lastUsedAt: factor.lastUsedAt }, data: { counter: BigInt(result.authenticationInfo.newCounter), lastUsedAt: new Date() } });
            if (updated.count !== 1)
                throw new Error('Passkey state changed; retry sign-in');
            return this.complete(tx, factor.id, 'urn:home:amr:webauthn');
        }
        if (action === 'register-options') {
            const grant = await this.checkGrant(tx, tx.recoveryGrant ?? body.grant);
            const options = await (0, server_1.generateRegistrationOptions)({ rpName: (displayName), rpID: settings.rpId, userID: new Uint8Array(Buffer.from(tx.principalId, 'hex')), userName: tx.username, attestationType: 'none', supportedAlgorithmIDs: [-7, -257], authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, excludeCredentials: factors.filter(f => f.kind === 'passkey').map(f => ({ id: f.credentialId })) });
            tx.challenge = { kind: 'register', value: options.challenge, grant };
            return options;
        }
        if (action === 'register-verify') {
            const challenge = tx.challenge;
            delete tx.challenge;
            if (challenge?.kind !== 'register' || !challenge.grant)
                throw new Error('Restart enrollment');
            const result = await (0, server_1.verifyRegistrationResponse)({ response: body.response, expectedChallenge: challenge.value, expectedOrigin: settings.origin, expectedRPID: settings.rpId, requireUserVerification: true });
            if (!result.verified || !result.registrationInfo)
                throw new Error('Passkey enrollment failed');
            const credential = result.registrationInfo.credential;
            await this.enroll(tx, challenge.grant, { principalId: tx.principalId, kind: 'passkey', label: String(body.label || 'Passkey').slice(0, 80), credentialId: credential.id, publicKey: Buffer.from(credential.publicKey), counter: BigInt(credential.counter), transports: credential.transports ?? [] });
            return { enrolled: true };
        }
        if (action === 'totp-setup' && settings.allowTotp) {
            const grant = await this.checkGrant(tx, tx.recoveryGrant ?? body.grant);
            const otp = (0, mfa_crypto_1.newTotp)(tx.username);
            tx.totp = { grant, seed: (0, mfa_crypto_1.sealSeed)(otp.secret.base32, tx.principalId, settings.encryptionKey) };
            return { secret: otp.secret.base32, uri: otp.toString(), qrDataUrl: (0, totp_qr_1.totpQrDataUrl)(otp.toString()) };
        }
        if (action === 'totp-enroll' && settings.allowTotp) {
            const pending = tx.totp;
            if (!pending)
                throw new Error('Restart enrollment');
            const step = (0, mfa_crypto_1.totpStep)((0, mfa_crypto_1.openSeed)(pending.seed, tx.principalId, settings.encryptionKey), String(body.code));
            if (step === null)
                throw new Error('Invalid verification code');
            const factor = await this.enroll(tx, pending.grant, { principalId: tx.principalId, kind: 'totp', label: 'Authenticator', encryptedSeed: pending.seed, lastStep: BigInt(step) });
            delete tx.totp;
            return { enrolled: true, ...await this.complete(tx, factor.id, 'otp') };
        }
        if (action === 'totp-verify' && settings.allowTotp) {
            for (const factor of factors.filter(f => f.kind === 'totp' && f.encryptedSeed)) {
                const step = (0, mfa_crypto_1.totpStep)((0, mfa_crypto_1.openSeed)(factor.encryptedSeed, tx.principalId, settings.encryptionKey), String(body.code));
                if (step === null || BigInt(step) <= factor.lastStep)
                    continue;
                const update = await db_1.prisma.mfaFactor.updateMany({ where: { id: factor.id, revokedAt: null, lastStep: { lt: BigInt(step) } }, data: { lastStep: BigInt(step), lastUsedAt: new Date() } });
                if (update.count === 1)
                    return this.complete(tx, factor.id, 'otp');
            }
            throw new Error('Invalid or already used verification code');
        }
        if (action === 'phone-status' && settings.webPush)
            return { available: factors.some(f => f.kind === 'webpush') };
        if (action === 'phone-start' && settings.webPush) {
            if (tx.phoneRequest)
                throw new Error('A phone request is already pending');
            const request = await new phone_push_1.PhonePush(this.config, this.redis).start(tx.principalId);
            tx.phoneRequest = request.id;
            const approvalUrl = new URL('/phone/#' + request.id, this.config.issuer).toString();
            return { code: request.code, approvalUrl, qrDataUrl: (0, totp_qr_1.phoneApprovalQrDataUrl)(approvalUrl) };
        }
        if (action === 'phone-poll' && settings.webPush) {
            if (!tx.phoneRequest)
                throw new Error('Request phone approval first');
            const factor = await new phone_push_1.PhonePush(this.config, this.redis).consume(tx.phoneRequest, tx.principalId);
            if (!factor)
                return { waiting: true };
            delete tx.phoneRequest;
            const approved = await db_1.prisma.mfaFactor.findUnique({ where: { id: factor } });
            const method = approved?.kind === 'webpush' ? 'mca' : approved?.kind === 'totp' ? 'otp' : 'urn:home:amr:webauthn';
            return this.complete(tx, factor, method);
        }
        if (action === 'push-start' && settings.duo) {
            if (tx.push || !await this.redis.set(`${PREFIX}push-cooldown:${tx.principalId}`, '1', { EX: 60, NX: true }))
                throw new Error('Wait before requesting another push');
            const factor = factors.find(f => f.kind === 'duo' && f.credentialId?.startsWith(`duo:${settings.duo.host}:`));
            if (!factor)
                throw new Error('No approved push device');
            const push = await new mfa_push_1.DuoPush(settings.duo).start(factor.credentialId.split(':')[2]);
            tx.push = { ...push, factorId: factor.id };
            return { code: push.code, expires: push.expires };
        }
        if (action === 'push-poll' && settings.duo) {
            const push = tx.push;
            if (!push || Date.now() >= push.expires) {
                delete tx.push;
                throw new Error('Push approval expired');
            }
            const result = await new mfa_push_1.DuoPush(settings.duo).poll(push.txid);
            if (result === 'allow') {
                delete tx.push;
                if (Date.now() >= push.expires)
                    throw new Error('Push approval expired');
                return this.complete(tx, push.factorId, 'mca');
            }
            if (result === 'deny') {
                delete tx.push;
                throw new Error('Push request denied');
            }
            return { waiting: true };
        }
        throw new Error('Unsupported verification method');
    }
    async handle(req, res, finish) {
        const url = new URL(req.url ?? '/', this.config.issuer);
        const path = url.pathname;
        if (this.shared && await this.shared.handle(req, res, this))
            return true;
        if (path === '/mfa/shared-return.js' && req.method === 'GET') {
            res.writeHead(200, { ...jsonHeaders, 'Content-Type': 'application/javascript' }).end("history.replaceState(null,'',location.pathname);fetch(location.pathname+'/finish',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}',credentials:'same-origin',redirect:'error'}).then(async r=>{if(!r.ok)throw Error();const x=await r.json();location.assign(x.redirect||'/admin')}).catch(()=>{document.getElementById('status').textContent='Verification expired. Return to your application and sign in again.'})");
            return true;
        }
        if (!path.startsWith('/mfa/') && !/^\/interaction\/[^/]+\/mfa\//.test(path))
            return false;
        if (!this.config.mfa?.required) {
            res.writeHead(404).end();
            return true;
        }
        if (path === '/mfa/app.js' && req.method === 'GET') {
            res.writeHead(200, { ...jsonHeaders, 'Content-Type': 'application/javascript' }).end(mfa_ui_1.MFA_JS);
            return true;
        }
        const match = /^(?:\/interaction\/[^/]+)?\/mfa\/([A-Za-z0-9_-]{43})(?:\/([a-z-]+))?$/.exec(path);
        let tx;
        let taken = false;
        try {
            if (!match)
                throw new Error('Invalid verification request');
            const [, id, action] = match;
            const key = `${PREFIX}tx:${id}`;
            const raw = await this.redis.get(key);
            if (!raw && action === 'finish' && req.method === 'POST' && req.headers.origin === this.settings.origin && req.headers['content-type']?.split(';')[0] === 'application/json') {
                const done = await this.redis.get(`${PREFIX}finished:${id}`);
                if (done) {
                    const result = JSON.parse(done);
                    const binding = (0, httputil_1.parseCookies)(req)[COOKIE];
                    if (!validId(binding) || (0, mfa_crypto_1.digest)(binding) !== result.binding || result.path !== path || !await this.validateReceipt(result.receipt, result.accountId, result.destination))
                        throw new Error('Sign-in expired');
                    res.writeHead(result.status, result.headers).end(result.body);
                    return true;
                }
            }
            if (!raw)
                throw new Error('Sign-in expired. Return to your application and sign in again');
            tx = JSON.parse(raw);
            (0, request_observability_1.setAuditClient)(tx.context?.auditClientId);
            const binding = (0, httputil_1.parseCookies)(req)[COOKIE];
            if (!validId(binding) || (0, mfa_crypto_1.digest)(binding) !== tx.binding || tx.expires <= Date.now()) {
                tx = undefined;
                throw new Error('Sign-in expired or belongs to another browser');
            }
            if (req.method === 'GET' && !action && url.searchParams.has('shared_code')) {
                const code = url.searchParams.get('shared_code');
                if (this.shared?.settings.role !== 'client' || !validId(code) || !validId(tx.sharedVerifier) || tx.receipt)
                    throw new Error('Unexpected shared result');
                if (await this.redis.getDel(key) !== raw) {
                    tx = undefined;
                    throw new Error('Already consumed');
                }
                taken = true;
                const current = tx;
                await (0, db_1.withSessionAdvisoryLock)('mfa-enrollment:' + current.principalId, async () => {
                    await this.requireCurrentVersion(current);
                    const result = await this.shared.redeem(code, current.sharedVerifier, current);
                    const receipt = { accountId: current.accountId, username: current.username, principalId: current.principalId, directoryId: current.directoryId, factorId: '', version: current.credentialVersion, method: result.method, destination: current.destination, sharedProof: result.proof, ...(current.context.adminAction ? { adminAction: current.context.adminAction } : {}) };
                    receipt.verifiedAt=Date.now();
                    const proof = (0, mfa_crypto_1.opaqueToken)();
                    await this.redis.set(PREFIX + 'receipt:' + proof, JSON.stringify(receipt), { EX: RECEIPT_TTL });
                    if (!await this.validateReceipt(proof, current.accountId, current.destination))
                        throw new Error('Shared proof invalid');
                    current.receipt = proof;
                    current.method = result.method;
                    delete current.sharedVerifier;
                    current.auditMethod = result.method;
                current.auditFlowId = require('./admin-visibility.cjs').flowReference(proof);
                await this.audit(current, 'SHARED_MFA_VERIFIED', true);
                    await this.redis.set(key, JSON.stringify(current), { EX: Math.max(1, Math.ceil((current.expires - Date.now()) / 1000)) });
                });
                taken = false;
                res.writeHead(200, { ...jsonHeaders, 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'" }).end('<!doctype html><title>Completing sign-in</title><p id="status">Completing verified sign-in...</p><script src="/mfa/shared-return.js" defer></script>');
                return true;
            }
            if (req.method === 'GET' && !action) {
                res.writeHead(200, { ...jsonHeaders, 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; script-src 'self'; connect-src 'self'; img-src data:; font-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'", 'X-Content-Type-Options': 'nosniff' }).end(tx.context.qrPhoneSignIn===true ? require('./qr-signin-ui.cjs').verification(this.settings,this.shared?.settings.role==='client') : tx.context.action==='/account/passkeys/add' ? require('./account-passkeys-ui.cjs').verification(this.settings,this.shared?.settings.role==='client') : (0, mfa_ui_1.MFA_HTML)(this.settings, this.shared?.settings.role === 'client', tx.context.recoveryEntry === true, tx.context.localInvitation === true, require('../lib/local-accounts.cjs').localMode(this.config)));
                return true;
            }
            if (req.method !== 'POST' || req.headers.origin !== this.settings.origin || req.headers['content-type']?.split(';')[0] !== 'application/json')
                throw new Error('Invalid verification request');
            const body = JSON.parse(await (0, httputil_1.readRawBody)(req, 32768));
            // Derive callback from the actual bound transaction, never from browser input.
            if (action === 'shared-start')
                body.callbackPath = path.slice(0, -'/shared-start'.length);
            const consumed = await this.redis.getDel(key);
            if (!consumed || consumed !== raw) {
                tx = undefined;
                throw new Error('Another verification request is in progress');
            }
            taken = true;
            if (++tx.operations > 40 || tx.attempts >= 5)
                throw new Error('Too many attempts. Restart sign-in');
            const current = tx;
            await (0, db_1.withSessionAdvisoryLock)(`mfa-enrollment:${current.principalId}`, async () => {
                await this.requireCurrentVersion(current);
                if (action === 'finish') {
                    if (!current.receipt || !current.method || !await this.validateReceipt(current.receipt, current.accountId, current.destination))
                        throw new Error('Sign-in is not verified');
                    const saved = current;
                    tx = undefined;
                    if (this.shared && await this.shared.finish(saved, saved.receipt, saved.method, res))
                        return;
                    // Persist delivery before sending it. A lost response can be retried by
                    // the same browser without repeating a login, mutation or approval.
                    let status = 200, headers = {}, responseBody;
                    const output = new Proxy(res, { get(target, property) {
                            if (property === 'writeHead')
                                return (code, values = {}) => { status = code; headers = values; return output; };
                            if (property === 'end')
                                return (body) => { responseBody = body ?? ''; return output; };
                            const value = Reflect.get(target, property, target);
                            return typeof value === 'function' ? value.bind(target) : value;
                        } });
                    await finish(saved, saved.receipt, saved.method, output);
                    if (responseBody !== undefined) {
                        const deliveryHeaders = { ...(typeof res.getHeaders === 'function' ? res.getHeaders() : {}), ...headers };
                        if (status >= 200 && status < 400)
                            await this.redis.set(`${PREFIX}finished:${id}`, JSON.stringify({ path, binding: saved.binding, receipt: saved.receipt, accountId: saved.accountId, destination: saved.destination, status, headers: deliveryHeaders, body: responseBody }), { EX: 120 });
                        res.writeHead(status, deliveryHeaders).end(responseBody);
                    }
                    return;
                }
                const result = await this.operation(current, action ?? '', body);
                await this.redis.set(key, JSON.stringify(current), { EX: Math.max(1, Math.ceil((current.expires - Date.now()) / 1000)) });
                taken = false;
                res.writeHead(200, jsonHeaders).end(JSON.stringify(result));
            });
        }
        catch (error) {
            if (tx && taken && match) {
                tx.attempts++;
                await this.audit(tx, 'MFA_VERIFICATION_FAILED', false).catch(() => { });
                if (tx.attempts < 5 && tx.operations <= 40 && tx.expires > Date.now())
                    await this.redis.set(`${PREFIX}tx:${match[1]}`, JSON.stringify(tx), { EX: Math.max(1, Math.ceil((tx.expires - Date.now()) / 1000)) }).catch(() => { });
            }
            if (!res.headersSent)
                res.writeHead(400, jsonHeaders).end(JSON.stringify({ error: error instanceof phone_push_1.PhoneApprovalError ? error.message : safeMfaError(error) }));
        }
        return true;
    }
}
exports.MfaService = MfaService;
function safeMfaError(error) {
    const message = error instanceof Error ? error.message : '';
    if (message === 'Invalid or previously used recovery code')
        return 'This backup code is invalid or has already been used. Try a different saved code.';
    if (message === 'Current password and a saved recovery code required')
        return 'Start recovery with your current account password, then enter a saved backup code.';
    if (message === 'Enroll a passkey first')
        return 'No passkey is registered for this account. Use an authenticator code, or register a method with an enrollment code.';
    if (message === 'Too many attempts. Restart sign-in' || message === 'Verification limit reached')
        return 'Too many verification attempts. Return to your application and start sign-in again.';
    if (message === 'Start passkey verification again')
        return 'The passkey prompt expired. Choose Use passkey to try again.';
    if (message.startsWith('Sign-in expired') || message === 'First-factor verification expired. Sign in again.')
        return 'This sign-in expired. Return to your application and start again.';
    return 'Verification failed or expired. Retry, or return to your application and sign in again.';
}

// Pure production error copy shared with the script-free admin preview.
exports.safeMfaError = safeMfaError;
