"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.OidcClientInCatalogError = exports.InvalidScopeError = exports.REQUIRED_ID_TOKEN_ALG = exports.DEFAULT_CLIENT_SCOPE = exports.ALLOWED_SCOPES = exports.MAX_SESSION_TTL_SECONDS = exports.MIN_SESSION_TTL_SECONDS = exports.DEFAULT_SESSION_TTL_SECONDS = exports.CLIENT_ID_PATTERN = void 0;
exports.clampSessionTtlSeconds = clampSessionTtlSeconds;
exports.refreshSessionTtlCache = refreshSessionTtlCache;
exports.resolveSessionTtlSeconds = resolveSessionTtlSeconds;
exports.toProviderPayload = toProviderPayload;
exports.providerClientAdapter = providerClientAdapter;
exports.validateRedirectUris = validateRedirectUris;
exports.validateOptionalRedirectUris = validateOptionalRedirectUris;
exports.validateBackchannelLogoutUri = validateBackchannelLogoutUri;
exports.generateClientSecret = generateClientSecret;
exports.validateRequestedScope = validateRequestedScope;
exports.validateRequestedIdTokenAlg = validateRequestedIdTokenAlg;
exports.createOidcClient = createOidcClient;
exports.assertClientSecretsDecryptable = assertClientSecretsDecryptable;
exports.reencryptPlaintextSecretsOnBoot = reencryptPlaintextSecretsOnBoot;
exports.listOidcClients = listOidcClients;
exports.getOidcClientRow = getOidcClientRow;
exports.updateOidcClient = updateOidcClient;
exports.rotateOidcClientSecret = rotateOidcClientSecret;
exports.deleteOidcClient = deleteOidcClient;
exports.syncAllClientsOnBoot = syncAllClientsOnBoot;
const application_access_1 = require("./application-access");
const node_crypto_1 = require("node:crypto");
const db_1 = require("./db");
const adapter_1 = require("./adapter");
const secret_encryption_1 = require("./secret-encryption");
/**
 * Dynamic OIDC client registry (Auth Manager). Rows live in Postgres; every
 * mutation is mirrored into the Redis `Client` store so oidc-provider's
 * adapter-based Client.find() resolves them without a restart. The env
 * bootstrap client (uar-portal) stays statically configured and is never
 * managed here.
 */
const PROVIDER_CLIENT_TTL = 0; // sentinel: RedisAdapter skips expiry for <= 0
exports.CLIENT_ID_PATTERN = /^[a-z0-9][a-z0-9-]{2,62}[a-z0-9]$/;
/** Default provider session lifetime when neither registry nor env override. */
exports.DEFAULT_SESSION_TTL_SECONDS = require('./signin-lifetime.cjs').SIGNIN_SECONDS;
/**
 * Registry-configurable bounds for per-application sign-in lifetimes. The
 * max is pinned to the Redis adapter's record ceiling: a configured session
 * longer than that would be silently killed early by the adapter clamp.
 */
exports.MIN_SESSION_TTL_SECONDS = 5 * 60;
exports.MAX_SESSION_TTL_SECONDS = adapter_1.PROVIDER_RECORD_TTL_CEILING_SECONDS;
function clampSessionTtlSeconds(value) {
    if (typeof value !== 'number' || !Number.isFinite(value))
        return null;
    const floored = Math.floor(value);
    if (floored < exports.MIN_SESSION_TTL_SECONDS || floored > exports.MAX_SESSION_TTL_SECONDS)
        return null;
    return floored;
}
/**
 * Per-client session TTLs must resolve SYNCHRONOUSLY - oidc-provider invokes
 * the ttl.Session callback without awaiting it. The registry is therefore
 * mirrored into this in-process cache at boot and on every mutation; the
 * env override (AUTH_SESSION_TTL_<CLIENT_ID>) remains the fallback for the
 * bootstrap client and pre-migration deployments.
 */
const sessionTtlCache = new Map();
function envSessionTtlFor(clientId) {
    const key = `AUTH_SESSION_TTL_${clientId.replace(/[^A-Za-z0-9]/g, '_').toUpperCase()}`;
    const raw = process.env[key];
    if (!raw)
        return null;
    return clampSessionTtlSeconds(Number.parseInt(raw, 10));
}
/** Boot/mutation hook: reload the synchronous TTL mirror from the registry. */
async function refreshSessionTtlCache() {
    try {
        const rows = await db_1.prisma.oidcClient.findMany({
            select: { clientId: true, sessionTtlSeconds: true },
        });
        sessionTtlCache.clear();
        for (const row of rows) {
            const clamped = clampSessionTtlSeconds(row.sessionTtlSeconds);
            if (clamped !== null) {
                sessionTtlCache.set(row.clientId, clamped);
            }
        }
    }
    catch (error) {
        // Pre-migration deployments keep the env/default path.
        console.error('[auth] session ttl cache refresh failed', error);
    }
}
function resolveSessionTtlSeconds(clientId) {
    if (!clientId)
        return exports.DEFAULT_SESSION_TTL_SECONDS;
    const cached = sessionTtlCache.get(clientId);
    if (cached !== undefined)
        return cached;
    const fromEnv = envSessionTtlFor(clientId);
    return fromEnv ?? exports.DEFAULT_SESSION_TTL_SECONDS;
}
function publicRow(row) {
    const { secret, ...rest } = row;
    void secret;
    return { ...rest, hasSecret: true };
}
function asRedirectUris(value) {
    if (!Array.isArray(value))
        return [];
    return value.filter((entry) => typeof entry === 'string');
}
function toProviderPayload(row) {
    const firstRedirect = row.redirectUris[0];
    let backchannelLogoutUri = '';
    if (firstRedirect) {
        try {
            backchannelLogoutUri = `${new URL(firstRedirect).origin}/api/auth/oidc/backchannel-logout`;
        }
        catch {
            backchannelLogoutUri = firstRedirect;
        }
    }
    return {
        client_id: row.clientId,
        client_secret: row.secret,
        redirect_uris: row.redirectUris,
        post_logout_redirect_uris: row.postLogoutRedirectUris,
        grant_types: row.scope.split(/\s+/).includes('offline_access')
            ? ['authorization_code', 'refresh_token']
            : ['authorization_code'],
        response_types: ['code'],
        token_endpoint_auth_method: (process.env.AUTH_OIDC_CLIENT_SECRET_POST_CLIENTS ?? '').split(',').includes(row.clientId) ? 'client_secret_post' : 'client_secret_basic',
        scope: row.scope,
        // Registration-time pinning: this deployment signs with its RSA key only.
        id_token_signed_response_alg: exports.REQUIRED_ID_TOKEN_ALG,
        // Mirrors the bootstrap client: enables Client.includeSid() so issued
        // codes/ID tokens carry the session `sid` claim relying parties need for
        // full-logout backchannels. Only /session/end_session POSTs to this URI.
        backchannel_logout_uri: row.backchannelLogoutUri || backchannelLogoutUri,
        backchannel_logout_session_required: true,
    };
}
const localClientOperationTails = new Map();
async function locallyExclusive(clientId, work) {
    const previous = localClientOperationTails.get(clientId) ?? Promise.resolve();
    let release;
    const current = new Promise((resolve) => { release = resolve; });
    const tail = previous.catch(() => undefined).then(() => current);
    localClientOperationTails.set(clientId, tail);
    await previous.catch(() => undefined);
    try {
        return await work();
    }
    finally {
        release();
        if (localClientOperationTails.get(clientId) === tail)
            localClientOperationTails.delete(clientId);
    }
}
function providerClientAdapter(redisAdapter) {
    return {
        async sync(row) {
            if (!row.enabled)
                return;
            await redisAdapter.upsert(row.clientId, toProviderPayload(row), PROVIDER_CLIENT_TTL);
        },
        async remove(clientId) {
            await redisAdapter.destroy(clientId);
        },
        async exclusive(clientId, work) {
            return redisAdapter.withLock
                ? redisAdapter.withLock(clientId, work)
                : locallyExclusive(clientId, work);
        },
    };
}
function validateRedirectUris(value) {
    if (!Array.isArray(value) || value.length === 0 || value.length > 20) {
        return null;
    }
    const uris = [];
    for (const entry of value) {
        if (typeof entry !== 'string')
            return null;
        let parsed;
        try {
            parsed = new URL(entry);
        }
        catch {
            return null;
        }
        // Registration-time policy: https for non-loopback hosts, no wildcards,
        // no fragments. Loopback may be plain http for local development.
        if (parsed.hash)
            return null;
        const isLoopback = parsed.hostname === 'localhost' ||
            parsed.hostname === '127.0.0.1' ||
            parsed.hostname === '::1';
        if (parsed.protocol !== 'https:' && !isLoopback)
            return null;
        uris.push(parsed.toString().replace(/\/$/, ''));
    }
    return uris;
}
function validateOptionalRedirectUris(value) {
    if (value === undefined || value === null)
        return [];
    if (Array.isArray(value) && value.length === 0)
        return [];
    return validateRedirectUris(value);
}
function validateBackchannelLogoutUri(value) {
    if (value === undefined || value === null || value === '')
        return null;
    const parsed = validateRedirectUris([value]);
    return parsed?.[0];
}
function generateClientId(name) {
    const slug = name
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '')
        .slice(0, 40);
    const suffix = (0, node_crypto_1.randomBytes)(4).toString('hex');
    const base = slug || 'app';
    return `${base}-${suffix}`.slice(0, 63);
}
function generateClientSecret() {
    return (0, node_crypto_1.randomBytes)(32).toString('base64url');
}
/**
 * Scope allowlist for client registration (create AND update): relying
 * parties may only request the identity contract scopes this provider
 * actually issues (ADR-0012). Refresh tokens are opt-in per client so
 * Headlamp can preserve its existing offline_access contract.
 */
exports.ALLOWED_SCOPES = ['openid', 'email', 'profile', 'amr', 'groups', 'steam', 'discord', 'offline_access'];
/** Existing default scope string; stays the valid fallback. */
exports.DEFAULT_CLIENT_SCOPE = 'openid profile email';
/** The provider signs with its pinned RSA key only; RS256 is non-negotiable. */
exports.REQUIRED_ID_TOKEN_ALG = 'RS256';
class InvalidScopeError extends Error {
    constructor(message) {
        super(message);
        this.name = 'InvalidScopeError';
    }
}
exports.InvalidScopeError = InvalidScopeError;
/** Validate a requested scope string against the registration allowlist. */
function validateRequestedScope(input) {
    if (input !== undefined && typeof input !== 'string') {
        return { ok: false, reason: 'scope must be a space-separated string' };
    }
    const tokens = (typeof input === 'string' ? input : '').trim().split(/\s+/).filter(Boolean);
    if (!tokens.length)
        return { ok: true, scope: exports.DEFAULT_CLIENT_SCOPE };
    for (const token of tokens) {
        if (exports.ALLOWED_SCOPES.includes(token))
            continue;
        return { ok: false, reason: `scope "${token}" is not allowed (allowed: ${exports.ALLOWED_SCOPES.join(' ')})` };
    }
    if (!tokens.includes('openid')) {
        return { ok: false, reason: 'openid is required for every registered application' };
    }
    const normalized = exports.ALLOWED_SCOPES.filter((scope) => tokens.includes(scope));
    return { ok: true, scope: normalized.join(' ') };
}
function requireValidScope(input) {
    const parsed = validateRequestedScope(input);
    if (!parsed.ok)
        throw new InvalidScopeError(parsed.reason);
    return parsed.scope;
}
/**
 * Registration-time ID-token algorithm pinning: a supplied metadata value
 * MUST be RS256 (anything else is rejected upstream of storage); absent
 * values are pinned to RS256 on the stored record.
 */
function validateRequestedIdTokenAlg(value) {
    if (value === undefined || value === null || value === '')
        return true;
    return value === exports.REQUIRED_ID_TOKEN_ALG;
}
class OidcClientInCatalogError extends Error {
    constructor() {
        super('Remove this application from the public directory before deleting its OIDC registration.');
        this.name = 'OidcClientInCatalogError';
    }
}
exports.OidcClientInCatalogError = OidcClientInCatalogError;
function clientAuditData(clientId, audit, providerMirror = 'reconciled') {
    return {
        action: audit.action,
        category: 'configuration',
        username: audit.actor,
        actorType: 'admin',
        targetId: clientId,
        clientId,
        eventKind: 'security',
        outcome: 'committed',
        details: JSON.stringify({ clientId, ...audit.details, providerMirror }),
        success: true,
    };
}
function retryableTransactionError(error) {
    if (!(error instanceof Error))
        return false;
    const code = typeof error === 'object' && error !== null && 'code' in error
        ? String(error.code)
        : '';
    return code === 'P2034' || /write conflict|deadlock/i.test(error.message);
}
async function serializableTransaction(work) {
    for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
            return await db_1.prisma.$transaction(work, { isolationLevel: 'Serializable' });
        }
        catch (error) {
            if (attempt === 2 || !retryableTransactionError(error))
                throw error;
        }
    }
    throw new Error('serializable transaction retry exhausted');
}
async function recordMirrorReconciled(clientId, audit) {
    if (!audit)
        return;
    try {
        await db_1.prisma.auditLog.create({
            data: clientAuditData(clientId, {
                ...audit,
                action: `${audit.action}_MIRROR_RECONCILED`,
            }),
        });
    }
    catch (error) {
        // The committed mutation audit remains conservatively marked pending.
        // Mirror reconciliation is repeated at boot, so this evidence can lag
        // without making an unaudited provider-side candidate authoritative.
        console.error(`[auth] failed to record provider mirror reconciliation for ${clientId}`, error);
    }
}
async function reconcileCommittedClient(client, redisAdapter, audit) {
    try {
        if (client.enabled)
            await redisAdapter.sync(client);
        await recordMirrorReconciled(client.clientId, audit);
        return false;
    }
    catch (error) {
        // PostgreSQL plus its mutation audit are authoritative. Redis stays
        // absent (fail closed) and boot reconciliation retries the exact durable
        // record. The caller still receives one-time secrets with a pending flag.
        console.error(`[auth] provider mirror pending for ${client.clientId}`, error);
        return true;
    }
}
async function exclusiveClientOperation(clientId, redisAdapter, work) {
    return (0, db_1.withSessionAdvisoryLock)(`oidc-client:${clientId}`, () => redisAdapter.exclusive(clientId, work));
}
async function createOidcClient(input, redisAdapter, audit) {
    let clientId = generateClientId(input.name);
    // Extremely unlikely collision; retry a few times regardless.
    for (let attempt = 0; attempt < 5; attempt += 1) {
        const existing = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
        if (!existing)
            break;
        clientId = generateClientId(input.name);
    }
    const clientSecret = generateClientSecret();
    const data = {
        clientId,
        name: input.name.trim(),
        secret: (0, secret_encryption_1.encryptClientSecret)(clientSecret),
        redirectUris: input.redirectUris,
        postLogoutRedirectUris: input.postLogoutRedirectUris ?? [],
        backchannelLogoutUri: input.backchannelLogoutUri ?? null,
        scope: requireValidScope(input.scope),
        enabled: true,
        sessionTtlSeconds: clampSessionTtlSeconds(input.sessionTtlSeconds),
        accessPolicy: requireAccessPolicy(input.accessPolicy ?? { restricted: false, mappings: [] }),
        createdBy: input.createdBy,
    };
    return exclusiveClientOperation(clientId, redisAdapter, async () => {
        const row = await serializableTransaction(async (tx) => {
            const created = await tx.oidcClient.create({ data });
            if (audit) {
                await tx.auditLog.create({
                    data: clientAuditData(clientId, audit, 'pending'),
                });
            }
            return created;
        });
        const mapped = mapRow(row);
        // The Redis provider mirror keeps receiving the RAW secret.
        mapped.secret = clientSecret;
        const mirrorPending = await reconcileCommittedClient(mapped, redisAdapter, audit);
        await refreshSessionTtlCache().catch(() => undefined);
        return { row: publicRow(mapped), clientSecret, mirrorPending };
    });
}
function requireAccessPolicy(value) {
    const policy = (0, application_access_1.validateAccessPolicy)(value);
    if (!policy)
        throw new Error("Invalid application access policy");
    return policy;
}
function mapRow(row) {
    return {
        id: row.id,
        clientId: row.clientId,
        name: row.name,
        secret: row.secret,
        redirectUris: asRedirectUris(row.redirectUris),
        postLogoutRedirectUris: asRedirectUris(row.postLogoutRedirectUris),
        backchannelLogoutUri: row.backchannelLogoutUri,
        scope: row.scope,
        enabled: row.enabled,
        sessionTtlSeconds: clampSessionTtlSeconds(row.sessionTtlSeconds),
        accessPolicy: (0, application_access_1.validateAccessPolicy)(row.accessPolicy) ?? { restricted: true, mappings: [] },
        createdBy: row.createdBy,
    };
}
/**
 * Resolve the stored secret to its RAW value for the provider mirror.
 * Envelope rows are decrypted (undecryptable => fail closed); legacy
 * plaintext rows are re-encrypted in place on this touch when a key is
 * configured, otherwise served as-is.
 */
async function resolveStoredSecret(clientId, stored) {
    if ((0, secret_encryption_1.isEncryptedClientSecret)(stored)) {
        const raw = (0, secret_encryption_1.decryptClientSecret)(stored);
        if (raw === null) {
            throw new Error(`Stored secret for client ${clientId} cannot be decrypted; verify ${secret_encryption_1.CLIENT_SECRET_ENC_KEY_ENV}.`);
        }
        return raw;
    }
    try {
        await db_1.prisma.oidcClient.update({
            where: { clientId },
            data: { secret: (0, secret_encryption_1.encryptClientSecret)(stored) },
        });
    }
    catch {
        // No key configured (or transient failure): keep serving the legacy
        // plaintext; it is re-encrypted on a later touch.
    }
    return stored;
}
async function withRawSecret(row) {
    return { ...row, secret: await resolveStoredSecret(row.clientId, row.secret) };
}
/**
 * Boot gate: refuses startup while any ciphertext row exists that cannot be
 * decrypted with the configured key (including key absent entirely).
 */
async function assertClientSecretsDecryptable() {
    const rows = await db_1.prisma.oidcClient.findMany({ select: { clientId: true, secret: true } });
    for (const row of rows) {
        if (!(0, secret_encryption_1.isEncryptedClientSecret)(row.secret))
            continue;
        if ((0, secret_encryption_1.decryptClientSecret)(row.secret) === null) {
            throw new Error(`${secret_encryption_1.CLIENT_SECRET_ENC_KEY_ENV} is missing or wrong but encrypted client secrets exist ` +
                '(fail-closed boot). Restore the 64-hex-character encryption key used to write them.');
        }
    }
}
/**
 * Boot-time migration of legacy plaintext secrets: when the encryption key is
 * configured, every plaintext row is re-encrypted IN PLACE before serving
 * traffic. Only a COUNT is logged - never secret material. Undecryptable
 * ciphertext keeps its separate fail-closed gate above.
 */
async function reencryptPlaintextSecretsOnBoot() {
    if (!(0, secret_encryption_1.isClientSecretEncryptionConfigured)())
        return;
    const rows = await db_1.prisma.oidcClient.findMany({ select: { clientId: true, secret: true } });
    let count = 0;
    for (const row of rows) {
        if ((0, secret_encryption_1.isEncryptedClientSecret)(row.secret))
            continue;
        try {
            await db_1.prisma.oidcClient.update({
                where: { clientId: row.clientId },
                data: { secret: (0, secret_encryption_1.encryptClientSecret)(row.secret) },
            });
            count += 1;
        }
        catch (error) {
            // A transient write failure must not wedge boot; resolveStoredSecret
            // still re-encrypts lazily on the next touch.
            console.error(`[auth] boot re-encryption failed for one client (${row.clientId})`, error);
        }
    }
    if (count > 0) {
        console.log(`[auth] re-encrypted ${count} plaintext client secret(s) at boot`);
    }
}
async function listOidcClients() {
    const rows = await db_1.prisma.oidcClient.findMany({ orderBy: { createdAt: 'asc' } });
    return rows.map((row) => publicRow(mapRow(row)));
}
async function getOidcClientRow(clientId) {
    const row = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
    return row ? withRawSecret(mapRow(row)) : null;
}
async function updateOidcClient(clientId, patch, redisAdapter, audit) {
    const data = {};
    if (patch.redirectUris !== undefined)
        data.redirectUris = patch.redirectUris;
    if (patch.postLogoutRedirectUris !== undefined)
        data.postLogoutRedirectUris = patch.postLogoutRedirectUris;
    if (patch.backchannelLogoutUri !== undefined)
        data.backchannelLogoutUri = patch.backchannelLogoutUri;
    if (patch.scope !== undefined) {
        // Update path enforces the same allowlist as create.
        if (!patch.scope.trim()) {
            data.scope = exports.DEFAULT_CLIENT_SCOPE;
        }
        else {
            data.scope = requireValidScope(patch.scope);
        }
    }
    if (patch.enabled !== undefined)
        data.enabled = patch.enabled;
    if (patch.accessPolicy !== undefined)
        data.accessPolicy = requireAccessPolicy(patch.accessPolicy);
    if (patch.sessionTtlSeconds !== undefined) {
        data.sessionTtlSeconds = clampSessionTtlSeconds(patch.sessionTtlSeconds);
    }
    return exclusiveClientOperation(clientId, redisAdapter, async () => {
        const existingRow = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
        if (!existingRow)
            return null;
        // Remove the old provider record before changing the durable authority.
        // A transaction failure therefore fails closed until boot reconciliation
        // restores the previous durable row.
        await redisAdapter.remove(clientId);
        const committedRow = await serializableTransaction(async (tx) => {
            const updated = await tx.oidcClient.update({ where: { clientId }, data });
            if (patch.enabled === false) {
                await tx.applicationCatalogEntry.updateMany({
                    where: { oidcClientId: clientId, visibility: 'public' },
                    data: {
                        visibility: 'hidden',
                        publishedAt: null,
                        ...(audit ? { updatedBy: audit.actor } : {}),
                    },
                });
            }
            if (audit) {
                await tx.auditLog.create({ data: clientAuditData(clientId, audit, 'pending') });
            }
            return updated;
        });
        const candidate = await withRawSecret(mapRow(committedRow));
        const mirrorPending = await reconcileCommittedClient(candidate, redisAdapter, audit);
        await refreshSessionTtlCache().catch(() => undefined);
        return { ...publicRow(candidate), mirrorPending };
    });
}
async function rotateOidcClientSecret(clientId, redisAdapter, audit) {
    return exclusiveClientOperation(clientId, redisAdapter, async () => {
        const existingRow = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
        if (!existingRow)
            return null;
        const clientSecret = generateClientSecret();
        await redisAdapter.remove(clientId);
        const data = { secret: (0, secret_encryption_1.encryptClientSecret)(clientSecret), enabled: existingRow.enabled };
        const committedRow = await serializableTransaction(async (tx) => {
            const updated = await tx.oidcClient.update({ where: { clientId }, data });
            if (audit) {
                await tx.auditLog.create({ data: clientAuditData(clientId, audit, 'pending') });
            }
            return updated;
        });
        const mirrorPending = await reconcileCommittedClient({ ...mapRow(committedRow), secret: clientSecret, enabled: committedRow.enabled }, redisAdapter, audit);
        return { clientSecret, mirrorPending };
    });
}
async function deleteOidcClient(clientId, redisAdapter, audit) {
    return exclusiveClientOperation(clientId, redisAdapter, async () => {
        const linked = await db_1.prisma.applicationCatalogEntry.findUnique({
            where: { oidcClientId: clientId }, select: { id: true },
        });
        if (linked)
            throw new OidcClientInCatalogError();
        const existingRow = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
        if (!existingRow)
            return false;
        const existing = await withRawSecret(mapRow(existingRow));
        await redisAdapter.remove(clientId);
        try {
            if (audit) {
                await db_1.prisma.$transaction(async (tx) => {
                    await tx.oidcClient.delete({ where: { clientId } });
                    await tx.auditLog.create({ data: clientAuditData(clientId, audit) });
                });
            }
            else {
                await db_1.prisma.oidcClient.delete({ where: { clientId } });
            }
        }
        catch (error) {
            const code = typeof error === 'object' && error !== null && 'code' in error
                ? String(error.code)
                : '';
            if (code === 'P2025')
                return false;
            if (existing.enabled)
                await redisAdapter.sync(existing).catch(() => undefined);
            if (code === 'P2003')
                throw new OidcClientInCatalogError();
            throw error;
        }
        await refreshSessionTtlCache().catch(() => undefined);
        return true;
    });
}
/** Boot-time sync: mirror every enabled client into the provider store. */
async function syncAllClientsOnBoot(redisAdapter, redis, preserveClientIds = []) {
    const rows = await db_1.prisma.oidcClient.findMany({
        where: { enabled: true },
        select: { clientId: true },
    });
    if (redis) {
        const allowed = new Set([...rows.map((row) => row.clientId), ...preserveClientIds]);
        for await (const chunk of redis.scanIterator({ MATCH: 'oidc:Client:*', COUNT: 100 })) {
            const keys = Array.isArray(chunk) ? chunk : [chunk];
            for (const key of keys) {
                const clientId = key.slice('oidc:Client:'.length);
                if (clientId && !clientId.includes(':') && !allowed.has(clientId)) {
                    await exclusiveClientOperation(clientId, redisAdapter, async () => {
                        // The startup snapshot can race a new registration. Re-read the
                        // durable authority under the same cross-process lock before
                        // removing any provider record.
                        const current = await db_1.prisma.oidcClient.findUnique({ where: { clientId } });
                        if (!current?.enabled)
                            await redisAdapter.remove(clientId);
                    });
                }
            }
        }
    }
    let synced = 0;
    for (const snapshot of rows) {
        await exclusiveClientOperation(snapshot.clientId, redisAdapter, async () => {
            // A delete or disable may commit after the startup snapshot. Only the
            // current row, read while holding the client lock, may be mirrored.
            const current = await db_1.prisma.oidcClient.findUnique({ where: { clientId: snapshot.clientId } });
            if (!current?.enabled)
                return;
            await redisAdapter.sync(await withRawSecret(mapRow(current)));
            synced += 1;
        });
    }
    return synced;
}
//# sourceMappingURL=oidc-clients.js.map