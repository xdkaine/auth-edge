"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadBrandingDoc = loadBrandingDoc;
exports.saveBrandingDoc = saveBrandingDoc;
exports.listBrandingRevisions = listBrandingRevisions;
exports.restoreBrandingRevision = restoreBrandingRevision;
exports.invalidateBrandingCache = invalidateBrandingCache;
exports.listBrandingProfiles = listBrandingProfiles;
exports.getRawBrandingDoc = getRawBrandingDoc;
const db_1 = require("./db");
const branding_1 = require("./branding");
/**
 * Persistence + caching for per-client branding profiles. The service owns
 * the AuthBrandingProfile table (ADR-0012 data ownership); the portal writes
 * through the internal API. Reads happen on the interaction hot path, so a
 * short in-memory TTL keeps DB load flat while still picking up edits within
 * seconds.
 */
const CACHE_TTL_MS = 30_000;
const cache = new Map();
function isFresh(entry) {
    return Date.now() - entry.loadedAt < CACHE_TTL_MS;
}
async function readStoredDoc(clientId) {
    const row = await db_1.prisma.authBrandingProfile.findUnique({
        where: { clientId },
        select: { doc: true },
    });
    if (!row)
        return null;
    const parsed = (0, branding_1.validateBrandingDoc)(row.doc);
    if (parsed.ok)
        return parsed.value;
    // A row that no longer validates (e.g. written outside the API by an older
    // schema) must never reach the renderer: log loudly and fall through to
    // the default profile chain.
    console.error(`[auth] branding profile "${clientId}" failed validation`, parsed.issues);
    return null;
}
async function loadBrandingDoc(clientId) {
    const cached = cache.get(clientId);
    if (cached && isFresh(cached))
        return cached.doc;
    try {
        const stored = await readStoredDoc(clientId);
        if (stored) {
            cache.set(clientId, { doc: stored, loadedAt: Date.now() });
            return stored;
        }
        if (clientId !== branding_1.DEFAULT_BRANDING_CLIENT_ID) {
            const fallback = await loadBrandingDoc(branding_1.DEFAULT_BRANDING_CLIENT_ID);
            // Cache under the requested key too so a missing profile does not hit
            // the fallback path on every login.
            cache.set(clientId, { doc: fallback, loadedAt: Date.now() });
            return fallback;
        }
    }
    catch (error) {
        console.error('[auth] branding profile lookup failed', error);
    }
    const builtin = (0, branding_1.defaultBrandingDoc)();
    cache.set(clientId, { doc: builtin, loadedAt: Date.now() });
    return builtin;
}
async function saveBrandingDoc(clientId, doc, updatedBy, audit = {}) {
    const jsonDoc = JSON.parse(JSON.stringify(doc));
    let savedRevision = 0;
    for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
            savedRevision = await db_1.prisma.$transaction(async (tx) => {
                const latest = await tx.authBrandingRevision.findFirst({
                    where: { clientId }, orderBy: { revision: 'desc' }, select: { revision: true },
                });
                const revision = (latest?.revision ?? 0) + 1;
                await tx.authBrandingProfile.upsert({
                    where: { clientId },
                    create: { clientId, doc: jsonDoc, updatedBy, version: doc.version },
                    update: { doc: jsonDoc, updatedBy, version: doc.version },
                });
                await tx.authBrandingRevision.updateMany({
                    where: { clientId, status: 'published' }, data: { status: 'archived' },
                });
                await tx.authBrandingRevision.create({
                    data: {
                        clientId, revision, status: 'published', doc: jsonDoc,
                        createdBy: updatedBy, publishedAt: new Date(),
                    },
                });
                await tx.auditLog.create({
                    data: {
                        action: audit.action ?? 'AUTH_BRANDING_UPDATED',
                        category: 'configuration',
                        username: updatedBy,
                        actorType: 'admin',
                        targetId: clientId,
                        clientId,
                        eventKind: 'security',
                        outcome: 'success',
                        details: JSON.stringify({ clientId, blocks: doc.blocks.length, revision, ...audit.details }),
                        success: true,
                    },
                });
                return revision;
            }, { isolationLevel: 'Serializable' });
            break;
        }
        catch (error) {
            const code = typeof error === 'object' && error !== null && 'code' in error
                ? String(error.code)
                : '';
            if (attempt === 2 || !(error instanceof Error) || (code !== 'P2034' && !/write conflict|deadlock/i.test(error.message))) {
                throw error;
            }
        }
    }
    cache.delete(clientId);
    return savedRevision;
}
async function listBrandingRevisions(clientId) {
    return db_1.prisma.authBrandingRevision.findMany({
        where: { clientId },
        orderBy: { revision: 'desc' },
        take: 50,
        select: { id: true, revision: true, status: true, createdBy: true, createdAt: true, publishedAt: true },
    });
}
async function restoreBrandingRevision(clientId, revision, actor) {
    const row = await db_1.prisma.authBrandingRevision.findUnique({
        where: { clientId_revision: { clientId, revision } },
        select: { doc: true },
    });
    if (!row)
        return false;
    const parsed = (0, branding_1.validateBrandingDoc)(row.doc);
    if (!parsed.ok)
        return false;
    await saveBrandingDoc(clientId, parsed.value, actor, {
        action: 'AUTH_BRANDING_RESTORED',
        details: { sourceRevision: revision },
    });
    return true;
}
/** Test/ops hook: drop cached docs so the next read hits the database. */
function invalidateBrandingCache(clientId) {
    if (clientId)
        cache.delete(clientId);
    else
        cache.clear();
}
/** Console listing: profile rows without their (potentially large) docs. */
async function listBrandingProfiles() {
    const rows = await db_1.prisma.authBrandingProfile.findMany({
        select: { clientId: true, version: true, updatedAt: true },
        orderBy: { updatedAt: 'desc' },
    });
    return rows;
}
/** Raw stored doc for the console editor (already schema-validated on write). */
async function getRawBrandingDoc(clientId) {
    const row = await db_1.prisma.authBrandingProfile.findUnique({
        where: { clientId },
        select: { doc: true },
    });
    return row?.doc ?? null;
}
//# sourceMappingURL=branding-store.js.map