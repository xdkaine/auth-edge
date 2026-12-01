"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CATALOG_VISIBILITIES = exports.CATALOG_KINDS = exports.CATALOG_SLUG_PATTERN = void 0;
exports.validateCatalogEntry = validateCatalogEntry;
exports.listPublishedCatalogEntries = listPublishedCatalogEntries;
exports.listCatalogEntries = listCatalogEntries;
exports.createCatalogEntry = createCatalogEntry;
exports.updateCatalogEntry = updateCatalogEntry;
exports.deleteCatalogEntry = deleteCatalogEntry;
const db_1 = require("./db");
exports.CATALOG_SLUG_PATTERN = /^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$/;
exports.CATALOG_KINDS = ['oidc', 'external', 'upcoming'];
exports.CATALOG_VISIBILITIES = ['public', 'hidden'];
function retryableTransactionError(error) {
    if (!(error instanceof Error))
        return false;
    const code = typeof error === 'object' && error !== null && 'code' in error
        ? String(error.code)
        : '';
    return code === 'P2034' || /write conflict|deadlock/i.test(error.message);
}
async function serializableCatalogTransaction(work) {
    for (let attempt = 0; attempt < 3; attempt += 1) {
        try {
            return await db_1.prisma.$transaction(work, { isolationLevel: 'Serializable' });
        }
        catch (error) {
            if (attempt === 2 || !retryableTransactionError(error))
                throw error;
        }
    }
    throw new Error('serializable catalog transaction retry exhausted');
}
function httpsUrl(value, field, optional = false) {
    if ((value === undefined || value === null || value === '') && optional)
        return null;
    if (typeof value !== 'string' || value.length > 2048)
        throw new Error(`${field} must be an https URL`);
    let parsed;
    try {
        parsed = new URL(value.trim());
    }
    catch {
        throw new Error(`${field} must be an https URL`);
    }
    if (parsed.protocol !== 'https:' || parsed.username || parsed.password) {
        throw new Error(`${field} must be an https URL without embedded credentials`);
    }
    return parsed.toString();
}
function validateCatalogEntry(input) {
    const slug = typeof input.slug === 'string' ? input.slug.trim().toLowerCase() : '';
    const name = typeof input.name === 'string' ? input.name.trim() : '';
    const description = typeof input.description === 'string' ? input.description.trim() : null;
    const kind = input.kind;
    const visibility = input.visibility;
    const oidcClientId = typeof input.oidcClientId === 'string' && input.oidcClientId.trim()
        ? input.oidcClientId.trim()
        : null;
    const sortOrder = input.sortOrder === undefined ? 0 : Number(input.sortOrder);
    if (!exports.CATALOG_SLUG_PATTERN.test(slug))
        throw new Error('slug must use 3-64 lowercase letters, numbers, or hyphens');
    if (!name || name.length > 120)
        throw new Error('name is required and must be at most 120 characters');
    if (description && description.length > 240)
        throw new Error('description must be at most 240 characters');
    if (!exports.CATALOG_KINDS.includes(kind))
        throw new Error('kind must be oidc, external, or upcoming');
    if (!exports.CATALOG_VISIBILITIES.includes(visibility)) {
        throw new Error('visibility must be public or hidden');
    }
    if (kind === 'oidc' && !oidcClientId)
        throw new Error('oidcClientId is required for OIDC applications');
    if (kind !== 'oidc' && oidcClientId)
        throw new Error('oidcClientId is only valid for OIDC applications');
    if (!Number.isInteger(sortOrder) || sortOrder < -10_000 || sortOrder > 10_000) {
        throw new Error('sortOrder must be an integer between -10000 and 10000');
    }
    return {
        slug,
        name,
        description: description || null,
        launchUrl: httpsUrl(input.launchUrl, 'launchUrl'),
        iconUrl: httpsUrl(input.iconUrl, 'iconUrl', true),
        kind: kind,
        oidcClientId,
        visibility: visibility,
        sortOrder,
    };
}
function toView(row) {
    return {
        ...row,
        kind: exports.CATALOG_KINDS.includes(row.kind)
            ? row.kind : 'external',
        visibility: row.visibility === 'public' ? 'public' : 'hidden',
    };
}
function launchOriginAllowed(launchUrl, redirectUris) {
    if (!Array.isArray(redirectUris))
        return false;
    const launchOrigin = new URL(launchUrl).origin;
    return redirectUris.some((value) => {
        if (typeof value !== 'string')
            return false;
        try {
            return new URL(value).origin === launchOrigin;
        }
        catch {
            return false;
        }
    });
}
async function listPublishedCatalogEntries() {
    const rows = await db_1.prisma.applicationCatalogEntry.findMany({
        where: { visibility: 'public', publishedAt: { not: null } },
        orderBy: [{ sortOrder: 'asc' }, { name: 'asc' }],
    });
    const clientIds = Array.from(new Set(rows
        .filter((row) => row.kind === 'oidc' && row.oidcClientId)
        .map((row) => row.oidcClientId)));
    const clients = clientIds.length > 0
        ? await db_1.prisma.oidcClient.findMany({
            where: { clientId: { in: clientIds } },
            select: { clientId: true, enabled: true, redirectUris: true },
        })
        : [];
    const clientById = new Map(clients.map((client) => [client.clientId, client]));
    return rows.filter((row) => {
        if (row.kind !== 'oidc')
            return true;
        const client = row.oidcClientId ? clientById.get(row.oidcClientId) : null;
        return Boolean(client?.enabled && launchOriginAllowed(row.launchUrl, client.redirectUris));
    }).map(toView);
}
async function listCatalogEntries() {
    const rows = await db_1.prisma.applicationCatalogEntry.findMany({
        orderBy: [{ visibility: 'desc' }, { sortOrder: 'asc' }, { name: 'asc' }],
    });
    return rows.map(toView);
}
async function createCatalogEntry(input, actor) {
    const row = await serializableCatalogTransaction(async (tx) => {
        if (input.kind === 'oidc' && input.visibility === 'public') {
            const client = await tx.oidcClient.findUnique({
                where: { clientId: input.oidcClientId }, select: { enabled: true, redirectUris: true },
            });
            if (!client?.enabled)
                throw new Error('OIDC application must be enabled before it can be published');
            if (!launchOriginAllowed(input.launchUrl, client.redirectUris)) {
                throw new Error('OIDC application launch origin must match a registered redirect origin');
            }
        }
        const created = await tx.applicationCatalogEntry.create({
            data: {
                ...input,
                publishedAt: input.visibility === 'public' ? new Date() : null,
                createdBy: actor,
                updatedBy: actor,
            },
        });
        await tx.auditLog.create({
            data: {
                action: 'APPLICATION_CATALOG_CREATED', category: 'configuration', username: actor,
                actorType: 'admin', targetId: created.id, eventKind: 'security', outcome: 'success',
                details: JSON.stringify({ slug: created.slug, kind: created.kind, visibility: created.visibility }),
                success: true,
            },
        });
        return created;
    });
    return toView(row);
}
async function updateCatalogEntry(id, input, actor) {
    const row = await serializableCatalogTransaction(async (tx) => {
        const existing = await tx.applicationCatalogEntry.findUnique({ where: { id } });
        if (!existing)
            return null;
        if (input.kind === 'oidc' && input.visibility === 'public') {
            const client = await tx.oidcClient.findUnique({
                where: { clientId: input.oidcClientId }, select: { enabled: true, redirectUris: true },
            });
            if (!client?.enabled)
                throw new Error('OIDC application must be enabled before it can be published');
            if (!launchOriginAllowed(input.launchUrl, client.redirectUris)) {
                throw new Error('OIDC application launch origin must match a registered redirect origin');
            }
        }
        const updated = await tx.applicationCatalogEntry.update({
            where: { id },
            data: {
                ...input,
                publishedAt: input.visibility === 'public' ? (existing.publishedAt ?? new Date()) : null,
                updatedBy: actor,
            },
        });
        await tx.auditLog.create({
            data: {
                action: 'APPLICATION_CATALOG_UPDATED', category: 'configuration', username: actor,
                actorType: 'admin', targetId: updated.id, eventKind: 'security', outcome: 'success',
                details: JSON.stringify({ slug: updated.slug, kind: updated.kind, visibility: updated.visibility }),
                success: true,
            },
        });
        return updated;
    });
    return row ? toView(row) : null;
}
async function deleteCatalogEntry(id, actor) {
    return serializableCatalogTransaction(async (tx) => {
        const existing = await tx.applicationCatalogEntry.findUnique({ where: { id } });
        if (!existing)
            return false;
        await tx.applicationCatalogEntry.delete({ where: { id } });
        await tx.auditLog.create({
            data: {
                action: 'APPLICATION_CATALOG_DELETED', category: 'configuration', username: actor,
                actorType: 'admin', targetId: id, eventKind: 'security', outcome: 'success',
                details: JSON.stringify({ slug: existing.slug, kind: existing.kind, visibility: existing.visibility }),
                success: true,
            },
        });
        return true;
    });
}
//# sourceMappingURL=application-catalog.js.map