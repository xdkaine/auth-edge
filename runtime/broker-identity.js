"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.IdentityLinkConflict = void 0;
exports.resolveOrCreateBrokerAccount = resolveOrCreateBrokerAccount;
exports.linkVerifiedBrokerIdentity = linkVerifiedBrokerIdentity;
exports.providerSubjectForAccount = providerSubjectForAccount;
const client_1 = require("@prisma/client");
const {isAdSubject}=require('./ad-identity');
const db_1 = require("./db");
class IdentityLinkConflict extends Error {
    constructor(message = 'This provider identity is linked to another account') {
        super(message);
        this.name = 'IdentityLinkConflict';
    }
}
exports.IdentityLinkConflict = IdentityLinkConflict;
function validatedIdentity(input) {
    const provider = input.provider.trim().toLowerCase();
    const subject = input.subject.trim();
    if (!/^[a-z][a-z0-9_-]{1,31}$/.test(provider))
        throw new Error('Invalid provider ID');
    if (!subject || subject.length > 512 || /[\u0000-\u001f\u007f]/u.test(subject)) {
        throw new Error('Invalid provider subject');
    }
    if(provider==='ad'&&!isAdSubject(subject))throw new Error('Stable AD identity required');
    const displayName = input.displayName?.trim().slice(0, 256) || undefined;
    const email = input.email?.trim().slice(0, 320) || undefined;
    return { provider, subject, displayName, email, emailVerified: input.emailVerified === true };
}
function identityData(input) {
    return {
        displayName: input.displayName ?? null,
        email: input.email ?? null,
        emailVerified: input.emailVerified === true,
        lastVerifiedAt: new Date(),
    };
}
function uniqueConflict(error) {
    return error instanceof client_1.Prisma.PrismaClientKnownRequestError && error.code === 'P2002';
}
/**
 * Resolve only by the verified provider subject. Email and display name are
 * intentionally ignored, including when a different provider reports them.
 */
async function resolveOrCreateBrokerAccount(raw) {
    const identity = validatedIdentity(raw);
    const where = { provider_subject: { provider: identity.provider, subject: identity.subject } };
    const existing = await db_1.prisma.brokerIdentity.findUnique({ where, select: { accountId: true } });
    if (existing) {
        await db_1.prisma.brokerIdentity.update({ where, data: identityData(identity) });
        return existing.accountId;
    }
    try {
        if(identity.provider==='ad'&&(process.env.AUTH_AD_CREATE_BLOCKED==='1'||await db_1.prisma.brokerIdentity.count({where:{provider:'ad',NOT:{subject:{startsWith:'ad-guid:v1:'}}}})))throw new Error('Directory identity migration required');
        const account = await db_1.prisma.brokerAccount.create({
            data: { identities: { create: { provider: identity.provider, subject: identity.subject, ...identityData(identity) } } },
            select: { id: true },
        });
        return account.id;
    }
    catch (error) {
        if (!uniqueConflict(error))
            throw error;
        // A concurrent callback may have created this identity. A unique conflict
        // on any other field remains an error instead of silently joining accounts.
        const winner = await db_1.prisma.brokerIdentity.findUnique({ where, select: { accountId: true } });
        if (!winner)
            throw error;
        return winner.accountId;
    }
}
/** Called only after reauthentication with the identity being linked. */
async function linkVerifiedBrokerIdentity(accountId, raw) {
    const identity = validatedIdentity(raw);
    const where = { provider_subject: { provider: identity.provider, subject: identity.subject } };
    const existing = await db_1.prisma.brokerIdentity.findUnique({ where, select: { accountId: true } });
    if (existing) {
        if (existing.accountId !== accountId)
            throw new IdentityLinkConflict();
        await db_1.prisma.brokerIdentity.update({ where, data: identityData(identity) });
        return;
    }
    try {
        if(identity.provider==='ad'&&(process.env.AUTH_AD_CREATE_BLOCKED==='1'||await db_1.prisma.brokerIdentity.count({where:{provider:'ad',NOT:{subject:{startsWith:'ad-guid:v1:'}}}})))throw new Error('Directory identity migration required');
        await db_1.prisma.brokerIdentity.create({
            data: { accountId, provider: identity.provider, subject: identity.subject, ...identityData(identity) },
        });
    }
    catch (error) {
        if (!uniqueConflict(error))
            throw error;
        // Covers both a provider subject claimed by a different account and an
        // account which already has another subject for the same provider.
        throw new IdentityLinkConflict();
    }
}
async function providerSubjectForAccount(accountId, provider) {
    const identity = await db_1.prisma.brokerIdentity.findUnique({
        where: { accountId_provider: { accountId, provider } },
        select: { subject: true },
    });
    return identity&&(provider!=='ad'||isAdSubject(identity.subject))?identity.subject:null;
}
//# sourceMappingURL=broker-identity.js.map