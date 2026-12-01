'use strict';

// Central links select an existing application user; roles remain application-owned.
const IDENTIFIER = /^[A-Za-z0-9_-]{1,128}$/;
class AccountLinkError extends Error {
  constructor(message, status = 400) { super(message); this.status = status; }
}
function identifier(value, field) {
  if (typeof value !== 'string' || !IDENTIFIER.test(value)) throw new AccountLinkError(`Invalid ${field}`);
  return value;
}
function version(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new AccountLinkError('Invalid link version');
  return value;
}
function database() { return require('./db').prisma; }

async function accountClaim(clientId, subject, db = database()) {
  identifier(clientId, 'application'); identifier(subject, 'identity');
  const rows = await db.$queryRawUnsafe(`SELECT p.enabled AS "policyEnabled", p.version AS "policyVersion",
    l."localUserId", l.version AS "linkVersion", l.enabled AS "linkEnabled"
    FROM "ApplicationAccountLinkPolicy" p LEFT JOIN "ApplicationAccountLink" l
      ON l."clientId"=p."clientId" AND l."accountId"=$2
    WHERE p."clientId"=$1`, clientId, subject);
  const row = rows[0];
  if (!row || !row.policyEnabled) return null;
  if (!row.linkEnabled || !row.localUserId) throw new AccountLinkError('No enabled account link for this application', 403);
  return { app_user_id: row.localUserId, app_link_version: row.linkVersion, app_policy_version: row.policyVersion };
}

async function accountSessionCurrent(clientId, subject, evidence, db = database()) {
  try {
    const expected = await accountClaim(clientId, subject, db);
    if (!expected) return !['app_user_id', 'app_link_version', 'app_policy_version'].some(k => Object.hasOwn(evidence, k));
    return Object.entries(expected).every(([key, value]) => evidence[key] === value);
  } catch { return false; }
}

// The established session endpoint accepts forms and stringifies JSON scalars.
// Normalize only canonical positive decimal versions at that transport boundary.
function normalizeSessionEvidence(body) {
  const evidence = { ...body };
  for (const key of ['app_link_version', 'app_policy_version']) {
    const value = evidence[key];
    if (typeof value === 'string' && /^[1-9][0-9]{0,9}$/.test(value) && Number(value) <= 2147483647) evidence[key] = Number(value);
  }
  return evidence;
}

async function registry(db = database()) {
  const [clients, identities, targets, policies, links] = await Promise.all([
    db.oidcClient.findMany({ select: { clientId: true, name: true, enabled: true }, orderBy: { name: 'asc' } }),
    db.brokerAccount.findMany({ select: { id: true, identities: { select: { provider: true, subject: true, displayName: true } } }, take: 1000 }),
    db.$queryRawUnsafe('SELECT "clientId", "localUserId", label FROM "ApplicationAccountTarget" ORDER BY label'),
    db.$queryRawUnsafe('SELECT "clientId", enabled, version FROM "ApplicationAccountLinkPolicy"'),
    db.$queryRawUnsafe('SELECT "clientId", "accountId", "localUserId", enabled, version, "updatedAt", "updatedBy" FROM "ApplicationAccountLink" ORDER BY "updatedAt" DESC'),
  ]);
  return { clients, identities, targets, policies, links };
}

async function audit(tx, actor, action, clientId, details) {
  await tx.auditLog.create({ data: { action, category: 'authentication', username: actor,
    actorType: actor.startsWith('system:') ? 'system' : 'ad', eventKind: 'configuration', outcome: 'success',
    clientId, success: true, details: JSON.stringify(details) } });
}
async function change(input, actor, db = database()) {
  if (!input || typeof input !== 'object' || Array.isArray(input)) throw new AccountLinkError('Invalid change');
  if (typeof actor !== 'string' || !actor || actor.length > 128) throw new AccountLinkError('An administrator is required', 403);
  const clientId = identifier(input.clientId, 'application');
  if (!['link', 'policy', 'target'].includes(input.operation)) throw new AccountLinkError('Unknown account-link change');
  return db.$transaction(async tx => {
    const client = await tx.oidcClient.findUnique({ where: { clientId }, select: { clientId: true, enabled: true } });
    if (!client) throw new AccountLinkError('Application not found', 404);
    // Serialize policy/link changes for this client, including two first inserts.
    await tx.$queryRawUnsafe('SELECT pg_advisory_xact_lock(hashtextextended($1, 0))::text AS locked', `app-account-links:${clientId}`);
    if (input.operation === 'target') {
      const localUserId = identifier(input.localUserId, 'application account');
      if (typeof input.label !== 'string' || !input.label.trim() || input.label.length > 240 || /[\u0000-\u001f\u007f]/.test(input.label)) throw new AccountLinkError('Enter an account label');
      await tx.$executeRawUnsafe(`INSERT INTO "ApplicationAccountTarget" ("clientId","localUserId",label) VALUES ($1,$2,$3)
        ON CONFLICT ("clientId","localUserId") DO UPDATE SET label=EXCLUDED.label`, clientId, localUserId, input.label.trim());
      await audit(tx, actor, 'APP_ACCOUNT_TARGET_REGISTERED', clientId, { localUserId, label: input.label.trim() });
      return { updated: true };
    }
    const expectedVersion = version(input.expectedVersion);
    if (typeof input.enabled !== 'boolean') throw new AccountLinkError('Choose enabled or disabled');
    if (input.operation === 'policy') {
      const rows = await tx.$queryRawUnsafe('SELECT enabled,version FROM "ApplicationAccountLinkPolicy" WHERE "clientId"=$1 FOR UPDATE', clientId);
      const previous = rows[0];
      if ((previous?.version ?? 0) !== expectedVersion) throw new AccountLinkError('This application changed. Refresh before saving.', 409);
      if (input.enabled) {
        const links = await tx.$queryRawUnsafe('SELECT "accountId" FROM "ApplicationAccountLink" WHERE "clientId"=$1 AND enabled=true LIMIT 1', clientId);
        if (!client.enabled || !links.length) throw new AccountLinkError('An enabled application and at least one account link are required');
      }
      const nextVersion = expectedVersion + 1;
      await tx.$executeRawUnsafe(`INSERT INTO "ApplicationAccountLinkPolicy" ("clientId",enabled,version,"updatedBy") VALUES ($1,$2,$3,$4)
        ON CONFLICT ("clientId") DO UPDATE SET enabled=EXCLUDED.enabled,version=EXCLUDED.version,"updatedAt"=CURRENT_TIMESTAMP,"updatedBy"=EXCLUDED."updatedBy"`, clientId, input.enabled, nextVersion, actor);
      await audit(tx, actor, 'APP_ACCOUNT_LINK_POLICY_CHANGED', clientId, { previous: previous ?? null, enabled: input.enabled, version: nextVersion });
      return { updated: true, version: nextVersion };
    }
    const accountId = identifier(input.accountId, 'identity');
    const localUserId = identifier(input.localUserId, 'application account');
    if (!await tx.brokerAccount.findUnique({ where: { id: accountId }, select: { id: true } })) throw new AccountLinkError('Identity not found', 404);
    const targets = await tx.$queryRawUnsafe('SELECT "localUserId" FROM "ApplicationAccountTarget" WHERE "clientId"=$1 AND "localUserId"=$2', clientId, localUserId);
    if (!targets.length) throw new AccountLinkError('Select a registered application account', 404);
    const rows = await tx.$queryRawUnsafe('SELECT "localUserId",enabled,version FROM "ApplicationAccountLink" WHERE "clientId"=$1 AND "accountId"=$2 FOR UPDATE', clientId, accountId);
    const previous = rows[0];
    if ((previous?.version ?? 0) !== expectedVersion) throw new AccountLinkError('This link changed. Refresh before saving.', 409);
    if (input.enabled) {
      const conflicts = await tx.$queryRawUnsafe('SELECT "accountId" FROM "ApplicationAccountLink" WHERE "clientId"=$1 AND "localUserId"=$2 AND "accountId"<>$3 AND enabled=true', clientId, localUserId, accountId);
      if (conflicts.length) throw new AccountLinkError('This application account is already linked to another identity', 409);
    }
    const nextVersion = expectedVersion + 1;
    await tx.$executeRawUnsafe(`INSERT INTO "ApplicationAccountLink" ("clientId","accountId","localUserId",enabled,version,"updatedBy") VALUES ($1,$2,$3,$4,$5,$6)
      ON CONFLICT ("clientId","accountId") DO UPDATE SET "localUserId"=EXCLUDED."localUserId",enabled=EXCLUDED.enabled,version=EXCLUDED.version,"updatedAt"=CURRENT_TIMESTAMP,"updatedBy"=EXCLUDED."updatedBy"`, clientId, accountId, localUserId, input.enabled, nextVersion, actor);
    await audit(tx, actor, 'APP_ACCOUNT_LINK_CHANGED', clientId, { accountId, previous: previous ?? null, localUserId, enabled: input.enabled, version: nextVersion });
    return { updated: true, version: nextVersion };
  });
}

async function handleAdmin(req, res, subPath, principal, config, readBody) {
  if (subPath !== 'account-links') return false;
  const send = (status, value) => { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' }); res.end(JSON.stringify(value)); };
  try {
    if (req.method === 'GET') send(200, await registry());
    else if (req.method === 'POST') {
      // The parent admin API has already enforced same-origin and exact-action MFA.
      if (!config.mfa?.required || principal.authMethod !== 'ad') throw new AccountLinkError('MFA-protected directory administration is required', 403);
      send(200, await change(await readBody(req), principal.username));
    } else send(405, { error: 'Method not allowed' });
  } catch (error) {
    if (!(error instanceof AccountLinkError)) console.error('[account-links] operation failed', error?.code ?? error?.name);
    send(error instanceof AccountLinkError ? error.status : 503, { error: error instanceof AccountLinkError ? error.message : 'Account links are unavailable. No automatic retry was made.' });
  }
  return true;
}
module.exports = { AccountLinkError, identifier, accountClaim, accountSessionCurrent, normalizeSessionEvidence, registry, change, handleAdmin };
