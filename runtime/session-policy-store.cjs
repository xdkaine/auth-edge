'use strict';
const C = require('./session-policy-core.cjs');
class Store {
  constructor(prisma) { this.prisma = prisma; }
  async get() {
    const [row] = await this.prisma.$queryRawUnsafe('SELECT version, doc, updated_at, updated_by FROM "AuthSessionPolicy" WHERE id=1');
    if (!row) throw new Error('Session policy is unavailable');
    return { version: row.version, policy: C.validatePolicy(row.doc), updatedAt: new Date(row.updated_at).toISOString(), updatedBy: row.updated_by };
  }
  async save(body, actor) {
    C.object(body, ['version', 'policy']);
    if (!Number.isSafeInteger(body.version) || body.version < 1) throw new C.InputError('Reload the current settings before saving.');
    const policy = C.validatePolicy(body.policy);
    return this.prisma.$transaction(async tx => {
      const rows = await tx.$queryRawUnsafe('UPDATE "AuthSessionPolicy" SET doc=$1::jsonb,version=version+1,updated_at=now(),updated_by=$2 WHERE id=1 AND version=$3 RETURNING version', JSON.stringify(policy), actor, body.version);
      if (rows.length !== 1) throw new C.InputError('Another administrator changed these settings. Reload them before saving.', 409);
      await tx.auditLog.create({ data: { action: 'SIGNIN_SESSION_POLICY_UPDATED', category: 'authentication', username: actor, actorType: 'admin', eventKind: 'security', outcome: 'success', success: true, details: JSON.stringify({ version: rows[0].version, policy }) } });
      return { saved: true, version: rows[0].version };
    });
  }
}
module.exports = { Store };
