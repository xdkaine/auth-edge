"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.auditAdminEvent = auditAdminEvent;
const db_1 = require("./db");
/**
 * Shared audit writer for administrative events on this service. Rows land
 * in the portal-owned AuditLog table (ADR-0012): this service INSERTs
 * identity/security events only.
 */
async function auditAdminEvent(input) {
    await db_1.prisma.auditLog.create({
        data: {
            action: input.action,
            category: 'authentication',
            username: input.username,
            actorType: 'admin',
            subjectUsername: input.subjectUsername ?? input.username,
            eventKind: 'security',
            outcome: input.outcome,
            details: JSON.stringify({
                surface: 'admin_console',
                error: input.error ?? undefined,
                ...input.details,
            }),
            ipAddress: input.ip,
            userAgent: input.userAgent,
            success: input.success ?? input.action.endsWith('SUCCESS'),
        },
    });
}
//# sourceMappingURL=audit.js.map