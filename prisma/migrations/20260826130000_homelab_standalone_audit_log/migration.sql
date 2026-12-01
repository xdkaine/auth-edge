-- The homelab issuer owns its audit trail in an isolated database. The
-- upstream UAR deployment already has this table; keep that path additive.
CREATE TABLE IF NOT EXISTS "AuditLog" (
  "id" TEXT NOT NULL,
  "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
  "action" TEXT NOT NULL,
  "category" TEXT NOT NULL,
  "username" TEXT NOT NULL,
  "actorType" TEXT,
  "subjectUsername" TEXT,
  "eventKind" TEXT,
  "outcome" TEXT,
  "targetId" TEXT,
  "details" TEXT,
  "ipAddress" TEXT,
  "userAgent" TEXT,
  "success" BOOLEAN NOT NULL DEFAULT true,
  CONSTRAINT "AuditLog_pkey" PRIMARY KEY ("id")
);

CREATE INDEX IF NOT EXISTS "AuditLog_username_idx" ON "AuditLog"("username");
CREATE INDEX IF NOT EXISTS "AuditLog_action_idx" ON "AuditLog"("action");
CREATE INDEX IF NOT EXISTS "AuditLog_createdAt_idx" ON "AuditLog"("createdAt");
