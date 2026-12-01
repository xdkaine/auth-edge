CREATE TABLE "MfaPrincipal" (
 "id" TEXT PRIMARY KEY, "username" TEXT NOT NULL, "version" INTEGER NOT NULL DEFAULT 1,
 "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "updatedAt" TIMESTAMP(3) NOT NULL
);
CREATE TABLE "MfaFactor" (
 "id" TEXT PRIMARY KEY, "principalId" TEXT NOT NULL REFERENCES "MfaPrincipal"("id") ON DELETE CASCADE ON UPDATE CASCADE,
 "kind" TEXT NOT NULL, "label" TEXT NOT NULL, "credentialId" TEXT, "publicKey" BYTEA,
 "counter" BIGINT NOT NULL DEFAULT 0, "transports" JSONB NOT NULL DEFAULT '[]', "encryptedSeed" TEXT,
 "lastStep" BIGINT NOT NULL DEFAULT -1, "revokedAt" TIMESTAMP(3), "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
 "lastUsedAt" TIMESTAMP(3)
);
CREATE UNIQUE INDEX "MfaFactor_credentialId_key" ON "MfaFactor"("credentialId");
CREATE INDEX "MfaFactor_principalId_revokedAt_idx" ON "MfaFactor"("principalId", "revokedAt");
CREATE TABLE "MfaEnrollmentGrant" (
 "tokenHash" TEXT PRIMARY KEY, "principalId" TEXT NOT NULL, "expiresAt" TIMESTAMP(3) NOT NULL,
 "consumedAt" TIMESTAMP(3), "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "createdBy" TEXT NOT NULL
);
