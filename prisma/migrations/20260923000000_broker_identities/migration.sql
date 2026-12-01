CREATE TABLE "BrokerAccount" (
    "id" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,
    CONSTRAINT "BrokerAccount_pkey" PRIMARY KEY ("id")
);

CREATE TABLE "BrokerIdentity" (
    "id" TEXT NOT NULL,
    "accountId" TEXT NOT NULL,
    "provider" TEXT NOT NULL,
    "subject" TEXT NOT NULL,
    "displayName" TEXT,
    "email" TEXT,
    "emailVerified" BOOLEAN NOT NULL DEFAULT false,
    "lastVerifiedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT "BrokerIdentity_pkey" PRIMARY KEY ("id")
);

CREATE UNIQUE INDEX "BrokerIdentity_provider_subject_key" ON "BrokerIdentity"("provider", "subject");
CREATE UNIQUE INDEX "BrokerIdentity_accountId_provider_key" ON "BrokerIdentity"("accountId", "provider");
CREATE INDEX "BrokerIdentity_accountId_idx" ON "BrokerIdentity"("accountId");

ALTER TABLE "BrokerIdentity" ADD CONSTRAINT "BrokerIdentity_accountId_fkey"
    FOREIGN KEY ("accountId") REFERENCES "BrokerAccount"("id") ON DELETE CASCADE ON UPDATE CASCADE;
