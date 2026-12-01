CREATE TABLE "ApplicationAccountTarget" (
  "clientId" text NOT NULL REFERENCES "OidcClient" ("clientId") ON DELETE CASCADE,
  "localUserId" text NOT NULL,
  label text NOT NULL,
  PRIMARY KEY ("clientId", "localUserId")
);

CREATE TABLE "ApplicationAccountLinkPolicy" (
  "clientId" text PRIMARY KEY REFERENCES "OidcClient" ("clientId") ON DELETE CASCADE,
  enabled boolean NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  "updatedAt" timestamptz NOT NULL DEFAULT now(),
  "updatedBy" text NOT NULL
);

CREATE TABLE "ApplicationAccountLink" (
  "clientId" text NOT NULL,
  "accountId" text NOT NULL REFERENCES "BrokerAccount" (id) ON DELETE CASCADE,
  "localUserId" text NOT NULL,
  enabled boolean NOT NULL,
  version integer NOT NULL CHECK (version > 0),
  "updatedAt" timestamptz NOT NULL DEFAULT now(),
  "updatedBy" text NOT NULL,
  PRIMARY KEY ("clientId", "accountId"),
  FOREIGN KEY ("clientId", "localUserId")
    REFERENCES "ApplicationAccountTarget" ("clientId", "localUserId") ON DELETE CASCADE
);

CREATE UNIQUE INDEX "ApplicationAccountLink_active_target"
  ON "ApplicationAccountLink" ("clientId", "localUserId") WHERE enabled;

CREATE TABLE "AuthMailAppPassword" (
  id text PRIMARY KEY,
  owner text NOT NULL,
  username text NOT NULL,
  "directoryId" text NOT NULL,
  label text NOT NULL,
  hash text NOT NULL,
  "createdAt" timestamptz NOT NULL DEFAULT now(),
  "lastUsedAt" timestamptz,
  "revokedAt" timestamptz
);

CREATE INDEX "AuthMailAppPassword_active_owner"
  ON "AuthMailAppPassword" (owner) WHERE "revokedAt" IS NULL;
