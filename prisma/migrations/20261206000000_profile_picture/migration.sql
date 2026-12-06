CREATE TABLE "AuthProfilePicture" (
  "accountId" TEXT PRIMARY KEY REFERENCES "BrokerAccount"("id") ON DELETE CASCADE ON UPDATE CASCADE,
  "handle" TEXT NOT NULL UNIQUE CHECK ("handle" ~ '^[A-Za-z0-9_-]{43}$'),
  "source" TEXT NOT NULL CHECK ("source" IN ('upload', 'directory')),
  "digest" TEXT,
  "jpeg" BYTEA NOT NULL
);
