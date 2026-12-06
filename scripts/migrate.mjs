import { execFileSync } from 'node:child_process';
import pg from 'pg';
import { readSecret, databaseUrl } from './instance-files.mjs';

const ownerUrl = databaseUrl('auth_owner', readSecret('postgres_password'));
const runtimePassword = readSecret('runtime_db_password');
if (!/^[a-f0-9]{64}$/.test(runtimePassword)) {
  throw new Error('Invalid runtime database password. Regenerate missing instance files with setup.');
}

execFileSync('./node_modules/.bin/prisma', ['migrate', 'deploy'], {
  env: { ...process.env, DATABASE_URL: ownerUrl },
  stdio: 'inherit',
});

const client = new pg.Client({ connectionString: ownerUrl });
await client.connect();
try {
  await client.query('BEGIN');
  await client.query('SELECT pg_advisory_xact_lock(902683561)');
  await client.query("DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'auth_runtime') THEN CREATE ROLE auth_runtime NOLOGIN; END IF; END $$");
  const result = await client.query(
    "SELECT format('ALTER ROLE auth_runtime LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD %L', $1::text) AS command",
    [runtimePassword],
  );
  await client.query(result.rows[0].command);
  await client.query(String.raw`
    REVOKE CREATE, TEMPORARY ON DATABASE auth FROM PUBLIC;
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    GRANT CONNECT ON DATABASE auth TO auth_runtime;
    GRANT USAGE ON SCHEMA public TO auth_runtime;
    GRANT SELECT, INSERT, UPDATE, DELETE ON
      "AuthAdminLocalAccount", "AuthBrandingProfile", "AuthBrandingRevision",
      "OidcClient", "ApplicationCatalogEntry", "DeviceObservation", "AdminConsoleLayout",
      "BrokerAccount", "BrokerIdentity", "AuthProfilePicture", "MfaPrincipal", "MfaFactor", "MfaEnrollmentGrant",
      "AuthOperationalSample", "AuthAlertRule", "AuthAlertIncident", "AuthAlertDelivery"
    TO auth_runtime;
    GRANT SELECT, INSERT, UPDATE ON "AuthLocalIdentity" TO auth_runtime;
    GRANT SELECT, INSERT ON "AuditLog" TO auth_runtime;
    GRANT SELECT, UPDATE ON "AuthSessionPolicy" TO auth_runtime;
    GRANT SELECT, INSERT, UPDATE ON "ApplicationAccountTarget", "ApplicationAccountLink",
      "ApplicationAccountLinkPolicy", "AuthMailAppPassword" TO auth_runtime;
  `);
  await client.query('COMMIT');
  console.log('Auth runtime database access configured');
} finally {
  await client.end();
}
