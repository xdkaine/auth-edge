import { readSecret, databaseUrl } from './instance-files.mjs';

const keys = JSON.parse(readSecret('auth_keys'));
const names = [
  'AUTH_JWKS', 'AUTH_COOKIE_KEYS', 'AUTH_MFA_ENCRYPTION_KEY',
  'AUTH_CLIENT_SECRET_ENC_KEY', 'OIDC_CLIENT_SECRET',
];
for (const name of names) {
  if (typeof keys[name] !== 'string' || !keys[name]) {
    throw new Error('Missing instance key ' + name + ' in auth-keys.json');
  }
  process.env[name] = keys[name];
}
const issuer = new URL(process.env.AUTH_ISSUER);
if (issuer.origin !== process.env.AUTH_ISSUER || issuer.protocol !== 'https:') {
  throw new Error('Set AUTH_HOST to the canonical hostname for this instance');
}
if (!process.env.AUTH_ADMIN_USERNAMES?.trim() && !process.env.AUTH_ADMIN_GROUPS?.trim()) {
  throw new Error('Configure an Active Directory administrator or administrator group');
}
process.env.DATABASE_URL = databaseUrl('auth_runtime', readSecret('runtime_db_password'));
process.env.LDAP_BIND_PASSWORD = readSecret('ldap_password');

const args = ['su-exec', 'node:node', process.execPath, ...process.argv.slice(2)];
process.execve('/sbin/su-exec', args, process.env);
