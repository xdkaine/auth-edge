import { readSecret, databaseUrl } from './instance-files.mjs';

const upstream = process.env.AUTH_ENABLED_PROVIDERS === 'oidc';
const directory = !upstream && process.env.AUTH_ENABLED_PROVIDERS !== 'local';
const source = process.env.AUTH_CONFIG_SOURCE || 'files';
const names = ['AUTH_JWKS', 'AUTH_COOKIE_KEYS', 'AUTH_MFA_ENCRYPTION_KEY', 'AUTH_CLIENT_SECRET_ENC_KEY'];
if (source === 'files') {
  names.push('OIDC_CLIENT_SECRET');
  const keys = JSON.parse(readSecret('auth_keys'));
  for (const name of names) {
    if (typeof keys[name] !== 'string' || !keys[name]) {
      throw new Error('Missing instance key ' + name + ' in auth-keys.json');
    }
    process.env[name] = keys[name];
  }
  process.env.DATABASE_URL = databaseUrl('auth_runtime', readSecret('runtime_db_password'));
  if (upstream) process.env.AUTH_UPSTREAM_CLIENT_SECRET = readSecret('upstream_client_secret');
  if (directory) process.env.LDAP_BIND_PASSWORD = readSecret('ldap_password');
} else if (source === 'environment') {
  const required = [...names, 'DATABASE_URL', 'REDIS_URL'];
  if (upstream) required.push('AUTH_UPSTREAM_CLIENT_SECRET');
  if (directory) required.push('LDAP_BIND_PASSWORD');
  if (process.env.OIDC_CLIENT_ID) required.push('OIDC_CLIENT_SECRET');
  for (const name of required) {
    if (!process.env[name]?.trim()) throw new Error('Missing instance setting ' + name);
  }
} else {
  throw new Error('AUTH_CONFIG_SOURCE must be files or environment');
}
const issuer = new URL(process.env.AUTH_ISSUER);
if (issuer.origin !== process.env.AUTH_ISSUER || issuer.protocol !== 'https:') {
  throw new Error('Set AUTH_HOST to the canonical hostname for this instance');
}
if (!process.env.AUTH_ADMIN_USERNAMES?.trim() && !process.env.AUTH_ADMIN_GROUPS?.trim()) {
  throw new Error('Configure an administrator username or directory administrator group');
}
const args = [process.execPath, ...process.argv.slice(2)];
if (process.getuid() === 0) {
  process.execve('/sbin/su-exec', ['su-exec', 'node:node', ...args], process.env);
} else {
  process.execve(process.execPath, args, process.env);
}
