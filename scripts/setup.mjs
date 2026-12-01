import { chmodSync, mkdirSync, writeFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, randomBytes } from 'node:crypto';
import { join } from 'node:path';

const directory = '/setup/secrets';
mkdirSync(directory, { recursive: true, mode: 0o700 });
chmodSync(directory, 0o700);

function ensure(name, generate) {
  try {
    writeFileSync(join(directory, name), generate() + '\n', { flag: 'wx', mode: 0o600 });
    console.log('Created ' + name);
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    console.log('Kept ' + name);
  }
}

const randomHex = () => randomBytes(32).toString('hex');
ensure('postgres-password', randomHex);
ensure('runtime-db-password', randomHex);
ensure('auth-keys.json', () => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 3072,
    publicKeyEncoding: { format: 'jwk' },
    privateKeyEncoding: { format: 'jwk' },
  });
  const material = JSON.stringify({ e: publicKey.e, kty: 'RSA', n: publicKey.n });
  const kid = createHash('sha256').update(material).digest('base64url');
  return JSON.stringify({
    AUTH_JWKS: JSON.stringify({ keys: [{ ...privateKey, kid, use: 'sig', alg: 'RS256' }] }),
    AUTH_COOKIE_KEYS: randomHex(),
    AUTH_MFA_ENCRYPTION_KEY: randomHex(),
    AUTH_CLIENT_SECRET_ENC_KEY: randomHex(),
    OIDC_CLIENT_SECRET: randomHex(),
  });
});
if (process.env.AUTH_ENABLED_PROVIDERS === 'oidc') console.log('Provide the upstream web client secret in secrets/upstream-client-secret.');
else if (process.env.AUTH_ENABLED_PROVIDERS !== 'local') console.log('Provide the directory bind password in secrets/ldap-password before starting Auth.');
