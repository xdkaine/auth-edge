import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import test from 'node:test';

test('local installations require passkeys and addressable administrators, independently of LDAP', () => {
  const code = `
    const assert = require('node:assert/strict');
    const { loadConfig } = require('./runtime/config');
    const config = loadConfig();
    assert.deepEqual(config.enabledProviders,['local']);
    assert.deepEqual(config.adminUsernames,['owner@example.test']);
    assert.equal(config.ldapUrl,'');
    for (const [setting, bad] of Object.entries({
      AUTH_ENABLED_PROVIDERS:'local,steam', AUTH_MFA_REQUIRED:'false',
      AUTH_ADMIN_LOCAL_RECOVERY_ENABLED:'true', AUTH_ADMIN_USERNAMES:'invalid'
    })) {
      const old = process.env[setting];
      process.env[setting] = bad;
      assert.throws(loadConfig, /Local accounts require/);
      if (old === undefined) delete process.env[setting]; else process.env[setting] = old;
    }
  `;
  const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(AUTH_|LDAP_|OIDC_|PORTAL_|DATABASE_URL|NODE_ENV)/i.test(key)));
  const result = spawnSync(process.execPath, ['-e',code], { encoding:'utf8', env:{
    ...env, AUTH_ENABLED_PROVIDERS:'local', AUTH_MFA_REQUIRED:'true',
    AUTH_ISSUER:'https://auth.example.test', AUTH_ADMIN_USERNAMES:'Owner@example.test',
    AUTH_COOKIE_KEYS:randomBytes(32).toString('hex'), AUTH_MFA_ENCRYPTION_KEY:randomBytes(32).toString('hex'),
    DATABASE_URL:'postgresql://db/auth', AUTH_TURNSTILE_ENABLED:'false',
  }});
  assert.equal(result.status,0,result.stderr);
});
