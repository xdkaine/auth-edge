import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('runtime verifies the 104-module production inventory and portable changes', () => {
  const result = spawnSync(process.execPath, ['scripts/verify-runtime.mjs'], { encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, /Verified 104 runtime modules/);
});

test('source and package agree on the release version', () => {
  const version = readFileSync('VERSION', 'utf8').trim();
  const pkg = JSON.parse(readFileSync('package.json'));
  const compose = readFileSync('compose.yaml', 'utf8');
  assert.equal(pkg.version, version);
  assert.ok(compose.includes('auth-edge:' + version));
  assert.ok(compose.includes('auth-edge-migrate:' + version));
});

test('OIDC links use the issuer authority, including its non-default port', async () => {
  const { useIssuerHost } = await import('../runtime/httputil.js');
  const headers = { host: 'backend.test', 'x-forwarded-host': 'gateway.test', 'x-forwarded-proto': 'https' };
  const req = { url: '/auth?prompt=login', headers };
  assert.equal(useIssuerHost(req, 'login.example.test:8443'), true);
  assert.deepEqual(req.headers, { host: 'login.example.test:8443', 'x-forwarded-proto': 'https' });
  assert.equal(req.url, '/auth?prompt=login');
  for (const url of ['https://other.test/', '//other.test/', '/\\other.test/', '']) {
    assert.equal(useIssuerHost({ url, headers: {} }, 'login.example.test'), false);
  }
});
