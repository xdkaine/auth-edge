import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

test('source and package agree on the release version', () => {
  const version = readFileSync('VERSION', 'utf8').trim();
  const pkg = JSON.parse(readFileSync('package.json'));
  const compose = readFileSync('compose.yaml', 'utf8');
  assert.equal(pkg.version, version);
  const images = Array.from(compose.matchAll(/^\s*image:\s*(auth-edge(?:-migrate)?:\S+)/gm), match => match[1]);
  assert.deepEqual(images.sort(), ['auth-edge-migrate:' + version, 'auth-edge:' + version]);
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
