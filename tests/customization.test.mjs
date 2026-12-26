import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import client from '../lib/optional-client.cjs';
import directory from '../lib/private-directory.cjs';
import windows from '../lib/windows-settings.cjs';

test('a fresh instance has no static client or callback', () => {
  assert.deepEqual(client.bootstrapClient({}), { clientId: '', redirectUris: [], postLogoutRedirects: [] });
  assert.throws(() => client.bootstrapClient({ OIDC_CLIENT_ID: 'partial' }));
  assert.throws(() => client.bootstrapClient({ OIDC_REDIRECT_URIS: 'https://app.example.test/callback' }));
  assert.throws(() => client.bootstrapClient({ OIDC_CLIENT_ID: 'app', OIDC_REDIRECT_URIS: 'http://app.example.test/callback' }));
});

test('brand is shared by the service landing page and phone without changing OS labels', () => {
  const code = `const assert = require('node:assert/strict');
    const landing = require('./runtime/public-ui').renderApplicationLanding([]);
    const phone = require('./runtime/phone-ui');
    assert.ok(landing.includes('Access your Cedar services'));
    assert.ok(phone.PHONE_HTML.includes('Cedar Authenticator'));
    assert.ok(phone.PHONE_HTML.includes('Home Screen'));
    const vm = require('node:vm');
    for (const asset of [phone.PHONE_JS, phone.PHONE_SW, require('./runtime/admin-static').ADMIN_JS]) new vm.Script(asset);`;
  const env = { ...process.env, AUTH_DISPLAY_NAME: 'Cedar' };
  const result = spawnSync(process.execPath, ['-e', code], { env, encoding: 'utf8' });
  assert.equal(result.status, 0, result.stderr);
  const invalid = spawnSync(process.execPath, ['-e', "require('./lib/instance.cjs')"], {
    env: { ...env, AUTH_DISPLAY_NAME: '<html>' }, encoding: 'utf8'
  });
  assert.equal(invalid.status, 1);
  assert.match(invalid.stderr, /AUTH_DISPLAY_NAME must be/);
});

test('the private service directory filters each verified audience', () => {
  assert.equal(directory.privateDirectory(), null);
  const dir = mkdtempSync(join(tmpdir(), 'auth-directory-'));
  const path = join(dir, 'catalog.json');
  try {
    const entry = { slug: 'mail', url: 'https://mail.example.test/', name: 'Mail', audience: 'user' };
    writeFileSync(path, JSON.stringify([entry, { ...entry, slug: 'console', audience: 'management' }]));
    const select = directory.privateDirectory(path);
    assert.deepEqual(select('public'), []);
    assert.deepEqual(select('user').map(x => x.slug), ['mail']);
    assert.deepEqual(select('management').map(x => x.slug), ['mail', 'console']);
    writeFileSync(path, JSON.stringify([{ ...entry, url: 'javascript:void(0)' }]));
    assert.throws(() => directory.privateDirectory(path));
  } finally {
    rmSync(dir, { recursive: true });
  }
});

test('Windows settings are bound to an issuer, secure gateway and explicit identities', () => {
  const issuer = 'https://auth.example.test';
  const settings = { issuer, start: 'https://gateway.example.test/start', audience: 'https://gateway.example.test',
    exchange: 'https://gateway.example.test/exchange', proof_key: '12'.repeat(32), expires: 1900000000,
    routine_clients: ['docs'], identities: [{ username: 'alex', principal: 'alex@lab.example.test', guid: 'guid', accountId: 'account' }], client_ip: '192.0.2.2' };
  assert.equal(windows.windowsSettings(settings, issuer), settings);
  assert.throws(() => windows.windowsSettings(settings, 'https://another.example.test'));
  assert.throws(() => windows.windowsSettings({ ...settings, start: 'https://elsewhere.example.test/' }, issuer));
  assert.throws(() => windows.windowsSettings({ ...settings, exchange: 'http://gateway.example.test/exchange' }, issuer));
});
