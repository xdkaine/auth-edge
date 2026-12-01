import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';

export function prepareUpstream(dir, settings, auth) {
  const realm = 'library';
  const issuer =
    'https://idp.example.test:' + settings.AUTH_TEST_PORT + '/realms/' + realm;
  const password = randomBytes(24).toString('hex');
  const secret = randomBytes(32).toString('hex');
  Object.assign(settings, {
    AUTH_UPSTREAM_ISSUER: issuer,
    AUTH_UPSTREAM_CLIENT_ID: 'auth-edge',
    AUTH_UPSTREAM_LABEL: 'Library SSO',
    AUTH_UPSTREAM_CA_FILE: '/etc/auth/config/test-ca.pem'
  });
  writeFileSync(join(dir, 'secrets', 'upstream-client-secret'), secret, {
    mode: 0o600
  });
  writeFileSync(
    join(dir, 'realm.json'),
    JSON.stringify({
      realm,
      enabled: true,
      sslRequired: 'external',
      clients: [
        {
          clientId: 'auth-edge',
          enabled: true,
          protocol: 'openid-connect',
          publicClient: false,
          fullScopeAllowed: false,
          secret,
          standardFlowEnabled: true,
          directAccessGrantsEnabled: false,
          redirectUris: [auth + '/interaction/provider/oidc/callback'],
          attributes: { 'pkce.code.challenge.method': 'S256' }
        }
      ],
      users: [
        {
          username: 'reader',
          enabled: true,
          email: 'reader@example.test',
          emailVerified: true,
          firstName: 'Library',
          lastName: 'Reader',
          credentials: [{ type: 'password', value: password, temporary: false }]
        }
      ]
    }),
    { mode: 0o644 }
  );
  return { issuer, password };
}

export async function verifyUpstream({
  page,
  context,
  fixture,
  auth,
  books,
  bookUser,
  waitForBookStack
}) {
  async function signIn() {
    await context.clearCookies();
    await waitForBookStack(page);
    await page.locator('form[action$="/oidc/login"] button').click();
    const link = page.getByRole('link', { name: 'Continue with Library SSO' });
    await link.waitFor();
    assert.equal(new URL(page.url()).origin, auth);
    assert.equal(await page.locator('#passkey-signin').count(), 0);
    await link.click();
    await page.locator('#username').waitFor();
    assert.equal(new URL(page.url()).origin, new URL(fixture.issuer).origin);
    await page.locator('#username').fill('reader');
    await page.locator('#password').fill(fixture.password);
    await page.locator('#kc-login').click();
    await page.waitForURL(
      (url) => url.origin === books && url.pathname === '/',
      { timeout: 35000 }
    );
    await page.goto(books + '/my-account/profile');
    assert.equal(
      await page.locator('input[name="name"]').inputValue(),
      'Library Reader'
    );
    assert.equal(
      await page.locator('input[name="email"]').inputValue(),
      'reader@example.test'
    );
    const row = bookUser();
    assert.match(row, /^\d+:.+/);
    return row;
  }
  const first = await signIn();
  assert.equal(await signIn(), first);
  console.log(
    'Keycloak signed into a real BookStack profile twice with the same downstream user and subject.'
  );
  await page.goto(auth + '/admin');
  assert.equal(await page.locator('#passkey-signin').isVisible(), true);
  assert.equal(
    await page.getByRole('link', { name: 'Continue with Library SSO' }).count(),
    0
  );
}
