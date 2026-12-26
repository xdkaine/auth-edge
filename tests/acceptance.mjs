import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash, createPublicKey, randomBytes, verify } from 'node:crypto';
import { mkdtempSync, mkdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { request } from 'node:https';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { chromium } from 'playwright';

const parent = realpathSync(tmpdir());
const existing = process.env.AUTH_TEST_STATE;
const state = existing ? resolve(existing) : mkdtempSync(join(parent, 'auth-standalone-test-'));
const project = existing ? process.env.AUTH_TEST_PROJECT : 'auth-ci-' + randomBytes(5).toString('hex');
assert.match(project ?? '', /^auth-(?:ci-[a-f0-9]{10}|rc1-clean)$/);
const port = Number(process.env.AUTH_TEST_PORT ?? '18443');
const issuer = 'https://auth.localhost:' + port;
const username = 'auth-admin@lab.example.test';
const clientOrigin = 'https://client.localhost:' + port;
const redirect = clientOrigin + '/oidc/callback';
const clientId = 'acceptance';
const config = join(state, 'test.env');
const args = ['compose', '-p', project, '--env-file', config, '-f', 'compose.yaml', '-f', 'compose.build.yaml', '-f', 'tests/compose.acceptance.yaml'];
const previousRelease = process.env.AUTH_TEST_AD_PREVIOUS_RELEASE;
const previousDir = resolve(process.env.AUTH_TEST_AD_PREVIOUS_DIR || '.previous-ad');
if (previousRelease) {
  assert.ok(['0.1.0-rc.4','0.1.0-rc.6','0.1.0-rc.7'].includes(previousRelease));
  assert.equal(readFileSync(join(previousDir, 'VERSION'), 'utf8').trim(), previousRelease);
}

const dockerEnv = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(?:AUTH_|LDAP_|OIDC_|COMPOSE_)/i.test(key)));

function docker(...args) {
  const result = spawnSync('docker', args, { env: dockerEnv, encoding: 'utf8', maxBuffer: 8 * 1024 * 1024 });
  if (result.status !== 0) throw new Error(result.stderr || result.error || 'Docker command failed');
  return result.stdout;
}
const compose = (...command) => docker(...args, ...command);
const randomPassword = () => 'Aa9!' + randomBytes(18).toString('hex');
const keyHash = () => compose('run', '--rm', '--no-deps', '--entrypoint', 'node', 'setup', '-e',
  "console.log(require('crypto').createHash('sha256').update(require('fs').readFileSync('/setup/secrets/auth-keys.json')).digest('hex'))").trim();

function prepare() {
  for (const directory of ['config', 'secrets']) mkdirSync(join(state, directory));
  for (const name of ['ldap-password', 'admin-password']) {
    writeFileSync(join(state, 'secrets', name), randomPassword() + '\n', { mode: 0o600 });
  }
  const env = {
    AUTH_INSTANCE_DIR: state.replaceAll('\\', '/'),
    AUTH_HOST: 'auth.localhost', AUTH_TEST_PORT: port, AUTH_ADMIN_CIDRS: 'private_ranges',
    LDAP_URL: 'ldaps://dc.lab.example.test:636', LDAP_DOMAIN: 'lab.example.test',
    LDAP_SEARCH_BASE: 'DC=lab,DC=example,DC=test', LDAP_BIND_DN: 'CN=auth-reader,CN=Users,DC=lab,DC=example,DC=test',
    LDAP_CA_FILE: '/etc/auth/config/directory-ca.pem', AUTH_ADMIN_USERNAMES: username,
    AUTH_DISPLAY_NAME: 'Cedar',
  };
  writeFileSync(config, Object.entries(env).map(([k, v]) => k + '=' + v).join('\n') + '\n');
}

const pause = (ms) => new Promise((done) => setTimeout(done, ms));
const readSecret = (name) => readFileSync(join(state, 'secrets', name), 'utf8').trimEnd();

async function main() {
  if (!existing) {
    prepare();
    if (previousRelease) {
      // CI builds these once before starting all three suites on the same runner.
      if (!process.argv.includes('--prebuilt')) compose('build', 'auth', 'migrate', 'directory');
      for (const file of ['compose.yaml', 'compose.build.yaml']) args[args.indexOf(file)] = join(previousDir, file);
    }
    console.log(compose('run', '--rm', '--no-deps', 'setup').trim());
    const before = keyHash();
    assert.match(compose('run', '--rm', '--no-deps', 'setup'), /Kept auth-keys.json/);
    assert.equal(keyHash(), before);
    console.log('Building the app and starting a fresh Compose project');
    execFileSync('docker', [...args, 'up', previousRelease ? '--no-build' : '--build', '--detach', '--wait', '--wait-timeout', '420'], { env: dockerEnv, stdio: 'inherit' });
    if (previousRelease) assert.equal(compose('exec', '-T', 'auth', 'node', '-p', 'process.env.APP_REVISION').trim(), previousRelease);
  }

  const caddyCa = '/data/caddy/pki/authorities/local/root.crt';
  let ca;
  for (let attempt = 0; attempt < 20; attempt++) {
    try {
      ca = compose('exec', '-T', 'caddy', 'cat', caddyCa);
      break;
    } catch {
      await pause(1000);
    }
  }
  assert.ok(ca, 'Caddy created a local test CA');
  const https = (pathname, options = {}) => new Promise((done, reject) => {
    const { method = 'GET', headers, body } = options;
    const req = request(issuer + pathname, { ca, hostname: '127.0.0.1', servername: 'auth.localhost', method,
      headers: { Host: new URL(issuer).host, ...headers }, timeout: 10000 }, (res) => {
      const chunks = [];
      res.on('data', (data) => chunks.push(data));
      res.on('end', () => done({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString() }));
      res.on('error', reject);
    });
    req.on('timeout', () => req.destroy(new Error('Local HTTPS request timed out')));
    req.on('error', reject);
    req.end(body);
  });

  if (!existing) {
    const landing = await https('/');
    assert.equal(landing.status, 200);
    assert.ok(landing.body.includes('Access your Cedar services'));
    const anonymous = compose('exec', '-T', 'auth', 'node', 'scripts/run.mjs', '-e',
      "const c=require('./runtime/config').loadConfig(); console.log(JSON.stringify([c.clientId,c.redirectUris]));");
    assert.deepEqual(JSON.parse(anonymous), ['', []]);
    const settings = readFileSync(config, 'utf8') +
      'OIDC_CLIENT_ID=' + clientId + '\nOIDC_REDIRECT_URIS=' + redirect + '\nOIDC_POST_LOGOUT_URIS=' + clientOrigin + '/\n';
    writeFileSync(config, settings);
    compose('up', '-d', '--wait', '--no-deps', '--force-recreate', 'auth');
    console.log('Empty catalog, custom branding and opt-in static client startup passed');
  }
  const metadata = await https('/.well-known/openid-configuration');
  assert.equal(metadata.status, 200);
  const discovery = JSON.parse(metadata.body);
  assert.equal(discovery.issuer, issuer);
  if (!previousRelease) assert.ok(discovery.claims_supported.includes('picture'));
  assert.ok(discovery.code_challenge_methods_supported.includes('S256'));
  const jwks = await https(new URL(discovery.jwks_uri).pathname);
  assert.equal(jwks.status, 200);
  assert.deepEqual(JSON.parse(jwks.body).keys.map(({ kty }) => kty), ['RSA']);
  assert.equal((await https('/internal')).status, 404);
  assert.equal((await https('/admin/api/session')).status, 401);
  console.log('Trusted HTTPS, discovery, JWKS and signed-out access checks passed');

  const role = compose('exec', '-T', 'db', 'psql', '-U', 'auth_owner', '-d', 'auth', '-Atc',
    "SELECT has_schema_privilege('auth_runtime','public','CREATE'),has_table_privilege('auth_runtime','\"AuditLog\"','DELETE'),(SELECT count(*) FROM \"_prisma_migrations\" WHERE finished_at IS NOT NULL)");
  assert.equal(role.trim(), previousRelease === '0.1.0-rc.4' ? 'f|f|12' : previousRelease ? 'f|f|13' : 'f|f|14');
  console.log('Migrations applied with runtime DDL and audit deletion denied');

  const transaction = compose('exec', '-T', 'auth', 'node', 'scripts/run.mjs', '-e',
    'const { prisma } = require("./runtime/db"); prisma.$transaction(tx => tx.$queryRawUnsafe("SELECT 1::int AS ok FROM pg_sleep(6)")).then(([row]) => { console.log(row.ok); }).catch(error => { console.error(error.code ?? error.name); process.exitCode = 1; }).finally(() => prisma.$disconnect());');
  assert.equal(transaction.trim(), '1', 'The runtime transaction budget outlasts the former five-second deadline');

  const result = compose('exec', '-T', '-e', 'AUTH_MFA_OPERATOR=test-operator', 'auth',
    'node', 'scripts/run.mjs', 'runtime/mfa-manage.js', 'grant', username);
  const grant = /One-time enrollment code \(15 minutes\): ([A-Za-z0-9_-]{43})/.exec(result)?.[1];
  assert.ok(grant, 'Operator validated the directory identity over LDAPS and issued an enrollment code');

  const browser = await chromium.launch({ headless: true, args: ['--host-resolver-rules=MAP auth.localhost 127.0.0.1, MAP client.localhost 127.0.0.1'],
    channel: process.env.AUTH_TEST_BROWSER_CHANNEL || undefined });
  try {
    const context = await browser.newContext({ ignoreHTTPSErrors: true });
    const page = await context.newPage();
    page.setDefaultTimeout(15000);
    const cdp = await context.newCDPSession(page);
    await cdp.send('WebAuthn.enable');
    await cdp.send('WebAuthn.addVirtualAuthenticator', { options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true,
      hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true,
    } });
    const verifier = randomBytes(48).toString('base64url');
    const challenge = createHash('sha256').update(verifier).digest('base64url');
    const state = randomBytes(20).toString('hex');
    const authorize = new URL(discovery.authorization_endpoint);
    authorize.search = new URLSearchParams({
      client_id: clientId, redirect_uri: redirect, response_type: 'code', scope: 'openid email profile',
      code_challenge: challenge, code_challenge_method: 'S256', state,
    });
    await page.goto(authorize.href);
    if (!(await page.locator('#username').isVisible())) {
      await page.locator('summary').filter({ hasText: /use password/i }).first().click();
    }
    await page.locator('#username').fill(username);
    await page.locator('#password').fill(readSecret('admin-password'));
    await page.locator('form').filter({ has: page.locator('#password') }).locator('button[type=submit]').click();
    await page.waitForLoadState('networkidle');
    await page.locator('#registration summary').click();
    await page.locator('#grant').fill(grant);
    await page.locator('#register').click();
    await page.getByText('Passkey registered. Use it above to finish signing in.').waitFor();
    await page.locator('#passkey').click();
    await page.waitForURL(url => url.origin === clientOrigin && url.pathname === '/oidc/callback');
    const callback = new URL(page.url());
    assert.equal(callback.searchParams.get('state'), state);
    const code = callback.searchParams.get('code');
    assert.ok(code, 'OIDC callback returned a code');

    const clientSecret = compose('exec', '-T', 'auth', 'node', 'scripts/run.mjs', '-e', 'process.stdout.write(process.env.OIDC_CLIENT_SECRET)').trim();
    const exchangeCode = async (id, secret, code, verifier) => {
      const tokens = await https(new URL(discovery.token_endpoint).pathname, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/x-www-form-urlencoded',
          Authorization: 'Basic ' + Buffer.from(id + ':' + secret).toString('base64'),
        },
        body: new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirect, code_verifier: verifier }).toString(),
      });
      assert.equal(tokens.status, 200, 'Exchange the authorization code with its PKCE verifier');
      const { id_token: idToken, access_token: accessToken } = JSON.parse(tokens.body);
      const currentDiscovery = JSON.parse((await https('/.well-known/openid-configuration')).body);
      if (currentDiscovery.claims_supported.includes('picture')) {
        const info = await https(new URL(discovery.userinfo_endpoint).pathname, { headers: { Authorization: 'Bearer ' + accessToken } });
        assert.equal(info.status, 200);
        const picture = new URL(JSON.parse(info.body).picture);
        assert.equal(picture.origin, issuer);
        assert.match(picture.pathname, /^\/profile-pictures\/[\w-]{43}\.jpg$/);
        const photo = await https(picture.pathname);
        assert.equal(photo.status, 200);
        assert.equal(photo.headers['content-type'], 'image/jpeg');
        console.log('Verified directory thumbnail through authenticated UserInfo and a cookie-free JPEG fetch');
      }
      const [head, payload, signature] = idToken.split('.');
      const header = JSON.parse(Buffer.from(head, 'base64url'));
      const claims = JSON.parse(Buffer.from(payload, 'base64url'));
      const key = JSON.parse(jwks.body).keys.find(k => k.kid === header.kid);
      assert.ok(key && verify('RSA-SHA256', Buffer.from(head + '.' + payload), createPublicKey({ key, format: 'jwk' }), Buffer.from(signature, 'base64url')));
      assert.equal(claims.iss, issuer);
      assert.equal(claims.aud, id);
      assert.ok(claims.sub);
      return claims.sub;
    };
    const subject = await exchangeCode(clientId, clientSecret, code, verifier);
    console.log('Samba AD password, WebAuthn enrollment and authentication, OIDC PKCE, and ID-token signature passed');

    await page.goto(issuer + '/admin');
    if (await page.locator('#username').isVisible()) {
      await page.locator('#username').fill(username);
      await page.locator('#password').fill(readSecret('admin-password'));
      await page.locator('form').filter({ has: page.locator('#password') }).locator('button[type=submit]').click();
      await page.waitForLoadState('networkidle');
      await page.locator('#passkey').click();
      await page.waitForURL(url => url.pathname === '/admin');
    }
    const headers = { Cookie: (await context.cookies(issuer + '/admin/api/session')).map(({ name, value }) => name + '=' + value).join('; ') };
    const admin = await https('/admin/api/session', { headers });
    assert.equal(admin.status, 200, 'The enrolled AD administrator can open the admin API');
    const registry = await https('/admin/api/registry', { headers });
    assert.equal(registry.status, 200, 'The administrator can load the application registry');
    const requestBody = JSON.stringify({ name: 'First application', redirectUris: [redirect], scope: 'openid email profile' });
    const register = (approval) => https('/admin/api/registry', {
      method: 'POST',
      headers: { ...headers, Origin: issuer, 'Content-Type': 'application/json', ...(approval ? { 'X-Auth-Action': approval } : {}) },
      body: requestBody,
    });
    let created = await register();
    if (created.status === 428) {
      const { intentId } = JSON.parse(created.body);
      assert.ok(intentId, 'The protected write returned a verification intent');
      // The issuer limits consecutive MFA transactions for the same identity to one per ten seconds.
      await pause(10_500);
      const challengeUrl = await page.evaluate(async id => {
        const response = await fetch('/admin/api/verify', {
          method: 'POST', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ intentId: id }),
        });
        if (!response.ok || !new URL(response.url).pathname.startsWith('/mfa/')) {
          throw new Error('Could not start administrative MFA step-up (HTTP ' + response.status + ')');
        }
        return response.url;
      }, intentId);
      await page.goto(challengeUrl);
      await page.waitForLoadState('networkidle');
      await page.locator('#passkey').click();
      await page.waitForURL(url => url.pathname === '/admin/api/verification');
      created = await register(intentId);
    }
    assert.equal(created.status, 201, 'The first administrator can register a relying party');
    const { client, clientSecret: newSecret } = JSON.parse(created.body);
    assert.ok(client.clientId && newSecret);
    console.log('First administrator can sign in and register an OIDC client');

    if (!existing) {
      const settings = readFileSync(config, 'utf8').split('\n').filter(line => !line.startsWith('OIDC_'));
      writeFileSync(config, settings.join('\n'));
      // Reuse only the keys created by this disposable fixture. The orchestrated
      // container gets its original identity through its environment, with no secret mounts.
      const fixture = JSON.parse(compose('run', '--rm', '--no-deps', '--entrypoint', 'node', 'setup', '-e',
        "const fs=require('node:fs');const read=n=>fs.readFileSync('/setup/secrets/'+n,'utf8').trim();console.log(JSON.stringify({...JSON.parse(read('auth-keys.json')),DATABASE_URL:'postgresql://auth_runtime:'+read('runtime-db-password')+'@db:5432/auth',REDIS_URL:'redis://redis:6379',LDAP_BIND_PASSWORD:read('ldap-password')}));"));
      writeFileSync(join(dirname(config), 'orchestrator.env'),
        Object.entries(fixture).map(([k,v]) => k + "='" + v + "'").join('\n') + '\n', { mode: 0o600 });
      if (previousRelease) {
        compose('stop', 'auth');
        for (const file of ['compose.yaml', 'compose.build.yaml']) args[args.indexOf(join(previousDir, file))] = file;
        compose('run', '--rm', '--no-deps', 'migrate');
      }
      args.push('-f', 'tests/compose.environment.yaml');
      compose('up', '-d', '--wait', '--no-deps', '--force-recreate', 'auth');
      assert.equal(compose('exec', '-T', 'auth', 'node', '-p', 'process.env.APP_REVISION').trim(), readFileSync('VERSION','utf8').trim());
      const processIdentity = compose('exec', '-T', 'auth', 'node', '-e',
        "console.log(process.getuid(),require('node:fs').existsSync('/run/secrets/auth_keys'))").trim();
      assert.equal(processIdentity, '1001 false');
      await context.clearCookies();
      const verifier = randomBytes(48).toString('base64url');
      const state = randomBytes(20).toString('hex');
      authorize.searchParams.set('client_id', client.clientId);
      authorize.searchParams.set('state', state);
      authorize.searchParams.set('code_challenge', createHash('sha256').update(verifier).digest('base64url'));
      await page.goto(authorize.href);
      if (!(await page.locator('#username').isVisible())) {
        await page.locator('summary').filter({ hasText: /use password/i }).first().click();
      }
      await page.locator('#username').fill(username);
      await page.locator('#password').fill(readSecret('admin-password'));
      await page.locator('form').filter({ has: page.locator('#password') }).locator('button[type=submit]').click();
      await page.waitForLoadState('networkidle');
      await page.locator('#passkey').click();
      await page.waitForURL(url => url.origin === clientOrigin && url.pathname === '/oidc/callback');
      const callback = new URL(page.url());
      assert.equal(callback.searchParams.get('state'), state);
      const code = callback.searchParams.get('code');
      assert.ok(code);
      assert.equal(await exchangeCode(client.clientId, newSecret, code, verifier), subject);
      console.log('Registered client completed passkey sign-in and signed PKCE exchange with no static client');
    }
  } finally {
    await browser.close();
  }

  assert.match(compose('run', '--rm', '--no-deps', 'migrate'), /No pending migrations/);
  compose('restart', 'auth');
  for (let attempt = 0; attempt < 25; attempt++) {
    try {
      const after = await https(new URL(discovery.jwks_uri).pathname);
      if (after.status === 200) {
        assert.deepEqual(JSON.parse(after.body), JSON.parse(jwks.body));
        console.log('Migration rerun and signing identity across restart passed');
        return;
      }
    } catch (error) {
      if (error.code === 'ERR_ASSERTION') throw error;
    }
    await pause(1000);
  }
  throw new Error('Auth did not return after restart');
}

try {
  await main();
} finally {
  if (!existing) {
    compose('down', '--volumes');
    const actual = realpathSync(state);
    assert.equal(dirname(actual), parent);
    assert.match(basename(actual), /^auth-standalone-test-/);
    rmSync(actual, { recursive: true });
  }
}
