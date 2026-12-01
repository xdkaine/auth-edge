import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign
} from 'node:crypto';
import {
  loadSettings,
  createUpstream,
  identityFromClaims,
  callbackPath
} from '../lib/upstream-oidc.cjs';

const tenant = 'aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee';
const issuer = 'https://login.microsoftonline.com/' + tenant + '/v2.0';
const home = 'https://auth.example.test';
const clientId = 'test-web-app';
const env = {
  AUTH_UPSTREAM_ISSUER: issuer,
  AUTH_UPSTREAM_CLIENT_ID: clientId,
  AUTH_UPSTREAM_CLIENT_SECRET: randomBytes(32).toString('hex')
};

test('operator pins a tenant and the immutable issuer/subject identity', () => {
  for (const bad of ['common', 'organizations', 'consumers']) {
    assert.throws(() =>
      loadSettings(
        { ...env, AUTH_UPSTREAM_ISSUER: issuer.replace(tenant, bad) },
        home
      )
    );
  }
  const settings = loadSettings(env, home);
  const claims = {
    iss: issuer,
    sub: 'stable',
    tid: tenant,
    name: 'Demo',
    email: 'reader@example.test',
    preferred_username: 'admin@example.test'
  };
  const first = identityFromClaims(settings, claims);
  assert.equal(first.email, undefined);
  assert.equal(
    identityFromClaims(settings, { ...claims, email_verified: true }).subject,
    first.subject
  );
  assert.notEqual(
    identityFromClaims(settings, { ...claims, sub: 'another' }).subject,
    first.subject
  );
  assert.throws(() =>
    identityFromClaims(settings, { ...claims, tid: 'another' })
  );
  const other = loadSettings(
    { ...env, AUTH_UPSTREAM_ISSUER: 'https://sso.example.test/realms/library' },
    home
  );
  assert.notEqual(
    identityFromClaims(other, { ...claims, iss: other.issuer }).subject,
    first.subject
  );
  assert.throws(() =>
    identityFromClaims({ ...settings, acr: 'required-context' }, claims)
  );
  assert.equal(
    identityFromClaims(
      { ...settings, acr: 'required-context' },
      { ...claims, acr: 'required-context' }
    ).subject,
    first.subject
  );
  assert.throws(() =>
    identityFromClaims(settings, { ...claims, azp: 'other-app' })
  );
  const trusted = identityFromClaims({ ...settings, trustEmail: true }, claims);
  assert.equal(trusted.email, claims.email);
  assert.equal(trusted.emailVerified, false);
});

test('tenant-specific Entra discovery, signed ID tokens, PKCE and one-use browser return', async (t) => {
  const { publicKey, privateKey } = generateKeyPairSync('rsa', {
    modulusLength: 2048
  });
  const jwk = {
    ...publicKey.export({ format: 'jwk' }),
    kid: 'test-key',
    alg: 'RS256',
    use: 'sig'
  };
  const settings = loadSettings(env, home);
  const records = new Map();
  const redis = {
    get: (k) => records.get(k),
    getDel: (k) => {
      const v = records.get(k);
      records.delete(k);
      return v;
    },
    set: (k, v, opts) => {
      if (opts.NX && records.has(k)) return null;
      records.set(k, v);
      return 'OK';
    }
  };
  const upstream = createUpstream(settings, home, redis);
  const endpoints =
    'https://login.microsoftonline.com/' + tenant + '/oauth2/v2.0/';
  const keys = issuer + '/keys';
  let claims,
    challenge,
    corrupt = false,
    exchanges = 0;
  const json = (value) =>
    new Response(JSON.stringify(value), {
      headers: { 'Content-Type': 'application/json' }
    });
  t.mock.method(globalThis, 'fetch', async (url, opts) => {
    if (String(url) === issuer + '/.well-known/openid-configuration')
      return json({
        issuer,
        authorization_endpoint: endpoints + 'authorize',
        token_endpoint: endpoints + 'token',
        jwks_uri: keys,
        id_token_signing_alg_values_supported: ['RS256']
      });
    if (String(url) === keys) return json({ keys: [jwk] });
    assert.equal(String(url), endpoints + 'token');
    const params = new URLSearchParams(opts.body);
    assert.equal(params.get('redirect_uri'), home + callbackPath);
    assert.equal(params.get('client_secret'), env.AUTH_UPSTREAM_CLIENT_SECRET);
    assert.equal(
      createHash('sha256')
        .update(params.get('code_verifier'))
        .digest('base64url'),
      challenge
    );
    exchanges++;
    const encode = (x) => Buffer.from(JSON.stringify(x)).toString('base64url');
    const message =
      encode({ alg: 'RS256', kid: jwk.kid }) + '.' + encode(claims);
    const signature = sign('RSA-SHA256', Buffer.from(message), privateKey);
    if (corrupt) signature[0] ^= 1;
    return json({
      token_type: 'Bearer',
      access_token: 'fixture',
      id_token: message + '.' + signature.toString('base64url')
    });
  });
  const details = {
    uid: 'browser-interaction',
    params: { client_id: 'books' },
    prompt: { name: 'login' }
  };
  let location;
  const res = {
    writeHead(status, headers) {
      assert.equal(status, 303);
      location = new URL(headers.Location, home);
      return this;
    },
    end() {}
  };
  async function returned() {
    await upstream.start(res, details);
    const params = location.searchParams;
    assert.equal(params.get('code_challenge_method'), 'S256');
    challenge = params.get('code_challenge');
    const now = Math.floor(Date.now() / 1000);
    claims = {
      iss: issuer,
      tid: tenant,
      sub: 'subject',
      aud: clientId,
      iat: now,
      auth_time: now,
      exp: now + 600,
      nonce: params.get('nonce')
    };
    const cb = new URL(home + callbackPath);
    cb.search = new URLSearchParams({
      state: params.get('state'),
      code: 'example-code'
    }).toString();
    await upstream.callbackResponse(res, cb);
    await assert.rejects(upstream.callbackResponse(res, cb));
    return location.searchParams.get('ticket');
  }
  const normal = await returned();
  assert.ok((await upstream.finish(details, normal)).subject);
  await assert.rejects(upstream.finish(details, normal));
  const cross = await returned();
  await assert.rejects(
    upstream.finish({ ...details, uid: 'different' }, cross)
  );
  assert.equal(exchanges, 1);
  for (const overrides of [
    { nonce: 'different' },
    { aud: 'other-client' },
    { iss: issuer + '/other' },
    { exp: 1 },
    { auth_time: 1 }
  ]) {
    const ticket = await returned();
    Object.assign(claims, overrides);
    await assert.rejects(upstream.finish(details, ticket));
  }
  const bad = await returned();
  corrupt = true;
  await assert.rejects(upstream.finish(details, bad));
  const receipt = await upstream.receipt('user');
  assert.equal(await upstream.validate('other', 'session', receipt), false);
  assert.equal(await upstream.validate('user', 'session', receipt), true);
  assert.equal(await upstream.validate('user', 'another', receipt), false);
  assert.equal(await upstream.validate('user', 'session'), true);
});
