'use strict';

const { createHash, randomBytes } = require('node:crypto');

const token = () => randomBytes(32).toString('base64url');
const tokenPattern = /^[A-Za-z0-9_-]{43}$/;
const hash = (...parts) =>
  createHash('sha256').update(JSON.stringify(parts)).digest('base64url');
const callbackPath = '/interaction/provider/oidc/callback';
const transactionTtl = 600;

function loadSettings(env, issuer) {
  const authority = new URL(env.AUTH_UPSTREAM_ISSUER);
  if (
    authority.protocol !== 'https:' ||
    authority.username ||
    authority.password ||
    authority.search ||
    authority.hash ||
    authority.href.replace(/\/$/, '') === issuer ||
    authority.href.replace(/\/$/, '') !==
      env.AUTH_UPSTREAM_ISSUER.replace(/\/$/, '')
  ) {
    throw new Error('Configure a distinct canonical HTTPS upstream issuer');
  }
  const entra = [
    'login.microsoftonline.com',
    'login.microsoftonline.us',
    'login.chinacloudapi.cn'
  ].includes(authority.hostname);
  if (
    entra &&
    !/^\/[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}\/v2\.0$/i.test(
      authority.pathname
    )
  ) {
    throw new Error('Use the tenant GUID in the Entra v2 issuer');
  }
  const clientId = env.AUTH_UPSTREAM_CLIENT_ID?.trim();
  const secret = env.AUTH_UPSTREAM_CLIENT_SECRET;
  if (!clientId || !secret?.trim())
    throw new Error('Configure the upstream client ID and secret');
  const label = env.AUTH_UPSTREAM_LABEL?.trim() || 'identity provider';
  const acr = env.AUTH_UPSTREAM_REQUIRED_ACR?.trim() || '';
  const email = env.AUTH_UPSTREAM_TRUST_EMAIL || 'false';
  if (
    label.length > 64 ||
    /[\x00-\x1f\x7f]/.test(label) ||
    acr.length > 256 ||
    /\s/.test(acr) ||
    !['true', 'false'].includes(email)
  ) {
    throw new Error(
      'Invalid upstream label, authentication context or email policy'
    );
  }
  const binding = hash(env.AUTH_UPSTREAM_ISSUER, clientId, acr, email);
  return {
    issuer: env.AUTH_UPSTREAM_ISSUER,
    tenant: entra ? authority.pathname.split('/')[1] : undefined,
    clientId,
    secret,
    label,
    acr,
    trustEmail: email === 'true',
    binding
  };
}

function identityFromClaims(settings, claims) {
  if (
    !claims ||
    claims.iss !== settings.issuer ||
    typeof claims.sub !== 'string' ||
    !claims.sub ||
    claims.sub.length > 255 ||
    (settings.tenant && claims.tid !== settings.tenant) ||
    (claims.azp !== undefined && claims.azp !== settings.clientId) ||
    (settings.acr && claims.acr !== settings.acr)
  ) {
    throw new Error('Unexpected upstream identity or authentication context');
  }
  const email =
    typeof claims.email === 'string' &&
    /^[^\s@]+@[^\s@]+$/.test(claims.email) &&
    claims.email.length <= 320 &&
    (claims.email_verified === true || settings.trustEmail)
      ? claims.email
      : undefined;
  return {
    provider: 'oidc',
    subject: hash(claims.iss, claims.sub),
    displayName:
      typeof claims.name === 'string' ? claims.name.slice(0, 256) : undefined,
    email,
    emailVerified: Boolean(email && claims.email_verified === true)
  };
}

function createUpstream(settings, issuer, redis) {
  const callback = issuer + callbackPath;
  const headers = {
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer'
  };
  let cached;
  let expires = 0;
  async function configuration(client) {
    if (!cached || Date.now() >= expires) {
      expires = Date.now() + 3600_000;
      cached = client
        .discovery(
          new URL(settings.issuer),
          settings.clientId,
          {
            client_secret: settings.secret,
            id_token_signed_response_alg: 'RS256'
          },
          client.ClientSecretPost(settings.secret),
          { timeout: 10, execute: [client.enableNonRepudiationChecks] }
        )
        .then((config) => {
          const metadata = config.serverMetadata();
          if (
            metadata.issuer !== settings.issuer ||
            ['authorization_endpoint', 'token_endpoint', 'jwks_uri'].some(
              (k) => new URL(metadata[k]).protocol !== 'https:'
            )
          ) {
            throw new Error('Unexpected upstream discovery metadata');
          }
          return config;
        })
        .catch((error) => {
          cached = undefined;
          throw error;
        });
    }
    return cached;
  }
  const key = (kind, id) => 'authsvc:upstream:' + kind + ':' + id;
  async function save(kind, id, record, ttl) {
    if (
      (await redis.set(key(kind, id), JSON.stringify(record), {
        EX: ttl,
        NX: true
      })) !== 'OK'
    )
      throw new Error('Could not save upstream transaction');
  }
  async function take(kind, id) {
    if (!tokenPattern.test(id || ''))
      throw new Error('Invalid upstream transaction');
    const raw = await redis.getDel(key(kind, id));
    if (!raw) throw new Error('Upstream transaction expired');
    const record = JSON.parse(raw);
    if (record.binding !== settings.binding)
      throw new Error('Upstream configuration changed');
    return record;
  }
  async function start(res, details) {
    const client = await import('openid-client');
    const config = await configuration(client);
    const state = client.randomState(),
      nonce = client.randomNonce(),
      verifier = client.randomPKCECodeVerifier();
    const params = {
      response_type: 'code',
      redirect_uri: callback,
      scope: 'openid profile email',
      state,
      nonce,
      code_challenge_method: 'S256',
      code_challenge: await client.calculatePKCECodeChallenge(verifier),
      prompt: 'login',
      max_age: '0'
    };
    if (settings.acr) params.acr_values = settings.acr;
    const location = client.buildAuthorizationUrl(config, params);
    await save(
      'flow',
      state,
      {
        uid: details.uid,
        clientId: details.params.client_id,
        nonce,
        verifier,
        binding: settings.binding
      },
      transactionTtl
    );
    res.writeHead(303, { ...headers, Location: location.href }).end();
  }
  async function callbackResponse(res, url) {
    const query = url.searchParams;
    if (
      url.search.length > 16384 ||
      [...query.keys()].length !== new Set(query.keys()).size ||
      query.has('error') ||
      !query.get('code')
    ) {
      throw new Error('Invalid upstream callback');
    }
    const state = query.get('state');
    const flow = await take('flow', state);
    // The provider interaction cookie is scoped to /interaction/<uid>. Return
    // there before redeeming the code. Only an opaque one-use handle travels.
    const ticket = token();
    await save(
      'return',
      ticket,
      { ...flow, state, query: query.toString() },
      60
    );
    res
      .writeHead(303, {
        ...headers,
        Location:
          '/interaction/' + flow.uid + '/provider/oidc/finish?ticket=' + ticket
      })
      .end();
  }
  async function finish(details, ticket) {
    const flow = await take('return', ticket);
    if (
      details.prompt.name !== 'login' ||
      flow.uid !== details.uid ||
      flow.clientId !== details.params.client_id
    )
      throw new Error('Interaction changed');
    const client = await import('openid-client');
    const response = await client.authorizationCodeGrant(
      await configuration(client),
      new URL(callback + '?' + flow.query),
      {
        expectedNonce: flow.nonce,
        expectedState: flow.state,
        pkceCodeVerifier: flow.verifier,
        idTokenExpected: true,
        maxAge: 0
      }
    );
    return identityFromClaims(settings, response.claims());
  }
  // Only Auth Edge's server can issue or bind this evidence. A local password,
  // matching email, or a prior installation's session cannot supply it.
  const sessionTtl = require('../runtime/signin-lifetime.cjs').SIGNIN_SECONDS;
  async function receipt(accountId) {
    const id = token();
    await save(
      'receipt',
      id,
      { accountId, binding: settings.binding },
      transactionTtl
    );
    return id;
  }
  async function validate(accountId, uid, id) {
    if (!uid || !accountId) return false;
    const expected = JSON.stringify([settings.binding, accountId]);
    const session = key('session', uid);
    if (tokenPattern.test(id || '')) {
      const raw = await redis.get(key('receipt', id));
      if (raw) {
        const proof = JSON.parse(raw);
        if (proof.accountId !== accountId || proof.binding !== settings.binding)
          return false;
        await redis.set(key('bound', id), uid, {
          NX: true,
          EX: transactionTtl + 60
        });
        if ((await redis.get(key('bound', id))) !== uid) return false;
        await redis.set(session, expected, { EX: sessionTtl });
      }
    }
    return (await redis.get(session)) === expected;
  }
  return { start, callbackResponse, finish, receipt, validate };
}

module.exports = {
  loadSettings,
  identityFromClaims,
  createUpstream,
  callbackPath
};
