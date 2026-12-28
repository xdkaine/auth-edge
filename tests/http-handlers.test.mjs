import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import test from 'node:test';
import { runInNewContext } from 'node:vm';
import admin from '../runtime/admin-auth.js';
import http from '../runtime/httputil.js';
import { accountSignInPage } from '../runtime/account-signin-ui.cjs';

// Load just the shipped handlers. Importing the entry point starts the provider and workers.
const source = readFileSync(new URL('../runtime/index.js', import.meta.url), 'utf8');
function handler(name, services = {}) {
  const [declaration] = source.match(new RegExp('^async function ' + name + '\\b[^]*?^}', 'm'));
  return runInNewContext('(' + declaration + ')', { URL, URLSearchParams, httputil_1: http, ...services });
}

test('the Continue form requests explicit reuse separately from the admin GET', async () => {
  const config = { issuer: 'https://example.test:8443', adminUsernames: ['owner'], cookieKeys: ['fixture'] };
  const calls = [];
  const bridge = {
    async tryReuse(req, res, config, redis, mfa, provider, explicit = false) {
      calls.push([req.method, req.url, explicit]);
      if (explicit) res.writeHead(303, { Location: '/admin' }).end();
      return explicit;
    },
  };
  const dispatch = handler('handleAdminRoutes', {
    admin_auth_1: admin, redis: {}, mfa: {}, provider: {},
    require(name) {
      if (name === './admin-sso.cjs') return bridge;
      if (name === '../lib/local-accounts.cjs') return { localMode: () => false };
      throw new Error('Unexpected module ' + name);
    },
  });
  async function request(method, url) {
    const res = {
      writeHead(status, headers) { this.status = status; this.headers = headers; return this; },
      end(body) { this.body = body; },
    };
    await dispatch({ method, url, headers: { origin: config.issuer } }, res, config, url);
    return res;
  }

  const login = await request('GET', '/admin');
  assert.equal(login.status, 200);
  const form = login.body.match(/<form action="(\/admin\/sso)" method="(post)">/);
  assert.ok(form);
  const response = await request(form[2].toUpperCase(), form[1]);
  assert.equal(response.status, 303);
  assert.equal(response.headers.Location, '/admin');
  assert.deepEqual(calls, [['GET', '/admin', false], ['POST', '/admin/sso', true]]);
});

test('phone sign-in remains on the account page only', () => {
  const login = admin.renderAdminLoginPage();
  assert.match(login, /data-base="\/admin\/passkey"/);
  assert.match(login, /action="\/admin\/login"/);
  assert.doesNotMatch(login, /data-qr-surface|data-qr-start/);
  const account = accountSignInPage('<form action="/account/login"></form>');
  assert.match(account, /data-base="\/account\/passkey"/);
  assert.match(account, /data-qr-surface="account"/);
});

test('split UTF-8 sequences survive raw and JSON body readers', async () => {
  const data = JSON.stringify({ name: 'Renée 🎉', require_mfa: true });
  const stream = () => Readable.from(Array.from(Buffer.from(data), byte => Buffer.from([byte])), { objectMode: false });
  assert.equal(await http.readRawBody(stream(), Buffer.byteLength(data)), data);
  const object = await handler('readJsonObjectBody')(stream());
  assert.equal(object.name, 'Renée 🎉');
  assert.equal(object.require_mfa, true);
  const body = await handler('readJsonishBody')(stream());
  assert.equal(body.name, 'Renée 🎉');
  assert.equal(body.require_mfa, 'true');
});

test('both backchannel encodings normalize the MFA flag to a string', async () => {
  const parse = handler('readJsonishBody');
  for (const flag of [true, false]) {
    for (const body of [JSON.stringify({ require_mfa: flag }), 'require_mfa=' + flag]) {
      assert.equal((await parse(Readable.from([Buffer.from(body)], { objectMode: false }))).require_mfa, String(flag));
    }
  }
});

test('raw body limits count bytes while JSON and form readers retain their text limits', async () => {
  const limit = 64 * 1024;
  function stream(text) {
    const data = Buffer.from(text);
    return Readable.from([data.subarray(0, 6), data.subarray(6)], { objectMode: false });
  }
  const text = 'é'.repeat(limit - 5);
  const form = 'name=' + text;
  await assert.rejects(http.readRawBody(stream(form), limit), /Request body too large/);
  for (const read of [handler('readJsonObjectBody'), handler('readJsonishBody')]) {
    assert.equal((await read(stream(form))).name, text);
    await assert.rejects(read(stream(form + '!')), /Request body too large/);
  }
});
