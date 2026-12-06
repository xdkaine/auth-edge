'use strict';

const { identityState } = require('./local-accounts.cjs');
const { displayName } = require('./instance.cjs');
const { digest } = require('../runtime/mfa-crypto');
const { prisma } = require('../runtime/db');
const { escapeHtml, interactionHtmlHeaders } = require('../runtime/render');
const { passkeyMarkup } = require('../runtime/passkey-ui');
const { clientIp, parseCookies, readRawBody } = require('../runtime/httputil');
const { checkEndpointRateLimit } = require('../runtime/turnstile');

function signIn(base) {
  return passkeyMarkup(base, true) + '<p><a href="/account/activate">Enroll a passkey with an invitation</a></p>';
}

function page(res, title, body, status = 200) {
  const headers = interactionHtmlHeaders({ 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' });
  res.writeHead(status, headers).end('<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' +
    escapeHtml(title) + '</title><style>' + require('../runtime/public-ui').SHELL_STYLE + '</style><main><p>' + escapeHtml(displayName) +
    '</p><h1>' + escapeHtml(title) + '</h1>' + body + '</main></html>');
}

function activationForm(res, status = 200) {
  page(res, 'Enroll a passkey', (status === 403 ? '<p role="alert">This invitation is invalid or expired.</p>' : '') +
    '<form method="post"><label>Enrollment code <input type="password" name="code" required autocomplete="one-time-code" maxlength="43"></label><button>Continue</button></form>', status);
}

async function handle(req, res, path, config, redis, mfa) {
  if (path === '/account/activate') {
    if (req.method === 'GET') { activationForm(res); return true; }
    if (req.method !== 'POST' || req.headers.origin !== config.issuer ||
        req.headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') {
      res.writeHead(403).end(); return true;
    }
    const ip = clientIp(req, { trustForwardedHeaders: config.trustProxyHeaders });
    const budget = await checkEndpointRateLimit(redis, 'authsvc:local:enroll:' + digest(ip || 'unknown'), 10, 300);
    if (!budget.allowed) { res.writeHead(429).end(); return true; }
    const code = new URLSearchParams(await readRawBody(req, 1024)).get('code') || '';
    const grant = /^[\w-]{43}$/.test(code) && await prisma.mfaEnrollmentGrant.findUnique({ where: { tokenHash: digest(code) } });
    const owner = grant && !grant.consumedAt && grant.expiresAt > new Date() && grant.createdBy.startsWith('local-operator:') &&
      await prisma.mfaPrincipal.findUnique({ where: { id: grant.principalId } });
    const account = owner && await identityState(config, owner.username);
    if (!account?.ok || require('../runtime/mfa').principalId(config, account.directoryId) !== owner.id) {
      activationForm(res, 403); return true;
    }
    // The enrollment transaction consumes this invitation atomically when registration finishes.
    await mfa.begin(req, res, { accountId: owner.username, username: owner.username, directoryId: account.directoryId,
      credentialVersion: owner.version, destination: 'account', recoveryGrant: code, context: { localInvitation: true, allowEmailRecovery: false } });
    return true;
  }
  if (path === '/recover' && req.method === 'GET') {
    page(res, 'Recover a local account', '<p>Ask your operator to revoke the lost passkey and issue a new enrollment code.</p><a href="/account/activate">Use enrollment code</a>');
    return true;
  }
  if (path === '/account' && req.method === 'GET') {
    const token = parseCookies(req)['__Host-auth_account'];
    const raw = token && /^[\w-]{43}$/.test(token) && await redis.get('authsvc:account-password:' + digest(token));
    const session = raw && JSON.parse(raw);
    if (session && await mfa.validateReceipt(session.receipt, session.username, 'account')) {
      page(res, 'Account security', '<p>Signed in as ' + escapeHtml(session.username) +
        '</p>' + (config.upstream ? '' : '<p><a href="/account/picture">Profile picture</a></p>') +
        '<p><a href="/account/passkeys">Manage passkeys</a></p><form method="post" action="/account/logout"><button>Sign out</button></form>');
    } else {
      page(res, 'Sign in', signIn('/account/passkey'));
    }
    return true;
  }
  if (['/account/password','/account/login','/recover/login','/account/recovery-codes','/admin/login'].includes(path) && req.method === 'POST') {
    res.writeHead(405).end(); return true;
  }
  return false;
}
module.exports = { handle, signIn, page };
