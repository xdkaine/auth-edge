'use strict';
const crypto = require('node:crypto');
const C = require('./session-policy-core.cjs');
const ACCOUNT = 'authsvc:account-password:', RECEIPT = 'authsvc:mfa:receipt:';
const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const parse = value => { try { return value ? JSON.parse(value) : null; } catch { return null; } };
const digest = value => crypto.createHash('sha256').update(value).digest('hex');
let store, cached, pending;
function activeStore() { return store ||= new (require('./session-policy-store.cjs').Store)(require('./db').prisma); }
async function current(force = false) {
  if (!force && cached && Date.now() - cached.at < 10000) return cached.value;
  if (pending) return pending;
  pending = activeStore().get().then(value => { cached = { at: Date.now(), value }; return value; }).finally(() => { pending = null; });
  return pending;
}
function send(res, status, value) { res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }).end(JSON.stringify(value)); }
function appendCookie(res, value) { const old = res.getHeader('Set-Cookie') || []; res.setHeader('Set-Cookie', [...(Array.isArray(old) ? old : [old]), value]); }
function preferences(req, config) { return C.choices(req, config, require('./httputil').parseCookies); }
function paused(req) { return require('./httputil').parseCookies(req)[C.PAUSE_COOKIE]==='1'; }
async function policyCheck(ctx, redis, config) {
  const oidc = ctx?.oidc;
  if (!oidc?.session?.accountId) return false;
  // The upstream login check independently verifies and binds the one-use proof.
  if (config.upstream && oidc.result?.login?.accountId === oidc.session.accountId && oidc.result.meta?.upstreamReceipt) return false;
  const proof = oidc.result?.login?.accountId === oidc.session.accountId ? oidc.result?.meta?.mfaReceipt : null;
  const id = TOKEN.test(proof || '') ? proof : await redis.get('authsvc:mfa:session:' + oidc.session.uid);
  const receipt = parse(await redis.get(RECEIPT + id));
  const time = C.verificationTime(receipt, oidc.session);
  const { policy } = await current();
  // An explicit native authentication must finish once, even when reuse is off.
  if (proof && receipt && !receipt.sessionReuseParent && time && Date.now() - time < 60000) return false;
  if(paused(ctx.req))return true;
  return !C.canReuse(policy, preferences(ctx.req, config), time, oidc.client?.clientId, oidc.params?.max_age);
}
async function loginOptions(req, config) {
  const { policy } = await current();
  const choice = preferences(req, config);
  return { remember: policy.reuseEnabled && policy.allowPersistentSignIn && choice.reuse && choice.persist };
}
function configureProvider(provider,config){
  const nativeResult=provider.interactionResult.bind(provider);
  provider.interactionResult=async(req,res,result,options)=>{
    if(result.login){result={...result,login:{...result.login,...await loginOptions(req,config)}};appendCookie(res,C.pauseCookie(false));}
    return nativeResult(req,res,result,options);
  };
  // oidc-provider 8.8.1 sets transient=true but never clears it on a later
  // remembered login. Normalize this instance's flag before its native method.
  const nativeLogin=provider.Session.prototype.loginAccount;
  provider.Session.prototype.loginAccount=function(details){if(details.transient===false)this.transient=false;return nativeLogin.call(this,details);};
}
async function validateParent(mfa, child, redis) {
  try {
    const b = child.sessionReuseParent;
    if (!b || !['account', 'oidc'].includes(b.destination) || !TOKEN.test(b.receipt || '')) return false;
    const parent = parse(await redis.get(RECEIPT + b.receipt));
    if (!parent || parent.sessionReuseParent || parent.bridge || parent.adminAction || parent.destination !== b.destination || parent.accountId !== b.accountId || parent.principalId !== child.principalId || parent.factorId !== child.factorId || parent.version !== child.version || parent.username !== child.username) return false;
    if (!await mfa.validateReceipt(b.receipt, b.accountId, b.destination)) return false;
    if (b.destination === 'account') {
      if (typeof b.key !== 'string' || !/^authsvc:account-password:[a-f0-9]{64}$/.test(b.key)) return false;
      const source = parse(await redis.get(b.key));
      return !!source && source.receipt === b.receipt && source.username === parent.username && source.directoryId === b.directoryId;
    }
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(b.id || '') || !/^[A-Za-z0-9_-]{1,128}$/.test(b.uid || '') || await redis.get('authsvc:revoked-session:' + b.id)) return false;
    const source = parse(await redis.get('oidc:Session:' + b.id));
    return !!source && source.accountId === b.accountId && source.uid === b.uid && await redis.get('authsvc:mfa:session:' + b.uid) === b.receipt && await mfa.validateOidc(b.accountId, b.uid);
  } catch { return false; }
}
function createHandler(deps) {
  const { config, redis, mfa, provider } = deps;
  const cookie = () => require('./httputil').parseCookies;
  async function account(req) {
    const token = cookie()(req)['__Host-auth_account'];
    if (!TOKEN.test(token || '')) return null;
    const key = ACCOUNT + digest(token), session = parse(await redis.get(key));
    if (!session || !Number.isInteger(session.credentialVersion) || !await mfa.validateReceipt(session.receipt, session.username, 'account')) return null;
    return { key, session, receipt: parse(await redis.get(RECEIPT + session.receipt)) };
  }
  async function oidc(req, res) {
    const session = await provider.Session.get({ req, res });
    if (!session?.accountId || !session.uid || !session.jti || !Array.isArray(session.amr) || !session.amr.includes('ad') || !session.amr.includes('mfa') || !await mfa.validateOidc(session.accountId, session.uid)) return null;
    const id = await redis.get('authsvc:mfa:session:' + session.uid), receipt = parse(await redis.get(RECEIPT + id));
    return receipt ? { session, receipt, id } : null;
  }
  async function source(req, res, destination) {
    const a = await account(req), o = await oidc(req, res);
    if (a && o && a.receipt?.principalId !== o.receipt.principalId) return null;
    const candidate = destination === 'oidc' ? a && { receipt: a.receipt, time: a.session.verifiedAt, binding: { destination: 'account', key: a.key, receipt: a.session.receipt, accountId: a.session.username, directoryId: a.session.directoryId }, directoryId: a.session.directoryId, version: a.session.credentialVersion } : o && { receipt: o.receipt, time: C.verificationTime(o.receipt, o.session), binding: { destination: 'oidc', id: o.session.jti, uid: o.session.uid, receipt: o.id, accountId: o.session.accountId }, directoryId: o.receipt.directoryId, version: o.receipt.version };
    if (!candidate || !candidate.receipt || candidate.receipt.bridge || candidate.receipt.adminAction || candidate.receipt.sharedProof) return null;
    if (candidate.receipt.sessionReuseParent) {
      candidate.binding = candidate.receipt.sessionReuseParent;
      const parent = parse(await redis.get(RECEIPT + candidate.binding.receipt));
      if (!parent || parent.sessionReuseParent || !await validateParent(mfa, candidate.receipt, redis)) return null;
      candidate.receipt = parent;
    }
    if (!await mfa.validateReceipt(candidate.binding.receipt, candidate.binding.accountId, candidate.binding.destination)) return null;
    return candidate;
  }
  async function reuse(req, res, destination, details) {
    const { policy } = await current(), choice = preferences(req, config);
    if (!policy.reuseEnabled || !choice.reuse || paused(req)) return false;
    if (details && String(details.params.prompt || '').split(/\s+/).some(p => ['login', 'select_account'].includes(p))) return false;
    const clientId = details ? String(details.params.client_id || '') : undefined;
    if (details && !(await deps.methods(clientId)).includes('ad')) return false;
    const s = await source(req, res, destination);
    if (!s || !C.canReuse(policy, choice, s.time, clientId, details?.params.max_age)) return false;
    const ad = await deps.directory(s.receipt.username);
    if (!ad.ok || ad.disabled || ad.locked || ad.expired || !ad.directoryId || deps.principalId(ad.directoryId) !== s.receipt.principalId) return false;
    const accountId = destination === 'account' ? s.receipt.username : await deps.broker(ad.directoryId);
    const amr = ['ad', 'mfa', s.receipt.method];
    if (details && !await deps.access(req, res, accountId, clientId, amr)) return true;
    const id = crypto.randomBytes(32).toString('base64url');
    const child = { accountId, username: s.receipt.username, principalId: s.receipt.principalId, directoryId: ad.directoryId, factorId: s.receipt.factorId, version: s.receipt.version, method: s.receipt.method, destination, verifiedAt: s.time, sessionReuseParent: s.binding, ...(s.receipt.phoneFactorVersion ? { phoneFactorVersion: s.receipt.phoneFactorVersion } : {}) };
    const parentKey = s.binding.destination === 'account' ? s.binding.key : 'oidc:Session:' + s.binding.id;
    const ttl = Math.min(await redis.ttl(parentKey), await redis.ttl(RECEIPT + s.binding.receipt), Math.ceil((s.time + C.secondsFor(policy, clientId) * 1000 - Date.now()) / 1000));
    if (!Number.isInteger(ttl) || ttl < 1 || !await validateParent(mfa, child, redis)) return false;
    await redis.set(RECEIPT + id, JSON.stringify(child), { EX: ttl });
    if (destination === 'account') {
      await deps.completeAccount(res, redis, { accountId, username: child.username, directoryId: ad.directoryId, credentialVersion: child.version, destination: 'account', context: { sessionReuseVerifiedAt: s.time, sessionReuseTtl: ttl, persistentSignIn: policy.allowPersistentSignIn && choice.persist } }, id);
    } else {
      await deps.claims(accountId, ad, child.username);
      await deps.capture({ accountId, clientId, interactionUid: details.uid, form: {}, req });
      const redirect = await provider.interactionResult(req, res, { login: { accountId, amr, ts: Math.floor(s.time / 1000), remember: policy.allowPersistentSignIn && choice.persist }, meta: { mfaReceipt: id } }, { mergeWithLastSubmission: true });
      res.writeHead(303, { 'Cache-Control': 'no-store', Location: redirect }).end();
    }
    await deps.audit(child.username, 'SIGNIN_SESSION_REUSED', { destination, clientId: clientId || null }).catch(() => console.error('[auth] sign-in reuse audit write failed'));
    return true;
  }
  return async function handle(req, res) {
    const path = new URL(req.url || '/', config.issuer).pathname, method = req.method || 'GET';
    if (!config.mfa?.required || deps.clone()) return false;
    if (method === 'GET' && ['/account', '/account/login'].includes(path)) {
      if (!await account(req)) { try { if (await reuse(req, res, 'account')) return true; } catch { if (res.headersSent) return true; /* Native sign-in remains available if reuse cannot be established. */ } }
      return false;
    }
    if (method === 'GET' && /^\/interaction\/[^/]+$/.test(path)) {
      try { const details = await provider.interactionDetails(req, res); if (details.prompt.name === 'login' && await reuse(req, res, 'oidc', details)) return true; } catch { if (res.headersSent) return true; /* Native interaction owns failures. */ }
      return false;
    }
    if (!['/signin/options', '/signin/options/client.js', '/account/sessions', '/account/sessions/forget', '/account/sessions/logout'].includes(path)) return false;
    try {
      if (path === '/signin/options/client.js' && method === 'GET') { require('./session-controls-ui.cjs').script(res); return true; }
      if (method !== 'GET' && (method !== 'POST' || req.headers.origin !== new URL(config.issuer).origin)) throw new C.InputError('Reopen this page before changing sign-in options.', 403);
      const { policy } = await current(), choice = preferences(req, config);
      if (path === '/signin/options') {
        if (method === 'GET') { send(res, 200, { policy: { reuseEnabled: policy.reuseEnabled, reauthAfterSeconds: policy.reauthAfterSeconds, allowPersistentSignIn: policy.allowPersistentSignIn }, choices: choice }); return true; }
        if (req.headers['content-type']?.split(';')[0] !== 'application/json') throw new C.InputError('Use the sign-in options form.');
        if (!(await deps.rate(redis, 'authsvc:signin-options:' + digest(deps.ip(req) || 'unknown'), 30, 900)).allowed) throw new C.InputError('Too many changes. Try again shortly.', 429);
        const next = C.validateChoices(JSON.parse(await deps.readBody(req, 2048)));
        if (next.persist && !policy.allowPersistentSignIn) throw new C.InputError('Your administrator does not allow staying signed in after closing the browser.');
        if (next.reuse && !policy.reuseEnabled) throw new C.InputError('Your administrator requires verification when you sign in.');
        appendCookie(res, C.choicesCookie(next, config));if(next.reuse)appendCookie(res,C.pauseCookie(false));send(res, 200, { saved: true }); return true;
      }
      const a = await account(req);
      if (!a) { res.writeHead(303, { Location: '/account', 'Cache-Control': 'no-store' }).end(); return true; }
      if (method === 'GET' && path === '/account/sessions') {
        const time = C.verificationTime(a.receipt, { loginTs: a.session.verifiedAt / 1000 });
        const until = time && Math.min(time + policy.reauthAfterSeconds * 1000,Date.now()+Math.max(0,await redis.ttl(a.key))*1000,Date.now()+Math.max(0,await redis.ttl(RECEIPT+a.session.receipt))*1000);
        const body = require('./session-controls-ui.cjs').account(policy, choice, { username: a.session.username, verifiedAt: time, reusableUntil: until, canReuse: !paused(req)&&C.canReuse(policy, choice, time)&&until>Date.now(), saved: new URL(req.url, config.issuer).searchParams.has('saved') });
        deps.renderAccount(res, body, 'sessions'); return true;
      }
      if (method !== 'POST' || req.headers['content-type']?.split(';')[0] !== 'application/x-www-form-urlencoded') throw new C.InputError('Use the session controls on this page.');
      const form = Object.fromEntries(new URLSearchParams(await deps.readBody(req, 2048)));
      if (path === '/account/sessions') {
        const next = { reuse: policy.reuseEnabled && form.reuse === 'on', persist: policy.allowPersistentSignIn && form.persist === 'on' && form.reuse === 'on' };
        await deps.audit(a.session.username, 'BROWSER_SIGNIN_CHOICES_UPDATED', next);
        appendCookie(res, C.choicesCookie(next, config));
        if(next.reuse)appendCookie(res,C.pauseCookie(false));
      } else if (path === '/account/sessions/forget') {
        await deps.audit(a.session.username, 'BROWSER_SIGNIN_REUSE_DISABLED', {});
        appendCookie(res, C.choicesCookie({ reuse: choice.reuse, persist: false }, config));
        appendCookie(res,C.pauseCookie());
      } else if (path === '/account/sessions/logout') {
        const o = await oidc(req, res);
        if (o && o.receipt.principalId === a.receipt.principalId) {
          const result = await deps.endProviderSession(o.session.jti);
          if (result?.failed) throw new Error('Provider session could not be ended');
        }
        await redis.getDel(a.key); await redis.getDel(a.key + ':approval');
        appendCookie(res, '__Host-auth_account=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0');
        appendCookie(res, C.choicesCookie({ reuse: choice.reuse, persist: false }, config));
        appendCookie(res,C.pauseCookie());
        await deps.audit(a.session.username, 'BROWSER_HOME_SIGNOUT', {}).catch(()=>console.error('[auth] browser sign-out audit write failed'));
        res.writeHead(303, { Location: '/account', 'Cache-Control': 'no-store' }).end(); return true;
      } else throw new C.InputError('Session control not found.', 404);
      res.writeHead(303, { Location: '/account/sessions?saved=1', 'Cache-Control': 'no-store' }).end(); return true;
    } catch (e) { send(res, e instanceof C.InputError ? e.status : 503, { error: e instanceof C.InputError ? e.message : 'Sign-in settings are unavailable. No successful change is being reported.' }); return true; }
  };
}
async function admin(req, res, path, principal, config, redis, readBody) {
  if (path !== 'session-policy') return false;
  try {
    if (req.method === 'GET') {
      const result = await current(true);
      const clients = await require('./db').prisma.oidcClient.findMany({ select: { clientId: true, name: true, enabled: true }, orderBy: { name: 'asc' } });
      send(res, 200, { ...result, applications: clients, writable: principal.authMethod === 'ad' && config.mfa?.required === true }); return true;
    }
    if (req.method !== 'PUT') throw new C.InputError('Method not allowed.', 405);
    if (!principal.sessionId || principal.authMethod !== 'ad' || !config.mfa?.required || require('./clone-safety').isProductionCloneReadOnly()) throw new C.InputError('A verified directory administrator is required.', 403);
    const body = await readBody(req), validated = C.validatePolicy(body.policy);
    const ids = Object.keys(validated.applications);
    if (ids.length && await require('./db').prisma.oidcClient.count({ where: { clientId: { in: ids } } }) !== ids.length) throw new C.InputError('An application registration changed. Reload these settings.');
    const result = await activeStore().save(body, principal.username); cached = null;
    send(res, 200, result); return true;
  } catch (e) { send(res, e instanceof C.InputError ? e.status : 503, { error: e instanceof C.InputError ? e.message : 'Session policy is unavailable. Your settings have not been confirmed as saved.' }); return true; }
}
module.exports = { createHandler, policyCheck, loginOptions, configureProvider, validateParent, current, preferences, paused, admin, appendCookie, _setStore(value) { store = value; cached = null; pending = null; } };
