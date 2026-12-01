'use strict';
// Administrative evidence only. This module never decides sign-in eligibility.
const crypto = require('node:crypto');
const tls = require('node:tls');
const FAILURES = ['LOGIN_FAILED', 'ACCOUNT_LOGIN_FAILED', 'ADMIN_LOGIN_FAILED', 'PASSKEY_SIGNIN_FAILED'];
const SUCCESSES = ['LOGIN_SUCCESS', 'ADMIN_LOGIN_SUCCESS', 'ACCOUNT_LOGIN_SUCCESS'];
const iso = value => value ? new Date(value).toISOString() : null;
const list = value => String(value || '').split(',').map(x => x.trim()).filter(Boolean);
const json = value => { try { return JSON.parse(value || '{}'); } catch { return {}; } };
const flowReference = value => typeof value === 'string' && value ? crypto.createHash('sha256').update('admin-evidence-flow-v1:' + value).digest('hex') : null;
function safeEndpoint(value) { try { const u=new URL(value);return u.protocol+'//'+u.hostname+(u.port?':'+u.port:''); } catch { return 'Invalid endpoint'; } }
function runtime() {
  return { db: require('./db').prisma, sessions: require('./session-store').listActiveSessions,
    ttl: require('./oidc-clients').resolveSessionTtlSeconds, payload: require('./oidc-clients').toProviderPayload,
    tlsOptions: require('./ldap').tlsOptions, keys: require('./jwks').sharedProviderKeys,
    counters: require('./request-observability').observabilityCounters,
    adminState: require('./ldap').loadAdAdminState, directoryUser: require('./admin-users').loadDirectoryUser,
    principalId: require('./mfa').principalId, validatePolicy: require('./application-access').validateAccessPolicy,
    agent: require('./request-observability').describeAgent };
}
async function evidence(work) {
  const checkedAt = new Date().toISOString();
  try { return { state: 'observed', checkedAt, data: await work() }; }
  catch { return { state: 'unavailable', checkedAt, data: null }; }
}
async function buildDashboardData(redis, deps = runtime()) {
  const generatedAt = new Date().toISOString(), since = new Date(Date.now() - 86400000);
  const [sessions, events, apps, recent] = await Promise.all([
    evidence(() => deps.sessions(redis)),
    evidence(() => deps.db.auditLog.groupBy({ by: ['action', 'riskLevel'], where: { createdAt: { gte: since }, action: { in: [...FAILURES, ...SUCCESSES] } }, _count: true })),
    evidence(() => deps.db.oidcClient.groupBy({ by: ['enabled'], _count: true })),
    evidence(() => deps.db.auditLog.findMany({ orderBy: [{ createdAt: 'desc' }, { id: 'desc' }], take: 12, select: { id: true, action: true, username: true, actorType: true, outcome: true, createdAt: true } })),
  ]);
  const count = action => events.data === null ? null : events.data.filter(x => action.includes(x.action)).reduce((n, x) => n + x._count, 0);
  const bySurface = { application: count(['LOGIN_SUCCESS']), admin: count(['ADMIN_LOGIN_SUCCESS']), account: count(['ACCOUNT_LOGIN_SUCCESS']) };
  return { generatedAt, windowStart: since.toISOString(), coverage: { sessions: sessions.state, authentication: events.state, applications: apps.state, recentActivity: recent.state }, widgets: {
    active_sessions: { count: sessions.data?.aggregates.totalSessions ?? null },
    distinct_users: { count: sessions.data?.aggregates.distinctUsers ?? null },
    signins_24h: { success: count(SUCCESSES), successRate: null, bySurface, scope: 'Completed application, admin and account sign-in events. MFA verification stages are excluded. Historical account successes were not recorded.' },
    failed_signins_24h: { count: count(FAILURES), actions: FAILURES },
    high_risk_signins_24h: { count: events.data === null ? null : events.data.filter(x => SUCCESSES.includes(x.action) && x.riskLevel === 'high').reduce((n, x) => n + x._count, 0) },
    registered_apps: { enabled: apps.data === null ? null : apps.data.filter(x => x.enabled).reduce((n, x) => n + x._count, 0), total: apps.data === null ? null : apps.data.reduce((n, x) => n + x._count, 0) },
    recent_activity: recent.data?.map(x => ({ ...x, createdAt: iso(x.createdAt) })) ?? null,
  } };
}
function protocolFor(config, row, env = process.env, deps = runtime()) {
  // Reuse the runtime payload builder; never return its client_secret member.
  const payload = deps.payload({ ...row, secret: '' });
  const method = payload.token_endpoint_auth_method;
  const exception = list(env.AUTH_OIDC_CONFIDENTIAL_NO_PKCE_CLIENTS).includes(row.clientId) &&
    (method === 'client_secret_basic' || (method === 'client_secret_post' && list(env.AUTH_OIDC_CLIENT_SECRET_POST_CLIENTS).includes(row.clientId)));
  return { grantTypes: payload.grant_types, responseTypes: payload.response_types, tokenEndpointAuthMethod: method,
    pkceRequired: !exception, exception: exception ? 'Configured compatibility exception' : null,
    backchannelLogoutUri: payload.backchannel_logout_uri || null, sessionTtlSeconds: deps.ttl(row.clientId) };
}
function enrichIdentity(config, original, env = process.env) {
  return { ...original, generatedAt: new Date().toISOString(), source: { ...original.source, endpoints: [config.ldapUrl, ...(config.ldapFallbackUrls || [])].filter(Boolean).map((endpoint, index) => ({ endpoint:safeEndpoint(endpoint), priority: index + 1 })) },
    recovery: { ...original.recovery, activation: config.adminLocalRecoveryEnabled ? 'Explicit console recovery sign-in' : 'Disabled in running configuration' },
    federation: { ...original.federation, pkceExceptions: list(env.AUTH_OIDC_CONFIDENTIAL_NO_PKCE_CLIENTS), flow: list(env.AUTH_OIDC_CONFIDENTIAL_NO_PKCE_CLIENTS).length ? 'Authorization code; PKCE with configured client exceptions' : 'Authorization code with PKCE' },
    mfa: { required: config.mfa?.required === true, totpAllowed: config.mfa?.allowTotp === true, phoneApprovalConfigured: Boolean(config.mfa?.webPush), rpId: config.mfa?.rpId || null },
    administration: { ...original.administration, namedOperatorNames: config.adminUsernames, allowedGroupNames: config.adminGroups } };
}
function probeDirectory(endpoint, options = {}) {
  return new Promise(resolve => {
    const checkedAt = new Date().toISOString(); let socket, done = false;
    const finish = result => { if (done) return; done = true; clearTimeout(timer); if (socket) socket.destroy(); resolve({ endpoint:safeEndpoint(endpoint), checkedAt, ...result }); };
    const timer = setTimeout(() => finish({ state: 'unavailable', reason: 'TLS connection timed out' }), 3500);
    try {
      const url = new URL(endpoint);
      if (url.protocol !== 'ldaps:' || url.username || url.password) return finish({ state: 'unavailable', reason: 'Verified LDAPS endpoint required' });
      socket = tls.connect({ ...options, host: url.hostname, port: Number(url.port || 636), servername: url.hostname, rejectUnauthorized: true }, () => {
        const cert = socket.getPeerCertificate();
        finish({ state: 'observed', transport: 'Verified TLS', certificateExpiresAt: iso(cert.valid_to), protocol: socket.getProtocol() });
      });
      socket.on('error', error => finish({ state: 'unavailable', reason: /^[A-Z0-9_]{1,80}$/.test(error.code || '') ? error.code : 'TLS verification or connection failed' }));
    } catch { finish({ state: 'unavailable', reason: 'TLS probe failed' }); }
  });
}
async function recoveryReadiness(deps = runtime()) {
  const principals = await deps.db.mfaPrincipal.findMany({ select: { username: true, factors: { where: { revokedAt: null }, select: { kind: true, lastUsedAt: true } } }, orderBy: { username: 'asc' } });
  return { principals: principals.map(p => ({ username: p.username || 'Directory identity not named', usableMethods: p.factors.filter(f => f.kind !== 'recovery-code').map(f => ({ kind: f.kind, lastUsedAt: iso(f.lastUsedAt) })), recoveryCodesRemaining: p.factors.filter(f => f.kind === 'recovery-code').length })),
    total: principals.length, withRecoveryCodes: principals.filter(p => p.factors.some(f => f.kind === 'recovery-code')).length };
}
async function applications(config, deps = runtime()) {
  const rows = await deps.db.oidcClient.findMany({ select: { clientId: true, name: true, enabled: true, scope: true, redirectUris: true, postLogoutRedirectUris: true, backchannelLogoutUri: true, sessionTtlSeconds: true, accessPolicy: true, createdBy: true, createdAt: true, updatedAt: true }, orderBy: { name: 'asc' } });
  const [usage,rotations] = await Promise.all([
    deps.db.auditLog.groupBy({ by: ['clientId'], where: { action: 'OIDC_AUTHORIZATION_SUCCESS', clientId: { not: null } }, _max: { createdAt: true }, _count: true }),
    deps.db.auditLog.groupBy({ by: ['clientId'], where: { action: 'AUTH_CLIENT_SECRET_ROTATED', clientId: { not: null }, success:true }, _max: {createdAt:true}, _count:true }),
  ]);
  return rows.map(row => ({ ...row, createdAt: iso(row.createdAt), updatedAt: iso(row.updatedAt), protocol: protocolFor(config, row, process.env, deps),
    observedAuthorizations: usage.find(x => x.clientId === row.clientId)?._count || 0,
    lastAuthorizationAt: iso(usage.find(x => x.clientId === row.clientId)?._max.createdAt),
    lastSecretRotationAt: iso(rotations.find(x=>x.clientId===row.clientId)?._max.createdAt) }));
}
function cookiePayload(req, config, principal) {
  const raw = String(req.headers.cookie || '').split(';').map(x => x.trim()).find(x => x.startsWith('auth_admin_session='));
  const token = raw?.slice('auth_admin_session='.length);
  const value = require('./admin-auth').verifyAdminSession(token, config.cookieKeys[0]);
  return value?.j === principal.sessionId && value.u === principal.username ? value : null;
}
async function adminLoginEvidence(redis, receipt, username) {
  if (!receipt) return { mfaMethod: null, flowId: null };
  let value;
  try { value=json(await redis.get('authsvc:mfa:receipt:' + receipt)); }
  catch { return {mfaMethod:null,flowId:null}; }
  if (value.username !== username || value.destination !== 'admin') return { mfaMethod: null, flowId: null };
  return { mfaMethod: typeof value.method === 'string' ? value.method : null, flowId: flowReference(receipt) };
}
async function currentAdmin(req, config, redis, principal, deps = runtime()) {
  const value = cookiePayload(req, config, principal);
  if (!value) return { username: principal.username, authority: principal.authMethod, evidenceAvailable: false };
  const proof = await adminLoginEvidence(redis, value.f, principal.username);
  return { username: principal.username, authority: principal.authMethod, evidenceAvailable: true, issuedAt: iso((value.exp - 28800) * 1000), expiresAt: iso(value.exp * 1000), ...proof };
}
async function operations(req, config, redis, principal, deps = runtime()) {
  const [database, cache, directories, readiness, clients, admin, logout] = await Promise.all([
    evidence(() => deps.db.$queryRawUnsafe('SELECT 1')),
    evidence(async () => { if (await redis.ping() !== 'PONG') throw Error(); return { connected: true }; }),
    Promise.all([config.ldapUrl, ...(config.ldapFallbackUrls || [])].filter(Boolean).map(endpoint => probeDirectory(endpoint, deps.tlsOptions(config)))),
    evidence(() => recoveryReadiness(deps)), evidence(() => applications(config, deps)),
    evidence(() => currentAdmin(req, config, redis, principal, deps)),
    evidence(async () => (await deps.db.auditLog.findMany({ where: { action: 'SESSION_FORCE_LOGOUT' }, orderBy: { createdAt: 'desc' }, take: 20, select: { id: true, username: true, createdAt: true, details: true, success: true } })).map(row => {
      const d = json(row.details); return { id: row.id, username: row.username, at: iso(row.createdAt), success: row.success, scope: d.scope || null, destroyed: d.destroyed ?? null, failed: d.failed ?? null,
        deliveries: Array.isArray(d.deliveries) ? d.deliveries.map(x => ({ clientId: x.clientId, delivered: x.delivered === true, status: typeof x.status === 'number' ? x.status : null, error: typeof x.error === 'string' ? x.error.slice(0,100) : null })) : [], summary: d.backchannelPushes || null };
    })),
  ]);
  const keys = await evidence(async () => deps.keys().jwks.keys.map(k => ({ kid: k.kid, kty: k.kty, algorithm: k.alg || 'RS256', use: k.use || 'sig' })));
  const readProvider = async name => {
    const dir = process.env.AUTH_EVIDENCE_DIR;
    if (!dir) throw Error('Evidence provider is not configured');
    const fs = require('node:fs'), path = require('node:path').join(dir, name + '.json');
    if(fs.statSync(path).size>65536)throw Error('Provider evidence exceeds the allowed metadata size');
    const value=JSON.parse(fs.readFileSync(path,'utf8'));
    if(value.version!==1||!Number.isFinite(Date.parse(value.observedAt)))throw Error('Provider evidence unavailable');
    return value;
  };
  const [backup,external]=await Promise.all([evidence(()=>readProvider('backup')),evidence(()=>readProvider('external'))]);
  return { generatedAt: new Date().toISOString(), database: { ...database, data: database.state === 'observed' ? { query: 'SELECT 1 succeeded' } : null }, cache, directories,
    directorySelection: 'New operations try endpoints in configured order; TLS probes do not establish a credential bind or current operation owner.', readiness, applications: clients, currentAdmin: admin, logout,
    signingKeys: keys, evidenceConfigured: Boolean(process.env.AUTH_EVIDENCE_DIR), backup,external, runtime: { startedAt: new Date(Date.now() - process.uptime()*1000).toISOString(), audit: deps.counters() },
    policy: { mfaRequired: config.mfa?.required === true, totpAllowed: config.mfa?.allowTotp === true, phoneApprovalConfigured: Boolean(config.mfa?.webPush), localRecoveryEnabled: Boolean(config.adminLocalRecoveryEnabled), adminUsernames: config.adminUsernames, adminGroups: config.adminGroups, issuer: config.issuer },
    // Links are drawn from actual registrations, never a hard-coded deployment URL.
    monitoringApplications: clients.data?.filter(c => list(process.env.AUTH_MONITORING_CLIENT_IDS).includes(c.clientId)).flatMap(c => {try{return [{name:c.name,url:new URL(c.redirectUris[0]).origin}];}catch{return [];}}) || [] };
}
async function userEvidence(config, username, deps = runtime()) {
  const user = await deps.adminState(config, username);
  if (!user.ok || !user.directoryId) return { generatedAt: new Date().toISOString(), state: 'unavailable', username };
  const clients = await applications(config, deps);
  const rows = await deps.db.mfaFactor.findMany({ where: { principalId: deps.principalId(config, user.directoryId), revokedAt: null }, select: { kind: true, label: true, lastUsedAt: true } });
  // Ask the same directory helper about every policy DN; it handles nested membership.
  const groupsToCheck = [...new Set(clients.flatMap(c => { const p=deps.validatePolicy(c.accessPolicy); return p ? [...(p.requiredGroupDns || []), ...(p.groupClaims || []).map(x=>x.groupDn), ...(p.mappings || []).map(x=>x.groupDn)] : []; }))];
  const actual = groupsToCheck.length ? await deps.adminState(config, username, groupsToCheck) : user;
  if (!actual.ok || actual.directoryId !== user.directoryId) return { generatedAt: new Date().toISOString(), state: 'unavailable', username };
  const memberships = new Set((actual.memberOf || []).map(x => x.toLowerCase()));
  return { generatedAt: new Date().toISOString(), state: 'observed', username, directory: { disabled: user.disabled, locked: user.locked, expired: user.expired, groupDns: user.memberOf || [] },
    methods: rows.filter(x => x.kind !== 'recovery-code').map(x => ({ kind:x.kind,label:x.label,lastUsedAt:iso(x.lastUsedAt) })), recoveryCodesRemaining: rows.filter(x=>x.kind==='recovery-code').length,
    applications: clients.map(c => {
      const p=deps.validatePolicy(c.accessPolicy); let eligible=false,reason;
      if (!c.enabled) reason='Application disabled';
      else if (user.disabled || user.locked || user.expired) reason='Directory account is disabled, locked or expired';
      else if (!p) reason='Invalid or absent application policy';
      else if (!p.restricted) {eligible=true;reason='No additional application group restriction';}
      else if (p.allowedMethods && !p.allowedMethods.includes('ad')) reason='Active Directory is not accepted';
      else if (!(p.requiredGroupDns || []).every(g=>memberships.has(g.toLowerCase()))) reason='A required AD group is missing';
      else { const mappings=p.allowedMethods?p.groupClaims||[]:p.mappings||[]; eligible=p.allowedMethods ? mappings.length===0||mappings.some(m=>memberships.has(m.groupDn.toLowerCase())) : mappings.some(m=>memberships.has(m.groupDn.toLowerCase())); reason=eligible?'Directory policy requirements matched':'No configured group mapping matched'; }
      return {clientId:c.clientId,name:c.name,directoryPolicyEligible:eligible,reason,requiredGroupDns:p?.requiredGroupDns||[],note:'Policy preview only: verified identity, MFA, account links and application permissions are checked separately during sign-in.'};
    }) };
}
async function timeline(params, deps = runtime()) {
  const username=String(params.get('username')||'').trim();
  if (!/^[A-Za-z0-9._@-]{1,104}$/.test(username)) throw Error('A valid username is required');
  const rows=await deps.db.auditLog.findMany({where:{category:'authentication',OR:[{username},{subjectUsername:username}],createdAt:{gte:new Date(Date.now()-30*86400000)}},orderBy:[{createdAt:'desc'},{id:'desc'}],take:200,select:{id:true,action:true,username:true,clientId:true,createdAt:true,outcome:true,details:true,ipAddress:true}});
  const groups=new Map();
  for(const row of rows){const d=json(row.details),flowId=/^[a-f0-9]{64}$/.test(d.flowId||'')?d.flowId:null,key=flowId||row.id;
    if(!groups.has(key))groups.set(key,{reference:key,correlated:!!flowId,events:[]});
    groups.get(key).events.push({id:row.id,action:row.action,username:row.username,clientId:row.clientId,at:iso(row.createdAt),outcome:row.outcome,ip:row.ipAddress,method:typeof d.mfaMethod==='string'?d.mfaMethod:typeof d.method==='string'?d.method:null,surface:d.destination||d.surface||null});
  }
  return {generatedAt:new Date().toISOString(),username,limit:200,flows:[...groups.values()]};
}
async function recordReview(body, principal, deps = runtime()) {
  if (!/^c[a-z0-9]{10,40}$/.test(body.eventId||'') || !['reviewed','expected','suspicious'].includes(body.disposition) || typeof body.note!=='string' || body.note.trim().length<3 || body.note.length>1000) throw Error('Choose an observation, disposition and a note of 3–1000 characters');
  const event=await deps.db.deviceObservation.findUnique({where:{id:body.eventId},select:{id:true,username:true,expiresAt:true}});
  if(!event||event.expiresAt<=new Date())throw Error('Observation is unavailable or expired');
  const row=await deps.db.auditLog.create({data:{action:'DEVICE_REVIEW_RECORDED',category:'authentication',username:principal.username,subjectUsername:event.username,actorType:'admin',eventKind:'administrative',outcome:'success',success:true,targetId:event.id,details:JSON.stringify({disposition:body.disposition,note:body.note.trim(),surface:'admin_console'})},select:{id:true,createdAt:true}});
  return {id:row.id,at:iso(row.createdAt),eventId:event.id,disposition:body.disposition,reviewer:principal.username};
}
async function reviews(deps = runtime()) {
  return (await deps.db.auditLog.findMany({where:{action:'DEVICE_REVIEW_RECORDED'},orderBy:{createdAt:'desc'},take:200,select:{id:true,targetId:true,username:true,createdAt:true,details:true}})).map(r=>({id:r.id,eventId:r.targetId,reviewer:r.username,at:iso(r.createdAt),disposition:json(r.details).disposition,note:json(r.details).note}));
}
async function handle(req,res,subPath,principal,config,redis,readBody,deps=runtime()) {
  if (subPath!=='visibility'&&!subPath.startsWith('visibility/')) return false;
  const send=(status,value)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(value));};
  try {
    const method=req.method||'GET',params=new URL(req.url||'/',config.issuer).searchParams;
    if(method==='GET'&&subPath==='visibility')send(200,await operations(req,config,redis,principal,deps));
    else if(method==='GET'&&subPath==='visibility/timeline')send(200,await timeline(params,deps));
    else if(method==='GET'&&subPath==='visibility/reviews')send(200,{reviews:await reviews(deps),generatedAt:new Date().toISOString()});
    else if(method==='GET'&&subPath.startsWith('visibility/user/')) { const username=decodeURIComponent(subPath.slice('visibility/user/'.length));if(!/^[A-Za-z0-9._@-]{1,104}$/.test(username))throw Error('Invalid username');send(200,await userEvidence(config,username,deps)); }
    // Called AFTER the existing origin + MFA/action-binding write gate.
    else if(method==='POST'&&subPath==='visibility/reviews')send(200,await recordReview(await readBody(req),principal,deps));
    else send(405,{error:'Unsupported visibility operation'});
  } catch { send(503,{error:'Evidence is unavailable. No access or alert policy was changed.'}); }
  return true;
}
module.exports={FAILURES,SUCCESSES,flowReference,safeEndpoint,evidence,buildDashboardData,protocolFor,enrichIdentity,probeDirectory,recoveryReadiness,applications,adminLoginEvidence,operations,userEvidence,timeline,recordReview,reviews,handle};
