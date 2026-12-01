'use strict';
const { randomBytes, createHash, createHmac, timingSafeEqual } = require('node:crypto');
const id = () => randomBytes(32).toString('base64url');
const hash = value => createHash('sha256').update(value).digest('hex');
const valid = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
const PREFIX = 'authsvc:windows:v1:';
function equal(a,b) { return typeof a === 'string' && typeof b === 'string' && a.length === b.length && timingSafeEqual(Buffer.from(a),Buffer.from(b)); }
function cookie(req) { return /(?:^|;\s*)__Host-auth_windows=([A-Za-z0-9_-]{43})(?:;|$)/.exec(req.headers.cookie || '')?.[1]; }
class WindowsAuth {
  constructor(config, redis, deps, settings) {
    this.config=config; this.redis=redis; this.deps=deps;
    const { readSettings } = require('../lib/instance.cjs');
    const { windowsSettings } = require('../lib/windows-settings.cjs');
    const path = process.env.AUTH_WINDOWS_SETTINGS_FILE;
    const value = settings === undefined && path ? readSettings(path) : settings;
    this.settings = value == null ? null : windowsSettings(value, config.issuer);
  }
  sign(purpose, value) { return createHmac('sha256',Buffer.from(this.settings.proof_key,'hex')).update(purpose+'\0'+value).digest('hex'); }
  eligible(req) { return !!this.settings && Date.now()/1000 < this.settings.expires && this.deps.privateRequest(req) && this.deps.clientIp(req) === this.settings.client_ip; }
  routine(clientId) { return !!this.settings && this.settings.routine_clients.includes(clientId); }
  async current(identity, expectedVersion) {
    const ad=await this.deps.directory(identity.username);
    if (!ad.ok || ad.disabled || ad.locked || ad.expired || ad.directoryId !== identity.guid) throw new Error('Directory identity unavailable');
    const owner=this.deps.principalId(identity.guid);
    const principal=await this.deps.principal(owner);
    if (!principal || (expectedVersion !== undefined && principal.version !== expectedVersion) || principal.username !== identity.username) throw new Error('Credential version changed');
    const accountId=await this.deps.account(identity.guid);
    if (!accountId || accountId !== identity.accountId) throw new Error('Account binding changed');
    return {ad,owner,version:principal.version,accountId};
  }
  async validate(accountId, uid, clientId, proof) {
    try {
      if (!this.routine(clientId) || Date.now()/1000 >= this.settings.expires || typeof uid !== 'string' || !uid || uid.length>128) return false;
      const key=PREFIX+'session:'+uid;
      let receipt=valid(proof)?proof:await this.redis.get(key);
      if (!valid(receipt)) return false;
      const raw=await this.redis.get(PREFIX+'receipt:'+receipt); if(!raw)return false;
      const record=JSON.parse(raw),identity=this.settings.identities.find(i=>i.guid===record.guid && i.accountId===accountId);
      if (!identity || record.accountId!==accountId || record.expires<=Date.now()/1000) return false;
      await this.current(identity,record.version);
      const binding=PREFIX+'bound:'+receipt;
      await this.redis.set(binding,uid,{NX:true,EX:900});
      if(await this.redis.get(binding)!==uid)return false;
      await this.redis.set(key,receipt,{EX:Math.max(1,Math.floor(record.expires-Date.now()/1000))});
      return true;
    } catch { return false; }
  }
  async begin(req,res,details) {
    if(!this.eligible(req) || details.prompt.name!=='login')throw new Error('Windows sign-in unavailable');
    const nonce=id(),binding=id(),expires=Math.floor(Date.now()/1000)+120;
    await this.redis.set(PREFIX+'challenge:'+nonce,JSON.stringify({uid:details.uid,binding:hash(binding),expires}),{NX:true,EX:120});
    const body=Buffer.from(JSON.stringify({nonce,uid:details.uid,expires,issuer:this.config.issuer})).toString('base64url');
    res.writeHead(303,{'Set-Cookie':`__Host-auth_windows=${binding}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=120`,'Cache-Control':'no-store',Location:this.settings.start+'?state='+body+'.'+this.sign('request',body)}).end();
  }
  async handle(req,res,provider,finish) {
    const url=new URL(req.url,this.config.issuer),match=/^\/interaction\/([A-Za-z0-9_-]{1,128})\/windows\/(start|callback)$/.exec(url.pathname);
    if(!match)return false;
    try {
      if(req.method!=='GET' || !this.eligible(req))throw new Error('Unavailable');
      const details=await provider.interactionDetails(req,res);
      if(details.uid!==match[1] || details.prompt.name!=='login' || !await this.deps.adEnabled(String(details.params.client_id||'')))throw new Error('Interaction mismatch');
      if(match[2]==='start'){await this.begin(req,res,details);return true;}
      const nonce=url.searchParams.get('nonce'),code=url.searchParams.get('code');
      if(!valid(nonce)||!valid(code)||!valid(cookie(req)))throw new Error('Invalid challenge');
      const raw=await this.redis.get(PREFIX+'challenge:'+nonce);if(!raw)throw new Error('Expired challenge');
      const challenge=JSON.parse(raw);
      if(challenge.uid!==details.uid || !equal(challenge.binding,hash(cookie(req))) || challenge.expires<Date.now()/1000)throw new Error('Browser mismatch');
      const exchange=await (this.deps.fetch||fetch)(this.settings.exchange,{method:'POST',redirect:'error',signal:AbortSignal.timeout(8000),headers:{'Content-Type':'application/json','Authorization':'Bearer '+this.sign('exchange',nonce+'\0'+code)},body:JSON.stringify({nonce,code})});
      if(!exchange.ok)throw new Error('Exchange denied');
      const text=await exchange.text();if(text.length>4096)throw new Error('Invalid proof');
      const proof=JSON.parse(text);
      const expected=createHmac('sha256',Buffer.from(this.settings.proof_key,'hex')).update(proof.body||'').digest('hex');
      if(!equal(proof.signature,expected))throw new Error('Invalid gateway signature');
      const claims=JSON.parse(proof.body),now=Math.floor(Date.now()/1000);
      const identity=this.settings.identities.find(i=>i.guid===claims.guid && i.principal.toLowerCase()===String(claims.principal).toLowerCase());
      if(!identity || claims.nonce!==nonce || claims.audience!==this.settings.audience || !Number.isInteger(claims.issued)||!Number.isInteger(claims.expires)||claims.issued<now-30||claims.issued>now+5||claims.expires<=now||claims.expires>claims.issued+30)throw new Error('Invalid identity');
      if(await this.redis.getDel(PREFIX+'challenge:'+nonce)!==raw)throw new Error('Challenge already used');
      // Capture the version under the password-change lock. MFA.begin takes
      // this same lock itself and rechecks the captured version; do not nest it.
      // Windows receipts also retain this version and revalidate before issuance.
      const current=await this.deps.lock(this.deps.principalId(identity.guid),()=>this.current(identity));
      await finish(details,identity,current);
    } catch {
      if(!res.headersSent)res.writeHead(403,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'}).end('Windows sign-in could not be verified. <a href="/interaction/'+match[1]+'?windows=skip">Use another sign-in method</a>.');
    }
    return true;
  }
  async mint(identity, version) {
    const receipt=id(),expires=Math.min(Math.floor(Date.now()/1000)+900,this.settings.expires);
    await this.redis.set(PREFIX+'receipt:'+receipt,JSON.stringify({accountId:identity.accountId,guid:identity.guid,version,expires}),{NX:true,EX:Math.max(1,expires-Math.floor(Date.now()/1000))});
    return receipt;
  }
}
module.exports={WindowsAuth};
