'use strict';
const crypto = require('node:crypto');
const ui = require('./qr-signin-ui.cjs');
const BASE='/signin/qr', PREFIX='authsvc:qr:', DESKTOP='__Host-auth_qr', PHONE='__Host-auth_qr_phone';
const TTL=300, ROTATE=30, FRESH=120000;
const token=()=>crypto.randomBytes(32).toString('base64url');
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
const valid=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{43}$/.test(s);
const parse=s=>{try{return JSON.parse(s)}catch{return null}};
const HEADERS={'Cache-Control':'no-store','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Cross-Origin-Resource-Policy':'same-origin'};
const CAS="if redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end;if ARGV[2]=='' then redis.call('DEL',KEYS[1]) else redis.call('SET',KEYS[1],ARGV[2],'EX',ARGV[3]) end;return 1";
const CONSUME="if redis.call('GET',KEYS[1])~=ARGV[1] or redis.call('GET',KEYS[2])~=ARGV[2] then return 0 end;redis.call('DEL',KEYS[1]);return 1";
class QrError extends Error{constructor(status,message){super(message);this.status=status}}
function fail(status,message){throw new QrError(status,message)}
function json(res,status,value){res.writeHead(status,{...HEADERS,'Content-Type':'application/json; charset=utf-8'}).end(JSON.stringify(value))}
function cookie(res,name,value){const old=res.getHeader('Set-Cookie')||[];res.setHeader('Set-Cookie',[...(Array.isArray(old)?old:[old]),`${name}=${value}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=${TTL}`])}
function browser(req){const ua=req.headers['user-agent']||'';return `${/Edg\//.test(ua)?'Edge':/Firefox\//.test(ua)?'Firefox':/Chrome\//.test(ua)?'Chrome':/Safari\//.test(ua)?'Safari':'Browser'} on ${/Windows/.test(ua)?'Windows':/Android/.test(ua)?'Android':/iPhone|iPad/.test(ua)?'iPhone or iPad':/Macintosh/.test(ua)?'Mac':'another device'}`}
function createHandler(deps){
 const {config,redis,mfa}=deps;
 async function swap(key,raw,next){return Number(await redis.eval(CAS,{keys:[key],arguments:[raw,next?JSON.stringify(next):'',String(Math.max(1,Math.ceil(((next?.expires||Date.now()+1000)-Date.now())/1000)))]}))===1}
 async function read(key){const raw=await redis.get(key),s=parse(raw);if(!s||s.expires<=Date.now())fail(410,'This sign-in expired. Create a new QR code on the other device.');return {raw,s}}
 async function account(req){
  const c=deps.cookies(req)['__Host-auth_account'];if(!valid(c))return null;
  const key='authsvc:account-password:'+hash(c),raw=await redis.get(key),s=parse(raw);
  if(!s||!Number.isInteger(s.credentialVersion)||!await mfa.validateReceipt(s.receipt,s.username,'account'))return null;
  return {...s,key,raw,fresh:Number.isFinite(s.verifiedAt)&&Date.now()-s.verifiedAt>=0&&Date.now()-s.verifiedAt<=FRESH};
 }
 async function phone(req){
  const id=deps.cookies(req)[PHONE];if(!valid(id))fail(401,'Scan a new QR code on the other device.');
  const link=parse(await redis.get(PREFIX+'phone:'+hash(id)));if(!link)fail(410,'This phone approval expired. Scan a new code.');
  const result=await read(link.key);
  if(result.s.id!==link.id||result.s.phone!==hash(id)||!['scanned','approved','denied'].includes(result.s.status))fail(410,'This sign-in was cancelled or replaced. Scan the new code.');
  return {...result,key:link.key};
 }
 async function rotate(key,raw,s){
  const expectedId=s.id;
  for(let retry=0;retry<3;retry++){
   if(s.id!==expectedId)fail(410,'This sign-in was replaced. Create a new QR code.');
   if(s.status!=='pending')return {s};
   const scan=token(),next={...s,scanHash:hash(scan),scanExpires:Date.now()+ROTATE*1000};
   await redis.set(PREFIX+'scan:'+hash(scan),JSON.stringify({key,id:s.id}),{EX:ROTATE});
   if(await swap(key,raw,next)){
    if(s.scanHash)await redis.del(PREFIX+'scan:'+s.scanHash);
    return {s:next,scan};
   }
   await redis.del(PREFIX+'scan:'+hash(scan));
   ({raw,s}=await read(key));
  }
  if(s.id!==expectedId)fail(410,'This sign-in was replaced. Create a new QR code.');
  if(s.status!=='pending')return {s};
  fail(409,'The sign-in changed. Try again.');
 }
 return async function handle(req,res){
  const requested=new URL(req.url,config.issuer).pathname;
  const interaction=/^\/interaction\/[^/]+\/qr\/(start|status|finish|cancel)$/.exec(requested);
  const path=interaction?BASE+'/'+interaction[1]:requested;
  // A native password/passkey/step-up completion returns to Account. Resume only
  // a task-owned pending phone approval, without changing native redirects.
  // Reused sign-ins keep their original proof age. Return those phones to the
  // approval page too; it owns fresh verification instead of the Account home.
  if(req.method==='GET'&&path==='/account'&&valid(deps.cookies(req)[PHONE])){
   try{const p=await phone(req),a=await account(req);if(p.s.status==='scanned'&&a){res.writeHead(303,{...HEADERS,Location:BASE+'/phone'}).end();return true}}catch{}
  }
  if(!path.startsWith(BASE+'/'))return false;
  try{
   if(!config.mfa?.required||deps.isClone()||mfa.shared?.settings.role==='client')fail(403,'QR sign-in is unavailable. Use your passkey or password.');
   if(req.method==='GET'&&path===BASE+'/client.js'){res.writeHead(200,{...HEADERS,'Content-Type':'application/javascript; charset=utf-8'}).end(ui.clientJs());return true}
   if(req.method==='GET'&&path===BASE+'/phone'){res.writeHead(200,{...HEADERS,'Referrer-Policy':'same-origin','Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; font-src 'self'; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'"}).end(ui.phonePage());return true}
   if(req.method!=='POST')fail(405,'Method not allowed.');
   if(req.headers.origin!==config.mfa.origin)fail(403,'Request origin could not be verified.');
   const form=path===BASE+'/reauth',type=req.headers['content-type']?.split(';')[0];
   if(type!==(form?'application/x-www-form-urlencoded':'application/json'))fail(415,'Invalid request format.');
   const text=await deps.readBody(req,2048),body=form?Object.fromEntries(new URLSearchParams(text)):parse(text);
   if(!body||typeof body!=='object'||Array.isArray(body))fail(400,'Invalid request.');
   const ip=hash(deps.ip(req)||'unknown');
   if(!(await deps.rate(redis,PREFIX+'rate:'+ip,180,60)).allowed)fail(429,'Too many requests. Wait a minute and try again.');
   if(path===BASE+'/start'){
    if(!(await deps.rate(redis,PREFIX+'start:'+ip,10,300)).allowed)fail(429,'Too many QR codes. Wait five minutes.');
    const context=await deps.prepare(req,res,body); // Authoritative OIDC interaction, never caller-supplied redirect/client.
    let binding=deps.cookies(req)[DESKTOP];if(!valid(binding))binding=token();
    const key=PREFIX+'desktop:'+hash(binding),s={id:token(),context,browser:browser(req),status:'pending',expires:Date.now()+TTL*1000};
    // Display matching numbers on both screens; disclose only to the bound,
    // freshly authenticated phone. The number is never part of the QR payload.
    const code=String(crypto.randomInt(100000,1000000));s.codeHash=hash(code);s.confirmCode=code;
    await redis.set(key,JSON.stringify(s),{EX:TTL});const r=await rotate(key,JSON.stringify(s),s);if(!r.scan)fail(409,'The sign-in changed. Try again.');cookie(res,DESKTOP,binding);
    json(res,200,{id:s.id,status:'pending',code,expires:s.expires,scanExpires:r.s.scanExpires,image:deps.qr(config.mfa.origin+BASE+'/phone#'+r.scan)});return true;
   }
   if(path===BASE+'/claim'){
    if(!valid(body.token))fail(400,'Invalid QR code.');
    const link=parse(await redis.get(PREFIX+'scan:'+hash(body.token)));if(!link)fail(410,'This QR code expired. Scan the current code.');
    const {raw,s}=await read(link.key);if(s.id!==link.id||s.status!=='pending'||s.scanHash!==hash(body.token)||s.scanExpires<=Date.now())fail(410,'This QR code expired or was already scanned.');
    const id=token(),next={...s,status:'scanned',phone:hash(id),attempts:0};
    if(!await swap(link.key,raw,next))fail(409,'This sign-in changed. Scan the current code.');
    await redis.set(PREFIX+'phone:'+hash(id),JSON.stringify(link),{EX:Math.max(1,Math.ceil((s.expires-Date.now())/1000))});
    await redis.del(PREFIX+'scan:'+hash(body.token));cookie(res,PHONE,id);json(res,200,{scanned:true});return true;
   }
   if(['/details','/reauth','/approve','/deny'].some(p=>path===BASE+p)){
    const {raw,s,key}=await phone(req);
    if(path===BASE+'/deny'){if(s.status!=='scanned'||!await swap(key,raw,{...s,status:'denied'}))fail(409,'This sign-in already changed.');json(res,200,{denied:true});return true}
    const a=await account(req);
    if(path===BASE+'/details'){json(res,200,{status:s.status,application:s.context.application,browser:s.browser,expires:s.expires,signedIn:!!a,fresh:!!a?.fresh,...(a?{username:a.username}:{}),...(s.status==='scanned'&&a?.fresh&&/^\d{6}$/.test(s.confirmCode)?{code:s.confirmCode,id:s.id}:{})});return true}
    if(s.status!=='scanned')fail(409,'This request was already approved or denied.');
    if(path===BASE+'/reauth'){
     if(!a){res.writeHead(303,{...HEADERS,Location:'/account'}).end();return true}
     await mfa.begin(req,res,{accountId:a.username,username:a.username,directoryId:a.directoryId,credentialVersion:a.credentialVersion,destination:'account',context:{allowEmailRecovery:false,previousSessionKey:a.key,qrPhoneSignIn:true}});return true;
    }
    if(!a?.fresh)fail(401,'Verify your identity on this phone before approving.');
    // New clients pin the displayed request as well as its number. Older
    // already-open pages retain the existing manual-number approval contract.
    if(body.id!==undefined&&body.id!==s.id)fail(409,'This phone is now viewing a different sign-in. Reload and check its number before approving.');
    if(typeof body.code!=='string'||!/^\d{6}$/.test(body.code)||hash(body.code)!==s.codeHash){
     let current={raw,s,key};
     // Every rejected guess must commit its own increment, even under contention.
     for(let retry=0;retry<5;retry++){
      if(current.s.id!==s.id||current.s.status!=='scanned')fail(409,'This sign-in was cancelled or changed.');
      const attempts=current.s.attempts+1;
      if(await swap(current.key,current.raw,{...current.s,attempts,status:attempts>=5?'denied':'scanned'}))fail(400,attempts>=5?'Too many incorrect codes. Start again on the other device.':'The numbers do not match. Enter the six-digit number shown on the other device.');
      current=await phone(req);
     }
     fail(409,'This sign-in was cancelled or changed.');
    }
    // Pin the exact native Account session; logout/rotation/revocation before redemption invalidates approval.
    await deps.audit(a.username,'QR_SIGNIN_APPROVAL_VERIFIED',s.context.surface);
    if(!await swap(key,raw,{...s,status:'approved',proof:{key:a.key,raw:a.raw}}))fail(409,'This sign-in was cancelled or changed.');
    json(res,200,{approved:true});return true;
   }
   if(['/status','/finish','/cancel'].some(p=>path===BASE+p)){
    const binding=deps.cookies(req)[DESKTOP];if(!valid(binding))fail(401,'Return to the browser that displayed the QR code.');
    const key=PREFIX+'desktop:'+hash(binding),{raw,s}=await read(key);
    if(!valid(body.id)||body.id!==s.id)fail(410,'This sign-in was replaced. Create a new QR code.');
    await deps.check(req,res,s.context); // Also pins status/cancel to the original provider interaction.
    if(path===BASE+'/cancel'){if(!await swap(key,raw,null))fail(409,'This sign-in changed.');json(res,200,{cancelled:true});return true}
    if(path===BASE+'/status'){
     if(s.status==='pending'&&s.scanExpires<=Date.now()){const r=await rotate(key,raw,s);json(res,200,{status:r.s.status,expires:r.s.expires,...(r.scan?{scanExpires:r.s.scanExpires,image:deps.qr(config.mfa.origin+BASE+'/phone#'+r.scan)}:{})});return true}
     json(res,200,{status:s.status,expires:s.expires});return true;
    }
    if(s.status!=='approved')fail(409,'Approve this sign-in on your phone first.');
    const a=parse(s.proof.raw);
    if(await redis.get(s.proof.key)!==s.proof.raw||!a||!await mfa.validateReceipt(a.receipt,a.username,'account'))fail(401,'Phone verification expired or was revoked. Start again.');
    const receipt=parse(await redis.get('authsvc:mfa:receipt:'+a.receipt));
    if(!receipt||receipt.version!==a.credentialVersion||!receipt.factorId||receipt.username!==a.username)fail(401,'Phone verification changed. Start again.');
    if(Number(await redis.eval(CONSUME,{keys:[key,s.proof.key],arguments:[raw,s.proof.raw]}))!==1)fail(409,'This sign-in or phone session was already used, cancelled or replaced.');
    await deps.finish(req,res,s.context,a,receipt);return true;
   }
   fail(404,'Page not found.');
  }catch(error){json(res,error instanceof QrError?error.status:400,{error:error instanceof QrError?error.message:'QR sign-in could not be completed. Use your passkey or password, or create a new QR code.'});return true}
 };
}
module.exports={createHandler,BASE,CAS,CONSUME,hash};
