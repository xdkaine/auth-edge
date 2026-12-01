'use strict';
const { displayName } = require('../lib/instance.cjs');
// A new credential is added only after native, action-bound Account MFA. The
// account identity and WebAuthn challenge stay server-side; existing factors
// and principal versions are never updated by this module.
const ui=require('./account-passkeys-ui.cjs');
const ADD='/account/passkeys/add',BASE='/account/passkeys',TTL=120;
class PasskeyError extends Error{constructor(status,message){super(message);this.status=status;}}
function label(value){if(typeof value!=='string'||!value.trim()||value.trim().length>80||/[\x00-\x1f\x7f]/.test(value))throw new PasskeyError(400,'Enter a passkey name using 1–80 characters.');return value.trim();}
function parsed(value){try{return value?JSON.parse(value):null}catch{return null}}
function json(res,status,data){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}).end(JSON.stringify(data));}
function createHandler(deps){
 return async function handle(req,res,ctx){
  const path=new URL(req.url,ctx.config.mfa.origin).pathname,api=['options','verify'].some(x=>path===BASE+'/'+x),cancel=path===BASE+'/cancel';
  try{
   if(!ctx.config.mfa.required||deps.isClone())throw new PasskeyError(403,'Passkey management is unavailable.');
   if(!ctx.verified||!ctx.session){if(req.method==='GET'){res.writeHead(303,{'Location':'/account','Cache-Control':'no-store'}).end();return;}throw new PasskeyError(401,'Sign in to Account security again.');}
   if(!['GET','POST'].includes(req.method))throw new PasskeyError(405,'Method not allowed.');
   if(req.method==='POST'&&req.headers.origin!==ctx.config.mfa.origin)throw new PasskeyError(403,'The request origin could not be verified.');
   const {session,key,redis,mfa,config}=ctx,owner=deps.principalId(config,session.directoryId),approvalKey=key+':approval',txKey=key+':passkey-registration';
   async function current(){
    const latest=parsed(await redis.get(key));
    if(!latest||latest.username!==session.username||latest.directoryId!==session.directoryId||latest.receipt!==session.receipt||latest.credentialVersion!==session.credentialVersion||!Number.isInteger(session.credentialVersion)||!await mfa.validateReceipt(session.receipt,session.username,'account'))throw new PasskeyError(401,'Your verification expired. Sign in to Account security again.');
   }
   function pending(){const p=parsed(ctx.approval);try{return p&&p.receipt===session.receipt&&p.action===ADD&&label(p.target)===p.target&&ctx.approved(ADD,p.target)?p.target:null}catch{return null}}
   async function budget(phase){if(!(await deps.rate(redis,'authsvc:account-passkey-add:'+owner+':'+phase,5,300)).allowed)throw new PasskeyError(429,'Too many registration attempts. Wait five minutes and try again.');}
   if(req.method==='GET'&&path===BASE){
    const rows=await deps.db.mfaFactor.findMany({where:{principalId:owner,kind:'passkey',revokedAt:null},select:{label:true,createdAt:true,lastUsedAt:true},orderBy:{createdAt:'desc'}});
    ctx.render(ui.body(rows,pending(),await redis.getDel(key+':passkey-notice')||''));return;
   }
   if(req.method!=='POST')throw new PasskeyError(405,'Use the Passkeys page to start registration.');
   await current();
   if(cancel){
    if(pending())await redis.getDel(approvalKey);
    await redis.getDel(txKey);
    if(req.headers['content-type']?.split(';')[0]==='application/json')json(res,200,{cancelled:true});else res.writeHead(303,{'Location':BASE,'Cache-Control':'no-store'}).end();return;
   }
   if(path===ADD){
    await budget('start');const form=Object.fromEntries(new URLSearchParams(await deps.readBody(req,4096))),name=label(form.label);
    await redis.getDel(txKey);
    await mfa.begin(req,res,{accountId:session.username,username:session.username,directoryId:session.directoryId,credentialVersion:session.credentialVersion,destination:'account',context:{allowEmailRecovery:false,previousSessionKey:key,action:ADD,target:name}});return;
   }
   if(path===BASE+'/options'){
    const name=pending();if(!name)throw new PasskeyError(403,'Verify your identity before adding a passkey.');
    await budget('options');
    const principal=await deps.db.mfaPrincipal.findUnique({where:{id:owner}});
    if(!principal||principal.version!==session.credentialVersion)throw new PasskeyError(409,'Your sign-in methods changed. Sign in again.');
    const factors=await deps.db.mfaFactor.findMany({where:{principalId:owner,kind:'passkey',revokedAt:null},select:{credentialId:true,transports:true}});
    const options=await deps.generate({rpName:(displayName),rpID:config.mfa.rpId,userID:new Uint8Array(Buffer.from(owner,'hex')),userName:session.username,attestationType:'none',supportedAlgorithmIDs:[-7,-257],authenticatorSelection:{residentKey:'required',userVerification:'required'},timeout:60000,excludeCredentials:factors.map(f=>({id:f.credentialId,transports:f.transports||[]}))});
    await current();
    const transaction=JSON.stringify({receipt:session.receipt,owner,version:principal.version,username:session.username,directoryId:session.directoryId,label:name,challenge:options.challenge,expires:Date.now()+TTL*1000});
    const committed=await redis.eval("if redis.call('GET',KEYS[1])~=ARGV[1] then return 0 end;redis.call('DEL',KEYS[1]);redis.call('SET',KEYS[2],ARGV[2],'EX',ARGV[3]);return 1",{keys:[approvalKey,txKey],arguments:[ctx.approval,transaction,String(TTL)]});
    if(Number(committed)!==1)throw new PasskeyError(403,'That verification was already used, cancelled or expired. Add a passkey again.');
    json(res,200,{options});return;
   }
   if(path===BASE+'/verify'){
    const tx=parsed(await redis.getDel(txKey));
    if(!tx||tx.expires<=Date.now()||tx.receipt!==session.receipt||tx.owner!==owner||tx.version!==session.credentialVersion||tx.username!==session.username||tx.directoryId!==session.directoryId)throw new PasskeyError(409,'Registration expired or was already used. Add a passkey again.');
    const body=parsed(await deps.readBody(req,65536));
    const result=await deps.verify({response:body?.response,expectedChallenge:tx.challenge,expectedOrigin:config.mfa.origin,expectedRPID:config.mfa.rpId,requireUserVerification:true});
    if(!result?.verified||!result.registrationInfo?.credential)throw new PasskeyError(400,'The new passkey could not be verified. Your existing passkeys are unchanged.');
    const credential=result.registrationInfo.credential;
    await deps.lock('mfa-enrollment:'+owner,async()=>{
     await current();
     await deps.db.$transaction(async db=>{
      const principal=await db.mfaPrincipal.findUnique({where:{id:owner}});
      if(!principal||principal.version!==tx.version)throw new PasskeyError(409,'Your sign-in methods changed. Sign in again.');
      await db.mfaFactor.create({data:{principalId:owner,kind:'passkey',label:tx.label,credentialId:credential.id,publicKey:Buffer.from(credential.publicKey),counter:BigInt(credential.counter),transports:credential.transports||[]}});
      await db.auditLog.create({data:{action:'MFA_FACTOR_ENROLLED',category:'authentication',username:session.username,actorType:'user',eventKind:'security',outcome:'success',success:true,details:JSON.stringify({kind:'passkey',source:'account-security'})}});
     });
    });
    await redis.set(key+':passkey-notice','Passkey added. Your existing passkeys are still available.',{EX:120}).catch(()=>{});
    json(res,200,{added:true});return;
   }
   throw new PasskeyError(404,'Page not found.');
  }catch(error){
   const status=error instanceof PasskeyError?error.status:400,message=error instanceof PasskeyError?error.message:'The passkey could not be added. Your existing passkeys are unchanged. Return to Passkeys and try again.';
   if(api||cancel&&req.headers['content-type']?.split(';')[0]==='application/json')json(res,status,{error:message});else ctx.render(`<h2>Passkeys</h2><p role="alert">${ui.escape(message)}</p><p><a href="/account/passkeys">Return to Passkeys</a></p>`,status);
  }
 };
}
function defaults(){const db=require('./db'),webauthn=require('@simplewebauthn/server');return createHandler({db:db.prisma,lock:db.withSessionAdvisoryLock,principalId:require('./mfa').principalId,isClone:require('./clone-safety').isProductionCloneReadOnly,rate:require('./turnstile').checkEndpointRateLimit,generate:webauthn.generateRegistrationOptions,verify:webauthn.verifyRegistrationResponse,readBody:require('./httputil').readRawBody});}
module.exports={createHandler,handle:(...args)=>defaults()(...args),script:res=>res.writeHead(200,{'Content-Type':'application/javascript; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'}).end(ui.clientJs())};
