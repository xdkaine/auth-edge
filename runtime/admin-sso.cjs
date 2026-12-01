'use strict';
// Only server-verified identity may be exchanged. Derived receipts remain bound
// to their original live session and factor; they never grant fresh action MFA.
const RECEIPT='authsvc:mfa:receipt:', ACCOUNT='authsvc:account-password:';
const token=value=>typeof value==='string'&&/^[A-Za-z0-9_-]{43}$/.test(value);
const parse=value=>{try{return value?JSON.parse(value):null}catch{return null}};
async function validateParent(mfa,child,redis){
 try{
  const b=child.bridge;if(!b||!['account','oidc'].includes(b.destination)||!token(b.receipt))return false;
  const source=parse(await redis.get(RECEIPT+b.receipt));
  if(!source||source.bridge||source.adminAction||source.destination!==b.destination||source.accountId!==b.accountId||source.principalId!==child.principalId||source.factorId!==child.factorId||source.version!==child.version||source.username!==child.username)return false;
  if(!await mfa.validateReceipt(b.receipt,b.accountId,b.destination))return false;
  if(b.destination==='account'){
   if(typeof b.key!=='string'||!b.key.startsWith(ACCOUNT))return false;
   const session=parse(await redis.get(b.key));return !!session&&session.receipt===b.receipt&&session.username===child.username&&session.directoryId===b.directoryId;
  }
  if(typeof b.id!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(b.id)||typeof b.uid!=='string'||!/^[A-Za-z0-9_-]{1,128}$/.test(b.uid))return false;
  if(await redis.get('authsvc:revoked-session:'+b.id))return false;
  const session=parse(await redis.get('oidc:Session:'+b.id));
  return !!session&&session.uid===b.uid&&session.accountId===b.accountId&&await redis.get('authsvc:mfa:session:'+b.uid)===b.receipt&&await mfa.validateOidc(b.accountId,b.uid);
 }catch{return false}
}
function createBridge(deps){
 async function tryReuse(req,res,config,redis,mfa,provider,explicit=false){
  if(!config.mfa?.required||!mfa)return false;
  try{
   const cookies=deps.parseCookies(req);if(!explicit&&cookies['__Host-auth_admin_pause']==='1')return false;
   const sessionPolicy=await require('./session-controls.cjs').current(),preference=require('./session-controls.cjs').preferences(req,config),C=require('./session-policy-core.cjs');
   if(!sessionPolicy.policy.reuseEnabled||!preference.reuse||require('./session-controls.cjs').paused(req))return false;
   const candidates=[];
   if(token(cookies['__Host-auth_account'])){
    const key=ACCOUNT+deps.digest(cookies['__Host-auth_account']),s=parse(await redis.get(key));
    if(s&&token(s.receipt)&&await mfa.validateReceipt(s.receipt,s.username,'account')){
     const p=parse(await redis.get(RECEIPT+s.receipt));if(p&&!p.bridge&&!p.adminAction)candidates.push({p,verifiedAt:s.verifiedAt,b:{destination:'account',key,accountId:s.username,receipt:s.receipt,directoryId:s.directoryId},key});
    }
   }
   if(provider){
    const s=await provider.Session.get({req,res});
    if(s?.accountId&&s.uid&&s.jti&&Array.isArray(s.amr)&&s.amr.includes('ad')&&s.amr.includes('mfa')&&await mfa.validateOidc(s.accountId,s.uid)){
     const receipt=await redis.get('authsvc:mfa:session:'+s.uid),p=parse(await redis.get(RECEIPT+receipt));
     if(p&&!p.bridge&&!p.adminAction)candidates.push({p,verifiedAt:s.loginTs*1000,b:{destination:'oidc',accountId:s.accountId,receipt,id:s.jti,uid:s.uid},key:'oidc:Session:'+s.jti});
    }
   }
   for(let i=candidates.length-1;i>=0;i--)if(!C.canReuse(sessionPolicy.policy,preference,C.verificationTime(candidates[i].p,{loginTs:candidates[i].verifiedAt/1000})))candidates.splice(i,1);
   if(!candidates.length||new Set(candidates.map(c=>c.p.principalId)).size!==1)return false;
   const {p,b,key}=candidates[0],username=String(p.username||'').toLowerCase();
   if(!/^[a-z0-9._@-]{1,104}$/.test(username))return false;
   const ad=await deps.loadAdAdminState(config,username);
   if(!ad.ok||ad.disabled||ad.locked||ad.expired||!ad.directoryId||deps.principalId(config,ad.directoryId)!==p.principalId)return false;
   if(b.destination==='account'&&b.directoryId!==ad.directoryId)return false;
   const named=config.adminUsernames.includes(username),viaGroup=!named&&deps.groupsMatch(ad.memberOf,config.adminGroups||[]);
   if(!named&&!viaGroup)return false;
   const child={...p,accountId:username,destination:'admin',bridge:b};delete child.adminAction;
   if(!await validateParent(mfa,child,redis))return false;
   const ttl=Math.min(require('./signin-lifetime.cjs').SIGNIN_SECONDS,await redis.ttl(key),await redis.ttl(RECEIPT+b.receipt));if(!Number.isInteger(ttl)||ttl<1)return false;
   const id=deps.opaqueToken();await redis.set(RECEIPT+id,JSON.stringify(child),{EX:ttl});
   await deps.completeAdminLogin(req,res,config,redis,username,viaGroup,id);return true;
  }catch{return false}
 }
 return {tryReuse};
}
function defaults(){return createBridge({...require('./httputil'),...require('./mfa-crypto'),...require('./ldap'),...require('./admin-groups'),...require('./mfa'),...require('./admin-auth')})}
module.exports={createBridge,validateParent,tryReuse:(...args)=>defaults().tryReuse(...args)};
