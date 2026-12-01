'use strict';
const { displayName } = require('../lib/instance.cjs');
const crypto=require('node:crypto'),C=require('./admin-operations-core.cjs'),{Store}=require('./admin-operations-store.cjs');
let runtimeInstance=null;
function runtime(){if(!runtimeInstance){const evidence=require('./request-observability');runtimeInstance={store:new Store(require('./db').prisma,evidence.enrichAuditData),counters:evidence.observabilityCounters,sessions:require('./session-store').listActiveSessions,clone:require('./clone-safety').isProductionCloneReadOnly};}return runtimeInstance;}
function emailRoute(config,env=process.env){
 const to=env.AUTH_ADMIN_ALERT_EMAIL_TO;
 if(!to)return null;
 // Delivery targets and credentials come only from operator configuration.
 if(!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(to)||!env.AUTH_ADMIN_ALERT_MAIL||env.AUTH_ADMIN_ALERT_MAIL.length>32768)return null;
 let mail;try{mail=JSON.parse(env.AUTH_ADMIN_ALERT_MAIL);}catch{return null;}
 if(!mail||typeof mail.host!=='string'||!mail.host||mail.servername!==mail.host||typeof mail.user!=='string'||!mail.user||/[\r\n]/.test(mail.user)||typeof mail.password!=='string'||!mail.password||typeof mail.from!=='string'||!/^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]+$/.test(mail.from)||typeof mail.ca!=='string'||!mail.ca.includes('-----BEGIN CERTIFICATE-----'))return null;
 // Dedicated operational delivery never enables or inherits MFA recovery mail.
 return {to,mail};
}
function deliveryDecision(event,now){
 if(event.kind==='test')return {action:'send'};
 const d=event.detail;
 if(!d||!d.enabled||!d.email)return {action:'cancel'};
 if(event.kind==='resolved'&&(!d.resolvedAt||d.resolution!=='condition_cleared'))return {action:'cancel'};
 if(event.kind!=='resolved'&&(d.resolvedAt||d.acknowledgedAt))return {action:'cancel'};
 if(d.snoozedUntil&&new Date(d.snoozedUntil)>now)return {action:'defer',due:new Date(d.snoozedUntil)};
 return {action:'send'};
}
async function sendEmail(route,event,issuer){
 const mail=route.mail,nodemailer=require('nodemailer');
 const transport=nodemailer.createTransport({host:mail.host,port:587,secure:false,requireTLS:true,tls:{rejectUnauthorized:true,servername:mail.servername,ca:mail.ca,minVersion:'TLSv1.2'},auth:{user:mail.user,pass:mail.password},connectionTimeout:10000,greetingTimeout:10000,socketTimeout:15000,dnsTimeout:10000,disableFileAccess:true,disableUrlAccess:true,logger:false,debug:false});
 const test=event.kind==='test',d=event.detail,label=test?'Delivery test':event.kind==='resolved'?'Recovered':event.kind==='reminder'?'Reminder':'Alert';
 const name=test?'Auth alert delivery test':d.name;
 const text=test?('This is a delivery test for ' + displayName + '. No alert condition or outage is being reported.'):`${d.name}\n${C.METRICS[d.metric]?.label||d.metric}: ${d.value}; threshold ${d.threshold}, window ${d.windowMinutes} minutes.\nSeverity: ${d.severity}.\nStarted: ${d.startedAt}.${d.resolvedAt?'\nRecovered: '+d.resolvedAt:''}\n\nThis is recorded operational evidence. It does not change sign-in permissions.`;
 try{const result=await transport.sendMail({from:mail.from,to:route.to,messageId:`<auth-alert-${event.id}@${new URL(issuer).hostname}>`,subject:`[${displayName}] ${label}: ${name}`,text:text+'\n\n'+new URL('/admin#alerts',issuer).href});if(result.accepted?.length!==1||result.rejected?.length)throw Error('delivery_not_accepted');}
 finally{transport.close();}
}
async function dispatch(store,route,issuer,now=new Date(),send=sendEmail){
 if(!route)return 0;
 let sent=0;
 for(let i=0;i<3;i++){
  const event=await store.claimDelivery(now);if(!event)break;
  const decision=deliveryDecision(event,now);
  if(decision.action==='cancel'){await store.finishDelivery(event,'cancelled');continue;}
  if(decision.action==='defer'){await store.finishDelivery(event,'pending',null,decision.due);continue;}
  const attempts=await store.beginAttempt(event);if(!attempts)continue;
  try{await send(route,event,issuer);await store.finishDelivery(event,'sent');sent++;}
  catch{const due=new Date(now.getTime()+Math.min(60,2**Math.min(attempts-1,6))*60000);await store.finishDelivery(event,attempts>=10?'failed':'pending','delivery_unavailable',due);}
 }
 return sent;
}
function createService(deps){
 const cache=new Map(),pending=new Map();let snapshot=null,snapshotAt=0,busy=false,lastError=null;
 const instanceId=crypto.randomUUID();
 function clear(){snapshot=null;snapshotAt=0;}
 async function history(options){
  const key=options.range+':'+options.surface,now=Date.now(),saved=cache.get(key);if(saved&&now-saved.at<30000)return saved.value;
  if(pending.has(key))return pending.get(key);if(pending.size>=2)throw new C.InputError('Charts are refreshing. Try again shortly.',429);
  const work=deps.store.history(options).then(value=>{cache.set(key,{at:Date.now(),value});return value;}).finally(()=>pending.delete(key));pending.set(key,work);return work;
 }
 async function alerts(config,force=false){if(!force&&snapshot&&Date.now()-snapshotAt<10000)return snapshot;const value=await deps.store.snapshot();snapshot={...value,metrics:C.METRICS,email:{available:!!emailRoute(config,deps.env),recipient:emailRoute(config,deps.env)?.to||null},collector:{lastError,intervalSeconds:60}};snapshotAt=Date.now();return snapshot;}
 async function tick(config,redis,now=new Date()){
  if(busy||deps.clone())return;busy=true;
  try{
   const bucket=Math.floor(now.getTime()/60000),lock=await redis.set('authsvc:operations:minute:'+bucket,instanceId,{NX:true,EX:180});if(!lock)return;
   let sessions=null;try{const value=await deps.sessions(redis);sessions=Number.isSafeInteger(value.aggregates?.totalSessions)?value.aggregates.totalSessions:null;}catch{}
   const counters=deps.counters(),errors=counters.auditWriteFailures+counters.authorizationWriteFailures;
   if(!Number.isSafeInteger(errors)||errors<0)throw Error('counter_unavailable');
   await deps.store.collect({at:now.toISOString(),instanceId,sessions,errors});
   const state=await deps.store.snapshot(),counts=new Map();
   for(const rule of state.rules){if(!rule.enabled)continue;if(!counts.has(rule.windowMinutes)){try{counts.set(rule.windowMinutes,await deps.store.counts(rule.windowMinutes,now));}catch{counts.set(rule.windowMinutes,null);}}
    await deps.store.tickRule(rule,C.metricReading(rule,counts.get(rule.windowMinutes)),now);
   }
   await dispatch(deps.store,emailRoute(config,deps.env),config.issuer,now,deps.send||sendEmail);
   if(bucket%60===0)await deps.store.prune();
   lastError=null;clear();
  }catch{lastError='collection_or_delivery_unavailable';clear();}
  finally{busy=false;}
 }
 return {history,alerts,tick,clear};
}
let service=null;
function active(){if(!service)service=createService(runtime());return service;}
function start(config,redis){
 const deps=runtime();if(deps.clone())return {stop(){}};
 // No work is added to the sign-in request path. Failure only degrades these
 // operational features; it cannot grant, deny or mutate an identity session.
 const task=()=>active().tick(config,redis).catch(()=>{}),timer=setInterval(task,60000);timer.unref();const initial=setTimeout(task,1000);initial.unref();return {stop(){clearInterval(timer);clearTimeout(initial);}};
}
function parseCursor(raw){if(!raw)return null;if(!/^[A-Za-z0-9_-]{1,180}$/.test(raw))throw new C.InputError('Invalid history cursor.');let value;try{value=JSON.parse(Buffer.from(raw,'base64url').toString());}catch{throw new C.InputError('Invalid history cursor.');}if(!value||!C.UUID.test(value.id)||typeof value.at!=='string'||!Number.isFinite(Date.parse(value.at))||new Date(value.at).toISOString()!==value.at||Date.parse(value.at)>Date.now()+1000)throw new C.InputError('Invalid history cursor.');return value;}
function send(res,status,value){res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(value));}
async function handle(req,res,path,principal,config,redis,readBody,provided){
 if(!path.startsWith('operations/'))return false;
 const deps=provided||runtime(),svc=provided?.service||active(),method=req.method||'GET';
 try{
  if(!principal||typeof principal.username!=='string'||!principal.sessionId)throw new C.InputError('Administrator session required.',403);
  if(method!=='GET'&&(!config.mfa?.required||!redis||principal.authMethod!=='ad'||deps.clone()))throw new C.InputError('A verified directory administrator and MFA are required.',403);
  const params=new URL(req.url||'/',config.issuer).searchParams;
  if(method==='GET'&&path==='operations/history'){send(res,200,await svc.history(C.historyOptions(params)));return true;}
  if(method==='GET'&&path==='operations/alerts'){send(res,200,await svc.alerts(config));return true;}
  if(method==='GET'&&path==='operations/incidents'){const result=await deps.store.historyIncidents(parseCursor(params.get('cursor')));send(res,200,{incidents:result.incidents,nextCursor:result.next?Buffer.from(JSON.stringify(result.next)).toString('base64url'):null});return true;}
  if(method==='GET'&&path==='operations/preview'){
   const metric=params.get('metric'),windowMinutes=Number(params.get('windowMinutes'));if(!Object.hasOwn(C.METRICS,metric)||![5,15,60].includes(windowMinutes))throw new C.InputError('Choose a listed metric and window.');
   const minAttempts=metric==='failure_rate'?C.integer(Number(params.get('minAttempts')),5,1000,'Minimum attempts'):null;
   send(res,200,{generatedAt:new Date().toISOString(),...C.metricReading({metric,minAttempts},await deps.store.counts(windowMinutes,new Date()))});return true;
  }
  const rule=/^operations\/rules(?:\/([a-f0-9-]{36}))?$/.exec(path),ack=/^operations\/incidents\/([a-f0-9-]{36})\/acknowledge$/.exec(path),snooze=/^operations\/rules\/([a-f0-9-]{36})\/snooze$/.exec(path),retry=/^operations\/delivery\/([a-f0-9-]{36})\/retry$/.exec(path);
  let result;
  if(rule&&((method==='POST'&&!rule[1])||(method==='PUT'&&rule[1]))){if(rule[1]&&!C.UUID.test(rule[1]))throw new C.InputError('Invalid rule ID.');const body=C.validateRule(await readBody(req),!!rule[1],!!emailRoute(config,deps.env));result=await deps.store.save(rule[1]||null,body,principal.username);}
  else if(method==='POST'&&ack&&C.UUID.test(ack[1])){const body=await readBody(req);C.object(body,['version']);result=await deps.store.acknowledge(ack[1],C.integer(body.version,1,2147483647,'Rule version'),principal.username);}
  else if(method==='POST'&&snooze&&C.UUID.test(snooze[1])){const body=await readBody(req);C.object(body,['version','minutes']);if(![0,15,60,240].includes(body.minutes))throw new C.InputError('Choose a listed snooze duration.');result=await deps.store.snooze(snooze[1],C.integer(body.version,1,2147483647,'Rule version'),body.minutes,principal.username);}
  else if(method==='POST'&&path==='operations/delivery/test'){C.object(await readBody(req),[]);if(!emailRoute(config,deps.env))throw new C.InputError('Email delivery is not configured.');result=await deps.store.queueTest(principal.username);}
  else if(method==='POST'&&retry&&C.UUID.test(retry[1])){C.object(await readBody(req),[]);if(!emailRoute(config,deps.env))throw new C.InputError('Email delivery is not configured.');result=await deps.store.retryDelivery(retry[1],principal.username);}
  else throw new C.InputError('Operation not found.',404);
  svc.clear();send(res,200,result);return true;
 }catch(error){send(res,error instanceof C.InputError?error.status:503,{error:error instanceof C.InputError?error.message:'Operational data is unavailable. No successful policy change is being reported.'});return true;}
}
module.exports={handle,start,createService,emailRoute,deliveryDecision,dispatch,parseCursor,sendEmail};
