'use strict';
const crypto=require('node:crypto'),C=require('./admin-operations-core.cjs');
const iso=v=>v?new Date(v).toISOString():null;
const AUTH_FILTER=`"action" IN ('LOGIN_SUCCESS','ADMIN_LOGIN_SUCCESS','ACCOUNT_LOGIN_SUCCESS','LOGIN_FAILED','ADMIN_LOGIN_FAILED','ACCOUNT_LOGIN_FAILED','PASSKEY_SIGNIN_FAILED','OIDC_GRANT_FAILED')`;
const SURFACE=`($4='all' OR ($4='application' AND "action" IN ('LOGIN_SUCCESS','LOGIN_FAILED','OIDC_GRANT_FAILED')) OR ($4='admin' AND "action" IN ('ADMIN_LOGIN_SUCCESS','ADMIN_LOGIN_FAILED')) OR ($4='account' AND "action" IN ('ACCOUNT_LOGIN_SUCCESS','ACCOUNT_LOGIN_FAILED')))`;
const TOTALS=`count(*) FILTER (WHERE "action" IN ('LOGIN_SUCCESS','ADMIN_LOGIN_SUCCESS','ACCOUNT_LOGIN_SUCCESS'))::int AS completed,
count(*) FILTER (WHERE "action" IN ('LOGIN_FAILED','ADMIN_LOGIN_FAILED','ACCOUNT_LOGIN_FAILED','PASSKEY_SIGNIN_FAILED'))::int AS failed,
count(*) FILTER (WHERE "action"='OIDC_GRANT_FAILED')::int AS grants,
count(*) FILTER (WHERE "action" IN ('LOGIN_SUCCESS','ADMIN_LOGIN_SUCCESS','ACCOUNT_LOGIN_SUCCESS') AND "riskLevel"='high')::int AS review`;
function ruleRow(r){return {id:r.id,version:r.version,name:r.name,metric:r.metric,threshold:Number(r.threshold),windowMinutes:r.window_minutes,holdMinutes:r.hold_minutes,severity:r.severity,enabled:r.enabled,email:r.email,repeatMinutes:r.repeat_minutes,minAttempts:r.min_attempts,snoozedUntil:iso(r.snoozed_until),state:r.state,since:iso(r.condition_since),evaluatedAt:iso(r.evaluated_at),value:r.last_value===null?null:Number(r.last_value),reason:r.reason,updatedAt:iso(r.updated_at),updatedBy:r.updated_by};}
function incidentRow(r){return {id:r.id,ruleId:r.rule_id,ruleVersion:r.rule_version,name:r.name,metric:r.metric,severity:r.severity,threshold:Number(r.threshold),windowMinutes:r.window_minutes,value:Number(r.observed_value),startedAt:iso(r.started_at),lastObservedAt:iso(r.last_observed_at),resolvedAt:iso(r.resolved_at),resolution:r.resolution,acknowledgedAt:iso(r.acknowledged_at),acknowledgedBy:r.acknowledged_by};}
class Store{
 constructor(db,enrich=d=>d){this.db=db;this.enrich=enrich;}
 async tx(fn){return this.db.$transaction(async t=>{await t.$executeRawUnsafe("SET LOCAL statement_timeout='2500ms'");await t.$executeRawUnsafe("SET LOCAL lock_timeout='1000ms'");return fn(t);},{maxWait:1500,timeout:8000});}
 async audit(t,actor,action,details,system=false){await t.auditLog.create({data:this.enrich({action,category:'operations',username:actor,actorType:system?'system':'admin',eventKind:system?'operational':'administrative',outcome:'success',success:true,details:JSON.stringify(details)})});}
 async history(o){return this.tx(async t=>{
  const start=new Date(o.start*1000).toISOString(),end=new Date(o.end*1000).toISOString();
  const rows=await t.$queryRawUnsafe(`SELECT floor(extract(epoch FROM "createdAt")/$3::int)*$3::int AS bucket,${TOTALS} FROM "AuditLog" WHERE "createdAt">=$1::timestamp AND "createdAt"<$2::timestamp AND ${AUTH_FILTER} AND ${SURFACE} GROUP BY 1 ORDER BY 1`,start,end,o.bucket,o.surface);
  const first=await t.$queryRawUnsafe(`SELECT min("createdAt") AS first FROM "AuditLog" WHERE ${AUTH_FILTER} AND ${SURFACE.replaceAll('$4','$1')}`,o.surface);
  const samples=await t.$queryRawUnsafe(`SELECT DISTINCT ON (floor(extract(epoch FROM bucket)/$3::int)) floor(extract(epoch FROM bucket)/$3::int)*$3::int AS bucket,sessions,observed_at FROM "AuthOperationalSample" WHERE observed_at>=$1::timestamptz AND observed_at<=$2::timestamptz ORDER BY floor(extract(epoch FROM bucket)/$3::int),observed_at DESC`,start,end,o.bucket);
  const sampleStart=await t.$queryRawUnsafe('SELECT min(observed_at) AS first FROM "AuthOperationalSample"');
  return {generatedAt:new Date().toISOString(),range:o.range,surface:o.surface,start,end,bucketSeconds:o.bucket,firstRecordedAt:iso(first[0]?.first),firstSessionSampleAt:iso(sampleStart[0]?.first),buckets:C.chartBuckets(rows,samples,o,first[0]?.first)};
 });}
 async counts(minutes,now){return this.tx(async t=>{
  const start=new Date(now.getTime()-minutes*60000).toISOString(),end=now.toISOString();
  const rows=await t.$queryRawUnsafe(`SELECT ${TOTALS} FROM "AuditLog" WHERE "createdAt">=$1::timestamp AND "createdAt"<=$2::timestamp AND ${AUTH_FILTER}`,start,end);
  const bucket=new Date(Math.floor(now.getTime()/60000)*60000),from=new Date(bucket.getTime()-minutes*60000);
  const samples=await t.$queryRawUnsafe('SELECT errors_delta,interval_start,observed_at FROM "AuthOperationalSample" WHERE bucket>$1::timestamptz AND bucket<=$2::timestamptz ORDER BY bucket',from.toISOString(),bucket.toISOString());
  const known=samples.length===minutes&&samples.every(r=>r.errors_delta!==null&&r.interval_start&&new Date(r.observed_at)-new Date(r.interval_start)<=90000);
  return {...rows[0],collectionKnown:known,collectionErrors:known?samples.reduce((n,r)=>n+Number(r.errors_delta),0):null};
 });}
 async collect(sample){return this.tx(async t=>{
  const [previous]=await t.$queryRawUnsafe('SELECT * FROM "AuthOperationalSample" ORDER BY bucket DESC LIMIT 1');
  const continuous=previous&&previous.instance_id===sample.instanceId&&new Date(sample.at)-new Date(previous.observed_at)<=90000&&sample.errors>=Number(previous.errors_total);
  const delta=continuous?sample.errors-Number(previous.errors_total):null;
  const rows=await t.$queryRawUnsafe('INSERT INTO "AuthOperationalSample"(bucket,observed_at,instance_id,sessions,errors_total,errors_delta,interval_start) VALUES($1::timestamptz,$2::timestamptz,$3,$4,$5::bigint,$6::bigint,$7::timestamptz) ON CONFLICT(bucket) DO NOTHING RETURNING bucket',new Date(Math.floor(new Date(sample.at).getTime()/60000)*60000).toISOString(),sample.at,sample.instanceId,sample.sessions,sample.errors,delta,continuous?iso(previous.observed_at):null);
  return rows.length===1;
 });}
 async snapshot(){return this.tx(async t=>{
  const rules=await t.$queryRawUnsafe('SELECT * FROM "AuthAlertRule" ORDER BY created_at,id LIMIT 50');
  const incidents=await t.$queryRawUnsafe('SELECT * FROM "AuthAlertIncident" WHERE resolved_at IS NULL ORDER BY started_at DESC,id DESC LIMIT 50');
  const samples=await t.$queryRawUnsafe('SELECT observed_at FROM "AuthOperationalSample" ORDER BY bucket DESC LIMIT 1');
  const delivery=await t.$queryRawUnsafe('SELECT id,incident_id,kind,state,attempts,due_at,sent_at,error_code FROM "AuthAlertDelivery" ORDER BY due_at DESC,id DESC LIMIT 20');
  return {generatedAt:new Date().toISOString(),rules:rules.map(ruleRow),incidents:incidents.map(incidentRow),lastCollectedAt:iso(samples[0]?.observed_at),delivery:delivery.map(r=>({...r,due_at:iso(r.due_at),sent_at:iso(r.sent_at)}))};
 });}
 async historyIncidents(cursor){return this.tx(async t=>{
  const since=new Date(Date.now()-180*86400000).toISOString(),at=cursor?.at||new Date(Date.now()+1000).toISOString(),id=cursor?.id||'ffffffff-ffff-ffff-ffff-ffffffffffff';
  const rows=await t.$queryRawUnsafe('SELECT * FROM "AuthAlertIncident" WHERE started_at>=$1::timestamptz AND (started_at,id)<($2::timestamptz,$3::uuid) ORDER BY started_at DESC,id DESC LIMIT 26',since,at,id);
  const shown=rows.slice(0,25),last=shown.at(-1);return {incidents:shown.map(incidentRow),next:rows.length>25?{at:iso(last.started_at),id:last.id}:null};
 });}
 async save(id,rule,actor){return this.tx(async t=>{
  await t.$queryRawUnsafe('SELECT pg_advisory_xact_lock(20261027,104)::text');
  const values=[rule.name,rule.metric,rule.threshold,rule.windowMinutes,rule.holdMinutes,rule.severity,rule.enabled,rule.email,rule.repeatMinutes,rule.minAttempts,actor];
  if(!id){const [count]=await t.$queryRawUnsafe('SELECT count(*)::int AS n FROM "AuthAlertRule"');if(count.n>=50)throw new C.InputError('The 50-rule limit has been reached. Edit or disable an existing rule.',409);id=crypto.randomUUID();await t.$executeRawUnsafe('INSERT INTO "AuthAlertRule"(name,metric,threshold,window_minutes,hold_minutes,severity,enabled,email,repeat_minutes,min_attempts,updated_by,id,state) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12::uuid,$13)',...values,id,rule.enabled?'unknown':'disabled');}
  else{const [old]=await t.$queryRawUnsafe('SELECT * FROM "AuthAlertRule" WHERE id=$1::uuid FOR UPDATE',id);if(!old)throw new C.InputError('Rule not found.',404);if(old.version!==rule.version)throw new C.InputError('This rule changed. Reload it before saving.',409);
   await t.$executeRawUnsafe('UPDATE "AuthAlertIncident" SET resolved_at=now(),resolution=$2 WHERE rule_id=$1::uuid AND resolved_at IS NULL',id,rule.enabled?'rule_changed':'rule_disabled');
   await t.$executeRawUnsafe('UPDATE "AuthAlertDelivery" d SET state=\'cancelled\' FROM "AuthAlertIncident" i WHERE d.incident_id=i.id AND i.rule_id=$1::uuid AND d.state=\'pending\'',id);
   await t.$executeRawUnsafe('UPDATE "AuthAlertRule" SET name=$1,metric=$2,threshold=$3,window_minutes=$4,hold_minutes=$5,severity=$6,enabled=$7,email=$8,repeat_minutes=$9,min_attempts=$10,updated_by=$11,version=version+1,updated_at=now(),state=$13,condition_since=NULL,evaluated_at=NULL,last_value=NULL,reason=NULL WHERE id=$12::uuid',...values,id,rule.enabled?'unknown':'disabled');
  }
  await this.audit(t,actor,'AUTH_ALERT_RULE_SAVED',{ruleId:id,...rule});return {id};
 });}
 async acknowledge(id,version,actor){return this.tx(async t=>{
  const [row]=await t.$queryRawUnsafe('SELECT i.id,r.version,i.resolved_at FROM "AuthAlertIncident" i JOIN "AuthAlertRule" r ON r.id=i.rule_id WHERE i.id=$1::uuid FOR UPDATE OF i,r',id);
  if(!row||row.resolved_at)throw new C.InputError('This incident is no longer active.',409);if(row.version!==version)throw new C.InputError('The rule changed. Refresh before acknowledging.',409);
  await t.$executeRawUnsafe('UPDATE "AuthAlertIncident" SET acknowledged_at=now(),acknowledged_by=$2 WHERE id=$1::uuid',id,actor);
  await t.$executeRawUnsafe('UPDATE "AuthAlertDelivery" SET state=\'cancelled\' WHERE incident_id=$1::uuid AND state=\'pending\' AND kind<>\'resolved\'',id);
  await this.audit(t,actor,'AUTH_ALERT_ACKNOWLEDGED',{incidentId:id});return {ok:true};
 });}
 async snooze(id,version,minutes,actor){return this.tx(async t=>{
  const [row]=await t.$queryRawUnsafe('SELECT version FROM "AuthAlertRule" WHERE id=$1::uuid FOR UPDATE',id);if(!row||row.version!==version)throw new C.InputError('The rule changed. Refresh before snoozing.',409);
  const until=minutes?new Date(Date.now()+minutes*60000).toISOString():null;
  await t.$executeRawUnsafe('UPDATE "AuthAlertRule" SET snoozed_until=$2::timestamptz,version=version+1,updated_at=now(),updated_by=$3 WHERE id=$1::uuid',id,until,actor);
  await this.audit(t,actor,'AUTH_ALERT_SNOOZE_CHANGED',{ruleId:id,until});return {ok:true};
 });}
 async queue(t,incident,kind,sequence=0,due=new Date()) {await t.$executeRawUnsafe('INSERT INTO "AuthAlertDelivery"(id,incident_id,kind,sequence,due_at) VALUES($1::uuid,$2::uuid,$3,$4,$5::timestamptz) ON CONFLICT(incident_id,kind,sequence) DO NOTHING',crypto.randomUUID(),incident,kind,sequence,due.toISOString());}
 async tickRule(observed,reading,now){return this.tx(async t=>{
  const [raw]=await t.$queryRawUnsafe('SELECT * FROM "AuthAlertRule" WHERE id=$1::uuid FOR UPDATE',observed.id);if(!raw||raw.version!==observed.version)return;
  const rule=ruleRow(raw),[open]=await t.$queryRawUnsafe('SELECT * FROM "AuthAlertIncident" WHERE rule_id=$1::uuid AND resolved_at IS NULL FOR UPDATE',rule.id);
  const next=C.evaluate(rule,reading,{since:rule.since,evaluatedAt:rule.evaluatedAt,incidentId:open?.id},now);
  let incident=open;
  if(next.transition==='firing'){
   incident={id:crypto.randomUUID()};await t.$executeRawUnsafe('INSERT INTO "AuthAlertIncident"(id,rule_id,rule_version,name,metric,severity,threshold,window_minutes,observed_value,started_at,last_observed_at) VALUES($1::uuid,$2::uuid,$3,$4,$5,$6,$7,$8,$9,$10::timestamptz,$10::timestamptz)',incident.id,rule.id,rule.version,rule.name,rule.metric,rule.severity,rule.threshold,rule.windowMinutes,next.value,now.toISOString());
   if(rule.email)await this.queue(t,incident.id,'firing',0,rule.snoozedUntil?new Date(Math.max(now.getTime(),new Date(rule.snoozedUntil).getTime())):now);
   await this.audit(t,'auth-operations','AUTH_ALERT_FIRING',{ruleId:rule.id,incidentId:incident.id,value:next.value},true);
  }else if(next.transition==='resolved'&&open){
   await t.$executeRawUnsafe('UPDATE "AuthAlertIncident" SET resolved_at=$2::timestamptz,resolution=$3 WHERE id=$1::uuid',open.id,now.toISOString(),next.reason);
   await t.$executeRawUnsafe('UPDATE "AuthAlertDelivery" SET state=\'cancelled\' WHERE incident_id=$1::uuid AND state=\'pending\' AND kind<>\'resolved\'',open.id);
   const sent=await t.$queryRawUnsafe('SELECT id FROM "AuthAlertDelivery" WHERE incident_id=$1::uuid AND state=\'sent\' LIMIT 1',open.id);if(rule.email&&rule.enabled&&sent.length)await this.queue(t,open.id,'resolved');
   await this.audit(t,'auth-operations','AUTH_ALERT_RECOVERED',{ruleId:rule.id,incidentId:open.id},true);
  }else if(open&&next.status==='firing'){
   await t.$executeRawUnsafe('UPDATE "AuthAlertIncident" SET observed_value=$2,last_observed_at=$3::timestamptz WHERE id=$1::uuid',open.id,next.value,now.toISOString());
   if(rule.email&&!open.acknowledged_at&&(!rule.snoozedUntil||new Date(rule.snoozedUntil)<=now)){
    const [last]=await t.$queryRawUnsafe('SELECT max(sent_at) AS at FROM "AuthAlertDelivery" WHERE incident_id=$1::uuid AND state=\'sent\' AND kind IN (\'firing\',\'reminder\')',open.id);
    if(last?.at&&now-new Date(last.at)>=rule.repeatMinutes*60000)await this.queue(t,open.id,'reminder',Math.floor(now.getTime()/(rule.repeatMinutes*60000)));
   }
  }
  await t.$executeRawUnsafe('UPDATE "AuthAlertRule" SET state=$2,condition_since=$3::timestamptz,evaluated_at=$4::timestamptz,last_value=$5,reason=$6 WHERE id=$1::uuid',rule.id,next.status,next.since,now.toISOString(),next.value,next.reason);
 });}
 async queueTest(actor){return this.tx(async t=>{await t.$queryRawUnsafe('SELECT pg_advisory_xact_lock(20261027,105)::text');const [count]=await t.$queryRawUnsafe('SELECT count(*)::int AS n FROM "AuthAlertDelivery" WHERE kind=\'test\' AND due_at>now()-interval \'1 minute\'');if(count.n)throw new C.InputError('Wait one minute between delivery tests.',429);await this.queue(t,null,'test');await this.audit(t,actor,'AUTH_ALERT_DELIVERY_TEST_REQUESTED',{});return {ok:true};});}
 async claimDelivery(now){return this.tx(async t=>{
  const token=crypto.randomUUID();const [event]=await t.$queryRawUnsafe('WITH picked AS (SELECT id FROM "AuthAlertDelivery" WHERE (state=\'pending\' AND due_at<=$1::timestamptz) OR (state=\'leased\' AND lease_until<$1::timestamptz) ORDER BY due_at,id FOR UPDATE SKIP LOCKED LIMIT 1) UPDATE "AuthAlertDelivery" d SET state=\'leased\',lease_until=$1::timestamptz+interval \'120 seconds\',lease_token=$2::uuid FROM picked WHERE d.id=picked.id RETURNING d.*',now.toISOString(),token);if(!event)return null;
  const [detail]=event.incident_id?await t.$queryRawUnsafe('SELECT i.*,r.enabled,r.email,r.snoozed_until FROM "AuthAlertIncident" i JOIN "AuthAlertRule" r ON r.id=i.rule_id WHERE i.id=$1::uuid',event.incident_id):[];
  return {...event,detail:detail?{...incidentRow(detail),enabled:detail.enabled,email:detail.email,snoozedUntil:iso(detail.snoozed_until)}:null};
 });}
 async beginAttempt(event){return this.tx(async t=>{const [row]=await t.$queryRawUnsafe('UPDATE "AuthAlertDelivery" SET attempts=attempts+1 WHERE id=$1::uuid AND lease_token=$2::uuid AND state=\'leased\' RETURNING attempts',event.id,event.lease_token);return row?.attempts||null;});}
 async finishDelivery(event,state,error=null,due=null){return this.tx(async t=>{
  const updated=await t.$executeRawUnsafe('UPDATE "AuthAlertDelivery" SET state=$3,sent_at=CASE WHEN $3=\'sent\' THEN now() ELSE sent_at END,error_code=$4,due_at=COALESCE($5::timestamptz,due_at),lease_until=NULL,lease_token=NULL WHERE id=$1::uuid AND lease_token=$2::uuid AND state=\'leased\'',event.id,event.lease_token,state,error,due?.toISOString()||null);
  if(updated===1&&state==='sent'&&event.incident_id&&['firing','reminder'].includes(event.kind)){
   const [r]=await t.$queryRawUnsafe('SELECT i.resolved_at,i.resolution,r.enabled,r.email FROM "AuthAlertIncident" i JOIN "AuthAlertRule" r ON r.id=i.rule_id WHERE i.id=$1::uuid',event.incident_id);if(r?.resolved_at&&r.resolution==='condition_cleared'&&r.enabled&&r.email)await this.queue(t,event.incident_id,'resolved');
  }
 });}
 async retryDelivery(id,actor){return this.tx(async t=>{const n=await t.$executeRawUnsafe('UPDATE "AuthAlertDelivery" SET state=\'pending\',attempts=0,due_at=now(),error_code=NULL WHERE id=$1::uuid AND state=\'failed\'',id);if(n!==1)throw new C.InputError('Only a failed delivery can be retried.',409);await this.audit(t,actor,'AUTH_ALERT_DELIVERY_RETRY',{deliveryId:id});return {ok:true};});}
 async prune(){return this.tx(async t=>{await t.$executeRawUnsafe('DELETE FROM "AuthOperationalSample" WHERE bucket IN (SELECT bucket FROM "AuthOperationalSample" WHERE bucket<now()-interval \'90 days\' ORDER BY bucket LIMIT 1000)');await t.$executeRawUnsafe('DELETE FROM "AuthAlertIncident" WHERE id IN (SELECT id FROM "AuthAlertIncident" WHERE resolved_at<now()-interval \'180 days\' ORDER BY resolved_at LIMIT 100)');await t.$executeRawUnsafe('DELETE FROM "AuthAlertDelivery" WHERE id IN (SELECT id FROM "AuthAlertDelivery" WHERE incident_id IS NULL AND due_at<now()-interval \'180 days\' LIMIT 100)');});}
}
module.exports={Store,ruleRow,incidentRow};
