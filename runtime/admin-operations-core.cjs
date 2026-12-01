'use strict';
const METRICS=Object.freeze({
 failed_signins:{label:'Failed sign-ins',unit:'events'},
 failure_rate:{label:'Sign-in failure rate',unit:'percent'},
 grant_failures:{label:'Grant and token failures',unit:'events'},
 high_risk_signins:{label:'Sign-ins to review',unit:'events'},
 collection_failures:{label:'Collection errors',unit:'errors'}
});
const SUCCESS=['LOGIN_SUCCESS','ADMIN_LOGIN_SUCCESS','ACCOUNT_LOGIN_SUCCESS'];
const FAILED=['LOGIN_FAILED','ADMIN_LOGIN_FAILED','ACCOUNT_LOGIN_FAILED','PASSKEY_SIGNIN_FAILED'];
const RANGES=Object.freeze({'24h':{seconds:86400,bucket:900},'7d':{seconds:604800,bucket:3600},'30d':{seconds:2592000,bucket:86400}});
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/i;
class InputError extends Error{constructor(message,status=400){super(message);this.status=status;}}
function integer(value,min,max,label){if(!Number.isSafeInteger(value)||value<min||value>max)throw new InputError(label+' is outside its allowed range.');return value;}
function object(value,allowed){if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(key=>!allowed.includes(key)))throw new InputError('Unexpected request fields.');}
function validateRule(value,updating=false,emailAvailable=false){
 object(value,['name','metric','threshold','windowMinutes','holdMinutes','severity','enabled','email','repeatMinutes','minAttempts','version']);
 if(typeof value.name!=='string'||!value.name.trim()||value.name.trim().length>80||/[\x00-\x1f\x7f]/.test(value.name))throw new InputError('Use a rule name of 1–80 characters.');
 if(!Object.hasOwn(METRICS,value.metric))throw new InputError('Choose a supported metric.');
 if(![5,15,60].includes(value.windowMinutes)||![0,2,5,10].includes(value.holdMinutes)||!['warning','critical'].includes(value.severity)||![60,360,1440].includes(value.repeatMinutes))throw new InputError('Choose the listed window, hold, severity and repeat options.');
 if(typeof value.enabled!=='boolean'||typeof value.email!=='boolean')throw new InputError('Enabled and email must be explicit choices.');
 if(value.email&&value.enabled&&!emailAvailable)throw new InputError('Email delivery is not configured. In-Admin alerts remain available.');
 const threshold=integer(value.threshold,1,value.metric==='failure_rate'?100:100000,'Threshold');
 const minAttempts=value.metric==='failure_rate'?integer(value.minAttempts,5,1000,'Minimum attempts'):null;
 if(value.metric!=='failure_rate'&&value.minAttempts!==null&&value.minAttempts!==undefined)throw new InputError('Minimum attempts applies only to a failure-rate rule.');
 if(updating)integer(value.version,1,2147483646,'Rule version');else if(value.version!==undefined)throw new InputError('A new rule has no version.');
 return {name:value.name.trim(),metric:value.metric,threshold,windowMinutes:value.windowMinutes,holdMinutes:value.holdMinutes,severity:value.severity,enabled:value.enabled,email:value.email,repeatMinutes:value.repeatMinutes,minAttempts,...(updating?{version:value.version}:{})};
}
function historyOptions(params,now=new Date()){
 for(const key of params.keys())if(!['range','surface'].includes(key)||params.getAll(key).length!==1)throw new InputError('Invalid history filter.');
 const range=params.get('range')||'24h',surface=params.get('surface')||'all';
 if(!Object.hasOwn(RANGES,range)||!['all','application','admin','account'].includes(surface))throw new InputError('Choose a listed time range and sign-in surface.');
 const spec=RANGES[range],end=Math.floor(now.getTime()/1000),start=end-spec.seconds;
 return {range,surface,start,end,bucket:spec.bucket};
}
function chartBuckets(rows,samples,options,firstRecordedAt){
 const byTime=new Map(rows.map(row=>[Number(row.bucket),row]));const sessionByTime=new Map(samples.map(row=>[Number(row.bucket),row]));const first=firstRecordedAt?new Date(firstRecordedAt).getTime()/1000:null,result=[];
 for(let at=Math.floor(options.start/options.bucket)*options.bucket;at<=options.end;at+=options.bucket){const row=byTime.get(at),sample=sessionByTime.get(at);const known=first!==null&&at+options.bucket>first;result.push({at:new Date(at*1000).toISOString(),completed:known?Number(row?.completed||0):null,failed:known?Number(row?.failed||0):null,grants:known?Number(row?.grants||0):null,review:known?Number(row?.review||0):null,sessions:sample?.sessions===null||!sample?null:Number(sample.sessions),sessionObservedAt:sample?.observed_at?new Date(sample.observed_at).toISOString():null});}
 return result;
}
function evaluate(rule,reading,previous,now=new Date()){
 const at=now.getTime(),old=previous||{},last=old.evaluatedAt?new Date(old.evaluatedAt).getTime():0;
 if(!rule.enabled)return {status:'disabled',since:null,value:null,transition:old.incidentId?'resolved':null,reason:'rule_disabled'};
 if(!reading||!Number.isFinite(reading.value)||reading.known!==true)return {status:'unknown',since:null,value:null,transition:null,reason:reading?.reason||'source_unavailable'};
 if(reading.value<rule.threshold)return {status:'normal',since:null,value:reading.value,transition:old.incidentId?'resolved':null,reason:'condition_cleared'};
 const continuous=last<=at&&at-last<=150000,prior=old.since?new Date(old.since).getTime():NaN;
 const since=continuous&&Number.isFinite(prior)&&prior<=at?prior:at;
 const firing=!!old.incidentId||at-since>=rule.holdMinutes*60000;
 return {status:firing?'firing':'pending',since:new Date(since).toISOString(),value:reading.value,transition:firing&&!old.incidentId?'firing':null,reason:'threshold_met'};
}
function metricReading(rule,counts){
 if(!counts)return {known:false,value:null,reason:'source_unavailable'};
 if(rule.metric==='collection_failures')return counts.collectionKnown?{known:true,value:counts.collectionErrors}:{known:false,value:null,reason:'collection_warming_or_gap'};
 const completed=Number(counts.completed||0),failed=Number(counts.failed||0),attempts=completed+failed;
 if(rule.metric==='failure_rate')return attempts>=rule.minAttempts?{known:true,value:Math.round(failed/attempts*10000)/100}:{known:false,value:null,reason:'too_few_attempts'};
 return {known:true,value:rule.metric==='failed_signins'?failed:rule.metric==='grant_failures'?Number(counts.grants||0):Number(counts.review||0)};
}
module.exports={METRICS,SUCCESS,FAILED,RANGES,UUID,InputError,integer,object,validateRule,historyOptions,chartBuckets,evaluate,metricReading};
