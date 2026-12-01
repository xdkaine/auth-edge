'use strict';
const { displayName } = require('../lib/instance.cjs');
const TASKS=[
 ['session-controls','Sign-in & sessions','Configure remembered sign-ins and verification intervals','settings','remember keep signed in session configuration authentication verify timeout',false,'Sign-in & sessions'],
 ['history','History','Sign-in trends and sampled sessions','history','historical charts metrics timeline statistics dashboard',false,null,true],
 ['alerts','Alert rules','Thresholds, active alerts and notifications','alerts','monitoring alerts alarm snooze acknowledge incident',false,null,true],
 ['people','Find a person','Search accounts and manage a person','users','people users username email directory account',false,'people',true],
 ['applications','Find an application','Search connected applications','clients','applications clients services registration',false,'applications',true],
 ['sessions','Sessions','Review sessions and sign-out options','sessions','sessions login logout revoke active signed in',false,null,true],
 ['settings','Settings','Find management and service settings','settings','settings configuration preferences',false,null,true],
 ['person-methods','Manage sign-in methods','Choose a person to manage passkeys and authenticators','users','passkeys mfa 2fa authentication enrollment verification phone',false,'people'],
 ['person-password','Reset a person’s password','Choose a person, then Reset password','users','reset password lost change ad credentials',false,'people'],
 ['person-access','Review a person’s application access','Choose a person to check their access','users','permissions roles groups eligibility access',false,'people'],
 ['add-person','Add a person','Create a directory account','users','new create person account user directory',false,'add-person'],
 ['add-application','Add an application',('Register a connection to ' + displayName + ' sign-in'),'clients','new create register oidc service client',false,'add-application'],
 ['app-session','Application session lifetime','Choose an application, then Connection details','clients','session lifetime ttl expiry expiration timeout',false,'applications'],
 ['app-access','Application access rules','Choose an application to manage allowed accounts and groups','clients','application policy sign in methods groups claims permissions',false,'applications'],
 ['app-secret','Application connection details','Choose an application to manage redirects and its shared secret','clients','client id secret key rotate redirect url callback credentials',false,'applications'],
 ['layout','Customize overview layout','Choose and arrange your visible metrics','dashboard','overview layout customize widgets order dashboard metrics',false,'layout'],
 ['activity','Activity','Search recorded sign-in and administration events','audit','audit logs event trace failures security activity',false,null],
 ['browsers','Browsers and devices','Review observed browser sign-ins','devices','browser devices fingerprint risk review suspicious',false,null],
 ['appearance','Sign-in appearance','Preview and edit application sign-in pages','branding','appearance branding theme design login page preview publish',false,null],
 ['account-links','Application account links','Connect a person to an existing application account','account-links','account mapping link external local user identity',false,null],
 ['service-directory',(displayName + ' service directory'),('Manage services shown on ' + displayName),'directory','home service directory catalog publish visibility',false,null],
 ['recovery-accounts','Admin recovery accounts','Manage emergency access to Admin','recovery','emergency console recovery local account administrator',false,null],
 ['directory-connection','Directory connection','View the configured account sources','identity','ldap ldaps ad active directory credential sources bind server',true,null],
 ['sign-in-policy','Sign-in requirements','View the service authentication rules','policies','authentication security policy verification mfa requirements',true,'Authentication'],
 ['admin-access','Administrator access',('View who can administer ' + displayName),'policies','admin permission administrators allowlist groups access policy',true,'Administrative access'],
 ['tokens','Tokens and shared claims','View the trust sent to connected applications','policies','oidc oauth tokens claims refresh lifetime scopes jwks',true,'Tokens and claims'],
 ['ownership','Where to change a setting','See which controls belong to Admin or the service configuration','policies','policy ownership deployment editable read only where change settings',true,'Policy ownership'],
 ['diagnostics','Diagnostics','Check connections, backup evidence and collection health','system','health database redis directory tls backup recovery evidence coverage diagnostics',true,null],
 ['alert-email','Alert email delivery','View the recipient, test status and retries','alerts','smtp mail email delivery notification recipient retry transport',false,'alert-email'],
 ['alert-history','Incident history','Review alert conditions and their resolution','alerts','history incidents recovered acknowledgement',false,'alert-history'],
 ['my-passkeys','Manage my passkeys','Add a passkey from Account security','account','my own personal passkeys register add security key',false,'passkeys'],
 ['my-account','My account security','Manage your personal sign-in and recovery options','account','my own personal account security mfa password backup codes recovery',false,null]
].map(([id,label,description,route,keywords,readOnly,target,quick])=>Object.freeze({id,label,description,route,keywords,readOnly,target,quick:!!quick}));
const EVENTS={
 SIGNIN_SESSION_REUSED:(displayName + ' sign-in reused'),SIGNIN_SESSION_POLICY_UPDATED:'Sign-in session policy updated',BROWSER_SIGNIN_CHOICES_UPDATED:'Browser sign-in choices changed',BROWSER_SIGNIN_REUSE_DISABLED:'Browser sign-in forgotten',BROWSER_HOME_SIGNOUT:(displayName + ' browser sign-out'),
 ADMIN_LOGIN_SUCCESS:'Admin sign-in',ADMIN_LOGIN_FAILED:'Admin sign-in failed',ACCOUNT_LOGIN_SUCCESS:'Account sign-in',ACCOUNT_LOGIN_FAILED:'Account sign-in failed',
 LOGIN_SUCCESS:'Sign-in',LOGIN_FAILED:'Sign-in failed',MFA_VERIFIED:'Identity verified',MFA_VERIFICATION_FAILED:'Identity verification failed',
 PASSKEY_SIGNIN_VERIFIED:'Passkey verified',PASSKEY_SIGNIN_FAILED:'Passkey sign-in failed',OIDC_AUTHORIZATION_SUCCESS:'Application access',OIDC_AUTHORIZATION_FAILED:'Application access denied',OIDC_GRANT_FAILED:'Grant or token request failed',
 AUTH_ALERT_RULE_SAVED:'Alert rule saved',AUTH_ALERT_DELIVERY_TEST_REQUESTED:'Alert email test queued',AUTH_ALERT_DELIVERY_RETRY:'Alert email retry queued',AUTH_ALERT_ACKNOWLEDGED:'Alert acknowledged',AUTH_ALERT_SNOOZE_CHANGED:'Notification pause changed',AUTH_ALERT_FIRING:'Alert started',AUTH_ALERT_RECOVERED:'Alert condition cleared',
 APP_LOGOUT_DELIVERY:'Application sign-out notification',ADMIN_LOGOUT:'Admin sign-out',ACCOUNT_LOGOUT:'Account sign-out'
};
function normalize(value){return String(value||'').normalize('NFKD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/[-_]/g,' ').replace(/\s+/g,' ').trim();}
function findTasks(value){const q=normalize(value).slice(0,160);if(!q)return TASKS.filter(t=>t.quick);const terms=q.split(' ');return TASKS.map((t,i)=>{const label=normalize(t.label),all=normalize(t.label+' '+t.description+' '+t.keywords);return {t,i,score:terms.every(w=>all.includes(w))?(label===q?100:label.startsWith(q)?50:terms.filter(w=>label.includes(w)).length*5+1):0};}).filter(x=>x.score).sort((a,b)=>b.score-a.score||a.i-b.i).map(x=>x.t);}
function eventLabel(value){return EVENTS[value]||String(value||'Event').toLowerCase().replace(/_/g,' ');}
function ruleState(rule,now=Date.now()){if(!rule.enabled)return 'Disabled';if(!rule.evaluatedAt)return 'Waiting for first check';const at=Date.parse(rule.evaluatedAt);if(!Number.isFinite(at))return 'Check unavailable';if(now-at>180000)return 'Check overdue';if(rule.state==='unknown')return rule.reason==='too_few_attempts'?'Not enough sign-in attempts':rule.reason==='collection_warming_or_gap'?'Waiting for complete samples':'Check unavailable';return {normal:'Below threshold',pending:'Condition pending',firing:'Alert active'}[rule.state]||'Unknown state';}
function deliveryStatus(item){return {pending:item.attempts?'Retry scheduled':'Queued',leased:'Sending',sent:'Sent',failed:'Needs attention',cancelled:'Cancelled'}[item.state]||'Unknown';}
function deliveryLabel(kind){return {test:'Test email',firing:'Alert email',resolved:'Recovery email',reminder:'Reminder'}[kind]||'Notification';}
function attemptLabel(count){return count+' send attempt'+(count===1?'':'s');}
function historyLoader(){
 var epoch=++historyEpoch,range=E('ops-history-range').value,surface=E('ops-history-surface').value,keep=historyData&&historyData.range===range&&historyData.surface===surface;historyLoading=true;E('ops-history-data').disabled=true;E('ops-history-refresh').disabled=true;
 if(!keep){historyData=null;['ops-signin-chart','ops-session-chart','ops-grant-chart','ops-signin-summary','ops-session-summary','ops-grant-summary','ops-history-coverage'].forEach(function(id){E(id).textContent='';});}
 E('ops-history-status').textContent=keep?'Refreshing history…':'Loading recorded history…';
 return api('GET','/admin/api/operations/history?range='+encodeURIComponent(range)+'&surface='+encodeURIComponent(surface)).then(function(data){if(epoch!==historyEpoch)return;historyData=data;renderHistory();E('ops-history-status').textContent='Observed '+when(data.generatedAt);}).catch(function(error){if(epoch!==historyEpoch)return;E('ops-history-status').textContent=keep&&historyData?'Refresh unavailable. Showing readings from '+when(historyData.generatedAt)+'. '+error.message:'History is unavailable. '+error.message;}).finally(function(){if(epoch===historyEpoch){historyLoading=false;E('ops-history-refresh').disabled=false;E('ops-history-data').disabled=!historyData;}});
}
function bindFinder(parts,model){
 let results=[],selected=0;
 function highlight(){Array.from(parts.list.children).forEach((node,i)=>node.setAttribute('aria-selected',String(i===selected)));if(results.length)parts.input.setAttribute('aria-activedescendant','home-find-option-'+selected);else parts.input.removeAttribute('aria-activedescendant');}
 function render(){const q=parts.input.value.trim().slice(0,120),all=model.findTasks(q);results=all.slice(0,10);if(q)results=results.concat([{id:'find-person-record',label:'Search People for “'+q+'”',description:'Search account records',route:'users',target:'people',query:q},{id:'find-app-record',label:'Search Applications for “'+q+'”',description:'Search all application registrations',route:'clients',target:'applications',query:q}]);selected=0;parts.list.replaceChildren();results.forEach((item,i)=>{const row=parts.create('div',null,'home-find-option');row.id='home-find-option-'+i;row.setAttribute('role','option');const words=parts.create('span'),label=parts.create('strong',item.label),copy=parts.create('small',item.description);words.append(label,copy);row.append(words);if(item.readOnly)row.append(parts.create('small','Read only','home-find-badge'));row.addEventListener('mousedown',e=>e.preventDefault());row.addEventListener('click',()=>parts.activate(item));parts.list.append(row);});parts.status.textContent=q?(all.length?all.length+' matching task'+(all.length===1?'':'s')+(all.length>10?' · first 10 shown':''):'No matching tasks. Search account or application records below.'):'Quick links · type to find any task or setting';parts.clear.hidden=!q;highlight();}
 function keydown(e){if(e.isComposing)return;if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();if(results.length){selected=(selected+(e.key==='ArrowDown'?1:-1)+results.length)%results.length;highlight();parts.list.children[selected]?.scrollIntoView?.({block:'nearest'});}}else if(e.key==='Enter'){e.preventDefault();e.stopPropagation?.();if(results[selected])parts.activate(results[selected]);}}
 parts.input.addEventListener('input',render);parts.input.addEventListener('keydown',keydown);parts.clear.addEventListener('click',()=>{parts.input.value='';render();parts.input.focus();});return {render,keydown,results:()=>results,selected:()=>selected};
}
function controller(window,document){
 'use strict';
 const H=window.HomeUsability,E=id=>document.getElementById(id);
 function N(tag,value,cls){const node=document.createElement(tag);if(value!==undefined&&value!==null)node.textContent=String(value);if(cls)node.className=cls;return node;}
 function B(label,run,cls){const b=N('button',label,cls||'secondary');b.type='button';b.addEventListener('click',run);return b;}
 function text(node,value){if(node&&node.textContent!==value)node.textContent=value;}
 const root=E('home-find-root'),input=E('home-find-input'),list=E('home-find-results'),status=E('home-find-status'),clear=E('home-find-clear');
 const settings=E('btn-view-settings'),trigger=B('Search',openSearch,'home-admin-search-button'),key=N('kbd',/Mac|iPhone|iPad/.test(window.navigator?.platform||'')?'⌘K':'Ctrl K');key.setAttribute('aria-hidden','true');trigger.id='btn-admin-search';trigger.append(key);trigger.setAttribute('aria-label','Search Admin');trigger.setAttribute('aria-haspopup','dialog');trigger.setAttribute('aria-controls','home-task-dialog');settings.before(trigger);
 let viewSerial=0,pendingTarget=null,coverageDetails='',scheduled=false,running=false;
 const finder=H.bindFinder({input,list,status,clear,create:N,activate},H);
 function openSearch(){const modal=document.querySelector('dialog[open]');if(modal&&!root.closest('dialog[open]'))return;finder.render();window.HomeAdmin.openTask(root,'Search Admin','find');input.setAttribute('aria-expanded','true');input.focus();input.select();trigger.setAttribute('aria-expanded','true');}
 document.addEventListener('keydown',function(e){if((e.ctrlKey||e.metaKey)&&!e.shiftKey&&!e.altKey&&String(e.key).toLowerCase()==='k'){const modal=document.querySelector('dialog[open]');if(modal&&!root.closest('dialog[open]'))return;e.preventDefault();openSearch();}});
 function go(route){E('btn-view-'+route)?.click();}
 function activate(item){
  window.HomeAdmin.closeTask();input.setAttribute('aria-expanded','false');trigger.setAttribute('aria-expanded','false');
  if(item.route==='account'){window.location.assign(item.target==='passkeys'?'/account/passkeys':'/account');return;}
  go(item.route);const serial=viewSerial;
  if(item.target==='people'||item.target==='applications'){
   const back=E(item.target==='people'?'home-person-back':'home-app-back');if(back)back.click();
   const field=E(item.target==='people'?'user-query':'live-app-query');
   if(field){if(item.query!==undefined){field.value=item.query;field.dispatchEvent(new window.Event('input',{bubbles:true}));if(item.target==='people')E('btn-user-search').click();else{const state=E('live-app-state');if(state){const all=Array.from(state.options).find(o=>o.textContent==='All registrations');if(all)state.value=all.value;state.dispatchEvent(new window.Event('change',{bubbles:true}));}}}field.focus();}return;
  }
  const selectors={'layout':'#btn-dash-customize','add-person':'#btn-user-create','add-application':'#view-clients>.home-toolbar button','alert-email':'#view-alerts .ops-alert-section:last-of-type h2','alert-history':'#ops-incident-history'};
  if(!item.target)return;
  const locate=()=>selectors[item.target]?document.querySelector(selectors[item.target]):Array.from(E('view-'+item.route)?.querySelectorAll('.home-task-link')||[]).find(b=>b.querySelector('strong')?.textContent===item.target);
  const run=()=>{if(serial!==viewSerial)return true;const node=locate();if(!node||node.disabled)return false;if(item.target==='alert-email'){node.tabIndex=-1;node.focus();}else node.click();return true;};
  if(run())return;
  const observer=new window.MutationObserver(()=>{if(run())stop();}),timer=window.setTimeout(stop,6000);pendingTarget=stop;function stop(){observer.disconnect();window.clearTimeout(timer);if(pendingTarget===stop)pendingTarget=null;}observer.observe(E('console-main')||document.body,{childList:true,subtree:true,attributes:true,attributeFilter:['disabled']});
 }
 document.addEventListener('authmgr:view-change',()=>{viewSerial++;if(pendingTarget)pendingTarget();schedule();});
 document.addEventListener('home:task-close',()=>{if(!root.closest('dialog[open]')){input.setAttribute('aria-expanded','false');trigger.setAttribute('aria-expanded','false');}schedule();});
 function overview(){
  const view=E('view-dashboard'),toolbar=view?.querySelector('.home-toolbar'),refresh=E('btn-dash-refresh');if(!view||!toolbar)return;
  const head=view.querySelector('.view-head');if(refresh&&refresh.parentElement!==head){refresh.classList.add('home-heading-refresh');head.append(refresh);}
  let tools=E('home-overview-more');if(!tools){tools=N('div',null,'home-overview-more');tools.id='home-overview-more';tools.setAttribute('aria-label','Overview tools');view.append(tools);}
  Array.from(toolbar.children).forEach(button=>{if(!['btn-view-history','btn-view-alerts','btn-dash-refresh'].includes(button.id)&&button.parentElement!==tools)tools.append(button);});
 }
 function settingsLayout(){const view=E('view-settings');if(!view||E('home-settings-grid'))return;const groups=Array.from(view.querySelectorAll(':scope>.home-setting-group'));if(groups.length!==3)return;const grid=N('div',null,'home-settings-grid');grid.id='home-settings-grid';const main=N('div'),side=N('div');main.append(groups[0]);side.append(groups[2],groups[1]);grid.append(main,side);view.append(grid);}
 function history(){const filters=document.querySelector('.ops-filters');if(!filters)return;let button=E('home-history-about');if(!button){button=B('About this data',()=>{const help=E('home-history-help');help.replaceChildren(N('p',coverageDetails));window.HomeAdmin.openTask(help,'About these charts');});button.id='home-history-about';filters.append(button);}const coverage=E('ops-history-coverage'),full=coverage?.textContent||'';if(full.includes('. Times are local.')){coverageDetails=full;const end=full.indexOf('. Times are local.');text(coverage,full.slice(0,end+1)+' Gaps mean missing observations.');}button.disabled=!!E('ops-history-data')?.disabled;}
 function ruleForm(){const form=E('ops-task-root')?.querySelector('form.home-form');if(!form||form.dataset.homeCompact)return;const labels=Array.from(form.children).filter(n=>n.tagName==='LABEL'),find=value=>labels.find(n=>n.firstChild?.textContent.trim()===value),threshold=find('Threshold')||find('Threshold (%)'),period=find('Evaluation window'),hold=find('Condition holds for'),severity=find('Severity');if(!threshold||!period||!hold||!severity)return;form.dataset.homeCompact='1';for(const pair of [[threshold,period],[hold,severity]]){const group=N('div',null,'home-compact-pair');pair[0].before(group);group.append(...pair);}}
 const methodPanels=[];
 function methods(){
  document.querySelectorAll('.home-methods-table').forEach(table=>{const panel=table.closest('.panel,section');if(!panel||panel.id==='home-task-body'||methodPanels.some(m=>m.panel===panel&&m.table===table))return;const anchor=N('span');anchor.hidden=true;table.before(anchor);const tools=N('section',null,'home-recovery-summary'),summary=N('p',null,'notice'),details=B('View recovery records',()=>{window.HomeAdmin.openTask(table,'Recovery records · '+(E('view-users')?.querySelector('h1')?.textContent||'Person'),'recovery-records');});tools.append(summary,details);const intro=panel.querySelector(':scope>p');if(intro)intro.after(tools);else panel.prepend(tools);methodPanels.push({panel,table,anchor,tools,summary,details});});
  for(let i=methodPanels.length-1;i>=0;i--){const m=methodPanels[i];if(!m.panel.isConnected){methodPanels.splice(i,1);continue;}if(!m.anchor.isConnected){if(m.table.closest('#home-task-dialog[open]'))window.HomeAdmin.closeTask();methodPanels.splice(i,1);continue;}if(m.panel.contains(m.table))m.table.hidden=false;const rows=Array.from(m.table.querySelectorAll('tbody tr')),codes=rows.filter(r=>r.dataset.homeKind==='recovery-code'&&r.children[4]?.textContent!=='Revoked').length,removed=rows.filter(r=>r.children[4]?.textContent==='Revoked').length,records=rows.filter(r=>r.dataset.homeInRecovery==='true').length;text(m.summary,codes+' backup code'+(codes===1?'':'s')+' available · '+removed+' removed method'+(removed===1?'':'s'));text(m.details,'View recovery records ('+records+')');m.details.disabled=!records;
   const fieldset=m.panel.querySelector('fieldset');if(fieldset&&m.panel.textContent.includes('You can revoke your own methods.')&&Array.from(fieldset.querySelectorAll('input,select,button')).every(c=>c.matches(':disabled'))){fieldset.hidden=true;if(!m.panel.querySelector('.home-self-reset-note')){const note=N('p','Method reset is unavailable for your own account. Manage personal recovery in ','home-self-reset-note');const link=N('a','Account security');link.href='/account';note.append(link);fieldset.before(note);}}
  }
 }
 function reconcile(){if(running)return;running=true;try{overview();settingsLayout();history();ruleForm();methods();}finally{running=false;}}
 function schedule(){if(scheduled)return;scheduled=true;window.requestAnimationFrame(()=>{scheduled=false;reconcile();});}
 new window.MutationObserver(schedule).observe(document.body,{childList:true,subtree:true});const dialog=E('home-task-dialog');if(dialog)new window.MutationObserver(schedule).observe(dialog,{attributes:true,attributeFilter:['data-mode']});reconcile();
}
const css=[
 '.home-admin-search-button{display:inline-flex;align-items:center;justify-content:center;gap:18px;min-height:44px;padding:8px 12px;border:1px solid var(--border);color:var(--text);background:var(--bg);font:13px var(--font-ui);white-space:nowrap}.home-admin-search-button kbd{font:11px var(--font-ui);color:var(--muted)}#console-sidebar .side-foot{gap:18px}',
 '.home-find-field{display:flex;gap:10px;align-items:center}.home-find-field input{width:100%;min-width:0;font-size:16px!important}.home-find-field button{flex:none}.home-find-label{display:block;font-size:13px;margin-bottom:8px}.home-find-status{font-size:12px;color:var(--muted);margin:14px 0}.home-find-results{border-top:1px solid var(--border);max-height:52dvh;overflow-y:auto;overscroll-behavior:contain}.home-find-option{display:flex;align-items:center;gap:16px;justify-content:space-between;padding:13px 12px;border-bottom:1px solid var(--border);cursor:pointer;border-radius:6px;min-height:58px}.home-find-option[aria-selected=true]{background:var(--hover);outline:1px solid var(--border-strong);outline-offset:-1px}.home-find-option strong{display:block;font-size:14px;font-weight:550}.home-find-option small{display:block;font-size:12px;color:var(--muted);margin-top:2px}.home-find-option .home-find-badge{flex:none;font-size:11px}#home-task-dialog[data-mode=find]{width:min(100vw - 40px,680px)}',
 '.home-heading-refresh{margin-left:auto;flex:none}.home-overview-more{display:flex;flex-wrap:wrap;gap:8px 22px;margin-top:24px;padding-top:16px;border-top:1px solid var(--border)}.home-overview-more>button{border:0;background:none;color:var(--muted);padding:0;min-height:44px;font-size:13px}.home-overview-more>button:hover{color:var(--text);text-decoration:underline}.home-settings-grid{display:grid;grid-template-columns:minmax(0,1.2fr) minmax(0,1fr);gap:48px}.home-settings-grid .home-task-list{margin:14px 0 28px}.home-settings-grid .home-task-link{padding:14px 0!important;min-height:72px!important}.home-setting-group>h2{margin-top:0}',
 '.ops-filters{margin-bottom:18px}.ops-coverage{max-width:900px}.ops-chart-hint{min-height:24px;margin-top:6px}.ops-alert-section{margin:24px 0}.ops-alert-section .view-head{justify-content:space-between}.ops-alert-section .view-head h2{margin:0}.ops-alert-section .view-head button{margin-left:auto}.home-compact-pair{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}.home-compact-pair>label{min-width:0}',
 '.home-recovery-summary,.home-self-reset-note{display:none}.home-task-dialog[data-mode=method-recovery] .home-methods-table{display:none}.home-task-dialog[data-mode=method-recovery] .home-recovery-summary,.home-task-dialog[data-mode=method-recovery] .home-self-reset-note{display:block}.home-self-reset-note{font-size:13px;color:var(--muted);line-height:1.7}.home-self-reset-note a{color:var(--text)}.home-task-dialog[data-mode=recovery-records] .home-methods-table tr[data-home-in-recovery=false]{display:none}.home-task-dialog[data-mode=recovery-records]{width:min(100vw - 40px,1000px)}',
 '@media(max-width:800px){.home-settings-grid{grid-template-columns:1fr;gap:0}.home-settings-grid .home-task-list{margin-bottom:26px}}@media(max-width:700px){#view-dashboard>.view-head{display:grid;grid-template-columns:minmax(0,1fr) auto;gap:10px;align-items:center}#view-dashboard>.view-head h1{margin:0}#dash-generated{grid-column:1/-1;grid-row:2;justify-self:start}.home-heading-refresh{grid-column:2;grid-row:1}#console-sidebar{display:grid!important;grid-template-columns:minmax(0,1fr)}#console-sidebar .side-nav{padding-bottom:8px;justify-content:space-between}#console-sidebar .side-foot{width:100%;justify-content:space-between;padding-bottom:14px}.home-admin-search-button{padding:8px 12px}.home-admin-search-button kbd{display:none}.home-heading-refresh{padding:8px 10px}.home-compact-pair{grid-template-columns:1fr}.home-find-option{padding:12px 8px}.home-find-option .home-find-badge{max-width:48px;text-align:right}.home-find-results{max-height:none}#home-task-dialog[data-mode=find],#home-task-dialog[data-mode=recovery-records]{width:100vw}.home-overview-more{gap:4px 18px}}'
].join('\n');
function html(value){for(const [before,after]of [
 ['Manage applications, appearance and your overview here. Service-wide security and directory settings are managed by deployment.','Manage applications, appearance and monitoring. Service-wide configuration is available to view.'],
 ['Auth Manager',(displayName + ' Admin')],['Console recovery accounts','Admin recovery accounts'],[('Effective credential sources for application and ' + displayName + ' Admin sign-in.'),('Account sources used by applications and ' + displayName + ' Admin.')],
 ["Active identity-provider sessions. End one session, one user's sessions, or every session for an application.","Review Admin, Account security and application sessions. Each surface keeps separate session records."],
 ["Choose Sign in, Password change, or Error above, then edit that state's copy. Empty fields use the built-in text.","Edit the selected preview state's text. Close this task to select another state. Empty fields use the built-in text."],
 ['Managed by deployment','Service configuration · read only'],['Manage in Admin','Manage'],['Operations</h2>','Monitoring</h2>'],[('Who can sign in to ' + displayName + ' Admin'),('Who can administer ' + displayName)],
 ['View verification requirements and administrative access','View sign-in requirements and administrator access'],['View credential sources and directory configuration','View where accounts come from and how the directory connects']
])value=value.split(before).join(after);return value.replace('</main>','<div id="home-usability-bin" hidden><section id="home-find-root"><label for="home-find-input" class="home-find-label">Find a task or setting</label><div class="home-find-field"><input id="home-find-input" type="search" maxlength="120" placeholder="Try passkeys, sessions or alert rules" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="home-find-results" autocomplete="off"><button id="home-find-clear" type="button" class="secondary" hidden>Clear</button></div><p id="home-find-status" class="home-find-status" role="status"></p><div id="home-find-results" class="home-find-results" role="listbox" aria-label="Admin tasks and settings"></div></section><section id="home-history-help"></section></div></main>');}
function script(value){
 const changes=[
  ['Auth Manager',(displayName + ' Admin')],['Console recovery accounts','Admin recovery accounts'],
  ["Active identity-provider sessions. End one session, one user's sessions, or every session for an application.","Review Admin, Account security and application sessions. Each surface keeps separate session records."],
  ["Choose Sign in, Password change, or Error above, then edit that state's copy. Empty fields use the built-in text.","Edit the selected preview state's text. Close this task to select another state. Empty fields use the built-in text."],
  [('Effective credential sources for application and ' + displayName + ' Admin sign-in.'),('Account sources used by applications and ' + displayName + ' Admin.')],
  ['Explicit Active Directory usernames allowed to attempt console sign-in.',('Directory accounts allowed to administer ' + displayName + '.')],
  ["num(total('failed'))+' failed attempts'","num(total('failed'))+' failed attempt'+(total('failed')===1?'':'s')"],
  ['title.textContent=label;var sub=',"if(entry.mode==='method-recovery')label='Recovery and history';title.textContent=label;var sub="],
  ["registered_apps: 'Applications'","registered_apps: 'Enabled applications'"],
  ["countText(w.registered_apps.enabled), 'Applications'","countText(w.registered_apps.enabled), 'Enabled applications'"],
  ["line.textContent = row.action + ' - '","line.textContent = window.HomeUsability.eventLabel(row.action) + ' · '"],
  ["})[row.action] || row.action.toLowerCase().replace(/_/g,' ');","})[row.action] || window.HomeUsability.eventLabel(row.action);"],
  ['Manage applications, appearance and your overview here. Service-wide security and directory settings are managed by deployment.','Manage applications, appearance and monitoring. Service-wide configuration is available to view.'],
  ['Managed by deployment','Service configuration · read only'],
  ['Manage in Admin','Manage'],
  ['Operations</h2>','Monitoring</h2>'],
  [('Who can sign in to ' + displayName + ' Admin'),('Who can administer ' + displayName)],
  ['View verification requirements and administrative access','View sign-in requirements and administrator access'],
  ['View credential sources and directory configuration','View where accounts come from and how the directory connects'],
  ['Choose the sign-in methods this application accepts. AD group requirements and claim labels are optional. Provider identities must be verified before access is granted.',('Choose which accounts can sign in. You can require directory groups and share group labels with the application. ' + displayName + ' verifies each identity before granting access.')],
  ['Required AD groups (every listed DN must match):','Required directory groups (all must match)'],
  ['AD group claims (a matched DN adds its label to the groups claim):','Group labels shared with this application:'],
  ['Save sign-in methods','Save access rules'],
  ['Move over the chart, or open View data for exact values.','Point to a value or use View data.'],
  ["email=check(form,'Email notifications',r.email)","email=check(form,snapshot.email.available?'Email '+snapshot.email.recipient:'Email notifications (not configured)',r.email)"],
  ["(item.kind==='test'?'Delivery test':item.kind)","window.HomeUsability.deliveryLabel(item.kind)"],
  ["+item.state+' · '+item.attempts+' transport attempts'","+window.HomeUsability.deliveryStatus(item)+' · '+window.HomeUsability.attemptLabel(item.attempts)"],
  ['No firing incidents are recorded. Check each rule’s evaluation status below.','No active incidents are recorded. Each rule’s check status is shown below.']
 ];
 for(const [before,after]of changes)value=value.split(before).join(after);
 const start=value.indexOf('function stateLabel(rule){'),end=value.indexOf('\nfunction row(',start);if(start<0||end<0)throw Error('Alert state formatter missing');value=value.slice(0,start)+'function stateLabel(rule){return window.HomeUsability.ruleState(rule);}'+value.slice(end);
 const loadStart=value.indexOf('function loadHistory(){'),loadEnd=value.indexOf('\nfunction showData()',loadStart);if(loadStart<0||loadEnd<0)throw Error('History loader missing');value=value.slice(0,loadStart)+historyLoader.toString().replace('function historyLoader','function loadHistory')+value.slice(loadEnd);
 const functions=[normalize,findTasks,eventLabel,ruleState,deliveryStatus,deliveryLabel,attemptLabel,bindFinder].map(f=>f.toString()).join('\n');
 const prelude='(function(){var TASKS='+JSON.stringify(TASKS)+';var EVENTS='+JSON.stringify(EVENTS)+';\n'+functions+'\nwindow.HomeUsability={tasks:TASKS,findTasks:findTasks,eventLabel:eventLabel,ruleState:ruleState,deliveryStatus:deliveryStatus,deliveryLabel:deliveryLabel,attemptLabel:attemptLabel,bindFinder:bindFinder};})();\n';
 return prelude+value+'\n('+controller.toString()+')(window,document);\n';
}
module.exports={tasks:TASKS,findTasks,eventLabel,ruleState,deliveryStatus,deliveryLabel,attemptLabel,bindFinder,historyLoader,html,script,css};
