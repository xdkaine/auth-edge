'use strict';
const { displayName } = require('../lib/instance.cjs');
const style=`.qr-option{margin:16px 0 0;border:1px solid #d4d4d8;border-radius:9px;padding:14px}.qr-option summary{cursor:pointer;min-height:32px;font-weight:550}.qr-option p{font-size:13px;line-height:1.6}.qr-option button,.qr-phone button{font:inherit;min-height:44px;padding:10px 14px;cursor:pointer}.qr-option img{display:block;width:220px;max-width:100%;height:auto;margin:16px auto;background:white;border-radius:4px}.qr-number{font-size:28px;letter-spacing:6px;text-align:center;font-variant-numeric:tabular-nums;margin:12px 0}.qr-option [hidden],[hidden]{display:none!important}.qr-note{color:#71717a}.qr-phone{width:min(100% - 40px,400px);margin:48px auto;font:15px/1.6 Geist,system-ui,sans-serif;color:#18181b}.qr-phone h1{font-size:27px;line-height:1.25;letter-spacing:-.8px}.qr-phone .brand{color:inherit;text-decoration:none;font-weight:600}.qr-phone label{display:block;font-weight:550;margin:18px 0 6px}.qr-phone input{box-sizing:border-box;font:24px system-ui;letter-spacing:5px;width:100%;min-height:52px;padding:10px;border:1px solid #a1a1aa;border-radius:6px}.qr-phone button{width:100%;margin:12px 0 0;border:1px solid #d4d4d8;border-radius:7px;background:transparent;color:inherit}.qr-phone .approve{background:#18181b;color:white;border-color:#18181b}.qr-phone button:disabled{opacity:.6;cursor:wait}.qr-phone [role=alert]{color:#b91c1c}.qr-phone :focus-visible,.qr-option :focus-visible{outline:3px solid currentColor;outline-offset:3px}@font-face{font-family:Geist;src:url('/ui/fonts/geist-v1-latin.woff2') format('woff2');font-weight:100 900;font-display:swap}@media(prefers-color-scheme:dark){.qr-phone{color:#fafafa}.qr-phone input{background:#09090b;color:#fafafa}.qr-phone .approve{background:#fafafa;color:#09090b}.qr-option,.qr-phone button{border-color:#3f3f46}.qr-note{color:#a1a1aa}.qr-phone [role=alert]{color:#fca5a5}}`;
function markup(surface,uid=''){return `<style>${style}</style><details class="qr-option" data-qr-surface="${surface}"${uid?` data-qr-uid="${encodeURIComponent(uid)}"`:''}><summary>Sign in with your phone</summary><p>Scan a QR code, verify your identity on your phone, then approve this sign-in.</p><button type="button" data-qr-start>Create QR code</button><div data-qr-active hidden><img data-qr-image alt="Scan with your phone camera to sign in"><p class="qr-note">Check this number matches your phone</p><div class="qr-number" data-qr-code></div><p data-qr-expiry class="qr-note"></p><button type="button" data-qr-cancel>Cancel phone sign-in</button></div><p role="status" aria-live="polite" data-qr-status></p></details><script src="/signin/qr/client.js" defer></script>`}
function phonePage(){return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>Approve sign-in · ${displayName}</title><style>body{margin:0;background:white}@media(prefers-color-scheme:dark){body{background:#09090b}}${style}</style></head><body><main class="qr-phone" data-qr-phone><a class="brand" href="/">${displayName}</a><h1>Approve a sign-in</h1><p data-qr-context>Checking the sign-in request…</p><p>Only approve if you started this sign-in on a device you control. Never scan a code someone sent you.</p><p data-qr-identity></p><form action="/signin/qr/reauth" method="post" data-qr-reauth hidden><button class="approve">Verify my identity</button></form><form data-qr-approve hidden><div data-qr-comparison hidden><p>Check that this number matches the other device.</p><div class="qr-number" data-qr-match></div></div><div data-qr-manual><label for="qr-number">Number on the other device</label><input id="qr-number" name="code" inputmode="numeric" autocomplete="off" pattern="[0-9]{6}" maxlength="6" required></div><button class="approve">Approve sign-in</button></form><button type="button" data-qr-deny hidden>Deny sign-in</button><p role="status" aria-live="polite" data-qr-status></p><p role="alert" data-qr-error></p></main><script src="/signin/qr/client.js" defer></script></body></html>`}
function clientJs(){return `(${client.toString()})();`}
function client(){
 'use strict';
 const base='/signin/qr',select=(p,s)=>p.querySelector(s);
 async function api(action,body={},endpoint=base){const r=await fetch(endpoint+'/'+action,{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',cache:'no-store',body:JSON.stringify(body)});let data;try{data=await r.json()}catch{throw Error(('Could not reach ' + displayName + '. Try again.'))}if(!r.ok){const error=Error(data.error||'The request could not be completed.');error.status=r.status;throw error}return data}
 const mobile=document.querySelector('[data-qr-phone]');
 if(mobile){
  const error=select(mobile,'[data-qr-error]'),status=select(mobile,'[data-qr-status]'),approve=select(mobile,'[data-qr-approve]'),reauth=select(mobile,'[data-qr-reauth]'),deny=select(mobile,'[data-qr-deny]');
  let expiry,timer,confirmation;
  function done(message){clearTimeout(timer);approve.hidden=reauth.hidden=deny.hidden=true;status.textContent=message}
  async function load(){try{
   const token=location.hash.slice(1);if(token){history.replaceState(null,'',location.pathname);await api('claim',{token})}
   clearTimeout(timer);confirmation=undefined;
   const d=await api('details');expiry=d.expires;
   select(mobile,'[data-qr-context]').textContent='Sign in to '+d.application+' using '+d.browser+'.';
   select(mobile,'[data-qr-identity]').textContent=d.signedIn?'Signed in as '+d.username+'.':'Sign in on this phone to continue.';
   if(d.status!=='scanned'){done(d.status==='approved'?'Approved. Return to the other device.':'This sign-in was denied.');return}
   const matching=d.fresh&&/^[0-9]{6}$/.test(d.code)&&typeof d.id==='string';
   confirmation=matching?{code:d.code,id:d.id}:undefined;
   select(mobile,'[data-qr-comparison]').hidden=!matching;
   select(mobile,'[data-qr-match]').textContent=matching?d.code:'';
   select(mobile,'[data-qr-manual]').hidden=matching;
   select(approve,'input').disabled=matching;select(approve,'input').required=!matching;
   select(approve,'button').textContent=matching?'Numbers match — approve':'Approve sign-in';
   approve.hidden=!d.fresh;reauth.hidden=d.fresh;deny.hidden=false;
   timer=setTimeout(()=>done('This approval expired. Scan a new code on the other device.'),Math.max(0,expiry-Date.now()));
  }catch(e){done('');error.textContent=e.message}}
  approve.addEventListener('submit',async e=>{e.preventDefault();const b=select(approve,'button');b.disabled=true;error.textContent='';try{await api('approve',confirmation||{code:select(approve,'input').value.trim()});done('Approved. Return to the other device to finish signing in.')}catch(e){if(e.status===401)await load();error.textContent=e.message}finally{b.disabled=false}});
  deny.addEventListener('click',async()=>{deny.disabled=true;try{await api('deny');done('Sign-in denied. You can close this page.')}catch(e){error.textContent=e.message}finally{deny.disabled=false}});
  load();return;
 }
 for(const root of document.querySelectorAll('[data-qr-surface]')){
  const start=select(root,'[data-qr-start]'),active=select(root,'[data-qr-active]'),status=select(root,'[data-qr-status]'),image=select(root,'[data-qr-image]'),number=select(root,'[data-qr-code]'),expiry=select(root,'[data-qr-expiry]'),cancelButton=select(root,'[data-qr-cancel]');
  const uid=root.dataset.qrUid?decodeURIComponent(root.dataset.qrUid):undefined,endpoint=root.dataset.qrSurface==='oidc'?'/interaction/'+encodeURIComponent(uid)+'/qr':base;
  let id=null,deadline=0,timer,epoch=0,committing=false,cancelling=false;
  function stop(message){epoch++;clearTimeout(timer);id=null;committing=cancelling=false;cancelButton.disabled=false;active.hidden=true;image.removeAttribute('src');number.textContent='';status.textContent=message;start.hidden=false;start.disabled=false}
  async function poll(current){if(current!==epoch||!id)return;if(Date.now()>=deadline){stop('This sign-in expired. Create a new code.');return}try{
   const d=await api('status',{id},endpoint);if(current!==epoch)return;
   if(d.status==='approved'){committing=true;cancelButton.disabled=true;status.textContent='Approved on your phone. Signing in…';const result=await api('finish',{id},endpoint);if(current!==epoch)return;const url=new URL(result.redirect,location.origin);if(url.origin!==location.origin)throw Error('The sign-in returned an unexpected address.');location.assign(url.href);return}
   if(d.status==='denied'){stop('Sign-in denied on the phone.');return}
   image.hidden=d.status==='scanned';if(d.image)image.src=d.image;
   status.textContent=d.status==='scanned'?'Waiting for approval on your phone…':'Scan with your phone camera.';
   expiry.textContent=d.status==='scanned'?'This sign-in expires in '+Math.ceil((deadline-Date.now())/1000)+' seconds.':'QR code refreshes automatically every 30 seconds.';
   timer=setTimeout(()=>poll(current),2000);
  }catch(e){if(current===epoch){if(e.status===409&&!committing){timer=setTimeout(()=>poll(current),500);return}stop(e.message)}}}
  start.addEventListener('click',async()=>{const current=++epoch;start.disabled=true;status.textContent='Creating QR code…';try{const d=await api('start',{surface:root.dataset.qrSurface,uid},endpoint);if(current!==epoch){await api('cancel',{id:d.id},endpoint).catch(()=>{});return}id=d.id;deadline=d.expires;number.textContent=d.code;image.src=d.image;image.hidden=false;active.hidden=false;start.hidden=true;start.disabled=false;timer=setTimeout(()=>poll(current),500)}catch(e){if(current===epoch)stop(e.message)}});
  async function cancel(){
   if(committing||cancelling)return;
   const old=id;if(!old){stop('Phone sign-in cancelled.');return}
   const current=++epoch;cancelling=true;clearTimeout(timer);cancelButton.disabled=true;status.textContent='Cancelling phone sign-in…';
   try{await api('cancel',{id:old},endpoint);if(current===epoch)stop('Phone sign-in cancelled.')}
   catch(e){if(current===epoch){cancelling=false;cancelButton.disabled=false;status.textContent='Cancellation could not be confirmed. '+e.message}}
  }
  cancelButton.addEventListener('click',cancel);
  root.addEventListener('toggle',()=>{if(!root.open&&(id||start.disabled))cancel()});
 }
}
function verification(settings,shared){return require('./account-passkeys-ui.cjs').verification(settings,shared).replaceAll('Verify to add a passkey','Verify phone sign-in').replaceAll('href="/account/passkeys"','href="/signin/qr/phone"').replaceAll('Cancel and return to Passkeys','Cancel and return to phone approval')}
module.exports={markup,phonePage,clientJs,style,verification};
