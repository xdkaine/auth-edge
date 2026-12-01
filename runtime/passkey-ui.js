"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.PASSKEY_JS = exports.WEBAUTHN_JS = void 0;
exports.passkeyMarkup = passkeyMarkup;
/** First-party WebAuthn compatibility helpers; no external script dependency. */
exports.WEBAUTHN_JS = String.raw `
const decode64 = value => Uint8Array.from(atob(value.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0));
const encode64 = value => btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
function requestOptions(options) {
 if (globalThis.PublicKeyCredential?.parseRequestOptionsFromJSON) return PublicKeyCredential.parseRequestOptionsFromJSON(options);
 return {...options, challenge:decode64(options.challenge), ...(options.allowCredentials ? {allowCredentials:options.allowCredentials.map(c=>({...c,id:decode64(c.id)}))} : {})};
}
function creationOptions(options) {
 if (globalThis.PublicKeyCredential?.parseCreationOptionsFromJSON) return PublicKeyCredential.parseCreationOptionsFromJSON(options);
 return {...options,challenge:decode64(options.challenge),user:{...options.user,id:decode64(options.user.id)},excludeCredentials:(options.excludeCredentials||[]).map(c=>({...c,id:decode64(c.id)}))};
}
function credentialJSON(credential) {
 if (!credential) throw new Error('No passkey was selected. Try again or use password and authenticator.');
 if (credential.toJSON) return credential.toJSON();
 const r=credential.response, response={clientDataJSON:encode64(r.clientDataJSON)};
 for(const key of ['authenticatorData','signature','attestationObject']) if(r[key]) response[key]=encode64(r[key]);
 if(r.userHandle) response.userHandle=encode64(r.userHandle);
 if(r.getTransports) response.transports=r.getTransports();
 return {id:credential.id,rawId:encode64(credential.rawId),type:credential.type,response,clientExtensionResults:credential.getClientExtensionResults(),authenticatorAttachment:credential.authenticatorAttachment||undefined};
}
`;
function passkeyMarkup(base, local = false) {
    return `<section aria-label="Passkey sign-in"><p>Use your fingerprint, face or device PIN to sign in.</p><button id="passkey-signin" type="button" data-base="${base}">Sign in with passkey</button><button id="passkey-continue" type="button" hidden>Continue verified sign-in</button><p id="passkey-status" role="status" aria-live="polite"></p><p><a href="/recover">${local ? 'Recover your local account' : 'Lost your sign-in methods? Use a backup code'}</a></p></section><script src="/mfa/passkey.js" defer></script>`;
}
exports.PASSKEY_JS = exports.WEBAUTHN_JS + String.raw `
(() => {
 const button=document.getElementById('passkey-signin'),retry=document.getElementById('passkey-continue'),status=document.getElementById('passkey-status');
 if(!button)return;
 let continuation;
 async function post(path,body={}) {
  const r=await fetch(path,{method:'POST',headers:{'Content-Type':'application/json',Accept:'application/json'},body:JSON.stringify(body),credentials:'same-origin',redirect:'error'});
  const data=await r.json(); if(!r.ok)throw new Error(data.error||'Sign-in could not be completed. Try again or use password and authenticator.');return data;
 }
 async function finish(){const result=await post(continuation+'/finish');location.assign(result.redirect);}
 async function run(work){button.disabled=true;retry.disabled=true;status.textContent='Waiting for your passkey…';try{await work();}catch(error){status.textContent=error.name==='NotAllowedError'?'Passkey sign-in was cancelled or timed out. Try again or use password and authenticator.':error.message||'Sign-in could not be completed. Try again.';}finally{button.disabled=false;retry.disabled=false;retry.hidden=!continuation;}}
 button.onclick=()=>run(async()=>{
  if(continuation){await finish();return;}
  if(!globalThis.PublicKeyCredential||!navigator.credentials)throw new Error('This browser does not support passkeys. Use password and authenticator, or update your browser.');
  const data=await post(button.dataset.base+'/options');
  const credential=await navigator.credentials.get({publicKey:requestOptions(data.options)});
  const verified=await post(button.dataset.base+'/verify',{id:data.id,response:credentialJSON(credential)});
  continuation=verified.continuation;status.textContent='Passkey verified. Completing sign-in…';await finish();
 });
 retry.onclick=()=>run(finish);
})();
`;
