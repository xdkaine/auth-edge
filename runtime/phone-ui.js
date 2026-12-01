"use strict";
const { displayName } = require('../lib/instance.cjs');
Object.defineProperty(exports, "__esModule", { value: true });
exports.PHONE_JS = exports.PHONE_SW = exports.PHONE_HTML = void 0;
const public_ui_1 = require("./public-ui");
exports.PHONE_HTML = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#18181b"><link rel="manifest" href="/phone/manifest.json"><title>${displayName} Authenticator</title><style>${public_ui_1.SHELL_STYLE}</style></head><body><main class="shell account-shell"><header class="bar"><a class="brand" href="/">${displayName}</a><span>Authenticator</span></header><h1>Phone approvals</h1><section id="setup"><p>On your iPhone, open this page in Safari, choose Share, then Add to Home Screen. Open ${displayName} from your Home Screen before enabling notifications.</p><p><a href="/account">Sign in to Account security</a>, then return here and choose Trust this phone. If asked, choose Verify this phone change, complete verification, then choose Trust this phone again. After setup, you can approve sign-ins with just the matching computer code. Keep this phone locked when not in use.</p><button id="enable">Trust this phone and enable notifications</button><form id="trust-verify" method="post" action="/account/verify" hidden><input id="trust-action" type="hidden" name="action"><input id="trust-target" type="hidden" name="target"><button type="submit">Verify this phone change</button></form><h2>Connected devices</h2><div id="devices"></div><button id="refresh">Refresh devices</button></section><section id="approval" hidden><h2>Approve a sign-in</h2><p>Only continue if you started this sign-in. Enter the six-digit code shown on your computer, then approve using this trusted phone. Requests expire after two minutes.</p><label for="code">Code on your computer</label><input id="code" inputmode="numeric" autocomplete="off" maxlength="6"><button id="approve-device">Approve sign-in</button><p id="trust-help">If this phone has not been trusted yet, <a href="/account">sign in to Account security</a>, then open ${displayName} from your Home Screen and choose Trust this phone. You can use a fallback below for this request.</p><details><summary>Use a passkey or authenticator instead</summary><button id="approve">Approve with passkey</button><label for="totp">Authenticator code</label><input id="totp" inputmode="numeric" autocomplete="one-time-code" maxlength="6"><button id="approve-totp">Approve with authenticator</button></details><p>If you did not request this, close this page. Nothing will be approved.</p></section><p id="status" role="status" aria-live="polite"></p><p>Your phone needs access to this authentication site. Open the same sign-in hostname on your phone. If no code screen appears, open the approval link or scan the QR code shown on your computer.</p></main><script src="/phone/app.js" defer></script></body></html>`;
exports.PHONE_SW = String.raw `
self.addEventListener('push', event => {
 let request = ''; try { request = event.data.json().request; } catch {}
 const valid = typeof request === 'string' && /^[A-Za-z0-9_-]{43}$/.test(request);
 event.waitUntil(self.registration.showNotification('${displayName} sign-in request', {body: 'Open ${displayName} to review your sign-in. Ignore requests you did not start.', tag: valid ? request : 'home-auth', data: {request: valid ? request : ''}}));
});
self.addEventListener('notificationclick', event => {
 event.notification.close();
 const id = event.notification.data && event.notification.data.request;
 const url = '/phone/' + (typeof id === 'string' && /^[A-Za-z0-9_-]{43}$/.test(id) ? '#' + id : '');
 event.waitUntil(clients.openWindow(url));
});
`;
exports.PHONE_JS = String.raw `
'use strict';
const $ = id => document.getElementById(id);
const status = text => { $('status').textContent = text; };
let request = '';
function loadRequest() {
 if (location.search === '?setup=1') { clearRequest(); history.replaceState(null, '', '/phone/'); $('setup').hidden=false; $('approval').hidden=true; return; }
 const incoming = location.hash.slice(1);
 if (/^[A-Za-z0-9_-]{43}$/.test(incoming)) {
  request = incoming;
  try { sessionStorage.setItem('home-phone-request', JSON.stringify({id:request,expires:Date.now()+120000})); } catch {}
  history.replaceState(null, '', '/phone/');
 } else if (!request) {
  try { const saved = JSON.parse(sessionStorage.getItem('home-phone-request') || 'null'); if (saved && saved.expires > Date.now() && /^[A-Za-z0-9_-]{43}$/.test(saved.id)) request = saved.id; } catch {}
 }
 $('setup').hidden = !!request; $('approval').hidden = !request;
 if (request) { $('code').value=''; $('totp').value=''; status('Enter the code from your computer to approve this sign-in.'); }
}
function clearRequest() { request=''; try { sessionStorage.removeItem('home-phone-request'); } catch {} }
loadRequest();
window.addEventListener('hashchange', loadRequest);
async function api(path, body = {}) {
 const r = await fetch('/phone/' + path, {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(body), credentials:'same-origin', redirect:'error'});
 const data = await r.json(); if (!r.ok) { const error = new Error(data.error || 'Request failed'); error.verification = data; throw error; } return data;
}
function showError(error) {
 const data=error.verification;
 if (data && data.verificationRequired === true && ['/phone/device','/phone/remove'].includes(data.action) && typeof data.target === 'string' && data.target.length <= 256) { $('trust-action').value=data.action; $('trust-target').value=data.target; $('trust-verify').hidden=false; }
 status(error.message || 'Unable to continue');
}
function bind(id, action) { $(id).onclick = async () => { $(id).disabled = true; try { await action(); } catch(e) { showError(e); } finally { $(id).disabled = false; } }; }
function bytes(s) { return Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')), c => c.charCodeAt(0)); }
function base64url(buffer) { return btoa(String.fromCharCode(...new Uint8Array(buffer))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,''); }
function phoneKeyStore(value) {
 return new Promise((resolve, reject) => {
  const open = indexedDB.open('home-auth-trusted-phone', 1);
  open.onupgradeneeded = () => open.result.createObjectStore('keys');
  open.onerror = () => reject(new Error('Phone storage unavailable. Use a passkey or authenticator fallback.'));
  open.onsuccess = () => {
   const db = open.result, tx = db.transaction('keys', value ? 'readwrite' : 'readonly');
   const operation = value ? tx.objectStore('keys').put(value, 'current') : tx.objectStore('keys').get('current');
   let result;
   operation.onsuccess = () => { result = operation.result; };
   tx.oncomplete = () => { db.close(); resolve(value || result); };
   tx.onerror = tx.onabort = () => { db.close(); reject(new Error('Could not save this phone. Use a passkey or authenticator fallback.')); };
  };
 });
}
async function enrollmentKey() {
 let saved = await phoneKeyStore();
 if (!saved || !saved.privateKey || !saved.publicKey) {
  const pair = await crypto.subtle.generateKey({name:'ECDSA',namedCurve:'P-256'}, false, ['sign','verify']);
  saved = {privateKey:pair.privateKey, publicKey:await crypto.subtle.exportKey('jwk', pair.publicKey)};
  await phoneKeyStore(saved);
 }
 const restored = await phoneKeyStore();
 const proof = new TextEncoder().encode('home-auth-phone-storage-check');
 const signature = await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'}, restored.privateKey, proof);
 const publicKey = await crypto.subtle.importKey('jwk', restored.publicKey, {name:'ECDSA',namedCurve:'P-256'}, false, ['verify']);
 if (restored.privateKey.extractable || !await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'}, publicKey, signature, proof)) throw new Error('Could not verify this phone storage. Use a fallback.');
 return restored;
}

async function devices() {
 const result = await api('devices'); $('devices').replaceChildren();
 for (const device of result.devices) { const row = document.createElement('p'); row.textContent = device.label + ' · ' + new Date(device.createdAt).toLocaleDateString() + ' '; const remove = document.createElement('button'); remove.textContent = 'Remove'; remove.onclick = async () => { remove.disabled=true; try { await api('remove', {id:device.id}); await devices(); } catch(e) { showError(e); remove.disabled=false; } }; row.append(remove); $('devices').append(row); }
 if (!result.devices.length) $('devices').textContent = 'No phones connected.';
}
bind('refresh', devices);
bind('enable', async () => {
 if (!window.matchMedia('(display-mode: standalone)').matches && !navigator.standalone) throw new Error('Add this page to your Home Screen, then open ${displayName} from there.');
 if (!('serviceWorker' in navigator) || !('PushManager' in window)) throw new Error('Update iOS to a version supporting Home Screen web notifications.');
 const permission = await Notification.requestPermission(); if (permission !== 'granted') throw new Error('Allow notifications to connect this phone.');
 const config = await api('config');
 const registration = await navigator.serviceWorker.register('/phone/sw.js', {scope:'/phone/'});
 await navigator.serviceWorker.ready;
 const subscription = await registration.pushManager.getSubscription() || await registration.pushManager.subscribe({userVisibleOnly:true, applicationServerKey:bytes(config.publicKey)});
 const saved = await enrollmentKey();
 const result = await api('device', {subscription:subscription.toJSON(), approvalKey:saved.publicKey});
 if (typeof result.deviceId !== 'string' || !result.deviceId) throw new Error('Phone setup did not finish. Sign in and try again.');
 await phoneKeyStore({...saved,deviceId:result.deviceId});
 $('trust-verify').hidden=true; status('This phone is trusted. Future approvals need only the matching computer code.');
 try { await devices(); } catch { status('This phone is trusted. Future approvals need only the matching computer code. Sign in again to manage connected devices.'); }
});

bind('approve-device', async () => {
 const code = $('code').value.trim(), approvalRequest = request;
 if (!/^\d{6}$/.test(code)) throw new Error('Enter the six-digit code from your computer.');
 const saved = await phoneKeyStore();
 if (!saved || !saved.privateKey || !saved.deviceId) throw new Error('Trust this phone once through Account security, or use a passkey or authenticator below.');
 const options = await api('device-options', {request:approvalRequest,code,deviceId:saved.deviceId});
 const fields = JSON.parse(options.payload);
 if (!Array.isArray(fields) || fields[0] !== 'home-auth-phone-approval-v1' || fields[1] !== location.origin || fields[2] !== approvalRequest || fields[5] !== saved.deviceId || fields[7] <= Date.now()) throw new Error('Phone request changed. Restart sign-in.');
 const signature = await crypto.subtle.sign({name:'ECDSA',hash:'SHA-256'}, saved.privateKey, new TextEncoder().encode(options.payload));
 await api('approve-device', {request:approvalRequest,code,deviceId:saved.deviceId,signature:base64url(signature)});
 if (request === approvalRequest) { $('approval').hidden=true; clearRequest(); status('Approved. Return to your computer.'); }
});
bind('approve-totp', async () => {
 const code = $('code').value.trim(), totp = $('totp').value.trim();
 if (!/^\d{6}$/.test(code) || !/^\d{6}$/.test(totp)) throw new Error('Enter both the computer code and your authenticator code.');
 await api('approve-totp', {request, code, totp}); $('totp').value=''; $('approval').hidden=true; clearRequest(); status('Approved. Return to your computer.');
});
bind('approve', async () => {
 const code = $('code').value.trim(); if (!/^\d{6}$/.test(code)) throw new Error('Enter the six-digit code from your computer.');
 if (!PublicKeyCredential.parseRequestOptionsFromJSON) throw new Error('Update Safari to use passkey approval.');
 const options = await api('options', {request, code});
 const credential = await navigator.credentials.get({publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(options)});
 await api('approve', {request, code, response:credential.toJSON()}); $('approval').hidden = true; clearRequest(); status('Approved. Return to your computer and choose Check phone approval.');
});
`;