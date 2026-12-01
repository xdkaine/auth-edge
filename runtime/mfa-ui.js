"use strict";
const { displayName } = require('../lib/instance.cjs');
Object.defineProperty(exports, "__esModule", { value: true });
exports.MFA_JS = void 0;
exports.MFA_HTML = MFA_HTML;
const passkey_ui_1 = require("./passkey-ui");
function MFA_HTML(config, shared = false, recoveryEntry = false, invited = false, local = false) {
    return `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Verify your sign-in</title>

<style>body{font:16px system-ui;background:#f5f5f5;color:#171717;margin:0}main{max-width:440px;margin:8vh auto;padding:32px;background:white;border:1px solid #ddd;border-radius:12px}button,input{box-sizing:border-box;width:100%;padding:12px;margin:8px 0;font:inherit;border:1px solid #999;border-radius:6px}button{cursor:pointer;background:#171717;color:white}button:disabled{opacity:.5}label{display:block;margin-top:12px}summary{cursor:pointer;margin-top:24px}pre{white-space:pre-wrap;overflow-wrap:anywhere}#status{min-height:24px}h1{font-size:26px}</style>

<main><h1>Verify your sign-in</h1><section id="verification">${shared ? '<p>Use your shared passkey or approve on your phone, including over cellular.</p><button id="shared">Shared passkey or phone approval</button><p>Your existing internal methods remain available below.</p>' : '<p>Use a registered passkey to continue.</p>'}<button id="passkey">Use passkey</button>

${config.allowTotp ? '<label for="code">Authenticator code</label><input id="code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"><button id="totp">Verify code</button>' : ''}

${config.webPush ? '<button id="phone" hidden>Send phone approval</button><p id="phone-setup">Checking phone setup…</p><p id="phone-code" aria-live="polite"></p><section id="phone-fallback" hidden><p>Notification missing? Scan this with your phone camera or open the approval link on your phone.</p><img id="phone-qr" alt="Open this sign-in approval on your phone" style="max-width:100%;height:auto"><p><a id="phone-link">Open phone approval</a></p></section><button id="phone-poll" hidden>Check phone approval</button>' : ''}

${config.duo ? '<button id="push">Send phone approval</button><p id="push-code" aria-live="polite"></p><button id="poll" hidden>Check approval</button>' : ''}

<details id="recovery-options"${local ? ' hidden' : ''}${recoveryEntry ? ' open' : ''}><summary>I cannot use my verification methods</summary><p id="recovery-policy">Checking your account recovery policy...</p><div id="mailbox-recovery" hidden><p>Registering a replacement will revoke your old methods and remaining backup codes.</p><button id="recovery-send">Email me a recovery code</button><label for="recovery-code">Email recovery code</label><input id="recovery-code" autocomplete="one-time-code" maxlength="43"><button id="recovery-verify">Verify recovery code</button></div><label for="backup-code">Saved backup code</label><input id="backup-code" autocomplete="off" type="password" maxlength="43"><button id="recovery-backup">Use backup code</button><button id="recovery-request-admin" hidden>Request administrator recovery</button><p id="recovery-status" role="status"></p></details>

</section><details id="registration"${invited ? ' open' : local ? ' hidden' : ''}><summary>Register a verification method</summary>${invited ? '<p>Your invitation is ready. Register a passkey, then verify it to finish.</p><input type="hidden" id="grant">' : '<p>Use an enrollment code, or verify a backup code or mailbox recovery above. Confirming an authenticator code completes this sign-in.</p><label for="grant">Enrollment code</label><input id="grant" autocomplete="off" type="password">'}<button id="register">Register passkey</button>

${config.allowTotp ? '<button id="setup">Set up authenticator</button><section id="totp-enrollment" hidden><p>Scan this QR code with your authenticator app, or enter the setup key below.</p><img id="totp-qr" alt="Authenticator setup QR code" hidden style="max-width:100%;height:auto;margin:16px auto"><pre id="secret"></pre><label for="enrollment-code">Code from your new authenticator</label><input id="enrollment-code" inputmode="numeric" autocomplete="one-time-code" maxlength="6"><button id="enroll-totp">Confirm and sign in</button></section>' : ''}<button id="registration-back" type="button">Back to sign-in methods</button></details>

<button id="finish-retry" type="button" hidden>Continue verified sign-in</button><p id="status" role="status" aria-live="polite"></p><p><a href="/">Return to ${displayName}</a></p></main><script src="/mfa/app.js" defer></script></html>`;
}
// WebAuthn JSON APIs are browser-provided; no CDN or third-party scripts run on sign-in pages.
exports.MFA_JS = passkey_ui_1.WEBAUTHN_JS + String.raw `

'use strict';

const $ = id => document.getElementById(id);

const status = text => { $('status').textContent = text; };

async function api(action, body = {}) {

 const response = await fetch(location.pathname + '/' + action, { method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' }, body: JSON.stringify(body), credentials: 'same-origin', redirect: 'error' });

 const data = await response.json(); if (!response.ok) { const error = new Error(data.error || 'Verification failed'); error.serverMessage = true; throw error; } return data;

}

let phoneTimer, phoneDeadline = 0, phoneChecking = false, finishing = false, verified = false;

function stopPhonePolling() { clearTimeout(phoneTimer); phoneTimer = undefined; }

async function finish(data) { if (data.complete && !finishing) { verified = true; finishing = true; stopPhonePolling(); try { const result = await api('finish'); location.assign(result.redirect || '/admin'); } finally { finishing = false; if ($('finish-retry')) $('finish-retry').hidden = false; } } }

function bind(id, action) { const button = $(id); if (!button) return; button.onclick = async () => { button.disabled = true; status('Working…'); try { await action(); } catch (error) { status(error.serverMessage ? error.message : 'Verification was cancelled or could not be completed. Try again or choose another method.'); } finally { button.disabled = false; } }; }

bind('finish-retry', () => finish({complete:true}));

const grant = () => $('grant').value.trim();

$('registration').ontoggle = () => { $('verification').hidden = $('registration').open; };

bind('registration-back', async () => { $('registration').open = false; status('Choose a sign-in method.'); });

bind('shared', async () => { const result = await api('shared-start'); location.assign(result.redirect); });

if (!$('recovery-options')?.hidden) api('recovery-policy').then(policy => {

 $('mailbox-recovery').hidden = !policy.mailboxAvailable;

 $('recovery-request-admin').hidden = policy.mode !== 'administrator';

 $('recovery-policy').textContent = policy.mode === 'administrator' ? 'This is a privileged account. Mailbox-only recovery is blocked. Another administrator can verify your identity and issue recovery enrollment. If you are the only administrator, use an independently enrolled backup factor or controlled recovery through your trusted management system. A recovery request cannot approve itself.' : policy.mailboxAvailable ? 'Recover using your configured mailbox after your AD password has been verified.' : 'Use a saved backup code below. No recovery mailbox is configured; without a saved code, contact an administrator.';

}).catch(() => { $('recovery-policy').textContent = 'Recovery eligibility could not be verified. Restart sign-in or contact an administrator.'; }).finally(() => { if ($('phone')) api('phone-status').then(result => { $('phone').hidden = !result.available; $('phone-setup').textContent = result.available ? '' : 'No phone is connected yet. Sign in with your passkey, then open Account security to set up ${displayName} Authenticator on your iPhone.'; }).catch(() => { $('phone-setup').textContent = 'Phone setup could not be checked. Use your passkey or authenticator code.'; }); });

bind('recovery-request-admin', async () => { await api('recovery-request-admin'); $('recovery-status').textContent = 'Your request is recorded in Auth Manager. A different administrator can review it under Directory users, your account, Multi-factor authentication. After identity verification they can reset your methods and issue an enrollment code. This request does not unlock your account. If you are the only administrator, use an independently enrolled backup factor or controlled operator recovery.'; status('Administrator recovery requested.'); });

bind('recovery-backup', async () => { const code = $('backup-code').value.trim(); $('backup-code').value = ''; await api('recovery-backup', { code }); $('registration').open = true; $('grant').disabled = true; $('grant').value = ''; status('Recovery code accepted. Register a replacement, then use it to sign in. Your old methods and remaining backup codes are revoked only after replacement registration succeeds. Create a fresh set in Account security afterward.'); });

bind('recovery-send', async () => { const sent = await api('recovery-send'); $('recovery-status').textContent = 'Check your configured mailbox in another tab. Paste the latest code here before ' + new Date(sent.expiresAt).toLocaleTimeString() + '.'; status('Recovery email sent.'); });

bind('recovery-verify', async () => { const code = $('recovery-code').value.trim(); $('recovery-code').value = ''; await api('recovery-verify', { code }); $('registration').open = true; $('grant').disabled = true; $('grant').value = ''; $('recovery-status').textContent = 'Mailbox verified. Register a replacement below, then use it to finish signing in. Old methods are revoked only after registration succeeds.'; status('Ready to register your replacement method.'); });

bind('passkey', async () => {

 if (!globalThis.PublicKeyCredential || !navigator.credentials) { const error = new Error('This browser does not support passkeys. Update it or use an authenticator code.'); error.serverMessage = true; throw error; }

 const options = await api('passkey-options');

 const credential = await navigator.credentials.get({ publicKey: requestOptions(options) });

 await finish(await api('passkey-verify', { response: credentialJSON(credential) }));

});

bind('register', async () => {

 if (!globalThis.PublicKeyCredential || !navigator.credentials) { const error = new Error('This browser does not support passkeys. Update it or set up an authenticator.'); error.serverMessage = true; throw error; }

 const options = await api('register-options', { grant: grant() });

 const credential = await navigator.credentials.create({ publicKey: creationOptions(options) });

 await api('register-verify', { response: credentialJSON(credential) }); $('grant').value = ''; $('registration').open = false; status('Passkey registered. Use it above to finish signing in.');

});

bind('totp', async () => { const code = $('code').value.trim(); $('code').value = ''; await finish(await api('totp-verify', { code })); });

bind('setup', async () => { const data = await api('totp-setup', { grant: grant() }); if (!/^data:image\/gif;base64,[A-Za-z0-9+/=]+$/.test(data.qrDataUrl || '')) throw new Error('Authenticator setup could not be displayed. Please retry.'); $('totp-qr').src = data.qrDataUrl; $('totp-qr').hidden = false; $('secret').textContent = 'Enter this setup key in your authenticator: ' + data.secret; $('totp-enrollment').hidden = false; $('enrollment-code').focus(); status('Enter the six-digit code from your new authenticator.'); });

bind('enroll-totp', async () => { const code = $('enrollment-code').value.trim(); $('enrollment-code').value = ''; const result = await api('totp-enroll', { code }); $('totp-qr').removeAttribute('src'); $('totp-qr').hidden = true; $('secret').textContent = ''; $('grant').value = ''; $('totp-enrollment').hidden = true; status('Authenticator verified. Signing in…'); await finish(result); });

bind('phone', async () => { const result = await api('phone-start'); $('phone-code').textContent = 'Enter ' + result.code + ' in ${displayName} on your iPhone and follow the approval shown there.'; if (result.approvalUrl && /^data:image\/gif;base64,[A-Za-z0-9+/=]+$/.test(result.qrDataUrl || '')) { $('phone-link').href = result.approvalUrl; $('phone-qr').src = result.qrDataUrl; $('phone-fallback').hidden = false; } $('phone-poll').hidden = false; phoneDeadline = Date.now() + 120000; status('Waiting for your phone. This page will sign in automatically after approval.'); stopPhonePolling(); phoneTimer = setTimeout(checkPhoneApproval, 5000); });

async function checkPhoneApproval() {

 if (phoneChecking || finishing) return;

 if (verified) { await finish({complete:true}); return; }

 stopPhonePolling();

 if (Date.now() >= phoneDeadline) { status('Phone approval expired. Return to your application and start sign-in again.'); return; }

 phoneChecking = true;

 try {

  const result = await api('phone-poll');

  if (result.waiting) { status('Waiting for your phone. This page will sign in automatically after approval.'); phoneTimer = setTimeout(checkPhoneApproval, 5000); }

  else await finish(result);

 } catch (error) { status(error.serverMessage ? error.message : 'Could not check phone approval. Reconnecting...'); if (!error.serverMessage && Date.now() < phoneDeadline) phoneTimer = setTimeout(checkPhoneApproval, 5000); }

 finally { phoneChecking = false; }

}

bind('phone-poll', checkPhoneApproval);

window.addEventListener('pagehide', stopPhonePolling);

bind('push', async () => { const data = await api('push-start'); $('push-code').textContent = 'Enter ' + data.code + ' in Duo Mobile. Approve only this sign-in.'; $('poll').hidden = false; status('Waiting for phone approval.'); });

bind('poll', async () => { const result = await api('push-poll'); if (result.waiting) status('Waiting for approval. Check again shortly.'); else await finish(result); });

`;

const homeVerificationHTML=exports.MFA_HTML;
exports.MFA_HTML=(...args)=>homeVerificationHTML(...args).replace("</style>",require("./public-ui").SHELL_STYLE+("/* Shared verification uses the same " + displayName + " shell; native methods and IDs remain. */\n[hidden]{display:none!important}\nmain{box-sizing:border-box;width:min(calc(100% - 32px),500px);max-width:none;margin:0 auto;padding:40px 0 64px;border:0;border-radius:0;background:var(--canvas);overflow-wrap:anywhere}\nh1{margin:24px 0 12px;font-size:28px;font-weight:600;line-height:1.2;letter-spacing:-.04em}\np{color:var(--muted);margin:12px 0;line-height:1.6}\nbutton,input{display:block;box-sizing:border-box;min-height:44px;width:100%;max-width:100%;margin:8px 0;padding:11px 14px;border:1px solid var(--line);border-radius:8px;font:inherit;line-height:1.5}\nbutton{background:var(--ink);color:var(--canvas);cursor:pointer;white-space:normal}\nbutton:hover{opacity:.85}button:disabled{cursor:default;opacity:.5}\ninput{background:var(--canvas);color:var(--ink)}\nlabel{display:block;margin:20px 0 6px;font-size:13px;font-weight:500}\ndetails{margin-top:24px;padding-top:12px;border-top:1px solid var(--line)}\nsummary{min-height:44px;margin:0;padding:11px 0;cursor:pointer;line-height:1.5}\ndetails p{font-size:13px}\ndetails button,#phone,#push,#phone-poll,#poll,#registration-back{background:transparent;color:var(--ink)}\npre{max-width:100%;padding:12px;border:1px solid var(--line);border-radius:8px;font:13px/1.5 'Geist Mono',monospace;white-space:pre-wrap;overflow-wrap:anywhere}\n#status{margin:20px 0;min-height:24px;color:var(--ink)}\nmain>p:last-child{margin-top:24px;font-size:13px}\na{display:inline-flex;align-items:center;min-height:44px;text-underline-offset:3px}\n:focus-visible{outline:2px solid var(--ink);outline-offset:3px}\n@media(max-width:480px){main{padding-top:20px}h1{font-size:26px}}\n")+"</style>");
