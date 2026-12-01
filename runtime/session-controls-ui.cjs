'use strict';
const { displayName } = require('../lib/instance.cjs');
const C = require('./session-policy-core.cjs');
const esc = s => String(s).replace(/[&<>"']/g, x => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[x]));
const check = value => value ? ' checked' : '';
function account(policy, choice, state) {
  const stamp = n => n ? `<time datetime="${new Date(n).toISOString()}">${new Date(n).toISOString().replace('T', ' ').replace('.000Z', ' UTC')}</time>` : 'Verification time unavailable';
  return `<h2>Sign-in &amp; sessions</h2><p>These choices apply to this browser. Your administrator sets the maximum time between verifications.</p>${state.saved ? '<p role="status">Your browser choices were saved. They do not restart your verification timer.</p>' : ''}
<dl class="session-facts"><dt>Signed in as</dt><dd>${esc(state.username)}</dd><dt>Last verified</dt><dd>${stamp(state.verifiedAt)}</dd><dt>Sign-in reuse</dt><dd>${state.canReuse ? 'Available until ' + stamp(state.reusableUntil) : 'Verification will be required at your next sign-in'}</dd><dt>${displayName} requirement</dt><dd>${policy.reuseEnabled ? 'Verify again after ' + C.label(policy.reauthAfterSeconds) + '. An application can require verification sooner.' : 'Verify whenever a new sign-in is requested.'}</dd></dl>
<form method="post" action="/account/sessions"><fieldset class="session-options"><legend>Your choices on this browser</legend><label class="session-choice"><input name="reuse" type="checkbox"${check(choice.reuse && policy.reuseEnabled)}${policy.reuseEnabled ? '' : ' disabled'}><span>Reuse my recent sign-in<small>Skip another passkey or authenticator prompt while my verification is still valid.</small></span></label><label class="session-choice"><input name="persist" type="checkbox"${check(choice.persist && policy.allowPersistentSignIn)}${policy.allowPersistentSignIn && policy.reuseEnabled ? '' : ' disabled'}><span>Keep me signed in after closing the browser<small>${policy.allowPersistentSignIn ? 'Applies when you next verify your identity. Closing the browser does not extend the verification time.' : 'Your administrator has disabled this option.'}</small></span></label></fieldset><button type="submit">Save browser choices</button></form>
<h3>End sign-in reuse</h3><p>Forgetting this browser asks you to verify at the next sign-in. You can finish what you are doing in an already open app.</p><form method="post" action="/account/sessions/forget"><button type="submit">Forget my sign-in on this browser</button></form><h3>Sign out of ${displayName}</h3><p>End your ${displayName} account and connected sign-in session on this browser. Connected apps may keep their own sessions until they check ${displayName} again.</p><form method="post" action="/account/sessions/logout"><button type="submit">Sign out of ${displayName} on this browser</button></form><script src="/signin/options/client.js" defer></script>`;
}
const style = `.session-facts{display:grid;grid-template-columns:minmax(100px,1fr) minmax(0,2fr);gap:.7rem 1rem;margin:1.5rem 0}.session-facts dt{color:var(--muted)}.session-facts dd{margin:0;overflow-wrap:anywhere}.session-options{border:0;padding:0;margin:1.5rem 0}.session-choice{display:flex!important;align-items:flex-start;gap:.8rem;min-height:44px;margin:1rem 0!important}.session-choice input{width:auto!important;min-height:24px!important;margin:.1rem 0!important;flex:none}.session-choice small{display:block;color:var(--muted);font-weight:400;line-height:1.6;margin-top:.3rem}.signin-choice{margin:1rem 0;padding:1rem 0;border-top:1px solid var(--line);border-bottom:1px solid var(--line)}.signin-choice label{display:flex!important;gap:.7rem;align-items:flex-start;min-height:44px}.signin-choice input{width:auto!important;min-height:24px!important;margin:0!important}.signin-choice p{margin:.35rem 0 0!important;font-size:.875rem}.session-admin-form{max-width:620px;display:grid;gap:1.2rem}.session-admin-form label{display:grid;gap:.4rem}.session-admin-form .session-choice{display:flex!important}.session-admin-form small{color:var(--muted)}.session-admin-form select{width:100%;min-height:44px}.session-admin-form fieldset{border:0;padding:0;margin:0}.session-admin-form legend{font-weight:600;margin:1rem 0}.session-admin-actions{display:flex;flex-wrap:wrap;gap:.6rem}.session-admin-form [role=alert]{color:var(--danger,var(--text))}@media(max-width:480px){.session-facts{grid-template-columns:1fr;gap:.3rem}.session-facts dd{margin-bottom:.8rem}}`;
function loginMarkup() { return '<style>'+style+'</style><section class="signin-choice" data-signin-choices hidden aria-label="Sign-in options"><label><input type="checkbox" data-signin-persist><span>Keep me signed in on this browser</span></label><p data-signin-choice-copy></p><p data-signin-choice-status role="status" aria-live="polite"></p></section><script src="/signin/options/client.js" defer></script>'; }
function browserScript() {
  document.querySelectorAll('time[datetime]').forEach(e => { const date = new Date(e.dateTime); if (!Number.isNaN(date.getTime())) e.textContent = date.toLocaleString(); });
  const root = document.querySelector('[data-signin-choices]');
  if (!root) return;
  const input = root.querySelector('input'), copy = root.querySelector('[data-signin-choice-copy]'), status = root.querySelector('[data-signin-choice-status]');
  let busy = false, saved = false;
  document.addEventListener('submit', e => { if (busy) { e.preventDefault(); status.textContent = 'Wait for your sign-in choice to finish saving.'; } }, true);
  function lock(value) {
    busy = value; input.disabled = value;
    document.querySelectorAll('button').forEach(button => { if (value && !button.disabled) { button.dataset.signinChoiceLocked = '1'; button.disabled = true; } else if (!value && button.dataset.signinChoiceLocked) { delete button.dataset.signinChoiceLocked; button.disabled = false; } });
  }
  fetch('/signin/options', { credentials: 'same-origin', cache: 'no-store' }).then(async r => { if (!r.ok) throw Error(); return r.json(); }).then(data => {
    if (!data.policy.reuseEnabled || !data.policy.allowPersistentSignIn) return;
    saved = input.checked = data.choices.persist; root.hidden = false;
    const hours = data.policy.reauthAfterSeconds / 3600;
    copy.textContent = `Verify again after ${hours >= 24 && hours % 24 === 0 ? hours / 24 + (hours===24?' day':' days') : hours >= 1 ? hours + (hours===1?' hour':' hours') : data.policy.reauthAfterSeconds / 60 + ' minutes'}, even if you stay signed in.`;
    input.addEventListener('change', async () => {
      const next = input.checked; lock(true); status.textContent = 'Saving your choice…';
      try {
        const response = await fetch('/signin/options', { method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ reuse: true, persist: next }) });
        const value = await response.json(); if (!response.ok) throw Error(value.error || 'Your choice could not be saved.');
        saved = next; status.textContent = 'Sign-in choice saved.';
      } catch (error) { input.checked = saved; status.textContent = error.message || 'Your choice could not be saved.'; status.setAttribute('role', 'alert'); }
      finally { lock(false); }
    });
  }).catch(() => { /* Default session-only sign-in remains available. */ });
}
function script(res) { res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }).end('(' + browserScript.toString() + ')();'); }
function adminScript(api, confirmChange) {
  const panel = document.getElementById('session-policy-panel'), status = panel.querySelector('[data-session-status]'), form = panel.querySelector('form');
  const fieldset = panel.querySelector('fieldset'), save = form.querySelector('[type=submit]'), reload = panel.querySelector('[data-session-reload]');
  const reuse = form.elements.reuse, hours = form.elements.duration, persist = form.elements.persist, app = form.elements.application, interval = form.elements.appDuration;
  let loaded = null, loading = false, dirty = false, epoch = 0, overrides = {};
  function announce(message, error = false) { status.textContent = message; status.setAttribute('role', error ? 'alert' : 'status'); }
  function dirtyState() { dirty = true; announce('Unsaved changes. Save to apply them.'); }
  async function load() {
    if (loading) return;
    if (dirty && !(await confirmChange({ title: 'Discard unsaved session settings?', description: ('Reload the settings currently saved in ' + displayName + '.'), confirmLabel: 'Reload settings' })).confirmed) return;
    const current = ++epoch; loading = true; loaded=null; fieldset.disabled = true; save.disabled = true; announce('Loading current sign-in settings…');
    try {
      const value = await api('GET', '/admin/api/session-policy'); if (current !== epoch) return;
      if(!value.policy||!Array.isArray(value.applications))throw Error('Saved settings could not be loaded. Use Reload current settings to try again.');
      loaded = value; overrides={...value.policy.applications}; dirty = false; reuse.checked = value.policy.reuseEnabled; persist.checked = value.policy.allowPersistentSignIn;
      hours.value = String(value.policy.reauthAfterSeconds);
      if (!hours.value) { const option = document.createElement('option'); option.value = String(value.policy.reauthAfterSeconds); option.textContent = value.policy.reauthAfterSeconds / 60 + ' minutes'; hours.append(option); hours.value = option.value; }
      app.replaceChildren();const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='Choose an application';app.append(placeholder);
      value.applications.forEach(app => {
        const option=document.createElement('option');option.value=app.clientId;option.textContent=app.name;form.elements.application.append(option);
      });
      selectApp();summary();
      fieldset.disabled = !value.writable; save.disabled = !value.writable;
      announce((value.writable?'Current settings loaded. ':'Read only. Sign in with a directory administrator to change these settings. ')+'Last saved by ' + (value.updatedBy==='initial-session-controls'?(displayName + ' defaults'):value.updatedBy) + ' on ' + new Date(value.updatedAt).toLocaleString() + '.');
      return true;
    } catch (error) { announce(error.message || 'Settings are unavailable. Reload to try again.', true);return false; }
    finally { loading = false; }
  }
  function summary(){const count=Object.keys(overrides).length;panel.querySelector('[data-session-overrides]').textContent=count?count+' application'+(count===1?' has':'s have')+(' a custom verification interval. Other applications use the ' + displayName + ' default.'):('All applications use the ' + displayName + ' default.');}
  function selectApp(){interval.disabled=!app.value;const seconds=overrides[app.value]||0;if(![...interval.options].some(o=>Number(o.value)===seconds)){const option=document.createElement('option');option.value=String(seconds);option.textContent=seconds/60+' minutes';interval.append(option);}interval.value=String(seconds);}
  app.addEventListener('change',selectApp);
  interval.addEventListener('change',()=>{if(app.value){if(Number(interval.value))overrides[app.value]=Number(interval.value);else delete overrides[app.value];summary();}});
  form.addEventListener('change',e=>{if(e.target!==app)dirtyState();});
  reload.addEventListener('click', load);
  form.addEventListener('submit', async e => {
    e.preventDefault(); if (!loaded || loading) return;
    for (const [id,seconds]of Object.entries(overrides)) {
      if (seconds > Number(hours.value)) {app.value=id;selectApp();announce(('An application can require verification sooner than the ' + displayName + ' default. Choose a shorter interval for ') + app.selectedOptions[0].textContent + '.', true); interval.focus(); return; }
    }
    const body = { version: loaded.version, policy: { reuseEnabled: reuse.checked, reauthAfterSeconds: Number(hours.value), allowPersistentSignIn: persist.checked, applications:{...overrides} } };
    loading = true; fieldset.disabled=true;save.disabled = true; reload.disabled = true; announce('Saving sign-in settings…');
    try { await api('PUT', '/admin/api/session-policy', body); dirty = false; loading = false; if(await load())announce('Sign-in settings saved. They apply to new sign-in requests within 10 seconds. Existing open app sessions are not forcibly ended.'); }
    catch (error) { announce(error.message || 'Save failed. Your draft is still here.', true); }
    finally { loading = false; reload.disabled = false; save.disabled = !loaded?.writable;fieldset.disabled=!loaded?.writable; }
  });
  document.querySelector('[data-open-session-settings]').addEventListener('click', () => { window.HomeAdmin.openTask(panel, 'Sign-in & sessions', 'signin-sessions'); if (!loaded) load(); });
  window.addEventListener('beforeunload', e => { if (dirty) { e.preventDefault(); e.returnValue = ''; } });
}
function adminMarkup() {
  return `<section id="session-policy-panel" hidden><p>Set when ${displayName} asks someone to verify again. Users can choose less reuse on their own browser. Security changes still require fresh verification.</p><form class="session-admin-form"><fieldset disabled><legend>${displayName} sign-in policy</legend><label class="session-choice"><input type="checkbox" name="reuse"><span>Reuse recent sign-ins<small>Let connected applications recognize an existing verified ${displayName} session.</small></span></label><label>Ask for verification again after<select name="duration"><option value="300">5 minutes</option><option value="900">15 minutes</option><option value="1800">30 minutes</option><option value="3600">1 hour</option><option value="7200">2 hours</option><option value="14400">4 hours</option><option value="28800">8 hours</option><option value="86400">1 day</option><option value="604800">7 days</option></select><small>Count from actual identity verification. Opening another app never restarts this timer.</small></label><label class="session-choice"><input type="checkbox" name="persist"><span>Allow “Keep me signed in”<small>Users may keep their session after closing the browser. The verification interval still applies.</small></span></label><h3>Application requirements</h3><p>Choose an application to require verification sooner. Its own explicit verification request can also be stricter.</p><label>Application<select name="application"><option value="">Choose an application</option></select></label><label>Verification interval<select name="appDuration" disabled><option value="0">Use ${displayName} default</option><option value="300">5 minutes</option><option value="900">15 minutes</option><option value="1800">30 minutes</option><option value="3600">1 hour</option><option value="7200">2 hours</option><option value="14400">4 hours</option><option value="28800">8 hours</option><option value="86400">1 day</option><option value="604800">7 days</option></select></label><p data-session-overrides>All applications use the ${displayName} default.</p></fieldset><p data-session-status role="status" aria-live="polite">Load current settings before editing.</p><div class="session-admin-actions"><button type="submit" disabled>Save sign-in settings</button><button type="button" data-session-reload>Reload current settings</button></div></form></section>`;
}
module.exports = { account, style, loginMarkup, script, adminMarkup, adminScript };
