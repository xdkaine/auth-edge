"use strict";
const { displayName } = require('../lib/instance.cjs');
Object.defineProperty(exports, "__esModule", { value: true });
exports.ACCOUNT_STYLE = void 0;
exports.accountNavigation = accountNavigation;
exports.accountOverview = accountOverview;
const render_1 = require("./render");
const sections = [
    ['overview', '/account', 'Overview'], ['picture', '/account/picture', 'Profile picture'],
    ['sessions','/account/sessions','Sign-in & sessions'], ['passkeys', '/account/passkeys', 'Passkeys'], ['password', '/account/password', 'Password'],
    ['recovery', '/account/recovery-codes', 'Backup codes'], ['mail', '/account/app-passwords', 'Mail app passwords'],
];
exports.ACCOUNT_STYLE = `
.account-shell{max-width:900px}.account-nav{display:flex;gap:.4rem;flex-wrap:wrap;padding:1.2rem 0;border-bottom:1px solid var(--line);margin-bottom:1.75rem}.account-nav a{display:inline-flex;align-items:center;min-height:44px;padding:.65rem .85rem;border-radius:7px;text-decoration:none;color:var(--muted)}.account-nav a[aria-current],.account-nav a:hover{background:var(--ink);color:var(--canvas)}
.account-content{max-width:620px}.account-overview{max-width:none}.account-heading{margin:0 0 .6rem}.account-muted{color:var(--muted)}.account-grid{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem;margin:1.5rem 0 2rem}.account-card{display:flex;flex-direction:column;gap:.7rem;padding:1.35rem;border:1px solid var(--line);border-radius:12px;text-decoration:none;min-height:160px}.account-card:hover{border-color:var(--muted)}.account-card h2{font-size:1rem;margin:0}.account-card p{margin:0;color:var(--muted)}.account-card .card-link{margin-top:auto;font-weight:550}.account-notice{padding:1rem 1.15rem;border:1px solid var(--line);border-radius:8px}.account-shell .account-logout{display:block;margin:1.75rem 0 0}.account-shell .account-logout button{min-height:44px;padding:.65rem 1rem;background:transparent;color:var(--ink)}.account-shell pre{white-space:pre-wrap;overflow-wrap:anywhere;padding:1.1rem;border:1px solid var(--line);border-radius:8px;font-family:'Geist Mono',monospace}.mail-settings{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:1rem;margin:1.5rem 0}.mail-settings section{padding:1rem;border:1px solid var(--line);border-radius:8px}.mail-settings h3{margin:0 0 .75rem}.mail-settings dl{margin:0}.mail-settings dt{color:var(--muted);font-size:.85rem;margin-top:.65rem}.mail-settings dd{margin:.15rem 0 0;overflow-wrap:anywhere}.account-shell table{width:100%;border-collapse:collapse;text-align:left}.account-shell th,.account-shell td{padding:.75rem .4rem;border-bottom:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}.account-shell td form{margin:0}.account-shell td button{min-height:44px;padding:.5rem .75rem}.account-shell :focus-visible{outline-width:3px}
@media(max-width:620px){.account-grid,.mail-settings{grid-template-columns:1fr}.account-card{min-height:140px}.account-nav{gap:.2rem}.account-nav a{font-size:.85rem;padding:.6rem}.account-shell table{font-size:.8rem}.account-shell th,.account-shell td{padding:.6rem .2rem}}
`;
function accountNavigation(section, mailEnabled) {
    return `<nav class="account-nav" aria-label="Account settings">${sections.filter(([id]) => id !== 'mail' || mailEnabled).map(([id, path, name]) => `<a href="${path}"${id === section ? ' aria-current="page"' : ''}>${name}</a>`).join('')}</nav>`;
}
function accountOverview(username, count, mailEnabled, phoneEnabled) {
    const card = (title, text, href, action) => `<a class="account-card" href="${href}"><h2>${title}</h2><p>${text}</p><span class="card-link">${action} <span aria-hidden="true">→</span></span></a>`;
    return `<p class="account-muted">Signed in as <strong>${(0, render_1.escapeHtml)(username)}</strong>.</p><h2 class="account-heading">Account settings</h2><p class="account-muted">Choose what you want to manage.</p>${count === 0 ? '<p class="account-notice" role="status">No backup codes saved yet. Create a set now so you can recover if you lose your passkey and authenticator.</p>' : `<p class="account-notice" role="status">${count} unused backup codes remaining.</p>`}<div class="account-grid">${card('Sign-in & sessions','Choose how this browser remembers your sign-in and review when verification expires.','/account/sessions','Manage sign-in')}${card('Passkeys', 'Add another passkey while keeping your existing ones.', '/account/passkeys', 'Manage passkeys')}${card('Account password', 'Change your directory password securely.', '/account/password', 'Manage password')}${card('Backup codes', 'Save one-time codes somewhere separate from your phone.', '/account/recovery-codes', 'Manage backup codes')}${mailEnabled ? card('Mail app passwords', 'Create and revoke device passwords. Find your IMAP and SMTP settings.', '/account/app-passwords', 'Manage mail devices') : ''}${phoneEnabled ? card('Phone approvals', ('Set up or manage ' + displayName + ' Authenticator' + ' on your phone.'), '/phone/', 'Manage phone') : ''}</div><form class="account-logout" method="post" action="/account/logout"><button type="submit">Sign out</button></form>`;
}

exports.ACCOUNT_STYLE+=require('./account-passkeys-ui.cjs').style;

exports.ACCOUNT_STYLE+=require('./session-controls-ui.cjs').style;
