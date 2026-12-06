"use strict";
const { displayName } = require('../lib/instance.cjs');
Object.defineProperty(exports, "__esModule", { value: true });
exports.completeAccountLogin = completeAccountLogin;
exports.handleAccountPassword = handleAccountPassword;
const public_ui_1 = require("./public-ui");
const db_1 = require("./db");
const account_ui_1 = require("./account-ui");
const passkey_ui_1 = require("./passkey-ui");
const recovery_codes_1 = require("./recovery-codes");
const ldap_1 = require("./ldap");
const mfa_crypto_1 = require("./mfa-crypto");
const httputil_1 = require("./httputil");
const turnstile_1 = require("./turnstile");
const password_service_1 = require("./password-service");
const render_1 = require("./render");
const clone_safety_1 = require("./clone-safety");
const mail_app_passwords_1 = require("./mail-app-passwords");
const COOKIE = '__Host-auth_account';
const PREFIX = 'authsvc:account-password:';
const SESSION_SECONDS = require('./signin-lifetime.cjs').SIGNIN_SECONDS;
const approvalKey = (key) => key + ':approval';
const ACTIONS = ['/account/passkeys/add', '/account/password', '/account/recovery-codes', '/account/app-passwords/create', '/account/app-passwords/revoke', '/phone/device', '/phone/remove'];
function actionTarget(path, form) {
    return path.endsWith('/revoke') ? (form.id ?? '') : path.endsWith('/create') ? (form.label ?? '').trim() : '';
}
function actionApproval(receipt, action, target) {
    return JSON.stringify({ receipt, action, target });
}
const headers = { 'Cache-Control': 'no-store', 'Referrer-Policy': 'same-origin', 'X-Content-Type-Options': 'nosniff' };
function page(body, recovery = false, section) {
    return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${recovery ? 'Account recovery' : 'Account security'} · ${displayName}</title><style>${public_ui_1.SHELL_STYLE}${account_ui_1.ACCOUNT_STYLE}</style></head><body><main class="shell account-shell"><header class="bar"><a class="brand" href="/">${displayName}</a></header><h1>${recovery ? 'Recover your account' : 'Account security'}</h1>${section ? (0, account_ui_1.accountNavigation)(section, (0, mail_app_passwords_1.mailPasswordsEnabled)()) : ''}<div class="account-content${section === 'overview' ? ' account-overview' : ''}">${body}</div><footer class="account-footer">Contact an administrator.</footer></main></body></html>`;
}
function html(res, body, status = 200, recovery = false, section, fullPage = false) {
    res.writeHead(status, { ...headers, 'Content-Type': 'text/html; charset=utf-8', 'Content-Security-Policy': "default-src 'none'; style-src 'self' 'unsafe-inline'; font-src 'self'; img-src 'self' data:; script-src 'self' https://challenges.cloudflare.com; frame-src https://challenges.cloudflare.com; connect-src 'self'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'" }).end(fullPage ? body : page(body, recovery, section));
}
function input(name, label, autocomplete, id = name) {
    return `<label for="${id}">${label}</label><input id="${id}" name="${name}" type="password" autocomplete="${autocomplete}" ${autocomplete === 'new-password' ? 'minlength="14"' : ''} maxlength="256" required>`;
}
function passwordLoginForm(config, recovery = false) {
    return `<form method="post" action="/account/login">${recovery ? '<input type="hidden" name="recovery" value="backup">' : ''}<label for="username">Username</label><input id="username" name="username" autocomplete="username" maxlength="104" required>${input('password', 'Account password', 'current-password')}${config.turnstileEnabled === false ? '' : `<div class="cf-turnstile" data-action="auth" data-sitekey="${(0, render_1.escapeHtml)(config.turnstileSiteKey)}"></div><script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>`}<button type="submit">${recovery ? 'Continue to backup-code recovery' : 'Continue'}</button></form>`;
}
async function completeAccountLogin(res, redis, login, receipt) {
    const previousKey = login.context.previousSessionKey;
    const action = login.context.action;
    const target = login.context.target;
    if (typeof previousKey === 'string') {
        if (!previousKey.startsWith(PREFIX))
            throw new Error('Invalid account session');
        const previous = await redis.get(previousKey);
        const state = previous ? JSON.parse(previous) : null;
        if (!state || state.username !== login.username || state.directoryId !== login.directoryId || state.credentialVersion !== login.credentialVersion)
            throw new Error('Account session changed during verification');
        // Atomically revoke the cookie that started step-up. A stolen old cookie dies here.
        if (await redis.getDel(previousKey) !== previous)
            throw new Error('Account session already replaced');
        await redis.getDel(approvalKey(previousKey));
    }
    const verifiedAt = Number.isFinite(login.context.sessionReuseVerifiedAt)?login.context.sessionReuseVerifiedAt:Number.isFinite(login.context.qrVerifiedAt) ? Math.min(login.context.qrVerifiedAt,Date.now()) : Date.now();
    const sessionTtl = Math.min(SESSION_SECONDS, login.context.sessionReuseTtl || SESSION_SECONDS, await redis.ttl('authsvc:mfa:receipt:' + receipt), require('./signin-lifetime.cjs').remainingSeconds(verifiedAt));
    if (!Number.isInteger(sessionTtl) || sessionTtl < 1) throw new Error('Verification expired before Account sign-in');
    const token = (0, mfa_crypto_1.opaqueToken)();
    await redis.set(PREFIX + (0, mfa_crypto_1.digest)(token), JSON.stringify({ username: login.username, directoryId: login.directoryId, receipt, credentialVersion: login.credentialVersion, verifiedAt }), { EX: sessionTtl });
    // Normal sign-in grants no broad mutation approval.
    if (typeof previousKey === 'string' && typeof action === 'string' && ACTIONS.includes(action) && typeof target === 'string') {
        await redis.set(approvalKey(PREFIX + (0, mfa_crypto_1.digest)(token)), actionApproval(receipt, action, target), { EX: 120 });
    }
    const redirect = action === '/account/passkeys/add' ? '/account/passkeys' : action === '/account/password' || action === '/account/recovery-codes' ? action : typeof action === 'string' && ['/phone/device', '/phone/remove'].includes(action) ? '/phone/?setup=1' : typeof action === 'string' && ['/account/app-passwords/create', '/account/app-passwords/revoke'].includes(action) ? '/account/app-passwords' : '/account';
    const cookie=`${COOKIE}=${token}; Path=/; Secure; HttpOnly; SameSite=Strict${login.context.persistentSignIn?'; Max-Age='+sessionTtl:''}`;
    const previousCookies=res.getHeader('Set-Cookie')||[];
    const cookies=[...(Array.isArray(previousCookies)?previousCookies:[previousCookies]),cookie,require('./session-policy-core.cjs').pauseCookie(false)];
    if(login.context.sessionReuseTtl){res.writeHead(303,{...headers,'Set-Cookie':cookies,Location:redirect}).end();return;}
    res.writeHead(200,{...headers,'Content-Type':'application/json','Set-Cookie':cookies}).end(JSON.stringify({redirect}));
}
async function handleAccountPassword(req, res, config, redis, mfa) {
    const path = new URL(req.url ?? '/', config.issuer).pathname;
    if(req.method==='GET' && path==='/account/passkeys/client.js'){require('./account-passkeys.cjs').script(res);return true;}
    if (await (0, mail_app_passwords_1.handleMailPasswordVerification)(req, res, config, redis))
        return true;
    if (!['/account/picture', '/account/picture/remove', '/account/passkeys', '/account/passkeys/add', '/account/passkeys/options', '/account/passkeys/verify', '/account/passkeys/cancel', '/account', '/account/login', '/account/password', '/account/logout', '/recover', '/recover/login', '/account/recovery-codes', '/account/app-passwords', '/account/app-passwords/create', '/account/app-passwords/revoke', '/account/verify'].includes(path))
        return false;
    let attemptedUsername = 'anonymous';
    try {
        if (!config.mfa?.required || (0, clone_safety_1.isProductionCloneReadOnly)())
            throw new password_service_1.PasswordError(403, 'Password management requires MFA and is unavailable in clone mode.');
        const method = req.method ?? 'GET';
        if (method !== 'GET' && method !== 'POST')
            throw new password_service_1.PasswordError(405, 'Method not allowed.');
        const pictureUpload = path === '/account/picture' && method === 'POST';
        if (pictureUpload && (req.headers.origin !== config.mfa.origin || req.headers['content-type']?.split(';')[0] !== 'multipart/form-data'))
            throw new password_service_1.PasswordError(403, 'Invalid picture upload origin or format.');
        if (method === 'POST' && !pictureUpload && (req.headers.origin !== config.mfa.origin || !((['/account/passkeys/options','/account/passkeys/verify'].includes(path) || path==='/account/passkeys/cancel'&&req.headers['content-type']?.split(';')[0]==='application/json') ? req.headers['content-type']?.split(';')[0]==='application/json' : req.headers['content-type']?.split(';')[0]==='application/x-www-form-urlencoded')))
            throw new password_service_1.PasswordError(403, 'Invalid form origin. Reopen Account security and try again.');
        const cookie = (0, httputil_1.parseCookies)(req)[COOKIE];
        const key = typeof cookie === 'string' && /^[A-Za-z0-9_-]{43}$/.test(cookie) ? PREFIX + (0, mfa_crypto_1.digest)(cookie) : '';
        const raw = key ? await redis.get(key) : null;
        const session = raw ? JSON.parse(raw) : null;
        if (method === 'POST' && (path === '/account/login' || path === '/recover/login')) {
            const ip = (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders });
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(redis, PREFIX + 'ip:' + (0, mfa_crypto_1.digest)(ip ?? 'unknown'), 10, 900)).allowed)
                throw new password_service_1.PasswordError(429, 'Too many attempts. Wait 15 minutes.');
            const form = Object.fromEntries(new URLSearchParams(await (0, httputil_1.readRawBody)(req, 8192)));
            const username = (form.username ?? '').trim().toLowerCase();
            if (/^[a-z0-9._@-]{1,104}$/.test(username)) attemptedUsername = username;
            if (!/^[a-z0-9._@-]{1,104}$/.test(username) || !form.password || form.password.length > 256)
                throw new password_service_1.PasswordError(400, 'Enter your directory username and password.');
            // Directory GUID is used for the account budget so UPN aliases cannot multiply guesses.
            const ad = await (0, ldap_1.loadAdAdminState)(config, username);
            if (!ad.ok || !ad.directoryId || ad.disabled || ad.locked || ad.expired)
                throw new password_service_1.PasswordError(401, 'Sign-in could not be verified.');
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(redis, PREFIX + 'login:' + ad.directoryId, 5, 900)).allowed)
                throw new password_service_1.PasswordError(429, 'Too many attempts. Wait 15 minutes.');
            if (!await (0, turnstile_1.verifyTurnstile)(config, form['cf-turnstile-response'] ?? '', ip))
                throw new password_service_1.PasswordError(403, 'Human verification failed.');
            const auth = await (0, ldap_1.authenticateAd)(config, username, form.password, { withProfile: true });
            if (auth.success ? auth.profile?.directoryId !== ad.directoryId : path === '/recover/login' || form.recovery === 'backup' || !['password_expired', 'password_change_required'].includes(auth.status))
                throw new password_service_1.PasswordError(401, 'Sign-in could not be verified.');
            // This session can ONLY change a password, with AD verifying the old password again.
            await mfa.begin(req, res, { accountId: username, username, directoryId: ad.directoryId, credentialVersion: auth.credentialVersion, destination: 'account', context: { allowEmailRecovery: auth.success, recoveryEntry: path === '/recover/login' || form.recovery === 'backup' } });
            return true;
        }
        if (method === 'POST' && path === '/account/logout') {
            if (key) {
                await redis.getDel(key);
                await redis.getDel(approvalKey(key));
            }
            res.writeHead(303, { ...headers, Location: '/account', 'Set-Cookie': `${COOKIE}=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0` }).end();
            return true;
        }
        if (method === 'GET' && path === '/recover') {
            html(res, recoveryEntryBody(config), 200, true);
            return true;
        }
        const verified = session && await mfa.validateReceipt(session.receipt, session.username, 'account');
        if (path === '/account/picture' || path === '/account/picture/remove') {
            await require('../lib/profile-pictures.cjs').accountPage(req, res, {
                config, redis, session, verified, render: body => html(res, body, 200, false, 'picture'),
            }, path);
            return true;
        }
        if (path === '/account/verify') {
            if (!verified || !session || !Number.isInteger(session.credentialVersion))
                throw new password_service_1.PasswordError(401, 'Sign in again to verify this session.');
            if (method !== 'POST')
                throw new password_service_1.PasswordError(405, 'Use the verification button.');
            const form = Object.fromEntries(new URLSearchParams(await (0, httputil_1.readRawBody)(req, 8192)));
            if (!ACTIONS.includes(form.action ?? '') || (form.target ?? '').length > 256)
                throw new password_service_1.PasswordError(400, 'Choose the action you want to verify.');
            await mfa.begin(req, res, { accountId: session.username, username: session.username, directoryId: session.directoryId, credentialVersion: session.credentialVersion, destination: 'account', context: { allowEmailRecovery: false, previousSessionKey: key, action: form.action, target: form.target ?? '' } });
            return true;
        }
        const approval = verified && session ? await redis.get(approvalKey(key)) : null;
        const approved = (action, target = '') => !!session && approval === actionApproval(session.receipt, action, target);
        const stepUp = (action, target = '') => html(res, `<h2>Verify this action</h2><p>You are still signed in. Verify with your passkey, authenticator, or phone approval before making this change. Then submit the change again; passwords are not retained.</p><form method="post" action="/account/verify"><input type="hidden" name="action" value="${(0, render_1.escapeHtml)(action)}"><input type="hidden" name="target" value="${(0, render_1.escapeHtml)(target)}"><button type="submit">Verify my identity</button></form><p><a href="/account">Return to Account security</a></p>`);
        if(path.startsWith('/account/passkeys')){await require('./account-passkeys.cjs').handle(req,res,{config,redis,mfa,key,session,verified,approval,approved,render:(body,status=200)=>html(res,body,status,false,'passkeys')});return true;}
        if (method === 'GET' && ['/account/password', '/account/recovery-codes'].includes(path)) {
            if (!verified || !session) {
                res.writeHead(303, { ...headers, Location: '/account' }).end();
                return true;
            }
            if (path === '/account/password') {
                html(res, `<h2>Change your password</h2><p>Use at least 14 characters. Your directory also checks complexity, history and minimum age. Changing your password requires signing in again.</p><form method="post" action="/account/password">${input('currentPassword', 'Current or temporary password', 'current-password')}${input('newPassword', 'New password', 'new-password')}${input('confirmPassword', 'Confirm new password', 'new-password')}<button type="submit">Change my password</button></form>`, 200, false, 'password');
            }
            else {
                const count = await (0, recovery_codes_1.remainingRecoveryCodes)(config, session.directoryId);
                const backupCodes = backupCodesContent(count, approved('/account/recovery-codes'));
                html(res, backupCodes, 200, false, 'recovery');
            }
            return true;
        }
        if (path.startsWith('/account/app-passwords')) {
            if (!verified || !session) {
                if (method === 'GET') {
                    res.writeHead(303, { ...headers, Location: '/account' }).end();
                    return true;
                }
                throw new password_service_1.PasswordError(401, 'Sign in with MFA through Account security first.');
            }
            if (method === 'GET' && path === '/account/app-passwords') {
                let pending;
                try {
                    const grant = approval ? JSON.parse(approval) : null;
                    if (grant && typeof grant.target === 'string' && ['/account/app-passwords/create', '/account/app-passwords/revoke'].includes(grant.action) && approved(grant.action, grant.target))
                        pending = { action: grant.action.endsWith('/create') ? 'create' : 'revoke', target: grant.target };
                }
                catch { /* An invalid approval never authorizes a pending action. */ }
                html(res, await (0, mail_app_passwords_1.mailPasswordPage)(config, session, pending), 200, false, 'mail');
                return true;
            }
            const action = path === '/account/app-passwords/create' ? 'create' : path === '/account/app-passwords/revoke' ? 'revoke' : null;
            if (method !== 'POST' || !action)
                throw new password_service_1.PasswordError(405, 'Method not allowed.');
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(redis, PREFIX + 'app-password:' + session.directoryId, 5, 900)).allowed)
                throw new password_service_1.PasswordError(429, 'Too many attempts. Wait 15 minutes.');
            const form = Object.fromEntries(new URLSearchParams(await (0, httputil_1.readRawBody)(req, 8192)));
            if (action === 'create')
                form.label = (0, mail_app_passwords_1.mailDeviceLabel)(form.label);
            else if (!/^[\w-]{16,64}$/.test(form.id ?? ''))
                throw new password_service_1.PasswordError(400, 'Invalid app password.');
            const target = actionTarget(path, form);
            if (!approved(path, target)) {
                await mfa.begin(req, res, { accountId: session.username, username: session.username, directoryId: session.directoryId, credentialVersion: session.credentialVersion, destination: 'account', context: { allowEmailRecovery: false, previousSessionKey: key, action: path, target } });
                return true;
            }
            html(res, await (0, mail_app_passwords_1.mutateMailPassword)(config, session, action, form, async (consume = false) => {
                if (!await mfa.validateReceipt(session.receipt, session.username, 'account'))
                    return false;
                return (consume ? await redis.getDel(approvalKey(key)) : await redis.get(approvalKey(key))) === actionApproval(session.receipt, path, target);
            }), 200, false, 'mail');
            return true;
        }
        if (method === 'POST' && path === '/account/recovery-codes') {
            if (!verified || !session)
                throw new password_service_1.PasswordError(401, 'Sign in with an existing MFA method first.');
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(redis, PREFIX + 'recovery-codes:' + session.directoryId, 3, 900)).allowed)
                throw new password_service_1.PasswordError(429, 'Too many attempts. Wait 15 minutes.');
            const form = Object.fromEntries(new URLSearchParams(await (0, httputil_1.readRawBody)(req, 8192)));
            if (!approved(path)) {
                if (!Number.isInteger(session.credentialVersion))
                    throw new password_service_1.PasswordError(401, 'Sign in again to verify this session.');
                await mfa.begin(req, res, { accountId: session.username, username: session.username, directoryId: session.directoryId, credentialVersion: session.credentialVersion, destination: 'account', context: { allowEmailRecovery: false, previousSessionKey: key, action: path, target: '' } });
                return true;
            }
            const codes = await (0, recovery_codes_1.createRecoveryCodes)(config, session.username, session.directoryId, form.currentPassword, async () => await mfa.validateReceipt(session.receipt, session.username, 'account') && await redis.getDel(approvalKey(key)) === actionApproval(session.receipt, path, ''));
            html(res, '<h2>Save your backup codes now</h2><p>These 10 codes are shown only once. Print or save this page somewhere secure and separate from your phone. Each code works once with your account password. Creating this set has invalidated all previous backup codes. Never email or share these codes.</p><pre aria-label="Backup codes">' + codes.map(render_1.escapeHtml).join('\n') + '</pre><h2>How to recover</h2><p>Open <strong>' + (0, render_1.escapeHtml)(config.issuer) + '/recover</strong>, enter your account password, then one saved backup code. Register a replacement method and create a fresh set of backup codes afterward.</p><p><a href="/account">I saved my codes — return to Account security</a></p>', 200, false, 'recovery');
            return true;
        }
        if (method === 'POST' && path === '/account/password') {
            if (!verified || !session)
                throw new password_service_1.PasswordError(401, 'Your verification expired. Sign in again.');
            if (!(await (0, turnstile_1.checkEndpointRateLimit)(redis, PREFIX + 'change:' + session.directoryId, 3, 900)).allowed)
                throw new password_service_1.PasswordError(429, 'Too many password-change attempts. Wait 15 minutes.');
            const form = Object.fromEntries(new URLSearchParams(await (0, httputil_1.readRawBody)(req, 8192)));
            if (form.newPassword !== form.confirmPassword)
                throw new password_service_1.PasswordError(400, 'New passwords do not match.');
            // Changing the primary password still invalidates the signed-in session.
            if (!approved(path)) {
                stepUp(path);
                return true;
            }
            if (await redis.getDel(approvalKey(key)) !== actionApproval(session.receipt, path, ''))
                throw new password_service_1.PasswordError(409, 'Another request used this verification. Sign in again.');
            const result = await (0, password_service_1.updateDirectoryPassword)(config, session.username, session.username, session.directoryId, form.newPassword, {
                admin: false, currentPassword: form.currentPassword,
                verifyMfa: () => mfa.validateReceipt(session.receipt, session.username, 'account'),
            });
            await redis.getDel(key);
            html(res, `<p role="status">Your AD password has changed. Sign in again with your new password and existing MFA method.</p>${result.warning ? `<p>${(0, render_1.escapeHtml)(result.warning)}</p>` : ''}<a href="/account">Sign in again</a>`);
            return true;
        }
        if (method !== 'GET' || (path !== '/account' && path !== '/account/login'))
            throw new password_service_1.PasswordError(404, 'Page not found.');
        if (!verified || !session) {
            html(res, require('./account-signin-ui.cjs').accountSignInPage(passwordLoginForm(config)), 200, false, undefined, true);
        }
        else {
            const count = await (0, recovery_codes_1.remainingRecoveryCodes)(config, session.directoryId);
            html(res, (0, account_ui_1.accountOverview)(session.username, count, (0, mail_app_passwords_1.mailPasswordsEnabled)(), !!config.mfa.webPush), 200, false, 'overview');
        }
    }
    catch (error) {
        if (req.method === 'POST' && ['/account/login', '/recover/login'].includes(path))
            await db_1.prisma.auditLog.create({ data: { action: 'ACCOUNT_LOGIN_FAILED', category: 'authentication', username: attemptedUsername, actorType: 'anonymous', eventKind: 'security', outcome: error instanceof password_service_1.PasswordError && error.status === 429 ? 'rate_limited' : 'denied', success: false } }).catch(() => { });
        html(res, `<p role="alert">${(0, render_1.escapeHtml)(error instanceof password_service_1.PasswordError ? error.message : 'Password management is unavailable. No automatic retry was made.')}</p><a href="/account">Return to Account security</a>`, error instanceof password_service_1.PasswordError ? error.status : 503);
    }
    return true;
}

function backupCodesContent(count, verified) { return `<h2>Backup codes</h2><p role="status">${count === 0 ? 'No backup codes saved yet. Create a set now so you can recover if you lose your passkey and authenticator.' : `${count} unused backup codes remaining.`}</p><p>Keep these offline or in a separately protected password manager. A new set invalidates all old codes. Recovery also requires your account password.</p><form method="post" action="/account/recovery-codes">${verified ? input('currentPassword', 'Confirm your account password to show new codes', 'current-password', 'recovery-password') : '<p>First verify with your passkey or authenticator. You will return here to confirm your account password and create the codes.</p>'}<button type="submit">${verified ? 'Create 10 backup codes' : count ? 'Verify to replace backup codes' : 'Verify to create backup codes'}</button></form><p><a href="/recover">How to recover with a saved backup code</a></p>`; }
function recoveryEntryBody(config) { return `<p>Lost your passkey and authenticator? Use your account password and a backup code you saved earlier.</p><p>After verifying a code, register a replacement passkey or authenticator. Your lost methods and previous backup codes are revoked only when replacement registration succeeds. Then save a new set of backup codes.</p>${passwordLoginForm(config, true)}<p>No saved code, or forgotten password? Contact an administrator for identity verification. Codes cannot be created after you are locked out.</p><p><a href="/account">Return to sign-in</a></p>`; }
exports.renderRecoveryEntryPreview = config => page(recoveryEntryBody(config), true);
exports.renderBackupCodesPreview = (count, verified = false) => page(backupCodesContent(count, verified), false, 'recovery');

exports.renderSessionAccount=(res,body)=>html(res,body,200,false,'sessions');
