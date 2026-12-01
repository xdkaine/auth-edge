"use strict";
const { displayName } = require('../lib/instance.cjs');
Object.defineProperty(exports, "__esModule", { value: true });
exports.mailPasswordsEnabled = void 0;
exports.hashMailPassword = hashMailPassword;
exports.verifyMailPassword = verifyMailPassword;
exports.mailDeviceLabel = mailDeviceLabel;
exports.mailPasswordPage = mailPasswordPage;
exports.mutateMailPassword = mutateMailPassword;
exports.handleMailPasswordVerification = handleMailPasswordVerification;
const node_crypto_1 = require("node:crypto");
const mfa_1 = require("./mfa");
const db_1 = require("./db");
const ldap_1 = require("./ldap");
const clone_safety_1 = require("./clone-safety");
const httputil_1 = require("./httputil");
const turnstile_1 = require("./turnstile");
const render_1 = require("./render");
const password_service_1 = require("./password-service");
const groups = (process.env.AUTH_MAIL_APP_PASSWORD_GROUPS ?? '').split(';').map(value => value.trim()).filter(Boolean);
const mailPasswordsEnabled = () => process.env.AUTH_MAIL_APP_PASSWORDS === 'true' && groups.length > 0 && !!process.env.AUTH_MAIL_IMAP_HOST && !!process.env.AUTH_MAIL_SMTP_HOST;
exports.mailPasswordsEnabled = mailPasswordsEnabled;
const allowedUsers = () => (process.env.AUTH_MAIL_APP_PASSWORD_USERS ?? '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const random = (n) => (0, node_crypto_1.randomBytes)(n).toString('base64url');
function derive(password, salt) {
    return new Promise((resolve, reject) => (0, node_crypto_1.scrypt)(password, salt, 32, { N: 16384, r: 8, p: 1 }, (e, key) => e ? reject(e) : resolve(key)));
}
async function hashMailPassword(password) {
    const salt = random(16);
    return `scrypt1$${salt}$${(await derive(password, salt)).toString('base64url')}`;
}
async function verifyMailPassword(password, hash) {
    const match = /^scrypt1\$([\w-]{22})\$([\w-]{43})$/.exec(hash);
    if (!match || password.length > 256)
        return false;
    return (0, node_crypto_1.timingSafeEqual)(await derive(password, match[1]), Buffer.from(match[2], 'base64url'));
}
async function identity(config, username, directoryId) {
    const email = username.includes('@') ? username.toLowerCase() : `${username.toLowerCase()}@${config.ldapDomain.toLowerCase()}`;
    if (!allowedUsers().includes(email))
        throw new password_service_1.PasswordError(403, 'Mail is not enabled for this account.');
    const ad = await (0, ldap_1.loadAdAdminState)(config, email, groups);
    if (!ad.ok || !ad.directoryId || ad.disabled || ad.locked || ad.expired || (directoryId && ad.directoryId !== directoryId) || groups.some(g => !ad.memberOf.some(v => v.toLowerCase() === g.toLowerCase())))
        throw new password_service_1.PasswordError(403, 'An active AD account with mail permissions is required.');
    return { email, directoryId: ad.directoryId, owner: (0, mfa_1.principalId)(config, ad.directoryId) };
}
function enabled(config) {
    if (!(0, exports.mailPasswordsEnabled)() || !config.mfa?.required || config.allowInsecureTransport || config.allowInvalidCertificates || (0, clone_safety_1.isProductionCloneReadOnly)())
        throw new password_service_1.PasswordError(503, 'App password management is unavailable.');
}
async function audit(username, action, id) {
    await db_1.prisma.auditLog.create({ data: { action, category: 'authentication', eventKind: 'security', actorType: 'user', username, subjectUsername: username, outcome: 'success', success: true, details: JSON.stringify({ credentialId: id, scope: 'mail' }) } });
}
function mailDeviceLabel(value) {
    const label = (value ?? '').trim();
    if (!label || label.length > 64 || /[\x00-\x1f\x7f]/.test(label))
        throw new password_service_1.PasswordError(400, 'Enter a device name of 1–64 characters.');
    return label;
}
function mailConnectionSettings(email) {
    const server = (title, host, port, security) => `<section><h3>${title}</h3><dl><dt>Server</dt><dd>${host}</dd><dt>Port</dt><dd>${port}</dd><dt>Connection security</dt><dd>${security}</dd><dt>Authentication</dt><dd>Password authentication</dd><dt>Username</dt><dd>${(0, render_1.escapeHtml)(email)}</dd><dt>Password</dt><dd>The app password created for this device</dd></dl></section>`;
    return `<h2>Mail connection settings</h2><p>Enter the full email address and app password for both incoming and outgoing mail, even if your mail app marks the SMTP fields optional.</p><div class="mail-settings">${server('Incoming mail · IMAP', (0, render_1.escapeHtml)(process.env.AUTH_MAIL_IMAP_HOST), 993, 'SSL/TLS')}${server('Outgoing mail · SMTP', (0, render_1.escapeHtml)(process.env.AUTH_MAIL_SMTP_HOST), 587, 'STARTTLS')}</div><p>Your account password and backup codes do not replace this device password in mail settings.</p>`;
}
async function mailPasswordPage(config, session, pending) {
    enabled(config);
    const who = await identity(config, session.username, session.directoryId);
    const rows = await db_1.prisma.$queryRaw `SELECT id, label, "createdAt", "lastUsedAt", "revokedAt" FROM "AuthMailAppPassword" WHERE owner=${who.owner} ORDER BY "createdAt" DESC LIMIT 100`;
    return `<h2>Mail app passwords</h2><p>Use a separate password for each device. These passwords only access mail; they cannot sign in to ${displayName}. Your AD account must remain enabled with mail permissions.</p><details><summary>IMAP and SMTP settings</summary>${mailConnectionSettings(who.email)}</details><p>Revocation blocks new sign-ins. An existing mail connection can remain open until it reconnects.</p>${rows.length ? '<table><thead><tr><th>Device</th><th>Created</th><th>Last sign-in</th><th>Status</th></tr></thead><tbody>' + rows.map(r => `<tr><td>${(0, render_1.escapeHtml)(r.label)}</td><td>${(0, render_1.escapeHtml)(r.createdAt.toISOString().slice(0, 10))}</td><td>${r.lastUsedAt ? (0, render_1.escapeHtml)(r.lastUsedAt.toISOString()) : 'Not used'}</td><td>${r.revokedAt ? 'Revoked' : `<form method="post" action="/account/app-passwords/revoke"><input type="hidden" name="id" value="${(0, render_1.escapeHtml)(r.id)}"><button type="submit">Revoke</button></form>`}</td></tr>`).join('') + '</tbody></table>' : '<p>No app passwords yet.</p>'}${pending?.action === 'revoke' ? '<h2>Confirm revocation</h2><p>Your identity is verified for this app password. Confirm to revoke it.</p><form method="post" action="/account/app-passwords/revoke"><input type="hidden" name="id" value="' + (0, render_1.escapeHtml)(pending.target) + '"><button type="submit">Confirm revocation</button></form>' : ''}<h2>Create a device password</h2><p>${pending?.action === 'create' ? 'Your identity is verified for this device. Choose Create app password to finish.' : 'Enter a device name, then verify once with your passkey, trusted phone or authenticator.'} The new password is shown once. Save it in your password manager or the device’s mail settings.</p><form method="post" action="/account/app-passwords/create"><label for="device-label">Device name</label><input id="device-label" name="label" maxlength="64" placeholder="MacBook Mail" ${pending?.action === 'create' ? 'value="' + (0, render_1.escapeHtml)(pending.target) + '" readonly' : ''} required><button type="submit">${pending?.action === 'create' ? 'Create app password' : 'Continue to verification'}</button></form><p><a href="/account">Account security</a></p>`;
}
async function mutateMailPassword(config, session, action, form, verifyMfa) {
    enabled(config);
    const who = await identity(config, session.username, session.directoryId);
    return (0, db_1.withSessionAdvisoryLock)(`mail-app-password:${who.owner}`, async () => {
        if (!await verifyMfa())
            throw new password_service_1.PasswordError(401, 'Your verification expired. Sign in again.');
        // Check clone attestation in the database as well as the application flag.
        const flags = await db_1.prisma.$queryRaw `SELECT nullif(current_setting('uar.clone_attestation', true), '') AS attestation`;
        if (flags[0]?.attestation)
            throw new password_service_1.PasswordError(403, 'App passwords are unavailable on clones.');
        if (action === 'revoke') {
            if (!await verifyMfa(true))
                throw new password_service_1.PasswordError(401, 'Verify your identity again.');
            if (!/^[\w-]{16,64}$/.test(form.id ?? ''))
                throw new password_service_1.PasswordError(400, 'Invalid app password.');
            const changed = await db_1.prisma.$executeRaw `UPDATE "AuthMailAppPassword" SET "revokedAt"=now() WHERE id=${form.id} AND owner=${who.owner} AND "revokedAt" IS NULL`;
            if (changed)
                await audit(who.email, 'MAIL_APP_PASSWORD_REVOKED', form.id);
            return '<p role="status">The app password is revoked or was already unavailable.</p><a href="/account/app-passwords">Return to app passwords</a>';
        }
        if (!session.verifiedAt || Date.now() - session.verifiedAt > 300_000 || session.verifiedAt > Date.now())
            throw new password_service_1.PasswordError(401, 'Verify your identity again before creating an app password.');
        const label = mailDeviceLabel(form.label);
        await identity(config, who.email, who.directoryId);
        if (!await verifyMfa())
            throw new password_service_1.PasswordError(401, 'MFA verification expired.');
        const counts = await db_1.prisma.$queryRaw `SELECT count(*) AS n FROM "AuthMailAppPassword" WHERE owner=${who.owner} AND "revokedAt" IS NULL`;
        if (Number(counts[0].n) >= 20)
            throw new password_service_1.PasswordError(409, 'Revoke an unused password before creating another (limit 20).');
        const id = random(12), password = `mail_${id}_${random(32)}`, hash = await hashMailPassword(password);
        if (!await verifyMfa(true))
            throw new password_service_1.PasswordError(401, 'This verification was already used. Sign in again.');
        await db_1.prisma.$transaction(async (tx) => {
            await tx.$executeRaw `INSERT INTO "AuthMailAppPassword" (id,owner,username,"directoryId",label,hash) VALUES (${id},${who.owner},${who.email},${who.directoryId},${label},${hash})`;
            await tx.auditLog.create({ data: { action: 'MAIL_APP_PASSWORD_CREATED', category: 'authentication', eventKind: 'security', actorType: 'user', username: who.email, subjectUsername: who.email, outcome: 'success', success: true, details: JSON.stringify({ credentialId: id, scope: 'mail' }) } });
        });
        return `<h2>Save your app password</h2><p>This password is shown once. Use it for both IMAP and SMTP on <strong>${(0, render_1.escapeHtml)(label)}</strong>, with username <strong>${(0, render_1.escapeHtml)(who.email)}</strong>.</p><pre>${(0, render_1.escapeHtml)(password)}</pre><p>Do not email or share it. If you lose it, revoke it and create another.</p>${mailConnectionSettings(who.email)}<a href="/account/app-passwords">I saved my password</a>`;
    });
}
/** Private, token-authenticated Dovecot adapter. Never accepts a browser session. */
async function handleMailPasswordVerification(req, res, config, redis) {
    if (new URL(req.url ?? '/', config.issuer).pathname !== '/_mail/app-password/verify')
        return false;
    const reply = (status, ok) => res.writeHead(status, { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' }).end(JSON.stringify({ ok }));
    const secret = process.env.AUTH_MAIL_VERIFY_TOKEN ?? '', supplied = req.headers.authorization ?? '';
    if (secret.length < 43 || supplied.length !== secret.length + 7 || !(0, node_crypto_1.timingSafeEqual)(Buffer.from(supplied), Buffer.from(`Bearer ${secret}`))) {
        reply(404, false);
        return true;
    }
    try {
        enabled(config);
        if (req.method !== 'POST' || req.headers['content-type'] !== 'application/json') {
            reply(400, false);
            return true;
        }
        if (!(await (0, turnstile_1.checkEndpointRateLimit)(redis, 'authsvc:mail-app:global', 300, 60)).allowed) {
            reply(429, false);
            return true;
        }
        const body = JSON.parse(await (0, httputil_1.readRawBody)(req, 4096));
        if (typeof body.username !== 'string' || typeof body.password !== 'string' || body.username.length > 104 || body.password.length > 256) {
            reply(401, false);
            return true;
        }
        const username = body.username.toLowerCase();
        if (!allowedUsers().includes(username)) {
            reply(401, false);
            return true;
        }
        const match = /^mail_([\w-]{16})_[\w-]{43}$/.exec(body.password);
        const id = match?.[1] ?? 'legacy-iphone-20260928';
        const rows = await db_1.prisma.$queryRaw `SELECT * FROM "AuthMailAppPassword" WHERE id=${id} AND username=${username} AND "revokedAt" IS NULL`;
        const row = rows[0];
        if (!row || !await verifyMailPassword(body.password, row.hash)) {
            reply(401, false);
            return true;
        }
        const who = await identity(config, username, row.directoryId);
        if (who.owner !== row.owner) {
            reply(401, false);
            return true;
        }
        // Atomic recheck: a revoked credential cannot update last-use or succeed here.
        const changed = await db_1.prisma.$executeRaw `UPDATE "AuthMailAppPassword" SET "lastUsedAt"=now() WHERE id=${id} AND owner=${who.owner} AND "revokedAt" IS NULL AND hash=${row.hash}`;
        reply(changed ? 200 : 401, !!changed);
    }
    catch {
        reply(503, false);
    }
    return true;
}
