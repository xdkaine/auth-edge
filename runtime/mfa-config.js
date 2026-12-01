"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadMfaConfig = loadMfaConfig;
const recovery_mail_1 = require("./recovery-mail");
function loadMfaConfig(issuer, env = process.env) {
    const flag = env.AUTH_MFA_REQUIRED ?? 'false';
    if (!['true', 'false'].includes(flag))
        throw new Error('AUTH_MFA_REQUIRED must be true or false');
    const origin = new URL(issuer).origin;
    const required = flag === 'true';
    const key = env.AUTH_MFA_ENCRYPTION_KEY ?? '';
    if (required && (!origin.startsWith('https://') || !/^[a-f0-9]{64}$/.test(key))) {
        throw new Error('MFA requires an HTTPS issuer and a dedicated 32-byte hex AUTH_MFA_ENCRYPTION_KEY');
    }
    const totp = env.AUTH_MFA_ALLOW_TOTP ?? 'false';
    if (!['true', 'false'].includes(totp))
        throw new Error('AUTH_MFA_ALLOW_TOTP must be true or false');
    const fields = [env.AUTH_DUO_HOST, env.AUTH_DUO_INTEGRATION_KEY, env.AUTH_DUO_SECRET_KEY];
    if (fields.some(Boolean) && (!fields.every(Boolean) || !/^api-[a-z0-9]+\.duosecurity\.com$/i.test(fields[0]))) {
        throw new Error('Duo requires all credentials and an api-*.duosecurity.com host');
    }
    const pushKeys = [env.AUTH_WEB_PUSH_PUBLIC_KEY, env.AUTH_WEB_PUSH_PRIVATE_KEY];
    if (pushKeys.some(Boolean) && (!/^[A-Za-z0-9_-]{87}$/.test(pushKeys[0] ?? '') || !/^[A-Za-z0-9_-]{43}$/.test(pushKeys[1] ?? '')))
        throw new Error('Both valid Web Push VAPID keys are required');
    return {
        ...(pushKeys.every(Boolean) ? { webPush: { subject: origin, publicKey: pushKeys[0], privateKey: pushKeys[1] } } : {}),
        privilegedGroups: (env.AUTH_MFA_PRIVILEGED_GROUPS ?? '').split(';').map(value => value.trim()).filter(Boolean),
        recoveryMail: (0, recovery_mail_1.loadRecoveryMail)(env),
        required, origin, rpId: new URL(origin).hostname, encryptionKey: key, allowTotp: totp === 'true',
        ...(fields.every(Boolean) ? { duo: { host: fields[0].toLowerCase(), integrationKey: fields[1], secretKey: fields[2] } } : {}),
    };
}
//# sourceMappingURL=mfa-config.js.map