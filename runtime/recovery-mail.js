"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadRecoveryMail = loadRecoveryMail;
exports.sendRecoveryMail = sendRecoveryMail;
const nodemailer_1 = __importDefault(require("nodemailer"));
function loadRecoveryMail(env = process.env) {
    if (env.AUTH_RECOVERY_EMAIL_ENABLED !== 'true')
        return undefined;
    const fields = ['HOST', 'SERVERNAME', 'USER', 'PASSWORD', 'FROM', 'CA', 'RECIPIENTS'];
    if (fields.some(key => !env['AUTH_RECOVERY_SMTP_' + key]))
        throw new Error('Recovery mail configuration is incomplete');
    const recipients = JSON.parse(env.AUTH_RECOVERY_SMTP_RECIPIENTS);
    const email = /^[a-zA-Z0-9._+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$/;
    if (!recipients || typeof recipients !== 'object' || Array.isArray(recipients)
        || Object.entries(recipients).some(([key, value]) => !/^[a-f0-9]{64}$/.test(key) || typeof value !== 'string' || !email.test(value))
        || !email.test(env.AUTH_RECOVERY_SMTP_FROM))
        throw new Error('Recovery recipients must be pinned to immutable directory principal IDs');
    return { host: env.AUTH_RECOVERY_SMTP_HOST, servername: env.AUTH_RECOVERY_SMTP_SERVERNAME, user: env.AUTH_RECOVERY_SMTP_USER,
        password: env.AUTH_RECOVERY_SMTP_PASSWORD, from: env.AUTH_RECOVERY_SMTP_FROM, ca: env.AUTH_RECOVERY_SMTP_CA, recipients: recipients };
}
async function sendRecoveryMail(config, principalId, code, origin, expiresAt = Date.now() + 300000) {
    const to = config.recipients[principalId];
    if (!to)
        throw new Error('No recovery mailbox configured');
    const transport = nodemailer_1.default.createTransport({ host: config.host, port: 587, secure: false, requireTLS: true,
        tls: { rejectUnauthorized: true, servername: config.servername, ca: config.ca, minVersion: 'TLSv1.2' },
        auth: { user: config.user, pass: config.password }, connectionTimeout: 10000, greetingTimeout: 10000, socketTimeout: 15000,
        disableFileAccess: true, disableUrlAccess: true, logger: false, debug: false });
    try {
        const result = await transport.sendMail({ from: config.from, to, subject: 'Your authentication recovery code',
            text: `A recovery request was made after verifying your AD password at ${origin}.\n\nYour one-time recovery code is:\n${code}\n\nReturn to the same browser and enter this code before ${new Date(expiresAt).toUTCString()}. Do not share it. No methods are removed until you register a replacement.\n\nIf you did not request this, do not enter the code. Your AD password may be compromised; change it and review your sign-ins.` });
        if (result.accepted.length !== 1 || result.rejected.length)
            throw new Error('Recovery mail was not accepted');
    }
    finally {
        transport.close();
    }
}
//# sourceMappingURL=recovery-mail.js.map