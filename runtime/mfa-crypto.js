"use strict";
const { displayName } = require('../lib/instance.cjs');
Object.defineProperty(exports, "__esModule", { value: true });
exports.digest = exports.opaqueToken = void 0;
exports.sealSeed = sealSeed;
exports.openSeed = openSeed;
exports.newTotp = newTotp;
exports.totpStep = totpStep;
const node_crypto_1 = require("node:crypto");
const otpauth_1 = require("otpauth");
const opaqueToken = () => (0, node_crypto_1.randomBytes)(32).toString('base64url');
exports.opaqueToken = opaqueToken;
const digest = (value) => (0, node_crypto_1.createHash)('sha256').update(value).digest('hex');
exports.digest = digest;
/** TOTP seeds are encrypted with a dedicated key and bound to their owner. */
function sealSeed(seed, owner, key) {
    const iv = (0, node_crypto_1.randomBytes)(12);
    const cipher = (0, node_crypto_1.createCipheriv)('aes-256-gcm', Buffer.from(key, 'hex'), iv);
    cipher.setAAD(Buffer.from(owner));
    const data = Buffer.concat([cipher.update(seed, 'utf8'), cipher.final()]);
    return ['v1', iv.toString('base64url'), cipher.getAuthTag().toString('base64url'), data.toString('base64url')].join('.');
}
function openSeed(value, owner, key) {
    const [version, iv, tag, data, extra] = value.split('.');
    if (version !== 'v1' || !iv || !tag || !data || extra)
        throw new Error('Invalid seed envelope');
    const cipher = (0, node_crypto_1.createDecipheriv)('aes-256-gcm', Buffer.from(key, 'hex'), Buffer.from(iv, 'base64url'));
    cipher.setAAD(Buffer.from(owner));
    cipher.setAuthTag(Buffer.from(tag, 'base64url'));
    return Buffer.concat([cipher.update(Buffer.from(data, 'base64url')), cipher.final()]).toString('utf8');
}
function newTotp(username) {
    return new otpauth_1.TOTP({ issuer: (displayName), label: username, algorithm: 'SHA1', digits: 6, period: 30, secret: new otpauth_1.Secret({ size: 20 }) });
}
function totpStep(seed, code, now = Date.now()) {
    if (!/^\d{6}$/.test(code))
        return null;
    const otp = new otpauth_1.TOTP({ secret: otpauth_1.Secret.fromBase32(seed), algorithm: 'SHA1', digits: 6, period: 30 });
    const delta = otp.validate({ token: code, timestamp: now, window: 1 });
    return delta === null ? null : Math.floor(now / 30_000) + delta;
}
//# sourceMappingURL=mfa-crypto.js.map