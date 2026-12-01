"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.newBackupCode = newBackupCode;
exports.normalizeBackupCode = normalizeBackupCode;
const node_crypto_1 = require("node:crypto");
/** 128 random bits, grouped for manual entry. No account information is encoded. */
function newBackupCode() {
    return (0, node_crypto_1.randomBytes)(16).toString('hex').toUpperCase().match(/.{4}/g).join('-');
}
function normalizeBackupCode(value) {
    if (typeof value !== 'string' || value.length > 128)
        return null;
    const code = value.trim();
    // Preserve exact, case-sensitive compatibility with previously issued codes.
    if (/^[A-Za-z0-9_-]{43}$/.test(code))
        return code;
    if (/^[a-f0-9]{32}$/i.test(code) || /^(?:[a-f0-9]{4}-){7}[a-f0-9]{4}$/i.test(code))
        return code.replace(/-/g, '').toUpperCase();
    return null;
}
