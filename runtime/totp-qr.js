"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.totpQrDataUrl = totpQrDataUrl;
exports.phoneApprovalQrDataUrl = phoneApprovalQrDataUrl;
const qrcode_generator_1 = __importDefault(require("qrcode-generator"));
/** Generate locally: the provisioning secret must never go to a QR service. */
function totpQrDataUrl(uri) {
    if (!uri.startsWith('otpauth://totp/') || uri.length > 2048)
        throw new Error('Invalid authenticator setup URI');
    return qrDataUrl(uri);
}
function phoneApprovalQrDataUrl(uri) {
    const url = new URL(uri);
    if (url.protocol !== 'https:' || url.pathname !== '/phone/' || !/^#[A-Za-z0-9_-]{43}$/.test(url.hash) || url.username || url.password || url.search)
        throw new Error('Invalid phone approval URI');
    return qrDataUrl(uri);
}
function qrDataUrl(uri) {
    const qr = (0, qrcode_generator_1.default)(0, 'M');
    qr.addData(uri, 'Byte');
    qr.make();
    return qr.createDataURL(5, 20); // Four-module quiet zone for scanner compatibility.
}
//# sourceMappingURL=totp-qr.js.map