"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.loadPasswordResetConfig = loadPasswordResetConfig;
function loadPasswordResetConfig() {
    const bindDn = process.env.AUTH_PASSWORD_RESET_BIND_DN?.trim();
    const bindPassword = process.env.AUTH_PASSWORD_RESET_BIND_PASSWORD;
    const baseDn = process.env.AUTH_PASSWORD_RESET_BASE_DN?.trim();
    if (!bindDn && !bindPassword && !baseDn)
        return;
    if (!bindDn || !bindPassword || !baseDn)
        throw new Error('Incomplete password reset configuration');
    return { bindDn, bindPassword, baseDn };
}
//# sourceMappingURL=password-config.js.map