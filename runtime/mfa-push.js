"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DuoPush = void 0;
const duo_sig_1 = require("@duosecurity/duo_api/lib/duo_sig");
/** Bounded transport using Duo's official v5 request signer. No redirects or retrying pushes. */
class DuoPush {
    config;
    transport;
    constructor(config, transport = fetch) {
        this.config = config;
        this.transport = transport;
    }
    async call(method, path, params) {
        const date = new Date().toUTCString();
        const body = method === 'POST' ? JSON.stringify(params) : '';
        const query = method === 'GET' ? `?${new URLSearchParams(params)}` : '';
        const response = await this.transport(`https://${this.config.host}${path}${query}`, { method, redirect: 'error', signal: AbortSignal.timeout(15000), headers: { Date: date, Authorization: (0, duo_sig_1.signV5)(this.config.integrationKey, this.config.secretKey, method, this.config.host, path, method === 'GET' ? params : {}, date, body), 'Content-Type': 'application/json' }, ...(body ? { body } : {}) });
        if (!response.ok || !response.body)
            throw new Error('Push provider unavailable');
        const reader = response.body.getReader();
        let size = 0;
        const parts = [];
        try {
            while (true) {
                const { value, done } = await reader.read();
                if (done)
                    break;
                size += value.length;
                if (size > 65536)
                    throw new Error('Invalid push response');
                parts.push(value);
            }
        }
        finally {
            await reader.cancel();
        }
        const result = JSON.parse(Buffer.concat(parts).toString('utf8'));
        if (result.stat !== 'OK' || !result.response || typeof result.response !== 'object')
            throw new Error('Push provider unavailable');
        return result.response;
    }
    async start(userId) {
        if (!/^DU[A-Z0-9]{18}$/.test(userId))
            throw new Error('Invalid push identity');
        const preauth = await this.call('POST', '/auth/v2/preauth', { user_id: userId, client_supports_verified_push: '1' });
        // Explicitly reject bypass, enrollment, and conventional yes/no push.
        if (preauth.result !== 'auth' || typeof preauth.txid !== 'string' || typeof preauth.verification_code !== 'string' || !/^\d{3,10}$/.test(preauth.verification_code) || typeof preauth.expiration !== 'number')
            throw new Error('Verified Push is required');
        const expires = preauth.expiration * 1000;
        if (expires <= Date.now() || expires > Date.now() + 120000)
            throw new Error('Invalid push expiry');
        const devices = Array.isArray(preauth.devices) ? preauth.devices : [];
        const device = devices.find(d => typeof d.device === 'string' && d.capabilities?.includes('push'));
        if (!device?.device)
            throw new Error('No verified push device');
        const result = await this.call('POST', '/auth/v2/auth', { user_id: userId, factor: 'push', device: device.device, async: '1', txid: preauth.txid });
        if (typeof result.txid !== 'string' || !/^[a-zA-Z0-9-]{10,100}$/.test(result.txid))
            throw new Error('Push request not accepted');
        return { txid: result.txid, code: preauth.verification_code, expires };
    }
    async poll(txid) {
        const result = await this.call('GET', '/auth/v2/auth_status', { txid });
        if (result.result === 'allow' && result.status === 'allow')
            return 'allow';
        if (result.result === 'waiting')
            return 'waiting';
        return 'deny';
    }
}
exports.DuoPush = DuoPush;
//# sourceMappingURL=mfa-push.js.map