"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.authenticateSessionClient = authenticateSessionClient;
const db_1 = require("./db");
const secret_encryption_1 = require("./secret-encryption");
const backchannel_1 = require("./backchannel");
async function authenticateSessionClient(header, config) {
    const h = Array.isArray(header) ? header[0] : header;
    if (!h || h.length > 4096 || !h.startsWith('Basic '))
        return null;
    const raw = Buffer.from(h.slice(6), 'base64').toString('utf8');
    const id = raw.slice(0, raw.indexOf(':'));
    if (!/^[A-Za-z0-9_-]{1,128}$/.test(id))
        return null;
    if (id === config.clientId)
        return (0, backchannel_1.verifyClientCredentials)(header, id, config.clientSecret) ? id : null;
    const row = await db_1.prisma.oidcClient.findUnique({ where: { clientId: id } });
    if (!row || !row.enabled)
        return null;
    const secret = (0, secret_encryption_1.decryptClientSecret)(row.secret);
    return secret && (0, backchannel_1.verifyClientCredentials)(header, id, secret) ? id : null;
}
//# sourceMappingURL=session-client.js.map