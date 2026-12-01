"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.recordFreshAdminMfa = recordFreshAdminMfa;
exports.hasFreshAdminMfa = hasFreshAdminMfa;
exports.mutationBinding = mutationBinding;
exports.createAdminAction = createAdminAction;
exports.loadAdminAction = loadAdminAction;
exports.approveAdminAction = approveAdminAction;
exports.consumeAdminAction = consumeAdminAction;
const node_crypto_1 = require("node:crypto");
const PREFIX = 'authsvc:admin-action:';
const FRESH_PREFIX = 'authsvc:admin-mfa-fresh:';
async function recordFreshAdminMfa(redis, sessionId, username) {
    await redis.set(FRESH_PREFIX + sessionId, JSON.stringify({ username, expires: Date.now() + 300000 }), { EX: 300 });
}
async function hasFreshAdminMfa(redis, sessionId, username) {
    const raw = await redis.get(FRESH_PREFIX + sessionId);
    if (!raw)
        return false;
    try {
        const value = JSON.parse(raw);
        return value.username === username && typeof value.expires === 'number' && value.expires > Date.now() && value.expires <= Date.now() + 300000;
    }
    catch {
        return false;
    }
}
function mutationBinding(secret, method, path, body) {
    // The keyed digest binds the entire operation without retaining password material.
    function canonical(value) { return Array.isArray(value) ? value.map(canonical) : value && typeof value === 'object' ? Object.fromEntries(Object.entries(value).sort(([a], [b]) => a.localeCompare(b)).map(([k, v]) => [k, canonical(v)])) : value; }
    return (0, node_crypto_1.createHmac)('sha256', secret).update(JSON.stringify([method, path, canonical(body)])).digest('hex');
}
async function createAdminAction(redis, action) {
    const id = (0, node_crypto_1.randomBytes)(32).toString('base64url');
    await redis.set(PREFIX + id, JSON.stringify({ ...action, expires: Date.now() + 300000 }), { EX: 300 });
    return id;
}
async function loadAdminAction(redis, id) {
    if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(id))
        return null;
    const raw = await redis.get(PREFIX + id);
    if (!raw)
        return null;
    const value = JSON.parse(raw);
    return value.expires > Date.now() ? value : null;
}
async function approveAdminAction(redis, id, sessionId, username) {
    const action = await loadAdminAction(redis, id);
    if (!action || action.sessionId !== sessionId || action.username !== username)
        return false;
    await redis.set(PREFIX + id + ':approved', JSON.stringify(action), { EX: Math.min(120, Math.max(1, Math.floor((action.expires - Date.now()) / 1000))) });
    await recordFreshAdminMfa(redis, sessionId, username);
    return true;
}
async function consumeAdminAction(redis, id, sessionId, username, binding) {
    const action = await loadAdminAction(redis, id);
    if (!action || action.sessionId !== sessionId || action.username !== username || action.binding !== binding)
        return false;
    const expected = JSON.stringify(action);
    return Number(await redis.eval("if redis.call('GET',KEYS[1]) == ARGV[1] then redis.call('DEL',KEYS[1],KEYS[2]); return 1 end; return 0", { keys: [PREFIX + id + ':approved', PREFIX + id], arguments: [expected] })) === 1;
}
//# sourceMappingURL=admin-action.js.map