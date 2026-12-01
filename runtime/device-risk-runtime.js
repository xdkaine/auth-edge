"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.deviceCollectionStatus = deviceCollectionStatus;
exports.observeCompletedSignIn = observeCompletedSignIn;
exports.startDeviceRetention = startDeviceRetention;
const request_observability_1 = require("./request-observability");
const device_risk_1 = require("./device-risk");
const prune_device_observations_1 = require("./prune-device-observations");
const state = { since: new Date().toISOString(), observations: 0, failures: 0, lastSuccessAt: null, lastPurgeAt: null, purgeFailures: 0, backlogRemaining: false };
function deviceCollectionStatus() { return { ...state }; }
/** Called only after completed authentication; evidence never grants access. */
async function observeCompletedSignIn(config, _req, input) {
    if (config.deviceRiskMode !== 'shadow')
        return null;
    const request = (0, request_observability_1.currentRequestEvidence)();
    try {
        if (!input.principalId)
            throw new Error('Verified identity required');
        // The MFA completion callback already holds the principal's cross-process lock.
        const result = await (0, device_risk_1.recordShadowDeviceObservation)(config, { ...input, deviceCookieId: request?.deviceCookieId, ipAddress: request?.ip, userAgent: request?.userAgent, requestId: request?.requestId });
        state.observations++;
        state.lastSuccessAt = new Date().toISOString();
        return result;
    }
    catch {
        state.failures++;
        console.error('[auth] device evidence persistence failed', JSON.stringify({ requestId: request?.requestId }));
        return null;
    }
}
/** Retention is part of the collector lifecycle, with bounded batches and visible failure. */
function startDeviceRetention(config) {
    if (config.deviceRiskMode !== 'shadow')
        return;
    const run = async () => { let delay = 86400000; try {
        const result = await (0, prune_device_observations_1.purgeExpiredDeviceObservations)();
        state.lastPurgeAt = new Date().toISOString();
        state.backlogRemaining = result.backlogRemaining;
        if (result.backlogRemaining)
            delay = 300000;
    }
    catch {
        state.purgeFailures++;
        delay = 300000;
        console.error('[auth] device evidence retention failed');
    }
    finally {
        const timer = setTimeout(() => { void run(); }, delay);
        timer.unref();
    } };
    void run();
}
