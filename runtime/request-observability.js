"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.observabilityCounters = observabilityCounters;
exports.noteAuditWrite = noteAuditWrite;
exports.noteAuthorizationFailure = noteAuthorizationFailure;
exports.withAuditRequest = withAuditRequest;
exports.setAuditClient = setAuditClient;
exports.currentRequestEvidence = currentRequestEvidence;
exports.markAuthorizationContext = markAuthorizationContext;
exports.takeAuthorizationContext = takeAuthorizationContext;
exports.markGrantFailure = markGrantFailure;
exports.takeGrantFailures = takeGrantFailures;
exports.enrichAuditData = enrichAuditData;
exports.describeAgent = describeAgent;
const node_async_hooks_1 = require("node:async_hooks");
const node_crypto_1 = require("node:crypto");
const node_net_1 = require("node:net");
const httputil_1 = require("./httputil");
const requests = new node_async_hooks_1.AsyncLocalStorage();
const counters = { since: new Date().toISOString(), auditWrites: 0, auditWriteFailures: 0, authorizationWriteFailures: 0 };
function observabilityCounters() { return { ...counters }; }
function noteAuditWrite(success, action) { if (success)
    counters.auditWrites++;
else {
    counters.auditWriteFailures++;
    console.error('[auth] audit persistence failed', JSON.stringify({ action, requestId: requests.getStore()?.requestId, source: requests.getStore()?.source ?? 'background' }));
} }
function noteAuthorizationFailure() { counters.authorizationWriteFailures++; console.error('[auth] authorization observability write failed', JSON.stringify({ requestId: requests.getStore()?.requestId })); }
const text = (value, max) => typeof value === 'string' && value.trim() ? value.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, max) : undefined;
function withAuditRequest(req, config, run) {
    const ip = req.socket ? (0, httputil_1.clientIp)(req, { trustForwardedHeaders: config.trustProxyHeaders }) : 'unknown';
    const path = (req.url ?? '/').split('?')[0];
    const source = path.startsWith('/admin') ? 'admin' : path.startsWith('/account') ? 'account' : path.startsWith('/interaction') ? 'interaction' : path.startsWith('/mfa') ? 'mfa' : path.startsWith('/phone') ? 'phone' : 'oidc';
    const cookie = (0, httputil_1.parseCookies)(req).authsvc_did;
    return requests.run({ requestId: (0, node_crypto_1.randomUUID)(), source, ip: (0, node_net_1.isIP)(ip) ? ip : undefined, userAgent: text(req.headers['user-agent'], 512), deviceCookieId: cookie && /^[0-9a-f-]{36}$/.test(cookie) ? cookie : undefined }, run);
}
/** Call only with a client resolved from provider state or a validated transaction. */
function setAuditClient(value) { const ctx = requests.getStore(); if (ctx && typeof value === 'string' && /^[A-Za-z0-9._-]{1,128}$/.test(value))
    ctx.clientId = value; }
function currentRequestEvidence() { return requests.getStore(); }
function markAuthorizationContext(context) { const request = requests.getStore(); if (request)
    request.authorization = context; }
function takeAuthorizationContext() { const request = requests.getStore(); const context = request?.authorization; if (request)
    delete request.authorization; return context; }
function markGrantFailure(context, error) { const request = requests.getStore(); if (!request)
    return; const raw = error; const code = text(raw?.error ?? raw?.name, 80); (request.grantFailures ??= []).push({ context, code: code && /^[A-Za-z_]+$/.test(code) ? code : 'grant_failed' }); }
function takeGrantFailures() { const request = requests.getStore(); const failures = request?.grantFailures ?? []; if (request)
    delete request.grantFailures; return failures; }
function enrichAuditData(input) {
    const ctx = requests.getStore();
    let details = {};
    if (input.details) {
        try {
            const value = JSON.parse(input.details);
            if (value && typeof value === 'object' && !Array.isArray(value))
                details = value;
            else
                details = { eventDetails: value };
        }
        catch {
            details = { eventDetails: input.details };
        }
    }
    const ip = text(input.ipAddress, 64);
    const agent = text(input.userAgent, 512);
    const ipAddress = ip && (0, node_net_1.isIP)(ip) ? ip : ctx?.ip;
    const userAgent = agent ?? ctx?.userAgent;
    const clientId = text(input.clientId, 128) ?? ctx?.clientId;
    const outcome = input.outcome ?? (typeof input.success === 'boolean' ? (input.success ? 'success' : 'failure') : undefined);
    details.observability = { version: 1, source: ctx?.source ?? 'background', requestId: ctx?.requestId, ip: ipAddress ? 'captured' : 'not_captured', userAgent: userAgent ? 'captured' : 'not_captured', application: clientId ? 'captured' : ctx && ['account', 'admin'].includes(ctx.source) ? 'not_applicable' : 'not_captured' };
    return { ...input, ipAddress, userAgent, clientId, outcome, details: JSON.stringify(details) };
}
function describeAgent(value) {
    const ua = text(value, 512) ?? '';
    const browser = /Edg(?:A|iOS)?\//.test(ua) ? 'Edge' : /(?:Firefox|FxiOS)\//.test(ua) ? 'Firefox' : /(?:Chrome|CriOS)\//.test(ua) ? 'Chrome' : /Safari\//.test(ua) ? 'Safari' : ua ? 'Unidentified client' : 'Not captured';
    const version = /(?:Edg(?:A|iOS)?|Firefox|FxiOS|Chrome|CriOS|Version)\/([\d.]+)/.exec(ua)?.[1] ?? null;
    const os = /iPhone|iPod/.test(ua) ? 'iOS' : /iPad/.test(ua) ? 'iPadOS' : /Android/.test(ua) ? 'Android' : /Windows/.test(ua) ? 'Windows' : /Mac OS X/.test(ua) ? 'macOS' : /Linux/.test(ua) ? 'Linux' : ua ? 'Unidentified OS' : 'Not captured';
    const device = /iPad|Tablet/.test(ua) ? 'Tablet' : /iPhone|iPod|Mobile/.test(ua) ? 'Phone' : /Android/.test(ua) ? 'Tablet' : /Windows|Macintosh|X11/.test(ua) ? 'Computer' : ua ? 'Unidentified client' : 'Not captured';
    return { browser, version, os, device, label: ua ? [browser + (version ? ' ' + version : ''), os, device].join(' · ') : 'Not captured', reported: true };
}
