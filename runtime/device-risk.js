"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.assessDeviceRisk = assessDeviceRisk;
exports.recordShadowDeviceObservation = recordShadowDeviceObservation;
const node_crypto_1 = require("node:crypto");
const node_net_1 = require("node:net");
const request_observability_1 = require("./request-observability");
const db_1 = require("./db");
const EVIDENCE_RETENTION_DAYS = 365;
function evidenceHash(key, kind, value) {
    if (!value)
        return null;
    return (0, node_crypto_1.createHmac)('sha256', key).update(`${kind}\0${value}`).digest('base64url');
}
function networkPrefix(ip) {
    if (!ip)
        return null;
    const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
    if (ipv4 && ipv4.slice(1).every((part) => Number(part) <= 255)) {
        return `${ipv4[1]}.${ipv4[2]}.${ipv4[3]}.0/24`;
    }
    if ((0, node_net_1.isIP)(ip) === 6) {
        const canonical = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
        if (canonical.startsWith('::ffff:')) {
            const tail = canonical.slice(7).split(':');
            if (tail.length === 2) {
                const value = Number.parseInt(tail[0], 16) * 65536 + Number.parseInt(tail[1], 16);
                return `${(value >>> 24) & 255}.${(value >>> 16) & 255}.${(value >>> 8) & 255}.0/24`;
            }
        }
        const halves = canonical.split('::');
        const left = halves[0] ? halves[0].split(':') : [];
        const right = halves[1] ? halves[1].split(':') : [];
        const words = halves.length === 2 ? [...left, ...Array(8 - left.length - right.length).fill('0'), ...right] : left;
        return words.slice(0, 4).map(x => Number.parseInt(x, 16).toString(16)).join(':') + '::/64';
    }
    return null;
}
function userAgentFamily(userAgent) {
    return (0, request_observability_1.describeAgent)(userAgent).browser.toLowerCase();
}
function assessDeviceRisk(input, previous, hashes) {
    const reasons = [];
    let score = 0;
    const recognizedCookie = Boolean(hashes.deviceCookieHashes.length && previous.some((row) => row.deviceCookieHash && hashes.deviceCookieHashes.includes(row.deviceCookieHash)));
    const recognizedFingerprint = Boolean(hashes.fingerprintHashes.length && previous.some((row) => row.fingerprintHash && hashes.fingerprintHashes.includes(row.fingerprintHash)));
    if (!hashes.deviceCookieHashes.length && !hashes.fingerprintHashes.length) {
        reasons.push('device_evidence_missing');
    }
    else if (previous.length === 0) {
        score = 10;
        reasons.push('first_observation');
    }
    else if (recognizedCookie) {
        reasons.push('recognized_device_cookie');
    }
    else if (recognizedFingerprint) {
        score = 15;
        reasons.push('recognized_fingerprint_new_cookie');
    }
    else if (hashes.deviceCookieHashes.length || hashes.fingerprintHashes.length) {
        score = 40;
        reasons.push('new_device_evidence');
    }
    else {
        reasons.push('device_evidence_missing');
    }
    // Compare a returning browser with its own history, not another device's last login.
    const latest = previous.find(row => row.deviceCookieHash && hashes.deviceCookieHashes.includes(row.deviceCookieHash)) ?? previous[0];
    const currentNetwork = networkPrefix(input.ipAddress);
    const previousNetwork = networkPrefix(latest?.ipAddress);
    if (latest && currentNetwork && previousNetwork && currentNetwork !== previousNetwork) {
        score += 15;
        reasons.push('network_changed');
    }
    if (latest && input.userAgent && latest.userAgent && userAgentFamily(input.userAgent) !== userAgentFamily(latest.userAgent)) {
        score += 10;
        reasons.push('browser_family_changed');
    }
    score = Math.min(score, 100);
    const level = score >= 60 ? 'high' : score >= 30 ? 'medium' : 'low';
    return { score, level, reasons };
}
/**
 * Persist evidence for security triage. This is deliberately shadow-only:
 * callers may log/alert on the result, but it cannot alter authentication.
 */
async function recordShadowDeviceObservation(config, input, store = db_1.prisma.deviceObservation) {
    if (config.deviceRiskMode !== 'shadow')
        return null;
    if (config.deviceEvidenceKey.length < 32)
        throw new Error('Device evidence key unavailable');
    const deviceCookieHash = evidenceHash(config.deviceEvidenceKey, 'cookie', input.deviceCookieId);
    const fingerprintHash = evidenceHash(config.deviceEvidenceKey, 'fingerprint', input.fingerprint);
    const matchingKeys = [config.deviceEvidenceKey, ...(config.deviceEvidencePreviousKeys ?? [])];
    const deviceCookieHashes = matchingKeys
        .map((key) => evidenceHash(key, 'cookie', input.deviceCookieId))
        .filter((hash) => Boolean(hash));
    const fingerprintHashes = matchingKeys
        .map((key) => evidenceHash(key, 'fingerprint', input.fingerprint))
        .filter((hash) => Boolean(hash));
    const since = new Date(Date.now() - EVIDENCE_RETENTION_DAYS * 24 * 60 * 60 * 1000);
    const principals = matchingKeys.map(key => evidenceHash(key, 'principal', input.principalId)).filter(Boolean);
    const scope = { username: input.username.toLowerCase(), observedAt: { gte: since }, expiresAt: { gt: new Date() }, ...(principals.length ? { OR: principals.map(key => ({ signals: { path: ['principalKey'], equals: key } })) } : {}) };
    const selection = { deviceCookieHash: true, fingerprintHash: true, ipAddress: true, userAgent: true };
    const previous = await store.findMany({
        where: scope,
        select: selection,
        orderBy: { observedAt: 'desc' },
        take: 100,
    });
    // Frequent use on one device must not evict another device from recognition.
    if (deviceCookieHashes.length || fingerprintHashes.length) {
        const matches = await store.findMany({ where: { AND: [scope, { OR: [...(deviceCookieHashes.length ? [{ deviceCookieHash: { in: deviceCookieHashes } }] : []), ...(fingerprintHashes.length ? [{ fingerprintHash: { in: fingerprintHashes } }] : [])] }] }, select: selection, orderBy: { observedAt: 'desc' }, take: 1 });
        previous.push(...matches);
    }
    const assessment = assessDeviceRisk(input, previous, { deviceCookieHashes, fingerprintHashes });
    const fingerprintVersion = input.fingerprint?.startsWith('v2-') ? 2 : 1;
    const observedAt = new Date();
    const expiresAt = new Date(observedAt.getTime() + EVIDENCE_RETENTION_DAYS * 24 * 60 * 60 * 1000);
    await store.create({
        data: {
            username: input.username.toLowerCase(),
            clientId: input.clientId ?? null,
            deviceCookieHash,
            fingerprintHash,
            fingerprintVersion,
            signals: {
                cookiePresent: Boolean(input.deviceCookieId),
                fingerprintPresent: Boolean(input.fingerprint),
                browserFamily: userAgentFamily(input.userAgent),
                principalKey: evidenceHash(config.deviceEvidenceKey, 'principal', input.principalId),
                destination: input.destination ?? 'oidc',
                authMethod: input.authMethod ?? input.method ?? 'unknown',
                requestId: input.requestId ?? null,
                version: 2,
            },
            ipAddress: input.ipAddress ?? null,
            userAgent: input.userAgent ?? null,
            riskScore: assessment.score,
            riskLevel: assessment.level,
            riskReasons: assessment.reasons,
            enforcement: 'shadow',
            observedAt,
            expiresAt,
        },
    });
    return assessment;
}
