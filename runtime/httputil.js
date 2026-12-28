"use strict";
const { StringDecoder } = require("node:string_decoder");
Object.defineProperty(exports, "__esModule", { value: true });
exports.protectResponse = protectResponse;
exports.useIssuerHost = useIssuerHost;
// Koa uses the incoming authority for absolute OIDC links. This service has one issuer.
function useIssuerHost(req, issuerHost) {
    if (!req.url?.startsWith('/') || req.url.startsWith('//') || req.url.startsWith('/\\')) return false;
    req.headers.host = issuerHost;
    delete req.headers['x-forwarded-host'];
    return true;
}
exports.clientIp = clientIp;
exports.readRawBody = readRawBody;
exports.parseCookies = parseCookies;
exports.cookieHeaderValue = cookieHeaderValue;
/** Reapply at commit because delegated Koa error handling can clear headers. */
function protectResponse(res, issuer) {
    const https = new URL(issuer).protocol === 'https:';
    const writeHead = res.writeHead.bind(res);
    res.writeHead = (statusCode, messageOrHeaders, headers) => {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive, nosnippet');
        if (!res.hasHeader('Referrer-Policy'))
            res.setHeader('Referrer-Policy', 'same-origin');
        // The configured issuer is authoritative, never a caller's forwarded header.
        if (https)
            res.setHeader('Strict-Transport-Security', 'max-age=31536000');
        return typeof messageOrHeaders === 'string'
            ? writeHead(statusCode, messageOrHeaders, headers)
            : writeHead(statusCode, messageOrHeaders);
    };
}
/**
 * Shared HTTP helpers. Kept dependency-free so every entry point (interaction
 * pages, internal admin API) reasons about clients identically.
 */
/**
 * Client IP resolution has two modes (AUTH_TRUST_PROXY_HEADERS):
 *  - OFF (default): X-Forwarded-For/X-Real-IP are IGNORED entirely and the
 *    socket address is used. Directly exposed deployments must never trust
 *    spoofable headers for rate limiting or audit.
 *  - ON: behind the trusted reverse proxy (docs/deploy/nginx-auth.example.conf)
 *    the proxy OVERWRITES X-Forwarded-For, so the RIGHTMOST entry is the hop
 *    we added. Taking the first entry would let clients rotate spoofed IPs
 *    through the header and defeat the login limiter.
 */
function clientIp(req, options = {}) {
    if (!options.trustForwardedHeaders) {
        return req.socket.remoteAddress ?? 'unknown';
    }
    const forwarded = req.headers['x-forwarded-for'];
    if (typeof forwarded === 'string' && forwarded.trim()) {
        const hops = forwarded.split(',').map((hop) => hop.trim()).filter(Boolean);
        const last = hops[hops.length - 1];
        if (last)
            return last;
    }
    const realIp = req.headers['x-real-ip'];
    if (typeof realIp === 'string' && realIp.trim())
        return realIp.trim();
    return req.socket.remoteAddress ?? 'unknown';
}
/** Read a request body as a string, refusing bodies over `maxBytes`. */
function readRawBody(req, maxBytes) {
    return new Promise((resolve, reject) => {
        const decoder = new StringDecoder('utf8');
        let data = '';
        let bytes = 0;
        req.on('data', (chunk) => {
            bytes += Buffer.byteLength(chunk);
            if (bytes > maxBytes) {
                reject(new Error('Request body too large'));
                req.destroy();
                return;
            }
            data += decoder.write(chunk);
        });
        req.on('end', () => resolve(data + decoder.end()));
        req.on('error', reject);
    });
}
/** Parse the Cookie header into a map. Tolerates malformed pairs. */
function parseCookies(req) {
    const header = req.headers.cookie;
    const out = {};
    if (typeof header !== 'string' || !header)
        return out;
    for (const pair of header.split(';')) {
        const separator = pair.indexOf('=');
        if (separator < 0)
            continue;
        const name = pair.slice(0, separator).trim();
        const value = pair.slice(separator + 1).trim();
        if (name) {
            try {
                out[name] = decodeURIComponent(value);
            }
            catch { /* Ignore malformed cookie pairs without dropping valid siblings. */ }
        }
    }
    return out;
}
/** Serialize a Set-Cookie header value for one attribute set. */
function cookieHeaderValue(name, value, options = {}) {
    const parts = [`${name}=${encodeURIComponent(value)}`];
    parts.push(`Path=${options.path ?? '/'}`);
    if (options.maxAgeSeconds !== undefined) {
        parts.push(`Max-Age=${Math.floor(options.maxAgeSeconds)}`);
    }
    parts.push(`SameSite=${options.sameSite ?? 'Lax'}`);
    if (options.httpOnly !== false)
        parts.push('HttpOnly');
    if (options.secure)
        parts.push('Secure');
    return parts.join('; ');
}
//# sourceMappingURL=httputil.js.map