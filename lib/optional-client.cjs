'use strict';

function uriList(raw) {
  if (!raw) return [];
  const entries = raw.split(',').map(value => value.trim());
  if (entries.length > 20) throw new Error('Too many bootstrap client URIs');
  for (const entry of entries) {
    const url = new URL(entry);
    const loopback = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname);
    if (!(url.protocol === 'https:' || (loopback && url.protocol === 'http:')) ||
        url.username || url.password || entry.includes('#') || entry.includes('*')) {
      throw new Error('Invalid bootstrap client URI');
    }
  }
  return entries;
}

function bootstrapClient(env) {
  const clientId = (env.OIDC_CLIENT_ID || '').trim();
  const redirectUris = uriList(env.OIDC_REDIRECT_URIS);
  const postLogoutRedirects = uriList(env.OIDC_POST_LOGOUT_URIS);
  if (clientId || redirectUris.length || postLogoutRedirects.length) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(clientId) || !redirectUris.length) {
      throw new Error('Set both OIDC_CLIENT_ID and OIDC_REDIRECT_URIS for a bootstrap client');
    }
  }
  return { clientId, redirectUris, postLogoutRedirects };
}

module.exports = { bootstrapClient };
