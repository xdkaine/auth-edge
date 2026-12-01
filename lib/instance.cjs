'use strict';
const { readFileSync } = require('node:fs');

const displayName = (process.env.AUTH_DISPLAY_NAME || 'Auth Edge').trim();
// The same label appears in HTML, script literals, a manifest and mail headers.
if (!/^[\p{L}\p{N}][\p{L}\p{N} ._-]{0,63}$/u.test(displayName)) {
  throw new Error('AUTH_DISPLAY_NAME must be 1–64 letters, digits, spaces, periods, underscores or hyphens');
}

function httpsUrl(value) {
  if (typeof value !== 'string') throw new Error('Expected an HTTPS URL');
  const url = new URL(value);
  if (url.protocol !== 'https:' || url.username || url.password || url.hash) {
    throw new Error('Expected an HTTPS URL without credentials or a fragment');
  }
  return url;
}

function readSettings(path) {
  return JSON.parse(readFileSync(path, 'utf8'));
}

module.exports = { displayName, httpsUrl, readSettings };
