'use strict';
const { httpsUrl, readSettings } = require('./instance.cjs');

function privateDirectory(path) {
  if (!path) return null;
  const rows = readSettings(path);
  if (!Array.isArray(rows) || rows.length > 200) throw new Error('Invalid private directory');
  const ids = new Set();
  const entries = rows.map(row => {
    if (!row || !['user', 'management'].includes(row.audience) ||
        typeof row.slug !== 'string' || !/^[a-z0-9][a-z0-9-]{0,63}$/.test(row.slug) || ids.has(row.slug) ||
        typeof row.name !== 'string' || !row.name.trim() || row.name.length > 100) {
      throw new Error('Invalid private directory entry');
    }
    ids.add(row.slug);
    return { audience: row.audience, slug: row.slug, name: row.name, launchUrl: httpsUrl(row.url).href,
      kind: 'external', description: null, iconUrl: null };
  });
  return audience => {
    if (!['user', 'management'].includes(audience)) return [];
    return entries.filter(row => row.audience === 'user' || audience === 'management');
  };
}

module.exports = { privateDirectory };
