'use strict';

const { createHash, randomBytes } = require('node:crypto');
const sharp = require('sharp');

const uploadLimit = 5 * 1024 * 1024;
const imagePath = '/profile-pictures/';
const metadata = { handle: true, source: true, digest: true };
const newHandle = () => randomBytes(32).toString('base64url');
const cacheKey = id => 'authsvc:profile-picture:checked:' + id;

async function normalize(bytes) {
  const isJpeg = bytes?.[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff;
  const isPng = Buffer.isBuffer(bytes) && bytes.subarray(0, 8).equals(Buffer.from('89504e470d0a1a0a', 'hex'));
  if ((!isJpeg && !isPng) || bytes.length > uploadLimit) throw new Error('Unsupported picture');
  return sharp(bytes, { limitInputPixels: 25_000_000, failOn: 'warning' })
    .autoOrient().resize(256, 256, { fit: 'cover' }).flatten({ background: '#fff' }).jpeg({ quality: 85 }).toBuffer();
}

// The directory refresh uses a compare-and-set so an in-flight LDAP read
// cannot replace a newer upload. Only the current handle can serve an image.
async function currentPicture({ table, redis, readDirectory }, accountId) {
  const where = { accountId };
  const old = await table.findUnique({ where, select: metadata });
  if (old?.source === 'upload' || !readDirectory || await redis.get(cacheKey(accountId))) return old;
  let bytes;
  try {
    bytes = await readDirectory(accountId);
  } catch {
    // A failed read cannot establish that the user removed a photo.
    return old;
  }
  const digest = bytes?.length ? createHash('sha256').update(bytes).digest('hex') : null;
  if (digest && old?.digest !== digest) {
    const jpeg = await normalize(bytes).catch(() => null);
    if (!jpeg) {
      if (old) await table.deleteMany({ where: { accountId, handle: old.handle } });
      await redis.set(cacheKey(accountId), '1', { EX: 300 });
      return table.findUnique({ where, select: metadata });
    }
    const data = { handle: newHandle(), source: 'directory', digest, jpeg };
    if (old) await table.updateMany({ where: { accountId, handle: old.handle }, data });
    else await table.createMany({ data: [{ accountId, ...data }], skipDuplicates: true });
  } else if (!digest && old) {
    await table.deleteMany({ where: { accountId, handle: old.handle } });
  }
  await redis.set(cacheKey(accountId), '1', { EX: 300 });
  return table.findUnique({ where, select: metadata });
}

function pictureStore(config, redis) {
  const { prisma } = require('../runtime/db');
  const { providerSubjectForAccount } = require('../runtime/broker-identity');
  return {
    table: prisma.authProfilePicture, redis,
    readDirectory: config.enabledProviders.includes('ad') && config.ldapBindDn && !require('../runtime/clone-safety').isProductionCloneReadOnly() ? async accountId => {
      const subject = await providerSubjectForAccount(accountId, 'ad');
      return subject ? require('../runtime/ldap').readAdPicture(config, subject) : null;
    } : null,
  };
}

function urlFor(issuer, picture) {
  return picture ? new URL(imagePath + picture.handle + '.jpg', issuer).href : undefined;
}

async function serve(req, res, path, table) {
  const handle = /^\/profile-pictures\/([A-Za-z0-9_-]{43})\.jpg$/.exec(path)?.[1];
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (!['GET', 'HEAD'].includes(req.method)) return res.writeHead(405, { Allow: 'GET, HEAD' }).end();
  const picture = handle && await table.findUnique({ where: { handle }, select: { jpeg: true } });
  if (!picture) return res.writeHead(404).end();
  res.writeHead(200, { 'Content-Type': 'image/jpeg', 'Content-Length': picture.jpeg.length, 'X-Content-Type-Options': 'nosniff' });
  res.end(req.method === 'HEAD' ? undefined : Buffer.from(picture.jpeg));
}

async function readUpload(req) {
  // Bound the complete multipart body, including chunked transfers, before parsing.
  let length = 0;
  const chunks = [];
  for await (const chunk of req.iterator({ destroyOnReturn: false })) {
    length += chunk.length;
    if (length > uploadLimit + 8192) throw new Error('Upload too large');
    chunks.push(chunk);
  }
  const form = await new Response(Buffer.concat(chunks), {
    headers: { 'Content-Type': req.headers['content-type'] },
  }).formData();
  const file = form.get('picture');
  if (!(file instanceof File) || form.getAll('picture').length !== 1 || file.size > uploadLimit) throw new Error('Invalid upload');
  return normalize(Buffer.from(await file.arrayBuffer()));
}

async function accountPage(req, res, { config, redis, session, verified, render }, path) {
  const { PasswordError } = require('../runtime/password-service');
  if (!verified || !session || config.upstream) throw new PasswordError(403, 'Sign in to your account to manage your picture.');
  const local = config.enabledProviders.includes('local');
  const provider = local ? 'local' : 'ad';
  const subject = local ? session.directoryId : require('../runtime/ad-identity').adSubject(config, session.directoryId);
  const { prisma } = require('../runtime/db');
  const identity = await prisma.brokerIdentity.findUnique({
    where: { provider_subject: { provider, subject } }, select: { accountId: true },
  });
  const accountId = identity?.accountId ?? await require('../runtime/broker-identity').resolveOrCreateBrokerAccount({ provider, subject });
  const store = pictureStore(config, redis);
  if (req.method === 'POST') {
    if (!(await require('../runtime/turnstile').checkEndpointRateLimit(redis, 'authsvc:picture:write:' + accountId, 12, 300)).allowed)
      throw new PasswordError(429, 'Wait a few minutes before changing your picture again.');
    if (path === '/account/picture/remove') {
      await store.table.deleteMany({ where: { accountId, source: 'upload' } });
      await redis.del(cacheKey(accountId));
    } else {
      const jpeg = await readUpload(req).catch(() => { throw new PasswordError(400, 'Choose a JPEG or PNG up to 5 MB and 25 megapixels.'); });
      const data = { source: 'upload', digest: null, handle: newHandle(), jpeg };
      await store.table.upsert({ where: { accountId }, create: { accountId, ...data }, update: data });
    }
    return res.writeHead(303, { Location: '/account/picture', 'Cache-Control': 'no-store' }).end();
  }
  if (path !== '/account/picture') throw new PasswordError(405, 'Use the profile picture form.');
  const photo = await currentPicture(store, accountId);
  const preview = photo ? '<p><img alt="Current profile picture" width="128" height="128" src="' + imagePath + photo.handle + '.jpg"></p>' : '<p>You have no profile picture yet.</p>';
  const source = photo?.source === 'directory' ? '<p>This picture comes from Active Directory.</p>' : '';
  const remove = photo?.source === 'upload' ? '<form action="/account/picture/remove" method="post"><button>Remove uploaded picture</button></form>' : '';
  render('<h2>Profile picture</h2>' + preview + source +
    '<p>Apps that request your profile can display this picture. Anyone with its image link can view it.</p>' +
    '<form action="/account/picture" method="post" enctype="multipart/form-data"><label for="picture">Choose a JPEG or PNG</label>' +
    '<input type="file" id="picture" name="picture" accept="image/jpeg,image/png" required><p>Up to 5 MB and 25 megapixels. Pictures are cropped to a square.</p>' +
    '<button>Save picture</button></form>' + remove);
}

module.exports = { normalize, currentPicture, pictureStore, urlFor, serve, accountPage };
