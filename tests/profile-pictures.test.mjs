import assert from 'node:assert/strict';
import test from 'node:test';
import sharp from 'sharp';
import photos from '../lib/profile-pictures.cjs';
import options from '../runtime/provider-options.js';

test('profile pictures are square JPEGs with metadata removed', async () => {
  const bytes = await sharp({ create: { width: 30, height: 80, channels: 3, background: 'red' } })
    .withMetadata({ orientation: 6 }).png().toBuffer();
  const meta = await sharp(await photos.normalize(bytes)).metadata();
  assert.deepEqual([meta.format, meta.width, meta.height, meta.exif], ['jpeg', 256, 256, undefined]);
  await assert.rejects(photos.normalize(Buffer.from('<svg/>')));
  await assert.rejects(photos.normalize(Buffer.from([0xff, 0xd8, 0xff, 0])));
});

test('clients receive picture only with profile scope and optional lookup failures preserve sign-in', async () => {
  let reads = 0;
  const config = { issuer: 'https://auth.example.test', cookieKeys: ['example'] };
  const deps = { redis: { get: async () => null }, picture: async () => {
    if (++reads > 1) throw new Error('Picture store unavailable');
    return config.issuer + '/profile-pictures/example.jpg';
  } };
  const settings = options.buildProviderOptions(config, deps);
  assert.ok(settings.claims.profile.includes('picture'));
  assert.ok(!settings.claims.openid.includes('picture'));
  const account = await settings.findAccount({}, 'example');
  assert.equal((await account.claims('userinfo', 'openid email')).picture, undefined);
  assert.equal(reads, 0);
  assert.ok((await account.claims('userinfo', 'openid profile')).picture);
  const claims = await account.claims('id_token', 'openid profile');
  assert.equal(claims.sub, 'example');
  assert.equal(claims.picture, undefined);
});
