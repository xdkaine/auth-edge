'use strict';
const { displayName } = require('../lib/instance.cjs');
const crypto = require('node:crypto');
const CHOICES_COOKIE = '__Host-auth_signin_choices';
const PAUSE_COOKIE = '__Host-auth_signin_pause';
const MAX_SECONDS = require('./signin-lifetime.cjs').SIGNIN_SECONDS;
const DEFAULT_POLICY = Object.freeze({ reuseEnabled: true, reauthAfterSeconds: MAX_SECONDS, allowPersistentSignIn: true, applications: {} });
class InputError extends Error { constructor(message, status = 400) { super(message); this.status = status; } }
function object(value, keys) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(k => !keys.includes(k))) throw new InputError('Unexpected settings. Reload this page and try again.');
}
function duration(value) {
  if (!Number.isInteger(value) || value < 300 || value > MAX_SECONDS) throw new InputError('Choose a duration between 5 minutes and 7 days.');
  return value;
}
function validatePolicy(value) {
  object(value, ['reuseEnabled', 'reauthAfterSeconds', 'allowPersistentSignIn', 'applications']);
  if (typeof value.reuseEnabled !== 'boolean' || typeof value.allowPersistentSignIn !== 'boolean') throw new InputError('Choose whether each sign-in option is allowed.');
  const reauthAfterSeconds = duration(value.reauthAfterSeconds);
  const applications = {};
  if (!value.applications || typeof value.applications !== 'object' || Array.isArray(value.applications) || Object.keys(value.applications).length > 200) throw new InputError('Application requirements are invalid.');
  for (const [id, seconds] of Object.entries(value.applications)) {
    if (!/^[a-z0-9][a-z0-9-]{2,62}[a-z0-9]$/.test(id) || ['__proto__', 'constructor', 'prototype'].includes(id)) throw new InputError('Application identifier is invalid.');
    if (duration(seconds) > reauthAfterSeconds) throw new InputError(('An application can require verification sooner than the ' + displayName + ' default.'));
    applications[id] = seconds;
  }
  return { reuseEnabled: value.reuseEnabled, reauthAfterSeconds, allowPersistentSignIn: value.allowPersistentSignIn, applications };
}
function validateChoices(value) {
  object(value, ['reuse', 'persist']);
  if (typeof value.reuse !== 'boolean' || typeof value.persist !== 'boolean') throw new InputError('Choose your sign-in options.');
  return { reuse: value.reuse, persist: value.persist && value.reuse };
}
function choices(req, config, cookies) {
  const raw = cookies(req)[CHOICES_COOKIE];
  if (typeof raw !== 'string' || raw.length > 1024) return { reuse: true, persist: false };
  const [payload, signature, extra] = raw.split('.');
  if (!payload || !signature || extra) return { reuse: true, persist: false };
  for (const key of config.cookieKeys || []) {
    const expected = crypto.createHmac('sha256', key).update('signin-choices-v1:' + payload).digest('base64url');
    if (signature.length === expected.length && crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) {
      try { return validateChoices(JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'))); } catch { break; }
    }
  }
  return { reuse: true, persist: false };
}
function choicesCookie(value, config) {
  const payload = Buffer.from(JSON.stringify(validateChoices(value))).toString('base64url');
  const signature = crypto.createHmac('sha256', config.cookieKeys[0]).update('signin-choices-v1:' + payload).digest('base64url');
  // This cookie stores a preference only. It never establishes identity.
  return `${CHOICES_COOKIE}=${payload}.${signature}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=31536000`;
}
function secondsFor(policy, clientId) { return Math.min(policy.reauthAfterSeconds, policy.applications[clientId] || policy.reauthAfterSeconds); }
function verificationTime(receipt, session, now = Date.now()) {
  const value = Number.isFinite(receipt?.verifiedAt) ? receipt.verifiedAt : Number.isFinite(session?.loginTs) ? session.loginTs * 1000 : NaN;
  return Number.isSafeInteger(value) && value > 0 && value <= now ? value : null;
}
function canReuse(policy, preference, verifiedAt, clientId, maxAge, now = Date.now()) {
  if (!policy.reuseEnabled || !preference.reuse || !Number.isFinite(verifiedAt) || verifiedAt > now || verifiedAt <= 0) return false;
  const age = now - verifiedAt;
  const requested = maxAge === undefined ? Infinity : Number(maxAge);
  if (!(requested >= 0)) return false;
  return age < Math.min(secondsFor(policy, clientId), requested) * 1000;
}
function label(seconds) { if(seconds % 86400 === 0) return `${seconds / 86400} day${seconds === 86400 ? '' : 's'}`; return seconds % 3600 === 0 ? `${seconds / 3600} hour${seconds === 3600 ? '' : 's'}` : `${seconds / 60} minutes`; }
const pauseCookie = (paused=true) => `${PAUSE_COOKIE}=${paused?'1':''}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=${paused?MAX_SECONDS:0}`;
module.exports = { CHOICES_COOKIE, PAUSE_COOKIE, MAX_SECONDS, DEFAULT_POLICY, InputError, object, duration, validatePolicy, validateChoices, choices, choicesCookie, pauseCookie, secondsFor, verificationTime, canReuse, label };
