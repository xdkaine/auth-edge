'use strict';
const SIGNIN_SECONDS = 7 * 24 * 60 * 60;
function remainingSeconds(verifiedAt, now = Date.now()) {
  if (!Number.isSafeInteger(verifiedAt) || verifiedAt <= 0 || verifiedAt > now) return 0;
  return Math.max(0, Math.ceil((verifiedAt + SIGNIN_SECONDS * 1000 - now) / 1000));
}
module.exports = { SIGNIN_SECONDS, remainingSeconds };
