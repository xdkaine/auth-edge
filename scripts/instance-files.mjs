import { readFileSync } from 'node:fs';

export function readSecret(name) {
  const value = readFileSync('/run/secrets/' + name, 'utf8').replace(/\r?\n$/, '');
  if (!value.trim() || /[\r\n\0]/.test(value)) {
    throw new Error('Invalid value in secret file ' + name);
  }
  return value;
}

export function databaseUrl(username, password) {
  const url = new URL('postgresql://db:5432/auth');
  url.username = username;
  url.password = password;
  return url.href;
}
