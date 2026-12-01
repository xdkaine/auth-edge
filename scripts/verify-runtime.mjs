import { isBuiltin } from 'node:module';
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync } from 'node:fs';

const root = new URL('../', import.meta.url);
const readJson = (name) => JSON.parse(readFileSync(new URL(name, root)));
const dependencies = readJson('package.json').dependencies;
const baseline = readJson('runtime-baseline.json');
const portability = readJson('runtime-portability.json');
const runtime = new URL('runtime/', root);
const files = readdirSync(runtime).sort();
const expected = Object.keys(baseline).sort();
if (expected.length !== 104 || JSON.stringify(files) !== JSON.stringify(expected)) {
  throw new Error('Runtime module inventory differs from the production baseline');
}
for (const [file, change] of Object.entries(portability)) {
  if (!Object.hasOwn(baseline, file) || change.sha256 === baseline[file] || !change.reason) {
    throw new Error('Invalid portability entry for ' + file);
  }
}
for (const file of files) {
  const bytes = readFileSync(new URL(file, runtime));
  for (const [, module] of bytes.toString().matchAll(/\b(?:import|require)\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    if (module.startsWith('.') || isBuiltin(module)) continue;
    const name = module.split('/').slice(0, module.startsWith('@') ? 2 : 1).join('/');
    if (!Object.hasOwn(dependencies, name)) throw new Error(file + ' requires undeclared dependency ' + name);
  }
  const actual = createHash('sha256').update(bytes).digest('hex');
  if (actual !== (portability[file]?.sha256 ?? baseline[file])) {
    throw new Error('Runtime digest mismatch: ' + file);
  }
}
console.log('Verified ' + files.length + ' runtime modules, including ' + Object.keys(portability).length + ' portability changes');
