import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { get } from 'node:https';
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { chromium } from 'playwright';

const version = readFileSync('VERSION', 'utf8').trim();
const federated = process.argv.includes('--upstream');
const previous = federated ? undefined : process.env.AUTH_TEST_PREVIOUS_RELEASE;
const previousDir = resolve(process.env.AUTH_TEST_PREVIOUS_DIR || '.previous-local');
if (previous) {
  assert.match(previous, /^\d+\.\d+\.\d+(?:-rc\.\d+)?$/);
  assert.equal(readFileSync(join(previousDir,'VERSION'),'utf8').trim(), previous);
}
const project = 'auth-local-' + randomBytes(5).toString('hex');
const dir = mkdtempSync(join(tmpdir(), project + '-'));
const envFile = join(dir, 'test.env');
const port = Number(process.env.AUTH_TEST_LOCAL_PORT || 18444);
const auth = 'https://auth.example.test:' + port;
const books = 'https://books.example.test:' + port;
const admin = 'owner@example.test', user = 'reader@example.test';
const args = ['compose','-p',project,'--env-file',envFile,'-f','compose.yaml','-f',federated ? 'compose.upstream.yaml' : 'compose.local.yaml','-f','tests/compose.bookstack.yaml'];
if (federated) args.push('-f','tests/compose.upstream-test.yaml');
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) => !/^(AUTH_|LDAP_|OIDC_|COMPOSE_|BOOKS_)/i.test(key)));
const settings = { AUTH_HOST:'auth.example.test', AUTH_INSTANCE_DIR:dir.replaceAll('\\','/'), AUTH_TEST_PORT:String(port),
  AUTH_ADMIN_CIDRS:'private_ranges', AUTH_ADMIN_USERNAMES:admin, BOOKS_DB_PASSWORD:randomBytes(32).toString('hex'),
  BOOKS_APP_KEY:'base64:' + randomBytes(32).toString('base64') };
const save = () => writeFileSync(envFile, Object.entries(settings).map(([k,v]) => k+'='+v).join('\n')+'\n',{mode:0o600});
const wait = ms => new Promise(done => setTimeout(done, ms));
function run(...command) {
  const result = spawnSync('docker', [...args,...command], { env, encoding:'utf8', maxBuffer:8*1024*1024 });
  if (result.status !== 0) throw new Error(command[0] + ' failed: ' + (result.stderr || result.error || '').slice(-1000));
  return result.stdout.trim();
}
function manage(cmd, email, name) {
  return run('exec','-T','-e','AUTH_MFA_OPERATOR=acceptance','auth','node','scripts/run.mjs','lib/local-manage.cjs',cmd,email,...(name?[name]:[]));
}
function invitation(email, name, command='invite') {
  const code = manage(command, email, name).match(/15 minutes\): ([A-Za-z0-9_-]{43})/)?.[1];
  assert.ok(code);return code;
}
async function device(browser) {
  const context = await browser.newContext({ignoreHTTPSErrors:true});
  const page = await context.newPage();
  page.setDefaultTimeout(20000);
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator',{options:{protocol:'ctap2',transport:'internal',hasResidentKey:true,hasUserVerification:true,isUserVerified:true,automaticPresenceSimulation:true}});
  return {context,page};
}
async function enroll(page, code, email) {
  await page.goto(auth+'/account/activate');
  await page.getByLabel('Enrollment code').fill(code);
  await page.getByRole('button',{name:'Continue'}).click();
  await page.locator('#register').click();
  await page.getByText('Passkey registered. Use it above to finish signing in.').waitFor();
  await page.locator('#passkey').click();
  await page.waitForURL(auth+'/account');
  await page.getByText('Signed in as '+email).waitFor();
}
async function register(page) {
  await page.goto(auth+'/admin');
  await page.locator('#passkey-signin').click();
  await page.waitForFunction(() => location.pathname==='/admin' && !document.getElementById('passkey-signin'));
  const session = await page.evaluate(()=>fetch('/admin/api/session').then(r=>r.json()));
  assert.equal(session.authenticationMethod,'local');
  const create = intent => page.evaluate(async ({redirect,intent})=>{
    const response=await fetch('/admin/api/registry',{method:'POST',headers:{'Content-Type':'application/json',...(intent?{'X-Auth-Action':intent}:{})},
      body:JSON.stringify({name:'BookStack',redirectUris:[redirect],scope:'openid email profile'})});
    return {status:response.status,data:await response.json()};
  }, {redirect:books+'/oidc/callback',intent});
  let response=await create();
  if(response.status===428){
    const intent=response.data.intentId;
    await wait(10500);
    const challenge=await page.evaluate(async intent=>{
      const r=await fetch('/admin/api/verify',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({intentId:intent})});
      if(!r.ok)throw new Error('Admin verification failed');return r.url;
    },intent);
    await page.goto(challenge);await page.locator('#passkey').click();
    await page.waitForURL(url=>url.pathname==='/admin/api/verification');
    response=await create(intent);
  }
  assert.equal(response.status,201,'Registered BookStack with the local administrator');
  return {BOOKS_CLIENT_ID:response.data.client.clientId,BOOKS_CLIENT_SECRET:response.data.clientSecret};
}
function bookUser(){
  return run('exec','-T','books-db','sh','-c',
    'MYSQL_PWD="$MARIADB_PASSWORD" exec mariadb -N -u books bookstack -e "$1"', 'db-check',
    "SELECT CONCAT(id, ':', external_auth_id) FROM users WHERE email = 'reader@example.test'");
}
async function waitForBookStack(page){
  for(let attempt=0;attempt<60;attempt++){
    const r=await page.goto(books+'/login');
    if(r?.ok() && await page.locator('form[action$="/oidc/login"]').count())return;
    await wait(1500);
  }
  throw new Error('BookStack did not present the OIDC login form');
}
async function bookLogin(page, context){
  await context.clearCookies();
  await waitForBookStack(page);
  await page.locator('form[action$="/oidc/login"] button').click();
  await page.waitForURL(url=>url.origin===auth && url.pathname.startsWith('/interaction/'));
  await page.locator('#passkey-signin').click();
  await page.waitForURL(url=>url.origin===books && url.pathname!=='/login' && !url.pathname.includes('oidc'));
  await page.goto(books+'/my-account/profile');
  assert.equal(new URL(page.url()).pathname,'/my-account/profile');
  assert.equal(await page.locator('input[name="name"]').inputValue(),'Library Reader');
  const row=bookUser();assert.match(row,/^\d+:.+/);return row;
}
async function verifyLocalUpgrade(reader,ca,release) {
  const code=invitation(user,'Library Reader');
  await enroll(reader.page,code,user);
  await reader.page.goto(auth+'/account/activate');await reader.page.getByLabel('Enrollment code').fill(code);
  await reader.page.getByRole('button',{name:'Continue'}).click();await reader.page.getByRole('alert').waitFor();
  const metadata = path => new Promise((resolve,reject) => {
    const request = get({hostname:'127.0.0.1', port, servername:'auth.example.test', path, ca,
      headers:{Host:new URL(auth).host}, timeout:10000}, response => {
      let body='';
      response.on('data', chunk => {body+=chunk;});
      response.on('error',reject);
      response.on('end',()=>{try{assert.equal(response.statusCode,200);resolve(JSON.parse(body));}catch(error){reject(error);}});
    });
    request.on('error',reject);
    request.on('timeout',()=>request.destroy(new Error('Local issuer timed out')));
  });
  const {jwks_uri}=await metadata('/.well-known/openid-configuration');
  const keys=()=>metadata(new URL(jwks_uri).pathname);
  const before=await keys();
  const id=await bookLogin(reader.page,reader.context);
  console.log('Local install, one-time enrollment, administrator registration and signed-in BookStack user passed.');
  run('stop','auth');
  if(previous) {
    for (const file of ['compose.yaml','compose.local.yaml']) args[args.indexOf(join(previousDir,file))]=file;
  }
  run('run','--rm','--no-deps','migrate');
  run('up','-d','--no-build','--wait','--no-deps','--force-recreate','auth');
  assert.equal(release(),version);
  assert.deepEqual(await keys(),before);
  await reader.context.clearCookies();
  await reader.page.goto(auth+'/account');
  await reader.page.locator('#passkey-signin').click();
  await reader.page.getByRole('link',{name:'Profile picture'}).click();
  await reader.page.locator('input[type=file]').setInputFiles({
    name:'reader.png', mimeType:'image/png', buffer:Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAwAAAAMCAIAAADZF8uwAAAACXBIWXMAAAPoAAAD6AG1e1JrAAAAFUlEQVQYlWNQqjhAEDGMKmIYhEEAAHl0wqEew1mpAAAAAElFTkSuQmCC','base64'),
  });
  await reader.page.getByRole('button',{name:'Save picture'}).click();
  const preview = reader.page.getByAltText('Current profile picture');
  await preview.waitFor();
  assert.equal(await preview.evaluate(img => img.decode().then(() => img.naturalWidth)),256);
  assert.equal(await bookLogin(reader.page,reader.context),id);
  const avatar = reader.page.locator('img[src*="/uploads/images/user/"]').first();
  await avatar.waitFor();
  assert.ok(await avatar.evaluate(img => img.decode().then(() => img.naturalWidth > 0)));
  console.log('BookStack imported and rendered the profile picture from Auth Edge.');
  console.log((previous?'Upgrade '+previous+' to '+version:'Image replacement')+' preserved the passkey, signing keys, OIDC client and BookStack account.');
  // Recovery invalidates the original credential while retaining the BookStack identity.
  const replacement=invitation(user,undefined,'recover');
  await reader.context.clearCookies();
  await reader.page.goto(auth+'/account');await reader.page.locator('#passkey-signin').click();
  await reader.page.waitForFunction(()=>document.getElementById('passkey-status')?.textContent?.includes('could not'));
  const recovered=await device(browser);
  await enroll(recovered.page,replacement,user);
  assert.equal(await bookLogin(recovered.page,recovered.context),id);
  await recovered.page.goto(auth+'/admin');
  await recovered.page.locator('#passkey-signin').click();
  await recovered.page.waitForFunction(()=>document.getElementById('passkey-status')?.textContent?.includes('could not'));
  console.log('Recovery replaced the lost passkey, retained the BookStack identity and preserved administrator separation.');
  manage('disable',user);
  await recovered.context.clearCookies();
  await recovered.page.goto(auth+'/account');await recovered.page.locator('#passkey-signin').click();
  await recovered.page.waitForFunction(()=>document.getElementById('passkey-status')?.textContent?.includes('could not'));
  assert.equal(bookUser(),id);
  console.log('Disabled local account denied a new passkey sign-in.');
}
let browser;
try{
  mkdirSync(join(dir,'secrets'));mkdirSync(join(dir,'config'));
  const upstream = federated ? await import('./upstream-bookstack.mjs') : null;
  const fixture = upstream?.prepareUpstream(dir,settings,auth);
  save();
  if(previous){
    assert.notEqual(previous,version);
    for (const file of ['compose.yaml','compose.local.yaml']) args[args.indexOf(file)]=join(previousDir,file);
  }
  run('run','--rm','--no-deps','setup');
  if (federated) {
    run('up','-d','--no-deps','caddy','keycloak');
    for (let i=0;i<90;i++) {
      try {
        const ca=run('exec','-T','caddy','cat','/data/caddy/pki/authorities/local/root.crt');
        writeFileSync(join(dir,'config','test-ca.pem'),ca+'\n');
        run('exec','-T','caddy','wget','-qO','/dev/null','http://keycloak:8080/realms/library/.well-known/openid-configuration');
        break;
      } catch(error) { if(i===89) throw error; await wait(1500); }
    }
  }
  // MariaDB is independent of the client credentials registered below.
  run('up','-d','--no-build','--wait','--wait-timeout','300','auth','caddy','books-db');
  const release=()=>run('exec','-T','auth','node','-p','process.env.APP_REVISION');
  assert.equal(release(),previous||version);
  const ca=run('exec','-T','caddy','cat','/data/caddy/pki/authorities/local/root.crt');
  writeFileSync(join(dir,'config','test-ca.pem'),ca+'\n');
  browser=await chromium.launch({args:['--no-proxy-server','--host-resolver-rules=MAP auth.example.test 127.0.0.1, MAP books.example.test 127.0.0.1, MAP idp.example.test 127.0.0.1']});
  const operator=await device(browser), reader=await device(browser);
  await enroll(operator.page,invitation(admin,'Library Owner'),admin);
  Object.assign(settings,await register(operator.page));save();
  console.log('Local administrator enrolled a passkey and registered BookStack through the console.');
  // Let BookStack initialize while the local reader enrolls. Both paths still
  // require the real OIDC login form before attempting a sign-in.
  run('up','-d','--wait','--wait-timeout','200','bookstack');
  if (federated) {
    await upstream.verifyUpstream({...reader,fixture,auth,books,bookUser,waitForBookStack});
  } else {
    await verifyLocalUpgrade(reader,ca,release);
  }
} catch (error) {
  // Playwright may include request cookies in its multi-line call log.
  const firstLine=String(error.message).split('\n')[0].replace(/[\w-]{40,}/g,'[redacted]');
  const frame=String(error.stack).split('\n').find(line=>line.includes('local-bookstack.mjs:'));
  console.error(firstLine,frame?.trim() || '');
  process.exitCode=1;
} finally {
  await browser?.close();
  try {run('down','--volumes','--remove-orphans');} finally {rmSync(dir,{recursive:true,force:true});}
}
