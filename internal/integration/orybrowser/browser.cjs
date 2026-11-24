// Real browser + isolated Kratos integration. No external service or fixture.
const fs=require('node:fs');
const assert=require('node:assert/strict');
const {chromium}=require('../../../web/node_modules/playwright-core');
const origin='https://127.0.0.1:4433';
let stage='inputs';
let diagnostics=[];
const password=fs.readFileSync(process.env.TEST_PASSWORD_FILE,'utf8');
const expectedID=fs.readFileSync(process.env.TEST_ID_FILE,'utf8').trim();
if(!/^[a-f0-9]{48}$/.test(password)||!/^[a-f0-9-]{36}$/.test(expectedID)) throw Error('invalid test inputs');
(async()=>{
 stage='browser launch';
 const browser=await chromium.launch({headless:true,executablePath:process.env.TEST_CHROMIUM,args:[`--ignore-certificate-errors-spki-list=${process.env.TEST_CERT_SPKI}`,'--disable-background-networking','--disable-dev-shm-usage','--renderer-process-limit=2','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
 try {
  const ctx=await browser.newContext({ignoreHTTPSErrors:false});let external=[];
  await ctx.route('**/*',route=>{const u=new URL(route.request().url());if(u.origin!==origin){external.push(u.origin);return route.abort()}return route.continue()});
  const page=await ctx.newPage();let pageErrors=[];page.on('response',r=>{const u=new URL(r.url());if(u.pathname.startsWith('/self-service/login')) {const d={path:u.pathname,status:r.status()};diagnostics.push(d);if(u.pathname==='/self-service/login'&&r.status()===200)r.json().then(x=>{d.keys=Object.keys(x);d.sessionKeys=x.session&&Object.keys(x.session);d.active=x.session?.active;d.identityIDPresent=typeof x.session?.identity?.id==='string';d.continueCount=Array.isArray(x.continue_with)?x.continue_with.length:null;d.continueActions=Array.isArray(x.continue_with)?x.continue_with.map(a=>a.action):[];d.continueTargets=Array.isArray(x.continue_with)?x.continue_with.map(a=>{try{const v=new URL(a.redirect_browser_to);return {sameOrigin:v.origin===origin,path:v.pathname,queryPresent:!!v.search,fragmentPresent:!!v.hash}}catch{return {invalid:true}}}):[];}).catch(()=>{});}});page.on('pageerror',e=>pageErrors.push(e.name));
  stage='initial login page';
  await page.goto(`${origin}/login`);await page.locator('input[name="identifier"]').waitFor({timeout:15000});
  stage='CSRF rejection';
  const csrf=await page.evaluate(async()=>{const flow=new URL(location.href).searchParams.get('flow');const r=await fetch(`/self-service/login?flow=${encodeURIComponent(flow)}`,{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin',redirect:'error',body:JSON.stringify({method:'password',identifier:'local-test-user',password:'not-a-real-password'})});return r.status});
  assert([400,403].includes(csrf),'missing CSRF must be rejected');
  assert.equal(await page.evaluate(async()=>(await fetch('/sessions/whoami',{credentials:'same-origin'})).status),401);
  stage='wrong password';
  await page.goto(`${origin}/login`);await page.locator('input[name="identifier"]').fill('local-test-user');await page.locator('input[name="password"]').fill('incorrect-test-password');await page.locator('button[type="submit"]').click();await page.waitForTimeout(500);
  assert.equal(await page.evaluate(async()=>(await fetch('/sessions/whoami',{credentials:'same-origin'})).status),401,'wrong password must not authenticate');
  stage='correct password';
  await page.goto(`${origin}/login`);await page.locator('input[name="identifier"]').fill('local-test-user');await page.locator('input[name="password"]').fill(password);await page.locator('button[type="submit"]').click();stage='correct password completion';await page.getByRole('heading',{name:'策略包'}).waitFor({timeout:15000});
  stage='session identity';
  const who=await page.evaluate(async()=>{let r=await fetch('/sessions/whoami',{credentials:'same-origin'});return {status:r.status,body:await r.json()}});
  assert.equal(who.status,200);assert.equal(who.body.active,true);assert.equal(who.body.identity.id,expectedID);
  stage='session cookie';
  const original=(await ctx.cookies(origin)).find(c=>c.name==='ory_kratos_session');assert(original&&original.secure&&original.httpOnly,'secure session cookie missing');
  const replay=await browser.newContext({ignoreHTTPSErrors:false});try{
   await replay.addCookies([original]);
   stage='logout and replay';
   const logout=await page.evaluate(async()=>{let r=await fetch('/self-service/logout/browser',{headers:{Accept:'application/json'},credentials:'same-origin',redirect:'error'});if(!r.ok)throw Error('logout flow');const body=await r.json();const u=new URL(body.logout_url);if(u.origin!==location.origin||u.pathname!=='/self-service/logout')throw Error('logout URL');await fetch(u.href,{credentials:'same-origin',redirect:'manual'});return (await fetch('/sessions/whoami',{credentials:'same-origin'})).status});
   assert.equal(logout,401);
   const page2=await replay.newPage();const replayResponse=await page2.goto(`${origin}/sessions/whoami`);assert.equal(replayResponse.status(),401,'pre-logout cookie replay must be rejected');const replayHeaders=await replayResponse.request().allHeaders();assert.equal((replayHeaders.cookie||'').includes(`${original.name}=${original.value}`),true,'original cookie was not sent');
  } finally {await replay.close()}
  stage='external-request and error checks';
  assert.deepEqual(external,[]);assert.deepEqual(pageErrors,[]);
  console.log('Isolated Chromium + Kratos: CSRF, wrong password, login identity, logout and old-cookie replay passed.');
 } finally {await browser.close()}
})().catch(e=>{console.error(`isolated browser integration failed at ${stage} (${e.name}); requests: ${JSON.stringify(diagnostics)}`);process.exitCode=1});
