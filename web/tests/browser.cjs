// Explicit opt-in browser smoke test. Uses only a loopback fake Ory endpoint;
// it is not a real Kratos or production-authentication test.
const { chromium } = require('playwright-core');
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const id='91d7de1c-99d9-4aad-a4b3-d4b09c1f6343';
const dir=path.join(__dirname,'../dist');
let origin, scenario='normal', submissions=0, receivedCSRF=false;
function makeFlow() { return {id,type:'browser',request_url:`${origin}/self-service/login/browser`,ui:{action:`${origin}/self-service/login?flow=${id}`,method:'POST',nodes:[
  {type:'input',group:'default',attributes:{name:'csrf_token',type:'hidden',value:'local-token',required:true,disabled:false,node_type:'input'},messages:[],meta:{}},
  {type:'input',group:'default',attributes:{name:'identifier',type:'text',value:'',required:true,disabled:false,node_type:'input'},messages:[],meta:{label:{id:1070004,text:'ID',type:'info'}}},
  {type:'input',group:'password',attributes:{name:'password',type:'password',required:true,autocomplete:'current-password',disabled:false,node_type:'input'},messages:[],meta:{label:{id:1070001,text:'Password',type:'info'}}},
  {type:'input',group:'password',attributes:{name:'method',type:'submit',value:'password',disabled:false,node_type:'input'},messages:[],meta:{label:{id:1010022,text:'Sign in',type:'info'}}},
]}}; }
const server=http.createServer((req,res)=>{
  const u=new URL(req.url,origin);
  if(u.pathname==='/self-service/login/browser') { if(scenario==='start-redirect'){res.writeHead(302,{location:'https://attacker.test/'}).end();return}res.setHeader('content-type','application/json');res.end(JSON.stringify(makeFlow()));return; }
  if(u.pathname==='/self-service/login/flows') { const f=makeFlow();if(scenario==='initial-malicious') f.ui.nodes[1].attributes.onloadTrigger='alert';if(scenario==='initial-missing-meta')delete f.ui.nodes[1].meta;res.setHeader('content-type','application/json');res.end(JSON.stringify(f));return; }
  if(u.pathname==='/self-service/login'&&req.method==='POST') { submissions++;let data='';req.on('data',x=>data+=x);req.on('end',()=>{try{receivedCSRF=JSON.parse(data).csrf_token==='local-token'}catch{}res.setHeader('content-type','application/json'); if(scenario==='success'){res.end(JSON.stringify({session:{active:true,identity:{id}}}));return}const f=makeFlow();f.ui.nodes[2].messages=[{id:4000006,type:'error',text:'Invalid credentials'}];if(scenario==='replacement-malicious')f.ui.nodes[1].attributes.onclickTrigger='alert';if(scenario==='replacement-missing-messages')delete f.ui.nodes[1].messages;if(scenario==='replacement-redirect'){f.error={id:'browser_location_change_required'};f.redirect_browser_to='https://attacker.test/';}res.statusCode=400;res.end(JSON.stringify(f));});return; }
  const filename=['/login','/policies','/subjects'].includes(u.pathname)? 'index.html' : u.pathname.slice(1);
  if(!/^[a-zA-Z0-9_.-]+$/.test(filename)) {res.writeHead(404).end();return}
  const file=path.join(dir,filename);if(!fs.existsSync(file)){res.writeHead(404).end();return}
  res.setHeader('content-type',filename.endsWith('.js')?'application/javascript':filename.endsWith('.css')?'text/css':'text/html');fs.createReadStream(file).pipe(res);
});
(async()=>{
  await new Promise(r=>server.listen(0,'127.0.0.1',r));origin=`http://127.0.0.1:${server.address().port}`;
  const browser=await chromium.launch({headless:true,executablePath:process.env.SWITCHYARD_CHROMIUM,args:['--disable-background-networking','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1']});
  const context=await browser.newContext();let external=[];await context.route('**/*',async route=>{const u=new URL(route.request().url());if(u.origin!==origin){external.push(u.origin);return route.abort()}return route.continue()});
  const page=await context.newPage();let errors=[];page.on('pageerror',e=>errors.push(String(e)));
  const open=async mode=>{scenario=mode;await page.goto(`${origin}/login?flow=${id}`);};
  scenario='normal';await page.goto(`${origin}/login?flow=${'%FF'.repeat(4000)}`,{timeout:5000});await page.getByRole('alert').waitFor({timeout:5000});
  scenario='start-redirect';await page.goto(`${origin}/login`);await page.getByRole('alert').waitFor();assert.equal(page.url(),`${origin}/login`);
  scenario='normal';await page.goto(`${origin}/login`);await page.locator('input[name="identifier"]').waitFor();assert.equal(new URL(page.url()).searchParams.get('flow'),id);
  await page.getByText('账号',{exact:true}).waitFor();await page.getByText('密码',{exact:true}).waitFor();await page.getByRole('button',{name:'登录',exact:true}).waitFor();
  await page.getByRole('heading',{name:'登录',exact:true}).waitFor();
  assert.equal(await page.locator('.login-page header p').count(),0);
  const identifierBox=await page.locator('input[name="identifier"]').boundingBox();assert(identifierBox.x>0&&identifierBox.x+identifierBox.width<1280);
  if(process.env.SWITCHYARD_LOGIN_SCREENSHOT) await page.screenshot({path:process.env.SWITCHYARD_LOGIN_SCREENSHOT});
  await page.setViewportSize({width:375,height:700});const mobileBox=await page.locator('input[name="identifier"]').boundingBox();assert(mobileBox.x>=0&&mobileBox.x+mobileBox.width<=375);assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);await page.setViewportSize({width:1280,height:720});
  await open('initial-malicious');await page.getByRole('alert').waitFor();assert.equal(await page.locator('input').count(),0);
  await open('initial-missing-meta');await page.getByRole('alert').waitFor();assert.equal(await page.locator('input').count(),0);
  await open('replacement-malicious');await page.locator('input[name="identifier"]').fill('test-user');await page.locator('input[name="password"]').fill('wrong-test-password');await page.locator('button[type="submit"]').click();await page.getByRole('alert').waitFor();assert.equal(receivedCSRF,true);await page.waitForTimeout(100);errors=[];
  await open('replacement-missing-messages');await page.locator('input[name="identifier"]').fill('test-user');await page.locator('input[name="password"]').fill('wrong-test-password');await page.locator('button[type="submit"]').click();await page.getByRole('alert').waitFor();await page.waitForTimeout(100);errors=[];
  await open('replacement-redirect');await page.locator('input[name="identifier"]').fill('test-user');await page.locator('input[name="password"]').fill('wrong-test-password');await page.locator('button[type="submit"]').click();await page.getByRole('alert').waitFor();assert.equal(new URL(page.url()).origin,origin);await page.waitForTimeout(100);errors=[];
  await open('success');await page.locator('input[name="identifier"]').fill('test-user');await page.locator('input[name="password"]').fill('test-password');await page.locator('button[type="submit"]').click();await page.waitForURL(url=>url.pathname==='/subjects');await page.locator('.sy-shell').waitFor();
  assert.equal(submissions,4);assert.deepEqual(external,[]);assert.deepEqual(errors,[]);
  console.log('Browser smoke passed: CSRF, unsafe initial/replacement flow, fixed navigation, no external page requests.');
  await browser.close();server.close();
})().catch(e=>{console.error(e);server.close();process.exit(1)});
