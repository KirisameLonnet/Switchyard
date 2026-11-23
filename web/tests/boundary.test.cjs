const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const ts = require('typescript');
const Module = require('node:module');
const source = fs.readFileSync(require('node:path').join(__dirname, '../src/auth/login-boundary.ts'), 'utf8');
const js = ts.transpileModule(source, { compilerOptions: { module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022 } }).outputText;
const mod = new Module('boundary'); mod._compile(js, 'boundary.js');
const { flowID, validateFlow, loginFetch, readFlow, startFlow } = mod.exports;
const id = '91d7de1c-99d9-4aad-a4b3-d4b09c1f6343';
const origin = 'https://example.test';
const flow = () => ({ id, type: 'browser', request_url: `${origin}/self-service/login/browser`, ui: { method: 'POST', action: `${origin}/self-service/login?flow=${id}`, nodes: [
  {type:'input',group:'default',messages:[],meta:{},attributes:{name:'csrf_token',type:'hidden',node_type:'input',disabled:false,value:'token'}},
  {type:'input',group:'default',messages:[],meta:{},attributes:{name:'identifier',type:'text',node_type:'input',disabled:false,value:''}},
  {type:'input',group:'password',messages:[],meta:{},attributes:{name:'password',type:'password',node_type:'input',disabled:false}},
  {type:'input',group:'password',messages:[],meta:{},attributes:{name:'method',type:'submit',node_type:'input',disabled:false,value:'password'}},
]}});
const json = (v, status=200) => new Response(JSON.stringify(v), {status, headers:{'Content-Type':'application/json'}});

test('only one canonical flow query accepted', () => {
  assert.equal(flowID(''), null); assert.equal(flowID(`?flow=${id}`), id);
  for (const q of [`?flow=${id}&flow=${id}`, '?flow=not-uuid', '?return_to=https://bad.test']) assert.throws(() => flowID(q));
});

test('flow rejects unsafe action, redirect, nodes and scope', () => {
  assert.equal(validateFlow(flow(), id, origin), true);
  for (const mutate of [f=>f.ui.action='https://attacker.test/self-service/login?flow='+id,
    f=>f.ui.action+=`&flow=${id}`, f=>f.error={id:'browser_location_change_required'}, f=>f.redirect_browser_to='https://attacker.test', f=>f.return_to='https://attacker.test', f=>f.request_url='https://attacker.test/',
    f=>f.ui.nodes.push({type:'script'}), f=>delete f.ui.nodes[0].meta, f=>delete f.ui.nodes[0].messages, f=>f.ui.nodes[1].attributes.onloadTrigger='alert', f=>f.ui.nodes[3].attributes.onclickTrigger='alert', f=>f.ui.nodes[0].attributes.value='',
    f=>f.ui.nodes[1]=structuredClone(f.ui.nodes[0]), f=>f.ui.nodes[3].attributes.value='oidc', f=>f.type='api']) {
    const f=flow(); mutate(f); assert.equal(validateFlow(f,id,origin),false);
  }
});

test('bounded same-origin flow fetch refuses redirects and bad responses', async () => {
  let got; const fetcher=async (url,init)=>{got={url:String(url),init};return json(flow())};
  assert.equal((await readFlow(id,origin,fetcher)).id,id);
  assert.equal(got.init.redirect,'error'); assert.equal(got.init.credentials,'same-origin');
  await assert.rejects(readFlow(id,origin,async()=>json({data:'x'.repeat(128*1024)})));
  await assert.rejects(readFlow(id,origin,async()=>new Response('error',{status:503})));
});

test('SDK submission rejects foreign targets and validates replacement flows and redirects', async () => {
  let calls=0; const fetcher=async (_url,init)=>{calls++;assert.equal(init.redirect,'error');assert.equal(init.credentials,'same-origin');return json(flow(),400)};
  const guarded=loginFetch(id,origin,fetcher); const url=`${origin}/self-service/login?flow=${id}`;
  await assert.rejects(guarded('https://attacker.test/self-service/login?flow='+id,{method:'POST'}));
  assert.equal(calls,0); assert.equal((await guarded(url,{method:'POST'})).status,400);
  const redirectFlow=flow();redirectFlow.error={id:'browser_location_change_required'};redirectFlow.redirect_browser_to='https://attacker.test/';
  await assert.rejects(loginFetch(id,origin,async()=>json(redirectFlow,400))(url,{method:'POST'}));
  const bad=flow(); bad.ui.action='https://attacker.test/';
  await assert.rejects(loginFetch(id,origin,async()=>json(bad,400))(url,{method:'POST'}));
  await assert.rejects(loginFetch(id,origin,async()=>json({continue_with:[{action:'redirect_browser_to',redirect_browser_to:'https://attacker.test'}]}))(url,{method:'POST'}));
  await assert.rejects(loginFetch(id,origin,async()=>json({redirect_browser_to:'https://attacker.test'},422))(url,{method:'POST'}));
  const success=await loginFetch(id,origin,async()=>json({session:{active:true,identity:{id}}}))(url,{method:'POST'});
  assert.deepEqual((await success.json()).continue_with,[{action:'redirect_browser_to',redirect_browser_to:`${origin}/login?completed=1`}]);
});

test('successful browser login accepts only the fixed Ory completion action', async () => {
  const url=`${origin}/self-service/login?flow=${id}`;
  const session={active:true,identity:{id}};
  const valid={action:'redirect_browser_to',redirect_browser_to:`${origin}/done`};
  const send=continue_with=>loginFetch(id,origin,async()=>json({session,continue_with}))(url,{method:'POST'});
  for (const actions of [[valid],[],null]) {
    const response=await send(actions);
    assert.deepEqual((await response.json()).continue_with,[{action:'redirect_browser_to',redirect_browser_to:`${origin}/login?completed=1`}]);
  }
  for (const actions of [
    'invalid', {}, [null], [[]], [valid,valid],
    [{...valid, action:'show_settings_ui'}], [{...valid, extra:'unexpected'}],
    [{action:'redirect_browser_to'}], [{redirect_browser_to:`${origin}/done`}],
    [{...valid, redirect_browser_to:'https://attacker.test/done'}],
    [{...valid, redirect_browser_to:`${origin}/login?completed=1`}],
    [{...valid, redirect_browser_to:`${origin}/done?x=1`}],
    [{...valid, redirect_browser_to:`${origin}/done#fragment`}],
    [{...valid, redirect_browser_to:`${origin}/x/../done`}],
    [{...valid, redirect_browser_to:`https://example.test@attacker.test/done`}],
    [{...valid, redirect_browser_to:'/done'}],
  ]) await assert.rejects(send(actions));
});

test('new browser flow is fetched without following redirects', async () => {
  let opts; const result = await startFlow(origin, async (_u, init) => { opts=init;return json(flow()); });
  assert.equal(result.id,id);assert.equal(opts.redirect,'error');
  await assert.rejects(startFlow(origin, async()=>new Response(null,{status:302,headers:{location:'https://attacker.test'}})));
});

test('request deadline bounds a stalled fetch and an unfinished JSON stream', async t => {
  t.mock.timers.enable({apis:['setTimeout']});
  let fetchSignal;
  const hangingFetch=startFlow(origin,(_url,init)=>{fetchSignal=init.signal;return new Promise(()=>{});});
  t.mock.timers.tick(15000);
  await assert.rejects(hangingFetch);
  assert.equal(fetchSignal.aborted,true);

  let cancelled=false;
  const response=new Response(new ReadableStream({start(c){c.enqueue(new TextEncoder().encode('{"id":'));},cancel(){cancelled=true;return new Promise(()=>{});}}),{status:200,headers:{'Content-Type':'application/json'}});
  const hangingStream=readFlow(id,origin,async()=>response);
  await Promise.resolve();await Promise.resolve();
  t.mock.timers.tick(15000);
  await assert.rejects(hangingStream);
  assert.equal(cancelled,true);
});

test('page, request and fetch init cancellations abort the entire operation', async () => {
  for (const kind of ['page','request','init']) {
    const controller=new AbortController();
    let observed;
    const fetcher=async (_url,init)=>{observed=init.signal;return new Response(new ReadableStream({start(c){c.enqueue(new TextEncoder().encode('{'));}}),{headers:{'Content-Type':'application/json'}});};
    const url=`${origin}/self-service/login?flow=${id}`;
    const input=kind==='request'?new Request(url,{method:'POST',signal:controller.signal}):url;
    const init=kind==='init'?{method:'POST',signal:controller.signal}:{method:'POST'};
    const pending=loginFetch(id,origin,fetcher,kind==='page'?controller.signal:undefined)(input,init);
    await Promise.resolve();await Promise.resolve();controller.abort();
    await assert.rejects(pending);
    assert.equal(observed.aborted,true,kind);
  }
  const controller=new AbortController();controller.abort();let called=false;
  await assert.rejects(startFlow(origin,async()=>{called=true;return json(flow());},controller.signal));
  assert.equal(called,false);
});

test('late, rejected status and rejected content type bodies are cancelled without waiting', async () => {
  const makeResponse=(status,contentType,onCancel)=>new Response(new ReadableStream({cancel(){onCancel();return new Promise(()=>{});}}),{status,headers:{'Content-Type':contentType}});
  let cancelled=false, release;
  const controller=new AbortController();
  const pending=startFlow(origin,()=>new Promise(resolve=>{release=resolve;}),controller.signal);
  controller.abort();
  await assert.rejects(pending);
  release(makeResponse(200,'application/json',()=>{cancelled=true;}));
  await new Promise(resolve=>setImmediate(resolve));
  assert.equal(cancelled,true,'late response body');

  for (const [status,contentType] of [[503,'application/json'],[200,'text/html']]) {
    let closed=false;
    const response=makeResponse(status,contentType,()=>{closed=true;});
    await assert.rejects(startFlow(origin,async()=>response));
    assert.equal(closed,true,`status ${status}, type ${contentType}`);
  }
});
