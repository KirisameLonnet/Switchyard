const test = require('node:test');
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const history = require('@umijs/history');

test('official query-string preserves normal Umi history parsing and serialization', () => {
  assert.deepEqual({...history.parsePath('/login?flow=abc').query}, {flow:'abc'});
  assert.deepEqual({...history.parsePath('/login?a=1&a=2&empty=&nil').query}, {a:['1','2'], empty:'', nil:null});
  assert.deepEqual({...history.parsePath('/login?x=a+b').query}, {x:'a b'});
  assert.equal(history.createPath({pathname:'/login',query:{x:'a+b',empty:''}}), '/login?empty=&x=a%2Bb');
  const h=history.createMemoryHistory({initialEntries:['/login?flow=abc']});
  h.push('/login?x=1');assert.equal(h.location.query.x,'1');
  h.replace('/login?x=2');assert.equal(h.location.query.x,'2');
});

test('malformed percent-encoded input does not stall history parser', () => {
  // This input exceeded 1.5 seconds in the prior decoder. A subprocess keeps
  // a regression from hanging the test runner; the bound is deliberately loose.
  const script = "const h=require('@umijs/history');const q=h.parsePath('/login?x='+'%FF'.repeat(4000));if(q.query.x.length!==4000)process.exit(2)";
  for (const mode of ['development','production']) {
    const result=spawnSync(process.execPath,['--max-old-space-size=128','-e',script],{cwd:require('node:path').join(__dirname,'..'),env:{...process.env,NODE_ENV:mode},timeout:5000,encoding:'utf8'});
    assert.equal(result.error?.code,undefined,`${mode}: decoder timed out`);
    assert.equal(result.status,0,`${mode}: ${result.stderr}`);
  }
});

test('compatibility patch is idempotent and rejects unexpected files', () => {
  const fs=require('node:fs'),os=require('node:os'),path=require('node:path');
  const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'switchyard-history-check-'));
  try {
    const scripts=path.join(tmp,'scripts'),modules=path.join(tmp,'node_modules');
    fs.mkdirSync(scripts,{recursive:true});fs.mkdirSync(path.join(modules,'@umijs'),{recursive:true});
    fs.copyFileSync(path.join(__dirname,'../scripts/patch-history.cjs'),path.join(scripts,'patch-history.cjs'));
    const hist=path.dirname(require.resolve('@umijs/history/package.json'));
    const query=path.dirname(require.resolve('query-string'));
    fs.cpSync(hist,path.join(modules,'@umijs/history'),{recursive:true});
    fs.cpSync(query,path.join(modules,'query-string'),{recursive:true});
    const run=(...args)=>spawnSync(process.execPath,[path.join(scripts,'patch-history.cjs'),...args],{encoding:'utf8'});
    assert.equal(run('--check').status,0);assert.equal(run().status,0);
    const bad=path.join(modules,'@umijs/history/index.js');fs.appendFileSync(bad,'\n// unexpected change\n');
    const original=fs.readFileSync(path.join(modules,'@umijs/history/browser.js'));
    assert.notEqual(run().status,0);assert.notEqual(run('--check').status,0);
    assert.deepEqual(fs.readFileSync(path.join(modules,'@umijs/history/browser.js')),original);
  } finally { fs.rmSync(tmp,{recursive:true,force:true}); }
});
