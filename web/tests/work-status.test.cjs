const test=require('node:test'), assert=require('node:assert/strict'), fs=require('node:fs'), path=require('node:path'), ts=require('typescript'), Module=require('node:module');
const source=fs.readFileSync(path.join(__dirname,'../src/components/work-status.ts'),'utf8');
const mod=new Module('work-status');mod._compile(ts.transpileModule(source,{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2022}}).outputText,'work-status.js');
const {workPresentation}=mod.exports;
const base={workId:'work-'+ 'a'.repeat(64),revision:'7',planHash:'b'.repeat(64)};
const node=(nodeId,phase,confirmedRevision)=>({nodeId,namespaceId:'scope',phase,confirmedRevision});
test('partial confirmation and dependency holds do not become failures or external conflicts',()=>{
 const partial=workPresentation({...base,installation:{phase:'partial',desiredRevision:'7',nodes:[node('a','confirmed','7'),node('b','awaiting','6')]}},'policy');
 assert.equal(partial.status,'pending');assert.equal(partial.label,'1/2 个节点已生效');assert.equal(partial.stations[2].status,'pending');
 const held=workPresentation({...base,installation:{phase:'conflicted',desiredRevision:'7',nodes:[{...node('a','conflicted','7'),conflictReason:'routed-dependency-held'}]}},'policy');
 assert.equal(held.status,'pending');assert.equal(held.rows[0].status,'pending');
 const conflict=workPresentation({...base,installation:{phase:'conflicted',desiredRevision:'7',nodes:[node('a','confirmed','7'),{...node('b','conflicted','6'),conflictReason:'opnsense-owned-gateway-changed'}]}},'policy');
 assert.equal(conflict.status,'conflict');assert.equal(conflict.rows[0].nodeId,'b');assert.equal(conflict.rows[0].confirmedRevision,'6');
});
test('expired native observations preserve historical confirmation and exact uint64 target delta',()=>{
 const work={...base,revision:'18446744073709551614',bindingInstallation:{phase:'superseded',desiredRevision:'18446744073709551615',assignedRevision:'18446744073709551614',confirmedRevision:'18446744073709551614',nodeId:'a',namespaceId:'scope',nativeHealth:'stale',nativeObservedAt:'2026-12-01T00:00:00Z'}};
 const view=workPresentation(work,'role-binding-'+'c'.repeat(64));assert.equal(view.status,'stale');assert.equal(view.stations[2].status,'confirmed');assert.equal(view.stations[2].rev,work.revision);assert.equal(view.stations[3].status,'stale');assert.equal(view.links[0].note,'目标已推进 +1');
 const config=workPresentation(base,'object-library-'+'c'.repeat(64));assert.equal(config.configOnly,true);assert.equal(config.status,'config_only');assert.equal(config.stations[1].rev,undefined);
 const unknown=workPresentation({...base,installation:{phase:'unknown',desiredRevision:'7',nodes:[node('a','confirmed','7')]}},'policy');assert.equal(unknown.status,'unknown');
});
test('a signed PF failure identifies the failed node and an active retry retains the earlier reason', () => {
 const failure={code:'opnsense-activation-checkpoint',summary:'节点未能校验本次下发授权或安装前置状态，请检查节点连接后重试。',at:'2026-12-04T03:15:12Z'};
 const stage={nodeId:'pf',namespaceId:'scope',stage:'activate-ingress',state:'failed',failure};
 const installation={phase:'partial',desiredRevision:'7',nodes:[node('wrt','confirmed','7'),node('pf','awaiting','6')],stages:[stage]};
 const view=workPresentation({...base,installation},'policy');
 assert.equal(view.status,'partial_failed');
 assert.equal(view.failureCount,1);
 assert.equal(view.rows[0].nodeId,'pf');
 assert.equal(view.rows[0].confirmedRevision,'6');
 assert.equal(view.rows[0].failure, failure);
 const retry=workPresentation({...base,installation:{...installation,stages:[{...stage,state:'running'}]}},'policy');
 assert.equal(retry.status,'pending');
 assert.equal(retry.failureCount,0);
});
