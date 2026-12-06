'use strict';
const fs = require('node:fs'), path = require('node:path'), net = require('node:net');
const {createHash, X509Certificate} = require('node:crypto');
const {chromium} = require(process.env.SWY_PLAYWRIGHT);
const {captureOfficialMeshScreenshot, waitForMeshLogin} = require('./swy1188-final-mesh.cjs');
const lab=process.env.SWITCHYARD_PERSONAL_LAB, origin='https://192.168.10.14:8445';
const store=(name, value)=>fs.writeFileSync(path.join(lab,name),JSON.stringify(value,null,2)+'\n',{mode:0o600});
const shellquote=s=>"'"+s.replaceAll("'","'\"'\"'")+"'";
async function guest(node, fields) {
  const socket=net.createConnection(path.join(lab,'control.sock'));
  socket.write(JSON.stringify({node,timeout:120000,...fields})+'\n');
  let raw=''; for await(const bytes of socket)raw+=bytes;
  const result=JSON.parse(raw);
  if(!result.ok || result.result.code) throw Error(node+' guest '+(fields.action||'command')+' failed');
  return result.result;
}
async function main() {
  const cert=new X509Certificate(fs.readFileSync(path.join(lab,'controller-state/ca.pem')));
  const spki=createHash('sha256').update(cert.publicKey.export({type:'spki',format:'der'})).digest('base64');
  const browser=await chromium.launch({executablePath:process.env.SWY_CHROME,headless:true,args:[
    '--no-sandbox','--disable-background-networking','--disable-dev-shm-usage','--renderer-process-limit=2',
    '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1, EXCLUDE 192.168.10.14','--ignore-certificate-errors-spki-list='+spki,
  ]});
  fs.copyFileSync(path.join(lab,'browser-progress.json'),path.join(lab,'browser-progress-before-mesh.json'));
  const result={origin, startedAt:new Date().toISOString(), nodes:[], screenshots:[]};
  let stage='login';
  const existing=JSON.parse(fs.readFileSync(path.join(lab,'browser-progress-before-mesh.json')));
  result.nodes=existing.nodes.slice();
  try{
    const context=await browser.newContext({viewport:{width:1440,height:1000},acceptDownloads:true});
    await context.route('**/*', route=>new URL(route.request().url()).origin===origin?route.continue():route.abort());
    const page=await context.newPage();
    await waitForMeshLogin(page, origin);
    await page.locator('input[name="identifier"]').fill('admin');
    await page.locator('input[name="password"]').fill(process.env.SWY_BROWSER_ADMIN_PASSWORD || 'admin');
    await page.locator('input[name="password"]').press('Enter');
    await page.waitForURL('**/subjects');
    result.initial=JSON.parse(fs.readFileSync(path.join(lab,'controller-state/scopes.json')));
    const platforms=[['residential','Linux','mesh-a','linux'],['relay-b','Linux','mesh-c','linux']];
    for(const [guestNode, system, alias, os] of platforms){
      stage='browser enrollment '+alias;
      await page.goto(origin+'/nodes',{waitUntil:'domcontentloaded'});
      await page.getByRole('button',{name:'接入节点',exact:true}).first().click();
      const drawer=page.getByRole('dialog',{name:'接入节点'});
      await drawer.getByPlaceholder('例如：宿舍路由器').fill(alias);
      await drawer.getByText(system,{exact:true}).click();
      const response=page.waitForResponse(r=>new URL(r.url()).pathname==='/v1/node-enrollments');
      await drawer.getByRole('button',{name:'生成接入脚本'}).click();
      const reply=await response;
      if(!reply.ok()){
        const problem=await reply.json().catch(()=>({}));
        result.failedEnrollment={at:new Date().toISOString(),node:alias,endpoint:'/v1/node-enrollments',
          http:reply.status(),reason:problem.reason};
        store('mesh-enrollment-failure.json',result.failedEnrollment);
        throw Error('enrollment HTTP '+reply.status()+' '+(problem.reason??''));
      }
      const {enrollment}=await reply.json();
      result.nodes.push({alias, platform:system, enrollmentId:enrollment.enrollmentId, nodeId:enrollment.nodeId,status:reply.status()});
      const open=page.waitForEvent('download');
      await drawer.getByRole('button',{name:'下载接入脚本'}).click();
      const downloaded=await open;
      const file=path.join(lab,alias+'-installer.private');
      await downloaded.saveAs(file);fs.chmodSync(file,0o600);
      const installer='/tmp/swy-1188-join.sh';
      if (alias==='mesh-a') {
        const original=fs.readFileSync(file,'utf8');
        if (!original.includes('--supervise')) throw Error('downloaded Linux installer has no supervisor switch');
        fs.writeFileSync(file,original.replace('--supervise','--supervise --client-interface mh_lanx --client-interface mh_lany'),{mode:0o600});
      }
      await guest(guestNode,{action:'upload',path:installer,base64:fs.readFileSync(file).toString('base64')});
      stage='guest controller route '+alias;
      await guest(guestNode,{command:'ip route replace 192.168.10.14/32 via 10.0.2.2 dev eth0; gw=$(ip netns exec swy_mh ip route show 10.0.2.2 | head -1 | cut -d" " -f3); ip netns exec swy_mh ip route replace 192.168.10.14/32 via "$gw" dev mhctln; nft list chain ip lab_nat post 2>/dev/null | grep -q "198.18.47.0/30" || nft add rule ip lab_nat post ip saddr 198.18.47.0/30 masquerade; nft list chain inet lab_home_guard forward 2>/dev/null | grep -q "192.168.10.14" || nft insert rule inet lab_home_guard forward iifname "mhctl" ip daddr 192.168.10.14 oifname "eth0" accept; true'});
      stage='guest installation '+alias;
      await guest(guestNode,{command:'ip netns exec swy_mh sh '+shellquote(installer)+' > /tmp/swy-1188-join.log 2>&1; code=$?; rm -f '+shellquote(installer)+'; exit "$code"'});
      fs.unlinkSync(file);
      await drawer.getByText(alias+' 已接入',{exact:true}).waitFor({timeout:90000});
      result.nodes.at(-1).state='ready';
      const evidence = await captureOfficialMeshScreenshot(page, alias + '-onboarded.png');
      if (evidence) result.screenshots.push(evidence);
      await drawer.getByRole('button',{name:'返回节点列表'}).click();
      store('browser-progress.json',result);
    }
    result.finishedAt=new Date().toISOString();store('browser-progress.json',result);
  } catch(error) {
    result.failure={stage,reason:error.message.split('\n')[0]};store('browser-progress.json',result);throw error;
  } finally{await browser.close();}
}
main().catch(e=>{console.error(e.message.split('\n')[0]);process.exitCode=1});
