'use strict';
// Connect the isolated identity/authority fixture to the real GNS3 appliances.
// Private node bundles travel only through the owner-only serial control socket.
const fs=require('node:fs');
const net=require('node:net');
const path=require('node:path');
const os=require('node:os');
const {execFileSync,spawn}=require('node:child_process');
const {setTimeout:delay}=require('node:timers/promises');
const lab=process.env.SWITCHYARD_PERSONAL_LAB||'/var/tmp/swy-personal-1171';
const assetPort=Number(process.env.SWITCHYARD_PERSONAL_ASSETS_PORT||18080);
if(!Number.isInteger(assetPort)||assetPort<1024||assetPort>65535)throw Error('Invalid isolated asset port');
const privateAssets=script=>script.replaceAll('http://10.0.2.2:18080', 'http://10.0.2.2:'+assetPort);
const env={...process.env,DOCKER_HOST:process.env.DOCKER_HOST||'unix://'+path.join(os.homedir(),'.cache/switchyard/rootless-docker-29.9.3/run/docker.sock')};
const portOffset=Number(process.env.SWITCHYARD_PERSONAL_PORT_OFFSET??'0');
if(!Number.isSafeInteger(portOffset)||portOffset<0||portOffset>1000)throw Error('Invalid private port offset');
const docker=(args,options={})=>execFileSync('docker',args,{env,maxBuffer:16<<20,...options});
async function control(message){
  const socket=net.createConnection(path.join(lab,'control.sock'));socket.write(JSON.stringify(message.command ? {...message,command:privateAssets(message.command)} : message)+'\n');let text='';for await(const c of socket)text+=c;
  const response=JSON.parse(text);if(!response.ok||response.result.code)throw Error(`${message.node}: private controller setup failed; inspect the protected guest transcript`);return response.result;
}
async function main(){
  const selected=process.argv.slice(2);
  const relayOnly=selected.length===1 && selected[0]==='--relay-only';
  if(!relayOnly && selected.some(node=>node!=='opnsense'&&node!=='openwrt'))throw Error('Specify only OpenWrt/OPNsense nodes or --relay-only');
  const state=path.join(lab,'controller-state');
  for(let n=0;!fs.existsSync(path.join(state,'container'));n++){if(n>180)throw Error('Personal controller did not become ready');await delay(1000);}
  const controller=fs.readFileSync(path.join(state,'container'),'utf8').trim();if(!/^[a-f0-9]{64}$/.test(controller))throw Error('Invalid private controller ID');
  const destination=path.join(lab,'controller-files');fs.mkdirSync(destination,{mode:0o700,recursive:true});
  const generation=path.join(destination,'controller-id');
  if(fs.existsSync(generation)&&fs.readFileSync(generation,'utf8').trim()!==controller)throw Error('Retire the previous private controller bundle before attaching a new authority');
  if(!fs.existsSync(path.join(destination,'ports.json')))docker(['cp',controller+':/tmp/personal-network-fixture/.',destination]);
  fs.writeFileSync(generation,controller+'\n',{mode:0o600});
  const network=JSON.parse(docker(['inspect',controller],{encoding:'utf8'}))[0].HostConfig.NetworkMode;
  const ids=docker(['ps','-q'],{encoding:'utf8'}).trim().split(/\s+/);
  const containers=JSON.parse(docker(['inspect',...ids],{encoding:'utf8'}));
  const webBridge=containers.find(c=>c.HostConfig.NetworkMode===network&&c.Config.Cmd?.includes('bridge-control'));
  const bridgeDirectory=webBridge?.Mounts.find(m=>m.Destination==='/bridge')?.Source;
  if(!bridgeDirectory)throw Error('Cannot locate the isolated control bridge');
  const targets=JSON.parse(fs.readFileSync(path.join(destination,'ports.json')));
  const user=String(process.getuid())+':0';
  const existingBridge=fs.existsSync(path.join(state,'node-bridge-container'));
  const bridge=existingBridge?fs.readFileSync(path.join(state,'node-bridge-container'),'utf8').trim():docker(['create','--pull=never','--network',network,'--user',user,'-e','TEST_BRIDGE_GROUP=1','-e','TEST_PERSONAL_PORTS='+JSON.stringify(targets),'--cap-drop','ALL','--security-opt','no-new-privileges','--pids-limit','32','--memory','64m','--mount',`type=bind,src=${bridgeDirectory},dst=/bridge`,'--entrypoint','/tmp/helper','docker.io/library/postgres@sha256:bb377b7239d2774ac8cc76f481596ce96c5a6b5e9d141f6d0a0ee371a6e7c0f2','bridge-personal'],{encoding:'utf8'}).trim();
  if(!/^[a-f0-9]{64}$/.test(bridge))throw Error('Invalid private bridge ID');
  fs.writeFileSync(path.join(state,'node-bridge-container'),bridge+'\n',{mode:0o600});
  if (!existingBridge || docker(['inspect','--format','{{.State.Running}}',bridge],{encoding:'utf8'}).trim() !== 'true') {
    const payload=execFileSync('tar',['-C',lab,'--owner='+String(process.getuid()),'--group=0','--numeric-owner','--transform=s,^personal-bridge$,helper,','-cf','-','personal-bridge'],{maxBuffer:16<<20});
    docker(['cp','-',bridge+':/tmp'],{input:payload});
    docker(['start',bridge]);
  }
  for(let i=0;!fs.existsSync(path.join(bridgeDirectory,'inventory.sock'));i++){if(i>100)throw Error('Private node bridge did not listen');await delay(100);}
  const relays=[];
  const relayState=path.join(state,'node-relays.json');
  if(!fs.existsSync(relayState))for(const [name,port]of Object.entries({inventory:18557,intent:18979,recovery:18980,work:18555})){
    const log=fs.openSync(path.join(state,name+'-relay.log'),'a',0o600);
    const child=spawn('socat',[`TCP4-LISTEN:${port+portOffset},bind=127.0.0.1,reuseaddr,fork`,`UNIX-CONNECT:${path.join(bridgeDirectory,name+'.sock')}`],{detached:true,stdio:['ignore',log,log]});
    child.unref();fs.closeSync(log);relays.push({name,port:port+portOffset,pid:child.pid});
  }
  if(relays.length)fs.writeFileSync(relayState,JSON.stringify(relays,null,2),{mode:0o600});
  if(relayOnly) {
    console.log('Personal GNS3 controller relays ready for browser enrollment.');
    return;
  }
  for(const name of selected.length?selected:['openwrt','opnsense']){
    const source=path.join(destination,name);const privateTarget=name==='openwrt'?'/etc/switchyard/personal/openwrt':'/conf/switchyard/personal/opnsense';
    await control({node:name,command:'stty -echo; umask 077'});
    if(name==='opnsense')await control({node:name,command:`pkill -f '^sh ${privateTarget}/report.sh$' || true`});
    const download=name==='openwrt'?'wget -q -O':'fetch -q -o';
    await control({node:name,command:`${download} /tmp/switchyard.new http://10.0.2.2:18080/switchyard-${name==='openwrt'?'linux':'freebsd'} && chmod 700 /tmp/switchyard.new && mv -f /tmp/switchyard.new /tmp/switchyard`});
    const processCommand=name==='openwrt'?'tr "\\000" " " < /proc/$oldpid/cmdline':'ps -p "$oldpid" -o command=';
    await control({node:name,command:`if test -f ${privateTarget}/report.pid; then oldpid=$(cat ${privateTarget}/report.pid); case "$oldpid" in ''|*[!0-9]*) :;; *) case "$(${processCommand} 2>/dev/null)" in *${privateTarget}/report.sh*) kill "$oldpid";; esac;; esac; fi`});
    if(name==='openwrt'){
      const result=await control({node:name,command:'wget -q -O /tmp/personallab.new http://10.0.2.2:18080/personallab && chmod 700 /tmp/personallab.new && mv -f /tmp/personallab.new /tmp/personallab; /tmp/personallab namespace'});
      const device=/"device":([0-9]+)/.exec(result.output)?.[1],inode=/"inode":([0-9]+)/.exec(result.output)?.[1];if(!device||!inode)throw Error('Missing native namespace evidence');
      for(const point of ['lan','wireguard']){
        const file=path.join(source,point+'.json');const raw=fs.readFileSync(file,'utf8').replace(/"namespaceDevice":1\b/,`"namespaceDevice":${device}`).replace(/"namespaceInode":1\b/,`"namespaceInode":${inode}`);
        fs.writeFileSync(file,raw,{mode:0o600});
      }
    }
    const tar=execFileSync('tar',['-C',source,'--owner=0','--group=0','--numeric-owner','-cf','-','.'],{maxBuffer:1<<20});
    await control({node:name,action:'upload',path:'/tmp/personal-private.tar',base64:tar.toString('base64')});
    await control({node:name,command:`umask 077; mkdir -p ${privateTarget}; chmod 700 ${privateTarget}; tar xf /tmp/personal-private.tar -C ${privateTarget}; rm /tmp/personal-private.tar; journal=$(cat ${privateTarget}/journal-directory); mkdir -p "$journal"; chmod 700 "$journal"; chmod 600 ${privateTarget}/*.json ${privateTarget}/*.pem ${privateTarget}/*.seed; test -s ${privateTarget}/inventory.seed`});
    const command=name==='openwrt'?'node-openwrt-inventory':'node-opnsense-inventory';
    const script=`#!/bin/sh\nwhile :; do\n/tmp/switchyard ${command} --config ${privateTarget}/lan.json --sign-key ${privateTarget}/inventory.seed\n/tmp/switchyard ${command} --config ${privateTarget}/wireguard.json --sign-key ${privateTarget}/inventory.seed\nsleep 30\ndone\n`;
    await control({node:name,command:`printf %s '${Buffer.from(script).toString('base64')}' | base64 -d > ${privateTarget}/report.sh; chmod 700 ${privateTarget}/report.sh; sh ${privateTarget}/report.sh >> /tmp/personal-inventory.jsonl 2>> /tmp/personal-inventory.err & echo $! > ${privateTarget}/report.pid`});
    console.log('NATIVE REPORTER STARTED',name);
  }
  console.log('Personal GNS3 appliances are connected to the isolated controller.');
}
main().catch(e=>{console.error(e.message);process.exitCode=1});
