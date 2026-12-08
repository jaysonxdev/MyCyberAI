const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const nodes={},calls=[];const get=id=>nodes[id]??={textContent:'',checked:false,handlers:{},addEventListener(k,fn){this.handlers[k]=fn;}};
get('kali-destination').value='https://www.kali.org/docs/';
vm.runInNewContext(fs.readFileSync('static/kali-workspace.js','utf8'),{window:{confirm:()=>true},document:{getElementById:get},AbortController,setTimeout,clearTimeout,
fetch:async(path,options)=>{calls.push({path,options});return {ok:!path.endsWith('/session')&&!path.endsWith('/check'),json:async()=>path.endsWith('/status')?{connection:{evidence:'CONFIGURATION_ONLY',last_verified_at:null},browser:{state:'DISCONNECTED',label:'NO_OBSERVATION'},audit:[]}:path.endsWith('/disconnect')?{state:'DISCONNECTED'}:{detail:'Approval pending'}};}});
const tick=()=>new Promise(r=>setTimeout(r,10));
(async()=>{
 await get('kali-status-refresh').onclick();assert.match(get('kali-connection-status').textContent,/CONFIGURATION_ONLY/);
 get('kali-check').onclick();await tick();assert.equal(JSON.parse(calls.find(c=>c.path.endsWith('/check')).options.body).consent,true);
 get('kali-consent').checked=true;get('kali-session').onclick();await tick();assert.equal(get('kali-consent').checked,false);assert.match(get('kali-workspace-notice').textContent,/Approval pending/);
 get('kali-disconnect').onclick();await tick();assert.match(get('kali-browser-state').textContent,/DISCONNECTED/);
 assert.ok(calls.every(c=>c.path.startsWith('/api/kali-workspace/')));
 assert.equal(calls.filter(c=>c.path.endsWith('/session')).length,1);
 console.log('PASS: config label, per-request consent reset, session denial, disconnect, local-only endpoints');
})().catch(e=>{console.error(e);process.exitCode=1;});
