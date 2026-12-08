'use strict';
const fs=require('fs'),vm=require('vm'),assert=require('assert');
function element(tag){return {tag,children:[],textContent:'',value:'',disabled:false,append(...x){this.children.push(...x);},setAttribute(){},get firstChild(){return this.children[0];},insertBefore(x){this.children.unshift(x);}};}
let consent=false,badLabel=false,calls=[];
const session={id:'fixture',state:'READY FOR APPROVAL',digest:'a'.repeat(64),command:{argv:['/usr/bin/whoami']},label:'SIMULATED',execution_enabled:false,audit:[],token:'',result:null};
async function fetcher(path,options){
 calls.push(path);const body=options?.body?JSON.parse(options.body):{};
 let response;
 if(path.endsWith('/templates'))response={label:'SIMULATED',execution_enabled:false,templates:[{id:'identity',topic:'Linux identity'}]};
 else if(path.endsWith('/sessions')&&!options.body)response={label:'SIMULATED',execution_enabled:false,sessions:[]};
 else if(path.includes('/explanation'))response={label:'SIMULATED',execution_enabled:false,text:'SIMULATED explanation',observed_stdout:'<img src=x onerror=evil()>',observed_stderr:'',uncertainty:'Not verified'};
 else {
  if(body.action==='approve'){assert.equal(body.consent,true);assert.equal(body.digest,session.digest);session.state='APPROVED';session.token='fixture-token';}
  if(body.action==='run'){assert.equal(body.token,'fixture-token');session.state='COMPLETED';session.result={stdout:'<script>inert</script>',stderr:'',exit_code:0,label:'SIMULATED'};}
  if(body.action==='cancel')session.state='CANCELLED';
  response={...session,label:badLabel?'LIVE':session.label};
 }
 return {ok:true,json:async()=>JSON.parse(JSON.stringify(response))};
}
const window={confirm:()=>consent};
vm.runInNewContext(fs.readFileSync('static/teacher-commands.js','utf8'),{window,document:{getElementById:()=>null,createElement:element},fetch:fetcher,AbortController,setTimeout,clearTimeout});
const parent=element('section'),mounted=window.TeacherCommands.mount(parent,fetcher);
function all(e){return [e,...e.children.flatMap(all)];}
const button=label=>all(parent).find(e=>e.tag==='button'&&e.textContent===label);
(async()=>{
 await mounted.load();assert.equal(button('Run fixture once').disabled,true);
 await button('Preview exact lesson').onclick();assert.equal(button('Approve simulation command').disabled,false);
 let before=calls.length;await button('Approve simulation command').onclick();assert.equal(calls.length,before);
 consent=true;await button('Approve simulation command').onclick();await button('Run fixture once').onclick();
 assert.ok(all(parent).some(e=>e.tag==='pre'&&e.textContent.includes('<script>inert</script>')));
 await button('explain').onclick();assert.ok(all(parent).some(e=>e.tag==='p'&&e.textContent.includes('<img src=x onerror=evil()>')));
 assert.ok(all(parent).every(e=>!('innerHTML' in e)));assert.equal(button('Run fixture once').disabled,true);
 badLabel=true;await button('Preview exact lesson').onclick();assert.ok(all(parent).some(e=>e.textContent.includes('State requires reconciliation')));assert.equal(button('Run fixture once').disabled,true);
 assert.ok(calls.every(p=>p.startsWith('/api/teacher-commands/')));
 console.log('PASS: exact consent/token flow, disabled states, inert output, explanation, unexpected live-label rejection');
})().catch(e=>{console.error(e);process.exitCode=1;});
