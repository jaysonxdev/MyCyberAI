const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
function element(tag){return {tag,children:[],disabled:false,textContent:'',append(...items){this.children.push(...items);},replaceChildren(){this.children=[];},setAttribute(){}};}
let consent=false,calls=0,live=false;const signals=[];
const session={id:'fixture',state:'DISCONNECTED',owner:'AI',cursor:0,label:'SIMULATED',execution_enabled:false,digest:'a'.repeat(64),plan:{objective:'HTTP training',destination:'fixture',environment:'offline',duration_seconds:120,defensive_explanation:'Defend safely'},browser_observation:'SIMULATED <script>inert</script>',terminal_observation:'SIMULATED no execution',audit:[],transcript:[]};
const window={confirm:()=>consent};
vm.runInNewContext(fs.readFileSync('static/chat-demonstrations.js','utf8'),{window,document:{createElement:element},AbortController,setTimeout,clearTimeout,
fetch:async(path,options)=>{calls++;signals.push(options.signal);const req=options?.body?JSON.parse(options.body):{};
 if(req.action==='advance')session.state={DISCONNECTED:'CONNECTING',CONNECTING:'OBSERVATION_ONLY',OBSERVATION_ONLY:'PLAN_READY',PLAN_READY:'AWAITING_APPROVAL'}[session.state];
 if(req.action==='approve'){assert.equal(req.digest,session.digest);assert.equal(req.consent,true);session.state='APPROVED';}
 if(req.action==='start')session.state='RUNNING';if(req.action==='stop')session.state='STOPPED';
 return {ok:true,json:async()=>JSON.parse(JSON.stringify({...session,label:live?'LIVE OBSERVATION':session.label}))};}});
const parent=element('article');let layouts=0;
const card=window.ChatDemonstrations.mount(parent,session,'conversation',()=>layouts++);
function all(node){return [node,...node.children.flatMap(all)];}
const button=label=>all(card).find(n=>n.tag==='button'&&n.textContent===label);
(async()=>{
 assert.equal(button('Start simulation').disabled,true);await button('Review simulation plan').onclick();assert.equal(session.state,'AWAITING_APPROVAL');
 await button('Approve simulation only').onclick();assert.equal(session.state,'AWAITING_APPROVAL');
 consent=true;await button('Approve simulation only').onclick();await button('Start simulation').onclick();assert.equal(session.state,'RUNNING');
 assert.ok(all(card).some(n=>n.tag==='pre'&&n.textContent.includes('<script>inert</script>')));
 await button('Stop').onclick();assert.equal(session.state,'STOPPED');
 assert.ok(signals.slice(0,-1).every(s=>s.aborted));
 live=true;await button('Refresh state').onclick();assert.ok(all(card).some(n=>n.textContent.startsWith('STOP — unsupported')));
 assert.ok(layouts>0);assert.ok(calls>=7);
 console.log('PASS: inline review/approval binding, cancellation, lifecycle controls, inert observations and live-label denial');
})().catch(e=>{console.error(e);process.exitCode=1;});
