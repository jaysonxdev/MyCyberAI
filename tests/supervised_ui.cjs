const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const nodes={};const get=id=>nodes[id]??={textContent:'',value:'',disabled:true,focus(){}};
const actions=['advance','approve','start','step','pause','resume','stop','take_control','handback'].map(action=>({dataset:{supervised:action},disabled:true}));
const row={id:'fixture',label:'SIMULATED',execution_enabled:false,state:'DISCONNECTED',owner:'AI',digest:'a'.repeat(64),plan:{objective:'Fixture',defensive_explanation:'Defend'},browser_observation:'SIMULATED: none',terminal_observation:'SIMULATED: none',audit:[]};
let confirmed=false,fail=false;const calls=[];
vm.runInNewContext(fs.readFileSync('static/supervised.js','utf8'),{document:{getElementById:get,querySelectorAll:()=>actions},window:{confirm:()=>confirmed},AbortController,setTimeout,clearTimeout,
fetch:async(path,options)=>{calls.push({path,body:JSON.parse(options.body),signal:options.signal});return {ok:!fail,json:async()=>fail?{detail:'Denied'}:{...row}};}});
const tick=()=>new Promise(r=>setTimeout(r,10));
(async()=>{
 get('supervised-request').value='Show me how HTTP requests work.';await get('supervised-create').onclick();assert.match(get('supervised-state').textContent,/SIMULATED/);
 actions[1].onclick();await tick();assert.equal(calls.length,1);
 confirmed=true;actions[1].onclick();await tick();assert.equal(calls[1].body.digest,row.digest);assert.equal(calls[1].body.consent,true);
 actions[6].onclick();await tick();assert.equal(calls.at(-1).body.action,'stop');assert.equal(calls[1].signal.aborted,true);
 fail=true;actions[2].onclick();await tick();assert.match(get('supervised-state').textContent,/UNVERIFIED/);
 assert.ok(calls.every(c=>c.path.startsWith('/api/supervised/')));
 console.log('PASS: natural request, simulation label, explicit consent, exact binding, cancellation/Stop and failure state');
})().catch(e=>{console.error(e);process.exitCode=1;});
