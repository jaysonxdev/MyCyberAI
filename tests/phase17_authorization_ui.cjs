"use strict";
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync('static/agents.js','utf8');
const begin=source.indexOf('  function authorizationUnavailable()');
const end=source.indexOf('  // 1. Fetch System Overview',begin);
assert(begin>0&&end>begin);
function element(){return {textContent:'STALE SUCCESS',disabled:false,title:''};}
const names=['activeModePill','statCurrentMode','statPermLevel','statKillSwitch','admissionStatus',
'btnSelectAssistant','btnSelectPentester','btnSelectResearcher','btnKillSwitch','reportViewContainer','auditListContainer'];
const ids=new Map(),elements=Object.fromEntries(names.map(n=>[n,element()]));
let status=403,fetches=0;
const context={...elements,currentSystemState:{current_mode:'RESEARCHER'},
 document:{getElementById:id=>{if(!ids.has(id))ids.set(id,element());return ids.get(id);}},
 fetch:async()=>{fetches++;return {status,ok:status===200,json:async()=>({})};}};
vm.createContext(context);vm.runInContext(source.slice(begin,end),context,{timeout:1000});
(async()=>{
 for(const rejected of [401,403,500]){
  status=rejected;await assert.rejects(context.agentFetch('/api/agents/mode',{method:'POST'}),rejected===500?/HTTP 500/:/no verified action authority/);
 }
 assert.equal(context.currentSystemState,null);
 for(const n of ['btnSelectAssistant','btnSelectPentester','btnSelectResearcher','btnKillSwitch'])assert.equal(elements[n].disabled,true);
 for(const id of ['btn-submit-query','btn-new-assessment','btn-submit-assessment','btn-new-research','btn-submit-research','btn-confirm-kill-switch'])assert.equal(ids.get(id).disabled,true);
 assert.match(elements.activeModePill.textContent,/disabled/);assert.match(elements.auditListContainer.textContent,/unavailable/);
 assert.match(elements.reportViewContainer.textContent,/disabled/);assert.match(ids.get('jobs-table-body').textContent,/unavailable/);
 assert(!/await fetch\([`"]\/api\/agents\//.test(source),'Every agent API call must use the failure handler');
 status=200;assert.equal((await context.agentFetch('/api/agents/overview')).status,200);assert.equal(fetches,4);
 console.log('PASS: 401/403 clear stale state, disable agent controls, surface denial; 500 rejects; all agent requests share checked responses. Node VM only.');
})().catch(err=>{console.error(err);process.exitCode=1;});
