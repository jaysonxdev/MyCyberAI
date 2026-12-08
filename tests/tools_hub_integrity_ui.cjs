"use strict";
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const original=fs.readFileSync('static/tools_hub.js','utf8');
const source=original.replace(/\}\)\(\);\s*$/, 'globalThis.audit={loadAuditHistory,triggerSimulationRun,setActive:v=>{activeTool=v;}};})();');
class Element {
 constructor(){this.children=[];this.textContent='';this.hidden=false;this.disabled=false;this.handlers={};}
 set innerHTML(value){throw new Error('History must use text rendering');}
 appendChild(child){this.children.push(child);}
 replaceChildren(...children){this.children=children;}
 addEventListener(name,fn){this.handlers[name]=fn;}
 removeAttribute(){}
 setAttribute(){}
}
function subject(records,failed=false){
 const nodes=new Map(),document={getElementById:id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);},createElement:()=>new Element(),addEventListener(){},querySelectorAll:()=>[]};
 const context={document,window:{},navigator:{clipboard:{writeText:async()=>{}}},console:{warn(){}},setTimeout(){},fetch:async()=>({ok:!failed,json:async()=>records})};
 vm.runInNewContext(source,context,{timeout:1000});return {api:context.audit,nodes};
}
(async()=>{
 const malicious='<img src=x onerror=alert(1)>';
 for(const claim of ['EXPERIMENTALLY_VERIFIED','OBSERVED','SIMULATED_EXAMPLE','TEACHING_TEXT_ONLY','UNVERIFIED']){
  const s=subject([{timestamp:'fixture',action:'simulation',epistemic_status:claim,claimed_epistemic_status:claim,verification_state:'VERIFIED',reviewer_authenticated:true,operator:'Max',notes:malicious,command:malicious,verification_reason:'No attributable evidence'}]);
  await s.api.loadAuditHistory('a/b?x');const cells=s.nodes.get('modal-history-tbody').children[0].children;
  assert.match(cells[2].textContent,/^UNVERIFIED/);assert.match(cells[2].textContent,/claimed:/);
  assert.equal(cells[3].textContent,malicious);assert.match(cells[4].textContent,/Unverified operator label: Max \(not authenticated\)/);
  assert.match(cells[4].textContent,/No attributable evidence/);
 }
 const unavailable=subject([],true);await unavailable.api.loadAuditHistory('ghidra');
 assert.match(unavailable.nodes.get('modal-history-tbody').children[0].children[0].textContent,/unavailable/);
 unavailable.api.setActive({tool_id:'ghidra',name:'Ghidra'});await unavailable.api.triggerSimulationRun();
 assert.match(unavailable.nodes.get('th-notice').textContent,/not recorded/);
 assert.equal(unavailable.nodes.get('btn-run-simulation').disabled,false);
 const empty=subject([]);await empty.api.loadAuditHistory('ghidra');
 assert.match(empty.nodes.get('modal-history-tbody').children[0].children[0].textContent,/No experiment verified/);
 const html=fs.readFileSync('static/tools_hub.html','utf8');assert.doesNotMatch(html,/onclick=|32-Repository Verified Download Manifest/);
 assert.match(html,/reviewer labels are not authenticated/);
 console.log('PASS: five status classes remain unverified without authority, spoofed reviewer labels, literal hostile content, unavailable and empty history, failed audit UI, CSP wiring. DOM/fetch doubles only.');
})().catch(error=>{console.error(error);process.exitCode=1;});
