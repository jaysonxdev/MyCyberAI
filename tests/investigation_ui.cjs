// Actual Phase 9 controller, DOM/API doubles only; no browser, service, or inference.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element {
 constructor(){this.children=[];this.events={};this.value='';this.style={};this.selectors={};this.classList={add(){},remove(){}};}
 set innerHTML(v){this.html=v;this.children=[];this.selectors={};}get innerHTML(){return this.html||'';}
 addEventListener(n,f){this.events[n]=f;}appendChild(c){this.children.push(c);}setAttribute(k,v){this[k]=v;}removeAttribute(k){delete this[k];}
 querySelector(s){return this.selectors[s]||(this.selectors[s]=new Element());}click(){return this.events.click?.();}
}
const elements={},html=fs.readFileSync('static/investigation.html','utf8');for(const m of html.matchAll(/\bid="([^"]+)"/g)){assert.ok(!elements[m[1]],'unique '+m[1]);elements[m[1]]=new Element();}
const scenario={id:'case-1',title:'<script>scenario</script>',difficulty:'beginner',brief:'Synthetic case',learning_objectives:['Inspect'],artifacts:[{id:'ART-1',title:'Log',source:'/synthetic/log',artifact_type:'log',description:'Fixture',content:'[SIMULATED] <script>artifact</script>'}],guided_steps:[{step_id:'triage',order:1,title:'Triage',objective:'Inspect',prompt:'Inspect logs',required_evidence_ids:['ART-1']}]};
const session={session_id:'fixture-session',current_step_id:'triage',collected_evidence_ids:[],submitted_findings:{},step_evaluations:{},evidence_notes:{},status:'in_progress'};
const requests=[],alerts=[];let count=0;
async function fetch(url,opts={}){
 requests.push({url,opts});let data;
 if(url.endsWith('/scenarios'))data={scenarios:[scenario]};
 else if(url.endsWith('/scenarios/case-1'))data=scenario;
 else if(url.endsWith('/start'))data={session};
 else if(url.endsWith('/inspect'))data={collected_evidence:['ART-1']};
 else if(url.endsWith('/chat'))data={response:'Simpler '+(++count)+' <script>reply</script>',session};
 else throw Error('unexpected request '+url);
 return {ok:true,json:async()=>data};
}
let ready;vm.runInNewContext(fs.readFileSync('static/investigation.js','utf8'),{console,fetch,alert:m=>alerts.push(m),confirm:()=>false,window:{print(){throw Error('printing not tested');}},document:{getElementById:id=>{assert.ok(elements[id],'existing '+id);return elements[id];},createElement:()=>new Element(),addEventListener:(name,fn)=>{assert.equal(name,'DOMContentLoaded');ready=fn;}}});
const settle=()=>new Promise(r=>setImmediate(r));
(async()=>{
 await ready();assert.equal(elements['scenarios-container'].children.length,1);const card=elements['scenarios-container'].children[0];assert.match(card.innerHTML,/&lt;script&gt;/);
 await card.querySelector('.btn-start-scenario').click();assert.equal(elements['active-scenario-title'].textContent,scenario.title);assert.equal(elements['artifact-content-display'].textContent,scenario.artifacts[0].content);
 elements['artifact-notes-input'].value='Untrusted note <img src=x>';await elements['btn-collect-artifact'].click();assert.equal(requests.at(-1).url,'/api/investigation/session/fixture-session/inspect');
 for(let i=0;i<3;i++)await elements['btn-quick-xx'].click();await elements['btn-quick-goback'].click();
 const calls=requests.filter(x=>x.url.endsWith('/chat'));assert.equal(calls.length,4);assert.deepEqual(calls.map(x=>JSON.parse(x.opts.body).message),['x.x','x.x','x.x','go back']);
 for(const e of elements['tutor-chat-messages'].children)assert.doesNotMatch(e.innerHTML,/<script>/);
 assert.deepEqual(alerts,[]);console.log('PASS: Investigation catalog/start, literal synthetic artifacts, evidence notes, repeated x.x/go-back payloads, escaped tutor rendering. DOM/API doubles only.');
})().catch(e=>{console.error(e);process.exitCode=1;});
