// Actual research controller in DOM/API doubles. No real browser, publication or network.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element {
 constructor(){this.children=[];this.listeners={};this.style={};this.attrs={};this.value='';this.innerHTML='';this.textContent='';this.parts={};this.classList={add(){},remove(){},toggle(){}};}
 addEventListener(n,f){this.listeners[n]=f;}getAttribute(n){return this.attrs[n]||'';}setAttribute(n,v){this.attrs[n]=v;}appendChild(e){this.children.push(e);}querySelector(s){return this.parts[s]||(this.parts[s]=new Element());}click(){return this.listeners.click?.();}
}
const flush=async()=>{for(let i=0;i<8;i++)await new Promise(r=>setImmediate(r));};
async function setup({badHash=false,cancelError=false}={}){
 const nodes=new Map(),calls=[],alerts=[];let ready;const get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
 const tabs=['tab-reports','tab-evidence','tab-audit'].map(n=>{const e=get(n);e.attrs['data-tab']=n;return e;});
 const ev={source_id:'fixture',title:'<img>',excerpt:'<img>',source_type:'SYNTHETIC_FIXTURE',confidence:'SIMULATION',content_hash:badHash?'<img>12345':'0'.repeat(64),original_doc_ref:'local fixture',limitations:'unverified'};
 const report={report_id:'r1',review_status:'PENDING_REVIEW',watermark:'SIMULATED / OFFLINE',research_objective:'<img>',report_hash:'1'.repeat(64),executive_summary:'<img>',confidence_and_limitations:'No external verification',findings:[{claim:'<img>',confidence:'SIMULATION',reasoning:'<img>',evidence_hashes:[ev.content_hash]}],source_references:[ev],conflicting_evidence:[],recommended_followups:[]};
 const job={job_id:'j1',status:'RUNNING',created_at:'2026-01-01T00:00:00Z',research_question:'<img>',report};
 const fetch=async(url,opt={})=>{calls.push({url,method:opt.method||'GET',body:opt.body});let value=url==='/api/research/jobs'||url.includes('?status=')?[job]:url==='/api/research/evidence'?[ev]:url==='/api/research/audit'?[]:job;return {ok:!(cancelError&&url.endsWith('/cancel')),status:cancelError&&url.endsWith('/cancel')?500:200,json:async()=>value};};
 const document={getElementById:get,querySelectorAll:s=>s==='.tab-btn'?tabs:[],querySelector:s=>tabs.find(e=>s.includes(e.attrs['data-tab'])),createElement:()=>new Element(),addEventListener:(n,f)=>{ready=f;}};
 vm.runInNewContext(fs.readFileSync('static/research_center.js','utf8'),{document,fetch,alert:x=>alerts.push(x),console,Date,JSON});ready();await flush();return {get,calls,alerts};
}
const checks=[];async function check(name,fn){try{await fn();checks.push({name,pass:true});}catch(e){checks.push({name,pass:false,error:e.message});}}
(async()=>{
 await check('initialization never approves or publishes',async()=>{const s=await setup();assert(s.calls.every(c=>c.method==='GET'&&c.url.startsWith('/api/research/')));});
 await check('question and report text are escaped',async()=>{const s=await setup();assert(s.get('jobs-list').children[0].innerHTML.includes('&lt;img&gt;'));s.get('tab-reports').click();await flush();assert.equal(s.get('rep-exec-summary').textContent,'<img>');assert(!s.get('rep-findings-list').children[0].innerHTML.includes('<img>'));});
 await check('blank reviewer does not authorize a report',async()=>{const s=await setup();s.get('tab-reports').click();await flush();await s.get('btn-approve-report').onclick();assert(!s.calls.some(c=>c.url.endsWith('/approve')),'Blank identity was replaced with a fabricated reviewer label');});
 await check('approval binds displayed report hash',async()=>{const s=await setup();s.get('tab-reports').click();await flush();s.get('input-reviewer-id').value='fixture-reviewer';await s.get('btn-approve-report').onclick();const c=s.calls.find(c=>c.url.endsWith('/approve'));assert(c);const body=JSON.parse(c.body);assert.equal(body.expected_report_hash,'1'.repeat(64));});
 await check('malformed evidence hashes remain literal',async()=>{const s=await setup({badHash:true});s.get('tab-reports').click();await flush();assert(!s.get('rep-sources-list').children.some(e=>e.innerHTML.includes('<img>')),'Hash metadata became HTML');});
 await check('cancel HTTP failure is visible',async()=>{const s=await setup({cancelError:true});await s.get('jobs-list').children[0].querySelector('.btn-cancel-job').listeners.click();await flush();assert(s.alerts.some(a=>a.includes('Error')||a.includes('500')),'Failed cancellation was ignored');});
 console.log(JSON.stringify({actual_browser:false,actual_inference:false,checks},null,2));process.exitCode=checks.some(c=>!c.pass)?1:0;
})();
