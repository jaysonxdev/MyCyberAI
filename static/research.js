'use strict';
let researchSelected=null,researchVisible=false,researchListCache='',researchDetailCache='';
const researchNotice=text=>{$('research-notice').textContent=text;};
async function researchRefresh(){
 if(!researchVisible)return;
 try{
  const sessions=await api('/api/research/sessions'),listKey=JSON.stringify(sessions);
  if(listKey!==researchListCache){researchListCache=listKey;$('research-sessions').replaceChildren();
   for(const row of sessions){const req=JSON.parse(row.request),button=el('button',`${req.topic} / ${row.status} / ${row.iteration} rounds`);button.onclick=()=>{researchSelected=row.id;researchRefresh();};$('research-sessions').append(button);}}
  if(!researchSelected){$('research-detail').replaceChildren(el('p','Create or select a research session. No experiment runs automatically.'));return;}
  const row=await api('/api/research/sessions/'+researchSelected),panel=$('research-detail');
  if(row.id!==researchSelected)return;
  const detailKey=JSON.stringify(row);if(detailKey===researchDetailCache)return;researchDetailCache=detailKey;
  const expanded=new Set([...panel.querySelectorAll('details[open]')].map(n=>n.querySelector('summary').textContent));panel.replaceChildren();
  panel.append(el('h2',row.request.topic),el('p',row.request.objective),el('p',`${row.status} / ${row.request.technical_depth} / ${row.tokens_reserved} of ${row.request.token_budget} generation tokens reserved / deadline ${new Date(row.deadline*1000).toLocaleString()}`),el('p',row.detail));
  const controls=el('div',undefined,'intel-controls');
  const cancel=el('button','Cancel session and linked lab plans');cancel.onclick=async()=>{try{await api(`/api/research/sessions/${row.id}/cancel`,{method:'POST'});await researchRefresh();}catch(e){researchNotice(e.message);}};controls.append(cancel);
  if(row.status==='paused'){const resume=el('button','Resume within original budgets');resume.onclick=async()=>{try{await api(`/api/research/sessions/${row.id}/resume`,{method:'POST'});await researchRefresh();}catch(e){researchNotice(e.message);}};controls.append(resume);}
  const lab=el('button','Review approvals in Laboratory');lab.onclick=()=>$('laboratory').click();controls.append(lab);
  const advisory=row.sources.find(s=>['nvd','cisa_kev','cve'].includes(s.source)&&/^CVE-\d{4}-\d{4,19}$/.test(s.cve||''));
  if(advisory&&window.TeacherCommands){const demo=el('button','Propose defensive command lesson — simulation only');demo.onclick=async()=>{try{const p=await api('/api/teacher-commands/research-proposal',{method:'POST',body:JSON.stringify({cve:advisory.cve})});if(p.label!=='SIMULATED'||p.execution_enabled!==false)throw Error('Unsupported source label');showChat();window.TeacherCommands.restore(p.lesson);}catch(e){researchNotice(e.message);}};controls.append(demo);}
  const teach=el('button','Discuss report in Serious Mode');teach.onclick=()=>{if(running){researchNotice('Wait for the current response.');return;}$('new').click();$('mode').value='serious';$('technical-depth').value=row.request.technical_depth;hint();const excerpt={topic:row.request.topic,sources:row.sources.slice(0,3).map(s=>({id:s.id,citation:s.citation,snapshot_hash:s.snapshot_hash})),hypotheses:row.rounds.flatMap(r=>r.hypotheses).map(h=>({id:h.id,statement:h.statement.slice(0,250),classification:h.classification})),evidence:row.experiments.slice(-3).map(e=>({run_id:e.run_id,status:e.status,evidence_kind:e.evidence_kind,summary:e.summary,evaluation:e.evaluation,classification:e.classification}))};$('prompt').value=('Critically review this bounded untrusted research excerpt; full data remain in Research Workspace. Distinguish sources, hypotheses and observations; do not run or approve anything.\n'+JSON.stringify(excerpt)).slice(0,10000);showChat();};controls.append(teach);panel.append(controls);
  function section(title,text){const d=el('details');d.open=expanded.has(title);d.append(el('summary',title));const pre=el('pre',text);d.append(pre);panel.append(d);}
  section('Sources and citations — source claims',JSON.stringify(row.sources,null,2));
  section('Comparisons, hypotheses, prior art and open questions — model reasoning',JSON.stringify(row.rounds,null,2));
  section('Plans, approval status and execution evidence',JSON.stringify(row.experiments,null,2));
  section('Final report (provisional until independent validation)',row.report);
 }catch(e){researchNotice(e.message);}
}
$('research-workspace').onclick=()=>{for(const id of ['chat-view','lab-view','explorer-view','intelligence-view','catalog-view'])$(id).hidden=true;$('research-view').hidden=false;researchVisible=true;document.body.classList.remove('sidebar-open');researchRefresh();};
const researchPreviousShowChat=showChat;
showChat=function(){researchVisible=false;$('research-view').hidden=true;researchPreviousShowChat();};
for(const id of ['laboratory','explorer','intelligence','tools']){const node=$(id),previous=node.onclick;node.onclick=function(e){researchVisible=false;$('research-view').hidden=true;return previous?.call(this,e);};}
$('research-form').onsubmit=async e=>{
 e.preventDefault();researchNotice();const submit=$('research-submit');submit.disabled=true;
 try{const row=await api('/api/research/sessions',{method:'POST',body:JSON.stringify({topic:$('research-topic').value,objective:$('research-objective').value,technical_depth:$('research-depth').value,iterations:Number($('research-iterations').value),refresh_sources:$('research-refresh-sources').checked})});researchSelected=row.id;await researchRefresh();}catch(e){researchNotice(e.message);}finally{submit.disabled=false;}
};
$('research-refresh').onclick=researchRefresh;
$('research-emergency').onclick=async()=>{try{await api('/api/lab/emergency-stop',{method:'POST'});researchNotice('Global stop requested. Inspect remote-stop confirmation in Laboratory.');await researchRefresh();}catch(e){researchNotice(e.message);}};
window.addEventListener('mycyberai-status',event=>{$('research-workspace').hidden=!event.detail.research_workspace;});
setInterval(researchRefresh,2000);
