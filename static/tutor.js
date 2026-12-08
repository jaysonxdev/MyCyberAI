/* No dormant transport activation. Render all model/tool values as text. */
(() => {
 'use strict';
 const byId=id=>document.getElementById(id);
 const make=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;};
 function teaching(result){
  const box=make('section');box.append(make('h4','Teacher explanation — retained evidence'));
  for(const observation of result.observations||[]){
   if(!observation||typeof observation!=='object'){box.append(make('pre',JSON.stringify(observation)));continue;}
   box.append(make('p','Observed '+observation.field+' | Evidence: '+observation.evidence_id+' | '+observation.evidence_kind),
    make('pre',observation.observed===null?'Unavailable':typeof observation.observed==='string'?observation.observed:JSON.stringify(observation.observed)),
    make('p',observation.explanation||''));
   if(observation.truncated)box.append(make('p','Output was truncated; this observation is incomplete.'));
  }
  if(result.interpretation)box.append(make('p','Interpretation: '+result.interpretation));
  if(result.unsupported)box.append(make('p','Unsupported task: '+result.unsupported));
  if(result.uncertainty)box.append(make('p','Uncertainty: '+result.uncertainty));return box;
 }
 let current=null,busy=false,timer=null,revision=0;
 const notice=text=>{byId('tutor-notice').textContent=text;};
 async function api(path,body){
  const controller=new AbortController(),deadline=setTimeout(()=>controller.abort(),20000);
  try{
   const response=await fetch('/api/tutor/'+path,body===undefined?{signal:controller.signal}:{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:controller.signal});
   const data=await response.json();if(!response.ok)throw Error(typeof data.detail==='string'?data.detail:'Tutor request failed');return data;
  }finally{clearTimeout(deadline);}
 }
 function render(row){
  if(!['unavailable','test_fixture','real_execution'].includes(row.evidence_kind))throw Error('Unverified tutor provenance');
  if(row.evidence_kind==='real_execution'&&row.lab_enrolled!==true)throw Error('Real label without enrolled executor');
  current=row;const root=byId('tutor-detail');root.replaceChildren();
  root.append(make('h3',row.label),make('p',row.state+' | Cleanup: '+row.cleanup+(row.busy?' | Working…':'')));
  if(row.error)root.append(make('p',row.error));
  if(row.task_progress)root.append(make('h4','Declared task progress'),make('pre',JSON.stringify(row.task_progress,null,2)));
  if(row.pending){root.append(make('h4','Exact proposed operation — not executed'),make('pre',JSON.stringify(row.pending,null,2)));}
  for(const [action,title,enabled] of [
   ['plan','Ask Qwen for next action',['PLANNING','OBSERVING'].includes(row.state)&&!row.busy],
   ['approve','Approve this operation',row.state==='AWAITING_APPROVAL'&&row.execution_available&&!row.busy],
   ['run','Run approved operation',row.state==='APPROVED'&&row.execution_available&&!row.busy],
   ['cancel','Stop and reconcile cleanup',!['COMPLETE','CANCELLED','FAILED','UNSUPPORTED'].includes(row.state)],
   ['refresh','Refresh',true]]){
   const b=make('button',title);b.type='button';b.disabled=!enabled;b.onclick=()=>control(action);root.append(b);
  }
  for(const record of row.evidence||[]){
   if(record.evidence_kind!==row.evidence_kind)throw Error('Evidence provenance mismatch');
   root.append(make('h4',record.evidence_kind==='test_fixture'?'FAKE EXECUTOR EVIDENCE — no native execution':record.evidence_kind==='real_execution'?'TOOL-RETURNED LINUX EVIDENCE':'UNVERIFIED EVIDENCE'),make('pre',JSON.stringify(record,null,2)));
  }
  if(row.result)root.append(teaching(row.result));
  if((row.errors||[]).length)root.append(make('pre',JSON.stringify(row.errors)));
  if((row.decisions||[]).length){const detail=make('details');detail.append(make('summary','Model proposals and policy decisions'),make('pre',JSON.stringify(row.decisions,null,2)));root.append(detail);}
  const q=make('input');q.maxLength=2000;q.setAttribute('aria-label','Ask about retained evidence');
  const ask=make('button','Ask from evidence only');ask.type='button';ask.disabled=!(row.evidence||[]).length||row.busy;
  const answer=make('div');
  ask.onclick=async()=>{ask.disabled=true;try{answer.replaceChildren(teaching(await api('sessions/'+encodeURIComponent(row.id)+'/follow-up',{question:q.value})));}catch(e){notice(e.message);}finally{ask.disabled=false;}};
  root.append(q,ask,answer);clearTimeout(timer);
  if(row.busy)timer=setTimeout(()=>control('refresh'),1000);
 }
 async function control(action){
  if(!current||(busy&&action!=='cancel'))return;
  if(action==='approve'&&!window.confirm('Approve this exact operation only?\n'+JSON.stringify(current.pending,null,2)))return;
  busy=true;
  const mine=++revision;clearTimeout(timer);
  try{
   const path='sessions/'+encodeURIComponent(current.id);
   const row=await api(path+(action==='refresh'?'':'/control'),action==='refresh'?undefined:{action,digest:current.pending?.digest||'',consent:action==='approve'});
   if(mine===revision){render(row);notice('');}
  }catch(e){notice(e.message+' No remote cleanup is implied.');}
  finally{busy=false;}
 }
 function init(){
  const create=byId('tutor-create');if(!create)return;
  const evidence=make('select');evidence.setAttribute('aria-label','Required evidence capability');
  for(const [value,text] of [['','No explicit requirement'],['http_request','HTTP request evidence'],['socket_observation','Owned socket evidence'],['packet_capture','Packet capture (unsupported)']]){
   const option=make('option',text);option.value=value;evidence.append(option);
  }
  byId('tutor-panel').append(evidence);
  create.onclick=async()=>{create.disabled=true;try{render(await api('sessions',{goal:byId('tutor-goal').value,required_capabilities:evidence.value?[evidence.value]:[]}));notice('Session created. Execution remains unavailable unless explicitly labelled test fixture.');}catch(e){notice(e.message);}finally{create.disabled=false;}};
  const history=make('select');history.setAttribute('aria-label','Retained tutor sessions');
  const refresh=make('button','Load tutor history');refresh.type='button';
  refresh.onclick=async()=>{try{const rows=await api('sessions');history.replaceChildren();
    for(const row of rows){const option=make('option',row.goal+' | '+row.state);option.value=row.id;history.append(option);}
    if(rows.length)render(await api('sessions/'+encodeURIComponent(rows[0].id)));
   }catch(e){notice(e.message);}};
  history.onchange=async()=>{try{render(await api('sessions/'+encodeURIComponent(history.value)));}catch(e){notice(e.message);}};
  byId('tutor-panel').append(refresh,history);
 }
 if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
 if(typeof module!=='undefined')module.exports={render};
})();
