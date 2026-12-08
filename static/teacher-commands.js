/* Exact-command SIMULATION client. No live connection or command endpoint. */
(() => {
 'use strict';
 const make=(tag,text)=>{const e=document.createElement(tag);if(text!==undefined)e.textContent=text;return e;};
 function mount(parent, fetcher=fetch) {
  const panel=make('details'),summary=make('summary','Exact-command Teacher lessons — SIMULATED');panel.append(summary);
  const notice=make('p','SIMULATION ONLY: approvals here run inert fixtures, never Kali commands. Request a live whoami plan in chat for protected readiness and separate LIVE approval; execution stays blocked until prerequisites pass.');notice.setAttribute('role','status');panel.append(notice);
  const select=make('select');select.setAttribute('aria-label','Read-only demonstration template');panel.append(select);
  const topic=make('input');topic.setAttribute('aria-label','Optional demonstration request');topic.maxLength=1000;topic.placeholder='Demonstrate Linux permissions';panel.append(topic);
  const level=make('select');level.setAttribute('aria-label','Explanation level');for(const v of ['beginner','intermediate','advanced']){const o=make('option',v);o.value=v;level.append(o);}panel.append(level);
  const depth=make('select');depth.setAttribute('aria-label','Explanation depth');for(const v of ['quick','deep','mastery']){const o=make('option',v);o.value=v;depth.append(o);}depth.value='deep';panel.append(depth);
  const preview=make('pre'),output=make('pre'),explanation=make('p'),audit=make('pre');
  let session=null,busy=false,revision=0;
  function checked(row){if(row.label!=='SIMULATED'||row.execution_enabled!==false)throw Error('Unexpected provenance; STOP');return row;}
  const buttons={};
  function render(){
   preview.textContent=session?JSON.stringify({state:session.state,digest:session.digest,command:session.command,research_evidence:session.research_evidence||null},null,2):'Choose a read-only template.';
   output.textContent=session?.result?JSON.stringify({source:'SIMULATED',...session.result},null,2):'No observed result. No Kali command ran.';
   audit.textContent=session?JSON.stringify(session.audit,null,2):'Local consistency audit only; not independent retention.';
   for(const [key,b] of Object.entries(buttons))b.disabled=busy||!session;
   buttons.preview.disabled=busy;
   buttons.approve.disabled=busy||session?.state!=='READY FOR APPROVAL';
   buttons.run.disabled=busy||session?.state!=='APPROVED';
   buttons.cancel.disabled=!session||['COMPLETED','FAILED','CANCELLED'].includes(session.state);
  }
  async function request(path,body){
   const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
   try{const r=await fetcher('/api/teacher-commands/'+path,{method:body?'POST':'GET',headers:body?{'Content-Type':'application/json'}:{},body:body?JSON.stringify(body):undefined,signal:controller.signal});const d=await r.json();if(!r.ok)throw Error(typeof d.detail==='string'?d.detail:'Request denied');return d;}
   finally{clearTimeout(timer);}
  }
  async function act(action){
   if(busy&&action!=='cancel')return;
   if(action==='approve'&&!window.confirm('Approve this exact SIMULATION command once? No Kali execution.\n'+JSON.stringify(session.command.argv)+'\n'+session.digest))return;
   const mine=++revision;busy=true;render();
   try{
    if(action==='preview'&&topic.value?.trim()){const resolved=await request('resolve',{request:topic.value.trim()});if(resolved.label!=='SIMULATED'||resolved.execution_enabled!==false)throw Error('Unexpected provenance');select.value=resolved.template_id;}
    const row=action==='preview'?await request('sessions',{template_id:select.value}):await request('sessions/'+session.id+'/control',{action,digest:session.digest,token:session.token||'',consent:action==='approve'});
    if(mine!==revision)return;
    session=checked(row);explanation.textContent='';notice.textContent=row.state+' — SIMULATED; no guest activity.';
   }catch(e){if(mine===revision){notice.textContent='State requires reconciliation: '+e.message;if(session){try{session=checked(await request('sessions/'+session.id));}catch{session=null;}}}}
   finally{if(mine===revision){busy=false;render();}}
  }
  for(const [key,label] of [['preview','Preview exact lesson'],['approve','Approve simulation command'],['run','Run fixture once'],['cancel','Cancel']]){const b=make('button',label);b.type='button';b.onclick=()=>act(key);buttons[key]=b;panel.append(b);}
  panel.append(make('h4','Proposed / approved command'),preview,make('h4','Observed result — SIMULATED'),output,explanation);
  for(const action of ['explain','simplify','example','error','practice']){const b=make('button',action);b.type='button';b.onclick=async()=>{
    if(!session?.result){notice.textContent='No result to explain.';return;}
    const ident=session.id;
    try{const d=checked(await request('sessions/'+ident+'/explanation?level='+level.value+'&depth='+depth.value+'&action='+action));if(session?.id===ident)explanation.textContent=d.text+'\nObserved stdout: '+d.observed_stdout+'\nObserved stderr: '+d.observed_stderr+'\n'+d.uncertainty;}
    catch(e){notice.textContent=e.message;}
   };panel.append(b);}
  const history=make('details');history.append(make('summary','Local audit / session history'),audit);panel.append(history);if(parent.insertBefore)parent.insertBefore(panel,parent.firstChild);else parent.append(panel);render();
  const historyList=make('select');historyList.setAttribute('aria-label','Saved command lessons');const restore=make('button','Restore lesson history');restore.type='button';history.append(historyList,restore);
  restore.onclick=async()=>{if(busy)return;try{const d=await request('sessions/'+historyList.value);if(d.label!=='SIMULATED'||d.execution_enabled!==false)throw Error('Unsupported source');session=d;explanation.textContent='';render();}catch(e){notice.textContent=e.message;}};
  async function load(){try{const d=await request('templates');if(d.label!=='SIMULATED'||d.execution_enabled!==false)throw Error('Unsupported source label');for(const t of d.templates){const o=make('option',t.topic);o.value=t.id;select.append(o);}select.value=d.templates[0]?.id||'';const saved=await request('sessions');if(saved.label!=='SIMULATED'||saved.execution_enabled!==false)throw Error('Unsupported history source');for(const s of saved.sessions){const o=make('option',s.state+' '+s.id);o.value=s.id;historyList.append(o);}}catch(e){notice.textContent=e.message;buttons.preview.disabled=true;}}
  return {load,panel,open(selected){select.value=selected;topic.value='';panel.open=true;},restore(row){session=checked(row);explanation.textContent='';panel.open=true;render();}};
 }
 window.TeacherCommands={mount};
 const parent=document.getElementById('chat-view');if(parent){const mounted=mount(parent);mounted.load();window.TeacherCommands.open=topic=>mounted.open(topic);window.TeacherCommands.restore=row=>mounted.restore(row);}
})();
