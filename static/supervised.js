/* SIMULATION-only controller client. No model/browser/terminal execution calls. */
(() => {
 const get=id=>document.getElementById(id);let session=null,revision=0,controller=null;
 const buttons=[...document.querySelectorAll('[data-supervised]')];
 async function request(path,body){
   const mine=++revision;controller?.abort();const active=new AbortController();controller=active;const timer=setTimeout(()=>active.abort(),6000);
   try{const r=await fetch('/api/supervised/'+path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),signal:controller.signal});
     const d=await r.json();if(!r.ok)throw Error(typeof d.detail==='string'?d.detail:'Simulation request denied');if(mine!==revision)return;
     if(d.label!=='SIMULATED'||d.execution_enabled!==false)throw Error('Unsafe source label');session=d;render();
     get('supervised-notice').textContent='Simulation state saved. No real action ran.';
   }catch(e){if(mine===revision){get('supervised-notice').textContent=e.name==='AbortError'?'Request interrupted; refresh/reconcile state before continuing.':e.message;get('supervised-state').textContent='State UNVERIFIED after failed request; use Stop or reload/reconcile session.';}}
   finally{clearTimeout(timer);}
 }
 function render(){
   get('supervised-state').textContent=`${session.state} — SIMULATED / control: ${session.owner} / live UNVERIFIED`;
   get('supervised-plan').textContent=JSON.stringify({digest:session.digest,...session.plan},null,2);
   get('supervised-browser').textContent=session.browser_observation;
   get('supervised-terminal').textContent=session.terminal_observation;
   get('supervised-instructor').textContent=session.plan.defensive_explanation;
   get('supervised-audit').textContent=session.audit.map(a=>`${a.seq} ${a.at} ${a.event}`).join('\n');
   get('supervised-discuss').disabled=false;
   for(const b of buttons)b.disabled=false; // Controller enforces transitions, not UI.
 }
 get('supervised-create').onclick=()=>request('plans',{request:get('supervised-request').value});
 for(const b of buttons)b.onclick=()=>{
   if(!session)return;const action=b.dataset.supervised;
   if(action==='approve'&&!window.confirm('Approve this exact SIMULATION plan only?\n'+session.plan.objective+'\nDigest: '+session.digest+'\nNo Kali action is authorized.'))return;
   if(action==='handback'&&!window.confirm('Return simulation control to AI? Renewed plan approval will be required.'))return;
   request('sessions/'+session.id+'/control',{action,digest:session.digest,consent:action==='approve'});
 };
 get('supervised-discuss').onclick=()=>{
   if(!session)return;
   get('prompt').value='Explain this SIMULATED lesson plan and its risks/defenses. No action ran and this is not authorization:\n'+JSON.stringify(session.plan);
   get('prompt').focus();
 };
})();
