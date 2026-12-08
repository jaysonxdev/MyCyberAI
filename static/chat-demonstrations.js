/* Inline view of the existing supervised controller; real source labels deny. */
(() => {
 function mount(parent,initial,conversation,onLayout=()=>{}){
   const card=document.createElement('section');card.className='chat-demo-card';card.setAttribute('aria-label','Supervised demonstration plan');parent.append(card);
   let session=initial,revision=0,active=null;
   function el(tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;}
   async function fetchState(action){
     const mine=++revision;active?.abort();const controller=new AbortController();active=controller;
     const timer=setTimeout(()=>controller.abort(),6000);
     try{
       const base=`/api/conversations/${encodeURIComponent(conversation)}/demonstrations/${encodeURIComponent(session.id)}`;
       const response=await fetch(base+(action?'/control':''),action?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,digest:session.digest,consent:action==='approve'}),signal:controller.signal}:{signal:controller.signal});
       const result=await response.json();if(!response.ok)throw Error(typeof result.detail==='string'?result.detail:'Demonstration denied');
       if(mine!==revision)return false;session=result;render();return true;
     }catch(e){if(mine===revision){status.textContent='State unverified: '+(e.name==='AbortError'?'request interrupted; refresh to reconcile.':e.message);onLayout();}return false;}
     finally{clearTimeout(timer);}
   }
   const status=el('p');status.setAttribute('role','status');
   function render(){
     card.replaceChildren();
     if(session.label!=='SIMULATED'||session.execution_enabled!==false){card.append(el('p','STOP — unsupported source/authorization evidence. No live content rendered.'));return;}
     card.append(el('h3','Supervised demonstration — SIMULATED'),status);
     status.textContent=`${session.state} · control: ${session.owner} · live execution BLOCKED`;
     card.append(el('p',session.plan.objective),el('p','Destination: '+session.plan.destination+' · Environment: '+session.plan.environment+' · '+session.plan.duration_seconds+' seconds'));
     const plan=el('details');plan.append(el('summary','Exact plan, risks, cleanup and approval digest'),el('pre',JSON.stringify({digest:session.digest,...session.plan},null,2)));card.append(plan);
     const controls=el('div');controls.className='chat-demo-controls';
     if(window.TeacherCommands&&['permissions','python'].includes(session.plan.topic)){
       const exact=el('button','Review exact-command lesson');exact.type='button';exact.onclick=()=>window.TeacherCommands.open?.(session.plan.topic);controls.append(exact);
     }
     const terminal=['STOPPED','FAILED','DENIED','COMPLETED'].includes(session.state);
     for(const [action,label,allowed] of [
       ['prepare','Review simulation plan',['DISCONNECTED','CONNECTING','OBSERVATION_ONLY','PLAN_READY'].includes(session.state)],
       ['approve','Approve simulation only',session.state==='AWAITING_APPROVAL'&&session.owner==='AI'],
       ['start','Start simulation',session.state==='APPROVED'],['step','Next simulated action',session.state==='RUNNING'],
       ['pause','Pause',session.state==='RUNNING'],['resume','Resume',session.state==='PAUSED'&&session.owner==='AI'],
       ['stop','Stop',!terminal],['take_control','Take Control',!terminal&&session.owner==='AI'],
       ['handback','Hand control back',!terminal&&session.owner==='HUMAN'],['refresh','Refresh state',true]]){
       const button=el('button',label);button.type='button';button.disabled=!allowed;
       button.onclick=async()=>{
         if(action==='approve'&&!window.confirm(`Approve this exact SIMULATION only?\n${session.plan.objective}\n${session.digest}\nThis does not approve real Kali actions.`))return;
         if(action==='handback'&&!window.confirm('Return simulation control? Renewed approval is required.'))return;
         if(action==='prepare'){
           for(let i=0;i<4&&['DISCONNECTED','CONNECTING','OBSERVATION_ONLY','PLAN_READY'].includes(session.state);i++)if(!await fetchState('advance'))break;
         }else await fetchState(action==='refresh'?null:action);
       };controls.append(button);
     }
     card.append(controls,el('h4','Browser observation — SIMULATED'),el('pre',session.browser_observation),el('h4','Terminal observation — SIMULATED'),el('pre',session.terminal_observation),el('h4','Instructor / defensive explanation'),el('p',session.plan.defensive_explanation));
     const transcript=el('details');transcript.append(el('summary','Saved lesson transcript and audit references'),el('pre',JSON.stringify({transcript:session.transcript||[],audit:session.audit||[]},null,2)));card.append(transcript);onLayout();
   }
   render();return card;
 }
 window.ChatDemonstrations={mount};
})();
