/* Live-request card. Never substitutes fixtures; no direct SSH/browser access. */
(() => {
 'use strict';
 function mount(parent,initial,conversation,onLayout=()=>{}) {
  const node=document.createElement('section');node.className='chat-demo-card';node.setAttribute('aria-label','Protected live whoami request');parent.append(node);
  let row=initial,revision=0,timer=null,busy=false;
  const el=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;};
  function valid(d){
   if(d.kind!=='LIVE_REQUEST'||!['NO LIVE OUTPUT','OBSERVED LIVE','TEST_FIXTURE'].includes(d.label))throw Error('Unknown execution provenance; STOP');
   if(d.result&&(!['OBSERVED LIVE','TEST_FIXTURE'].includes(d.result.evidence_kind)||d.label!==d.result.evidence_kind))throw Error('Result provenance mismatch; STOP');
   if(!d.result&&d.label!=='NO LIVE OUTPUT')throw Error('Observation label without evidence; STOP');
   return d;
  }
  async function request(action){
   if(busy&&action!=='cancel')return;
   if(action==='approve'&&!window.confirm('Approve one REAL whoami execution? This is not simulation consent.\n'+JSON.stringify(row.plan,null,2)+'\nDigest: '+row.digest))return;
   const mine=++revision;busy=true;clearTimeout(timer);
   const control=new AbortController(),deadline=setTimeout(()=>control.abort(),10000);
   try {
    const base='/api/conversations/'+encodeURIComponent(conversation)+'/live-teacher/'+encodeURIComponent(row.id);
    const response=await fetch(base+(action?'/control':''),action?{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action,digest:row.digest,consent:action==='approve'}),signal:control.signal}:{signal:control.signal});
    const d=await response.json();if(!response.ok)throw Error(typeof d.detail==='string'?d.detail:'Protected request rejected');
    if(mine!==revision)return;row=valid(d);busy=false;render();
   }catch(e){if(mine===revision){busy=false;node.replaceChildren(el('p','Execution state UNVERIFIED: '+e.message+' Remote termination is not implied.'));
      const cancel=el('button','Request cancellation');cancel.type='button';cancel.onclick=()=>request('cancel');node.append(cancel);onLayout();}}
   finally{clearTimeout(deadline);}
  }
  function render(){
   clearTimeout(timer);node.replaceChildren();
   try{valid(row);}catch(e){node.append(el('p',e.message));return;}
   node.append(el('h3','Protected live whoami'),el('p',row.state+' | '+row.label+' | Remote cleanup: '+row.cleanup));
   if(row.blockers.length)node.append(el('p','Live execution unavailable: '+row.blockers.join('; ')));
   const pending=(row.events||[]).filter(e=>typeof e.event==='string'&&/^PROTECTED_CONSENT_PENDING:[a-f0-9]{32}$/.test(e.event)).at(-1);
   if(row.state==='AWAITING_APPROVAL'&&pending)node.append(el('p','Independent protected consent is pending. Proposal: '+pending.event.split(':')[1]+'. Review it in the protected consent utility, then select Approve LIVE command again. No command has run.'));
   const preview=el('details');preview.append(el('summary','Actual target, exact command, reads, limits and approval binding'),el('pre',JSON.stringify({digest:row.digest,...row.plan},null,2)));node.append(preview);
   for(const [action,title,allowed] of [['approve','Approve LIVE command',row.state==='AWAITING_APPROVAL'&&!row.blockers.length],
       ['run','Execute approved command',row.state==='APPROVED'&&!row.blockers.length],
       ['cancel','Cancel live request',['AWAITING_APPROVAL','APPROVED','RUNNING'].includes(row.state)||row.cleanup==='UNCONFIRMED'],['','Refresh status',true]]){
    const b=el('button',title);b.type='button';b.disabled=!allowed;b.onclick=()=>request(action);node.append(b);
   }
   if(row.result){
    const r=row.result;
    node.append(el('h4',r.evidence_kind==='TEST_FIXTURE'?'TEST FIXTURE — not a live Kali result':'Tool-returned observation — OBSERVED LIVE'),
      el('pre',JSON.stringify({target:r.target,executed_argv:r.argv,started_at:r.started_at,ended_at:r.ended_at,exit_code:r.exit_code},null,2)),
      el('h4','stdout — untrusted data'),el('pre',r.stdout),el('h4','stderr — untrusted data'),el('pre',r.stderr),
      el('h4','Teacher explanation'),el('p',r.explanation));
   }else node.append(el('p','No observed command output. Nothing is inferred or simulated.'));
   if(row.error)node.append(el('p','Diagnostic: '+row.error));
   const audit=el('details');audit.append(el('summary','Local execution record; independent receipts required'),el('pre',JSON.stringify(row.events,null,2)));node.append(audit);
   onLayout();if(row.state==='RUNNING')timer=setTimeout(()=>{if(node.isConnected!==false)request('');},1000);
  }
  render();return node;
 }
 window.LiveTeacherUI={mount};
})();
