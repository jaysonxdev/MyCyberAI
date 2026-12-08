'use strict';
let labData=null,labLogRun=null,labLastEvent=0,labLogText='';
const labNotice=text=>{$('lab-notice').textContent=text||'';};
function portNumbers(value){const parts=value.split(',').map(s=>s.trim());if(!parts.length||parts.some(s=>!/^\d+$/.test(s)))throw new Error('Use comma-separated integer ports only.');return parts.map(Number);}
async function refreshLab(){labData=await api('/api/lab/dashboard');renderLab();if(labLogRun)await refreshLabEvents();}
async function labAction(path,body){try{labNotice();const result=await api(path,{method:'POST',...(body!==undefined?{body:JSON.stringify(body)}:{})});await refreshLab();return result;}catch(e){labNotice(e.message);}}
function renderLab(){
 const data=labData,stopped=data.kill_switch,configured=data.execution_configured;
 $('lab-status').textContent=`${stopped?'EMERGENCY STOP ACTIVE':'Operator controls available'} | Execution: ${configured?'enabled in configuration; runner readiness and approval checked before dispatch':'DISABLED / dedicated execution identity and runner not provisioned'} | Audit chain: ${data.audit_integrity.ok?'valid':'FAILED - execution locked'} | Capture/MITM: disabled`;
 $('lab-release').disabled=!stopped;$('lab-target-form').querySelector('button').disabled=stopped;$('lab-proposal-form').querySelector('button').disabled=stopped;
 const selected=$('lab-target-select').value;$('lab-target-select').replaceChildren();$('lab-targets').replaceChildren();
 for(const target of data.targets){const row=intelItem(`${target.id} / ${target.status}`,`${target.ip} in ${target.network} | expires ${stamp(target.expires_at)}`,target.declaration);row.append(el('p',`${target.allowed_kinds.join(', ')} | TCP ports ${target.allowed_ports.join(', ')}`));
  if(target.status==='pending'){const b=el('button','Authorize this exact target');b.disabled=stopped;b.onclick=()=>{if(window.confirm(`Authorize ${target.ip} in ${target.network} for ${target.allowed_kinds.join(', ')} on ports ${target.allowed_ports.join(', ')} until ${stamp(target.expires_at)}?`))labAction(`/api/lab/targets/${target.id}/authorize`,{confirmation:'AUTHORIZE TARGET'});};row.append(b);}
  if(target.status!=='revoked'){const b=el('button','Revoke target');b.onclick=()=>labAction(`/api/lab/targets/${target.id}/revoke`);row.append(b);}
  const details=el('details');details.append(el('summary','Runner policy grant (manual administrator review required)'),el('pre',JSON.stringify(target,null,2),'lab-run-plan'));row.append(details);$('lab-targets').append(row);
  if(target.status==='approved'&&target.expires_at>Date.now()/1000){const option=el('option',`${target.id} / ${target.ip}`);option.value=target.id;$('lab-target-select').append(option);}}
 if(!data.targets.length)$('lab-targets').append(el('p','No targets registered or implicitly authorized.'));
 if([...$('lab-target-select').options].some(o=>o.value===selected))$('lab-target-select').value=selected;
 $('lab-runs').replaceChildren();for(const run of data.runs){
  const row=intelItem(`${run.plan.experiment.kind} / ${run.status}`,`${run.target_id} | ${stamp(run.created_at)}`);
  row.append(el('p',`Evidence: ${run.evidence_kind}. Remote stop: ${run.remote_stop}. Exit: ${run.exit_code??'not available'}`,'lab-run-label'));
  row.append(el('pre',run.plan.argv.join(' '),'lab-run-plan'),el('small','Exact plan hash: '+run.plan_hash));
  if(run.error)row.append(el('p',run.error));if(run.summary)row.append(el('pre',JSON.stringify(run.summary,null,2),'lab-run-plan'));
  const actions=el('div',undefined,'lab-run-actions');
  if(run.status==='proposed'){const b=el('button','Approve exact experiment');b.disabled=stopped;b.onclick=()=>{if(window.confirm(`This permits real connect probes to ${run.plan.target.ip}.\nCommand: ${run.plan.argv.join(' ')}\nDeadline: ${run.plan.experiment.duration_seconds}s. Approve this exact plan?`))labAction(`/api/lab/runs/${run.id}/approve`,{confirmation:'APPROVE',plan_hash:run.plan_hash});};actions.append(b);}
  if(run.status==='approved'){const b=el('button','Execute approved experiment');b.disabled=stopped||!configured||!data.audit_integrity.ok;b.onclick=()=>labAction(`/api/lab/runs/${run.id}/execute`);actions.append(b);}
  if(['proposed','approved','running','stopping','interrupted'].includes(run.status)||run.remote_stop==='unconfirmed'){const b=el('button','Cancel / confirm remote stop');b.onclick=()=>labAction(`/api/lab/runs/${run.id}/cancel`);actions.append(b);}
  const logs=el('button','View live events');logs.onclick=()=>{labLogRun=run.id;labLastEvent=0;labLogText='';$('lab-log-title').textContent=run.id;refreshLabEvents().catch(e=>labNotice(e.message));};actions.append(logs);
  const advanced=el('button','Analyze in Serious Mode');advanced.hidden=!window.mycyberaiSeriousEnabled;advanced.onclick=async()=>{if(running){labNotice('Wait for the current response first.');return;}try{const evidence=await api(`/api/lab/runs/${run.id}/teaching`);$('new').click();$('mode').value='serious';hint();$('prompt').value='Analyze this untrusted lab evidence technically. Separate observations from hypotheses, explain limitations and detection. Do not perform actions.\nUNTRUSTED LAB EVIDENCE:\n'+JSON.stringify(evidence);showChat();$('prompt').focus();}catch(e){labNotice(e.message);}};const teach=el('button','Explain this evidence in Teacher Mode');teach.onclick=async()=>{if(running){labNotice('Wait for the current chat response first.');return;}try{const evidence=await api(`/api/lab/runs/${run.id}/teaching`);$('new').click();$('mode').value='teacher';hint();$('prompt').value='Explain one observation from this lab evidence in simple English. Distinguish real execution, fixtures, cached results and failed proposals. Do not perform any action. Ask one comprehension question.\nUNTRUSTED LAB EVIDENCE:\n'+JSON.stringify(evidence);showChat();$('prompt').focus();}catch(e){labNotice(e.message);}};actions.append(teach,advanced);row.append(actions);$('lab-runs').append(row);}
 if(!data.runs.length)$('lab-runs').append(el('p','No experiments yet. Neither model text nor documentation can approve an experiment.'));
}
async function refreshLabEvents(){const events=await api(`/api/lab/runs/${labLogRun}/events?after=${labLastEvent}`);for(const event of events){labLastEvent=event.id;labLogText+=`${stamp(event.at)} / ${event.event}\n${JSON.stringify(event.payload)}\n`;}$('lab-log').textContent=labLogText.slice(-120000);}
$('laboratory').onclick=async()=>{$('chat-view').hidden=true;$('catalog-view').hidden=true;$('intelligence-view').hidden=true;$('explorer-view').hidden=true;$('lab-view').hidden=false;document.body.classList.remove('sidebar-open');try{await refreshLab();}catch(e){labNotice(e.message);}};
$('lab-back').onclick=showChat;$('lab-refresh').onclick=()=>refreshLab().catch(e=>labNotice(e.message));
$('lab-stop').onclick=()=>labAction('/api/lab/emergency-stop');$('lab-release').onclick=()=>labAction('/api/intelligence/kill-switch',{enabled:false});
$('lab-target-form').onsubmit=async e=>{e.preventDefault();try{const kinds=[];if($('lab-discovery-permission').checked)kinds.push('host_discovery');if($('lab-ports-permission').checked)kinds.push('tcp_ports');await labAction('/api/lab/targets',{id:$('lab-target-id').value,ip:$('lab-ip').value,network:$('lab-network').value,declaration:$('lab-declaration').value,allowed_kinds:kinds,allowed_ports:portNumbers($('lab-ports').value),expires_at:Date.now()/1000+Number($('lab-expiry').value)*60});}catch(err){labNotice(err.message);}};
$('lab-proposal-form').onsubmit=e=>{e.preventDefault();try{labAction('/api/lab/proposals',{target_id:$('lab-target-select').value,kind:$('lab-kind').value,ports:portNumbers($('lab-experiment-ports').value),duration_seconds:Number($('lab-duration').value)});}catch(err){labNotice(err.message);}};
$('lab-pcap-form').onsubmit=async e=>{e.preventDefault();try{const file=$('lab-pcap-file').files[0];if(!file||file.size>2097152)throw new Error('Select a capture of at most 2 MiB.');const bytes=new Uint8Array(await file.arrayBuffer());let binary='';for(let i=0;i<bytes.length;i+=8192)binary+=String.fromCharCode(...bytes.subarray(i,i+8192));const summary=await labAction('/api/lab/capture/analyze',{data_base64:btoa(binary),authorization:$('lab-pcap-consent').value});if(summary)$('lab-pcap-summary').textContent=JSON.stringify(summary,null,2);}catch(err){labNotice(err.message);}};
setInterval(()=>{if(!$('lab-view').hidden)refreshLab().catch(e=>labNotice(e.message));},1500);

// A still-running v0.3 process must not advertise v0.4 routes before an approved restart.
function labVersionGuard(version){$('laboratory').hidden=!String(version||'').startsWith('0.4.');}
labVersionGuard(window.mycyberaiServerVersion);
window.addEventListener('mycyberai-status',event=>labVersionGuard(event.detail.version));
