'use strict';
let intelData=null;
const intelNotice=text=>{$('intel-notice').textContent=text||'';};
const stamp=value=>value?new Date(value*1000).toLocaleString():'Not yet';
function intelItem(title,subtitle,body){const row=el('div',undefined,'intel-item');row.append(el('strong',title));if(subtitle)row.append(el('small',subtitle));if(body)row.append(el('p',body));return row;}
function citation(parent,url){try{const parsed=new URL(url);if(parsed.protocol!=='https:')return;const a=el('a','Official source');a.href=parsed.href;a.target='_blank';a.rel='noopener noreferrer';parent.append(a);}catch{}}
async function refreshIntelligence(){
  intelData=await api('/api/intelligence/dashboard');renderIntelligence();
}
function renderIntelligence(){
  const d=intelData,killed=d.policy.kill_switch;
  $('intel-kill').textContent=killed?'Resume research':'Stop all research';
  $('intel-policy').textContent=`${killed?'STOPPED':'Active'} | Online metadata: ${d.online?'enabled':'disabled (set MYCYBERAI_RESEARCH_ONLINE=1 and restart to enable)'} | Maximum 2 hours and 10 experiments per session | No scans, commands, installs, or model-controlled permissions.`;
  if(d.runtime)$('intel-policy').textContent+=` Scheduler: ${d.runtime.scheduler_enabled?'configured enabled':'disabled'}; scheduler task ${d.runtime.scheduler_task_running?'running':'stopped'}; worker ${d.runtime.worker_task_running?'running':'stopped'}; queue ${d.runtime.queue_paused?'paused':'not paused'}; collection ${d.runtime.collection_liveness}. Stored feed success does not prove freshness.`;
  $('intel-sync').disabled=killed||!d.online;$('intel-updates').disabled=killed||!d.online;
  $('intel-job-form').querySelector('button').disabled=killed;
  $('intel-jobs').replaceChildren();
  for(const j of d.jobs){const row=intelItem(`${j.kind} / ${j.status}`,`${stamp(j.created_at)} | ${j.experiments}/${j.max_experiments} experiments | ${j.recoveries} recoveries`,j.detail||j.topic||'Waiting for worker');
    if(j.deadline)row.append(el('small',`Deadline: ${stamp(j.deadline)}`));
    const details=el('details'),summary=el('summary','Experiment results');details.append(summary);details.ontoggle=async()=>{if(!details.open||details.dataset.loaded)return;try{const job=await api(`/api/intelligence/jobs/${j.id}`);for(const r of job.results)details.append(el('p',`${r.target}: ${r.result}`));if(!job.results.length)details.append(el('p','No completed experiments yet.'));details.dataset.loaded='1';}catch(e){intelNotice(e.message);}};row.append(details);
    if(['queued','running'].includes(j.status)){const b=el('button','Cancel job');b.onclick=()=>intelAction(`/api/intelligence/jobs/${j.id}/cancel`,{});row.append(b);}$('intel-jobs').append(row);}
  if(!d.jobs.length)$('intel-jobs').append(el('p','No research jobs yet.'));
  $('intel-feeds').replaceChildren();for(const f of d.feeds){const row=intelItem(`${f.source} / ${f.status}`,`Last success: ${stamp(f.last_success)}`,f.detail||'No data fetched.');row.append(el('small',`Last attempt: ${stamp(f.last_attempt)} | Next refresh: ${stamp(f.next_due)} | Last batch: ${f.records} records`));$('intel-feeds').append(row);}
  const digest=d.digest;$('intel-digest').replaceChildren(el('strong',digest.day),el('p',digest.summary),el('p',digest.caution,'lesson-help'));
  for(const recommendation of digest.recommendations){const row=intelItem(recommendation.title,'Beginner lesson',recommendation.explanation);const b=el('button','Learn with Teacher Mode');b.onclick=()=>{if(running){intelNotice('Wait for the current chat response first.');return;}$('new').click();$('mode').value='teacher';hint();$('prompt').value=recommendation.prompt;showChat();$('prompt').focus();};row.append(b);$('intel-digest').append(row);}
  for(const url of digest.citations.slice(0,5))citation($('intel-digest'),url);
  $('intel-system').replaceChildren(el('p',d.kali.note,'simulation-label'));
  for(const t of d.kali.tools)$('intel-system').append(el('small',`${t.id}: ${t.version} (simulated)`));
  for(const u of d.updates){const row=intelItem(u.component,`Checked: ${stamp(u.checked_at)}`,`${u.installed||'Unknown installed version'} -> ${u.available||u.status}. ${u.update_available===true?'Update reported available. ':''}${u.note||''}`);if(u.citation)citation(row,u.citation);$('intel-system').append(row);}
  if(!d.updates.length)$('intel-system').append(el('p','No update check yet. Metadata checks never install anything.'));
  $('intel-findings').replaceChildren();for(const f of d.findings){const row=el('details',undefined,'intel-item');row.append(el('summary',`${f.cve} / ${f.source}`),el('p',f.content),el('small',`Published: ${f.published_at||'Unknown'} | Modified: ${f.modified_at||'Unknown'} | Retrieved: ${stamp(f.fetched_at)}`));citation(row,f.citation);$('intel-findings').append(row);}
  if(!d.findings.length)$('intel-findings').append(el('p','No cached source findings yet.'));
  renderIntelMemory();
}
function renderIntelMemory(){if(!intelData)return;const filter=$('intel-memory-kind').value;$('intel-memory').replaceChildren();for(const m of intelData.memory.filter(m=>filter==='all'||filter===m.kind)){const row=el('details',undefined,'intel-item');row.append(el('summary',`${m.kind} / ${m.cve}`),el('p',m.content),el('small',`${m.provenance} | ${stamp(m.created_at)}`));for(const url of JSON.parse(m.citations))citation(row,url);$('intel-memory').append(row);}if(!$('intel-memory').children.length)$('intel-memory').append(el('p','No records in this category.'));}
async function intelAction(path,body){try{intelNotice();await api(path,{method:'POST',body:JSON.stringify(body)});await refreshIntelligence();}catch(e){intelNotice(e.message);}}
$('intelligence').onclick=async()=>{$('lab-view').hidden=true;$('explorer-view').hidden=true;$('chat-view').hidden=true;$('catalog-view').hidden=true;$('intelligence-view').hidden=false;document.body.classList.remove('sidebar-open');try{await refreshIntelligence();}catch(e){intelNotice(e.message);}};
$('intel-back').onclick=showChat;$('intel-refresh').onclick=()=>refreshIntelligence().catch(e=>intelNotice(e.message));
$('intel-sync').onclick=()=>intelAction('/api/intelligence/jobs',{kind:'feed_sync'});
$('intel-updates').onclick=()=>intelAction('/api/intelligence/jobs',{kind:'update_check'});
$('intel-kill').onclick=()=>intelAction('/api/intelligence/kill-switch',{enabled:!intelData?.policy.kill_switch});
$('intel-job-form').onsubmit=e=>{e.preventDefault();intelAction('/api/intelligence/jobs',{kind:'review',topic:$('intel-topic').value,max_seconds:Number($('intel-duration').value)*60,max_experiments:Number($('intel-cap').value)});};
$('intel-memory-kind').onchange=renderIntelMemory;
setInterval(()=>{if(!$('intelligence-view').hidden)refreshIntelligence().catch(e=>intelNotice(e.message));},5000);
