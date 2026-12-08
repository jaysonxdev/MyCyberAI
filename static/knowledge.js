'use strict';
let knowledgeOffset=0,knowledgeStatus=null,knowledgeEntry=null,knowledgeSearchTimer;
const knowledgeNotice=text=>{$('knowledge-notice').textContent=text||'';};
async function knowledgeRefreshStatus(){
  knowledgeStatus=await api('/api/knowledge/status');const s=knowledgeStatus.ssh,i=knowledgeStatus.inventory;
  $('knowledge-status').textContent=`SSH: ${s.enabled?(s.connected?'verified read session':'not connected'):'disabled'} / ${s.diagnostic} | Inventory: ${i.status}, ${i.offset} packages collected | ${i.packages} catalog entries, ${i.documents} source revisions. ${i.detail}`;
  $('knowledge-connect').disabled=!s.enabled||knowledgeStatus.kill_switch;
  $('knowledge-inventory').disabled=!s.connected||i.status==='running'||knowledgeStatus.kill_switch;
  $('knowledge-restart').disabled=$('knowledge-inventory').disabled;
  $('knowledge-index').disabled=knowledgeStatus.kill_switch;
  $('knowledge-audit').replaceChildren();for(const a of i.audit)$('knowledge-audit').append(el('p',`${stamp(a.at)} / ${a.operation} / ${a.result}`));
}
async function knowledgeSearch(){
  const query=new URLSearchParams({q:$('knowledge-search').value,category:$('knowledge-category').value,installed:$('knowledge-installed').value,offset:String(knowledgeOffset)});
  const data=await api('/api/knowledge/tools?'+query);const category=$('knowledge-category').value;
  $('knowledge-category').replaceChildren(el('option','All categories'));$('knowledge-category').firstChild.value='';
  for(const name of data.categories){const o=el('option',name);o.value=name;$('knowledge-category').append(o);}$('knowledge-category').value=category;
  $('knowledge-count').textContent=`${data.total} matching entries. Installation status is based on the last complete SSH snapshot.`;
  $('knowledge-list').replaceChildren();for(const item of data.entries){const b=el('button',item.package);b.append(el('small',`${item.category} / ${item.installed} / ${item.version||'version unknown'}`));b.onclick=()=>knowledgeLoad(item.package).catch(e=>knowledgeNotice(e.message));$('knowledge-list').append(b);}
  if(!data.entries.length)$('knowledge-list').append(el('p','No matches. Read the official index or collect the restricted inventory to expand the catalog.'));
  $('knowledge-prev').disabled=knowledgeOffset===0;$('knowledge-next').disabled=knowledgeOffset+data.entries.length>=data.total;
}
async function knowledgeLoad(packageName){knowledgeEntry=await api('/api/knowledge/tools/'+encodeURIComponent(packageName));knowledgeRenderEntry();}
function knowledgeRenderEntry(){
  const d=knowledgeEntry,box=$('knowledge-entry');box.replaceChildren(el('span','DOCUMENTED METADATA / UNTRUSTED SOURCE CLAIMS','eyebrow'),el('h2',d.package),el('p',`${d.installed} | ${d.version||'Unknown version'} | ${d.category}`),el('p',d.summary||'No package summary retrieved. Read cited documentation before drawing conclusions.'));
  box.append(el('small',d.metadata_provenance,'lesson-help'),el('p','Executable file names: '+(d.executables.join(', ')||'Not discovered yet.')));
  const version=el('button','Read installed package version');version.disabled=!knowledgeStatus?.ssh.connected;version.onclick=async()=>{try{const r=await api(`/api/knowledge/tools/${encodeURIComponent(d.package)}/version`,{method:'POST'});knowledgeNotice(`Package version: ${r.version}. Source: ${r.source}. No tool was executed.`);}catch(e){knowledgeNotice(e.message);}};box.append(version);
  box.append(el('h3','Learning guidance (editorial template)'));const select=el('select');select.id='knowledge-level';select.setAttribute('aria-label','Explanation level');for(const name of ['beginner','intermediate','advanced']){const o=el('option',name);o.value=name;select.append(o);}const explanation=el('p',d.learning.beginner);select.onchange=()=>{explanation.textContent=d.learning[select.value];};box.append(select,explanation,el('p',d.learning.use_case));
  const terms=el('details');terms.append(el('summary','Terminology'));for(const [term,meaning] of Object.entries(d.learning.terminology))terms.append(el('p',`${term}: ${meaning}`));box.append(terms,el('h3','Safe syntax-reading example'));const pre=el('pre');pre.append(el('code',d.learning.safe_example));box.append(pre,el('p',d.learning.example_note,'lesson-help'));
  const teach=el('button','Ask Teacher Mode for an AI explanation');teach.onclick=()=>{if(running){knowledgeNotice('Wait for the current response first.');return;}$('new').click();$('mode').value='teacher';$('teaching-level').value=select.value;hint();$('prompt').value=`Explain the tool package ${d.package} using retrieved documentation. Define unfamiliar words and use one safe text-only example. Distinguish source facts from your AI explanation. Ask one comprehension question.`;showChat();$('prompt').focus();};box.append(teach);
  box.append(el('h3','Source documentation'));const fetch=el('button','Read official Kali documentation');fetch.disabled=knowledgeStatus?.kill_switch;fetch.onclick=()=>knowledgeAction(`/api/knowledge/tools/${encodeURIComponent(d.package)}/official-docs`);box.append(fetch);
  for(const source of d.sources){const details=el('details',undefined,'knowledge-source');details.append(el('summary',source.source),el('small',`Version: ${source.source_version} | Retrieved: ${stamp(source.retrieved_at)} | ${source.trust}`));if(source.citation.startsWith('https:'))citation(details,source.citation);const content=el('pre',source.content);details.append(content);box.append(details);}
  if(!d.sources.length)box.append(el('p','No source text ingested yet. Cached guidance is not a verified tool manual.'));
  box.append(el('h3','Installed document locations'));for(const doc of d.documents){const row=el('div',undefined,'knowledge-source');row.append(el('small',doc.path));const b=el('button','Read document text');b.disabled=!knowledgeStatus?.ssh.connected;b.onclick=()=>knowledgeAction(`/api/knowledge/tools/${encodeURIComponent(d.package)}/documents/${doc.id}`);row.append(b);box.append(row);}
}
async function knowledgeAction(path,body){try{knowledgeNotice();const result=await api(path,{method:'POST',...(body!==undefined?{body:JSON.stringify(body)}:{})});knowledgeNotice(result.note||'Read-only request completed.');await knowledgeRefreshStatus();await knowledgeSearch();if(knowledgeEntry)await knowledgeLoad(knowledgeEntry.package);}catch(e){knowledgeNotice(e.message);}}
$('explorer').onclick=async()=>{$('lab-view').hidden=true;$('chat-view').hidden=true;$('catalog-view').hidden=true;$('intelligence-view').hidden=true;$('explorer-view').hidden=false;document.body.classList.remove('sidebar-open');try{await knowledgeRefreshStatus();await knowledgeSearch();}catch(e){knowledgeNotice(e.message);}};
$('explorer-back').onclick=showChat;
$('knowledge-connect').onclick=()=>knowledgeAction('/api/knowledge/connect');$('knowledge-disconnect').onclick=()=>knowledgeAction('/api/knowledge/disconnect');
$('knowledge-inventory').onclick=()=>knowledgeAction('/api/knowledge/inventory',{});$('knowledge-restart').onclick=()=>knowledgeAction('/api/knowledge/inventory',{restart:true});
$('knowledge-index').onclick=()=>knowledgeAction('/api/knowledge/official-index');
$('knowledge-search').oninput=()=>{clearTimeout(knowledgeSearchTimer);knowledgeSearchTimer=setTimeout(()=>{knowledgeOffset=0;knowledgeSearch().catch(e=>knowledgeNotice(e.message));},250);};
for(const id of ['knowledge-category','knowledge-installed'])$(id).onchange=()=>{knowledgeOffset=0;knowledgeSearch().catch(e=>knowledgeNotice(e.message));};
$('knowledge-prev').onclick=()=>{knowledgeOffset=Math.max(0,knowledgeOffset-60);knowledgeSearch().catch(e=>knowledgeNotice(e.message));};$('knowledge-next').onclick=()=>{knowledgeOffset+=60;knowledgeSearch().catch(e=>knowledgeNotice(e.message));};
setInterval(()=>{if(!$('explorer-view').hidden)knowledgeRefreshStatus().catch(e=>knowledgeNotice(e.message));},3000);
