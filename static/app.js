'use strict';
const $ = id => document.getElementById(id);
const chatScroll=createChatScroll($('messages'),$('jump-latest'));
let hasLesson=false;
let streamCompletion=Promise.resolve(),resolveStream=null;
let pendingImages=[];
function renderImageQueue(){
 const queue=$('image-queue');queue.replaceChildren();queue.hidden=!pendingImages.length;$('image-clear').hidden=!pendingImages.length;
 pendingImages.forEach((file,index)=>{
   const chip=document.createElement('span');chip.className='attachment-chip';
   const name=document.createElement('span');name.textContent=file.name;name.title=file.name;
   const remove=document.createElement('button');remove.type='button';remove.textContent='×';
   remove.setAttribute('aria-label','Remove attachment '+file.name);remove.disabled=running;
   remove.onclick=()=>{if(running)return;pendingImages.splice(index,1);renderImageQueue();};
   chip.append(name,remove);queue.append(chip);
 });
}
function resizeComposer(){
 const input=$('prompt');input.style.height='auto';
 input.style.height=Math.min(160,Math.max(26,input.scrollHeight))+'px';
 input.style.overflowY=input.scrollHeight>160?'auto':'hidden';
}
function queueImages(files){
 if(running)return;
 for(const file of files){if(!['image/png','image/jpeg','image/webp'].includes(file.type)||file.size>4194304){notice('Use PNG, JPEG or WebP up to4MiB.');continue;}if(pendingImages.length>=3){notice('Maximum3 images per message.');break;}pendingImages.push(file);}
 renderImageQueue();
}
function clearImages(){pendingImages=[];renderImageQueue();}
function imageHistory(body,ids){for(const id of ids||[]){const img=el('img');img.src=`/api/conversations/${current}/images/${encodeURIComponent(id)}`;img.alt='Attached screenshot (untrusted visual evidence)';img.className='chat-image';body.append(img);}}

let pendingAction='ask', renderFrame=null, latestRender=null;
let current = null, running = false, controller = null, tools = [], savedDepth = 'advanced', savedExplanation='deep', savedLevel = 'intermediate', activeLesson = null, lessonStep = 0, lessonAnswers = [];
// Classic scripts share one global scope. kali-curriculum.js owns STUDY_LABEL.
const catalogStudyLabel={not_opened:'Not opened',opened:'Opened',walkthrough_marked:'Walkthrough marked'};
const el = (tag, text, cls) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (cls) n.className = cls; return n; };
function inline(parent, text) {
  const re = /(`[^`]+`|\*\*[^*]+\*\*|\[[^\]]+\]\(https?:\/\/[^\s)]+\))/g;
  let end = 0;
  for (const m of text.matchAll(re)) {
    parent.append(document.createTextNode(text.slice(end, m.index)));
    const value = m[0];
    if (value.startsWith('`')) parent.append(el('code', value.slice(1,-1)));
    else if (value.startsWith('**')) parent.append(el('strong', value.slice(2,-2)));
    else { const split = value.indexOf(']('), a = el('a', value.slice(1,split)); a.href = value.slice(split+2,-1); a.target = '_blank'; a.rel = 'noopener noreferrer'; parent.append(a); }
    end = m.index + value.length;
  }
  parent.append(document.createTextNode(text.slice(end)));
}
// Deliberately small Markdown subset. Raw HTML is always rendered as text.
function markdown(target, text) {
  if ($('mode').value==='serious' && target.closest('.assistant')) return seriousMarkdown(target,text);
  plainMarkdown(target,text);
}
function seriousMarkdown(target,text) {
  const opened=new Set([...target.querySelectorAll('details[open]')].map(n=>n.querySelector('summary').textContent));target.replaceChildren();let title=null,lines=[],inCode=false,fenceMarker=null;
  const flush=()=>{if(!lines.length&&!title)return;const content=el('div');plainMarkdown(content,lines.join('\n'));if(title){const section=el('details',undefined,'technical-section');section.open=opened.has(title);section.append(el('summary',title),content);target.append(section);}else target.append(content);lines=[];};
  for(const line of text.split('\n')){const fence=line.match(/^ {0,3}(`{3,}|~{3,})/);if(fence){if(!inCode){inCode=true;fenceMarker=fence[1];}else if(fence[1][0]===fenceMarker[0]&&fence[1].length>=fenceMarker.length&&new RegExp('^ {0,3}'+fenceMarker[0]+'{'+fenceMarker.length+',}\\s*$').test(line)){inCode=false;fenceMarker=null;}}const h=!inCode&&line.match(/^#{1,3}\s+(Attack mechanics|Laboratory procedure|Evidence|Detection and defense|Technical references)\s*$/i);if(h){flush();title=h[1];}else lines.push(line);}
  flush();
}
function plainMarkdown(target, text) { window.SafeMarkdown.render(target,text); }

async function api(path, options={}) {
  const r=await fetch(path,{...options,headers:{'Content-Type':'application/json',...options.headers}});
  if (!r.ok) { let data={}; try {data=await r.json();} catch {} throw new Error(typeof data.detail==='string'?data.detail:`Request failed (${r.status})`); }
  return r.json();
}
function notice(text='') {$('notice').textContent=text;}
function showChat() {$('lab-view').hidden=true;$('explorer-view').hidden=true;$('intelligence-view').hidden=true;$('chat-view').hidden=false;$('catalog-view').hidden=true;document.body.classList.remove('sidebar-open');}
function welcome() {
  const box=el('div',undefined,'welcome');box.append(el('span','LEARN. INVESTIGATE. UNDERSTAND.','eyebrow'),el('h1',$('mode').value==='serious'?'Offensive Security Lab.':'Your local cybersecurity companion.'),el('p',$('mode').value==='serious'?'Study attack mechanics, reproducible lab methods and defensive evidence. Real execution requires separate authorization and runner acceptance.':'Explore security with a patient teacher or a technical research partner. Your conversations and model stay on this computer.'));
  const grid=el('div',undefined,'suggestions');
  for (const [title,sub,prompt] of [['Understand the fundamentals','Networking & defense','Explain how TCP connections work, then check my understanding.'],['Practice with a quiz','One question at a time','Quiz me on Linux permissions, one question at a time.'],['Explore a research question','Technical depth & evidence','Explain a safe static malware analysis workflow in an isolated lab.'],['Build a learning path','Guided, practical lessons','Create a beginner learning path for digital forensics.']]) { const b=el('button',title);b.append(el('small',sub));b.onclick=()=>{$('prompt').value=prompt;$('prompt').focus();};grid.append(b); }
  box.append(grid);$('messages').replaceChildren(box);
}
function bubble(role,content,status='complete',finish='stop',model=null) {
  const box=el('article',undefined,'message '+role);box.append(el('div',role==='user'?'YOU':model||'MYCYBERAI','message-label'));const body=el('div',undefined,'message-body');box.append(body);markdown(body,content);if(status!=='complete')box.append(el('div',`Response ${status}. You can send another message.`,'message-status'));if(finish==='length')box.append(el('div','Length limit reached. Continue lesson resumes the explanation.','message-status'));$('messages').append(box);return body;
}
async function sessions() {
  const data=await api('/api/conversations');$('sessions').replaceChildren();
  if (!data.length) $('sessions').append(el('small','Your chats will appear here.'));
  for (const s of data) {
    const item=conversationActions(s,{open:id=>load(id).catch(e=>notice(e.message)),rename:renameConversation,delete:deleteConversation});
    item.open.classList.toggle('active',s.id===current);item.open.disabled=running;
    item.open.append(el('small',s.mode==='teacher'?`Teacher / ${s.teaching_level||'beginner'}`:s.mode));
    $('sessions').append(item.row);
  }
}
async function load(id) {
  if(running)return;clearImages();const data=await api('/api/conversations/'+id);chatScroll.switchTo(id);current=id;hasLesson=data.messages.some(m=>m.role==='assistant'&&m.status==='complete');$('heading').textContent=data.title;$('mode').value=data.mode;$('teaching-level').value=data.teaching_level || 'beginner';savedLevel=$('teaching-level').value;$('technical-depth').value=data.technical_depth||'advanced';savedDepth=$('technical-depth').value;$('explanation-depth').value=data.explanation_depth||'deep';savedExplanation=$('explanation-depth').value;$('mode').disabled=true;$('rename').disabled=false;hint();$('messages').replaceChildren();if(!data.messages.length)welcome();else for(const m of data.messages){const body=bubble(m.role,m.content,m.status,m.finish_reason,m.model);imageHistory(body,m.images);for(const demo of m.demonstrations||[])ChatDemonstrations.mount(body.parentElement,demo,id,()=>chatScroll.changed());for(const lesson of m.live_lessons||[])window.LiveTeacherUI?.mount(body.parentElement,lesson,id,()=>chatScroll.changed());if(m.accuracy&&window.AccuracyUI){const note=AccuracyUI.render(body.parentElement,m.accuracy,document);if(note)body.parentElement.append(note);}}setRunning(false);showChat();await sessions();scroll();
}
function hint() {const teacher=$('mode').value==='teacher',serious=$('mode').value==='serious';document.body.classList.toggle('serious-mode',serious);$('technical-depth').hidden=!serious;$('depth-label').hidden=!serious;$('teaching-level').hidden=!teacher;$('level-label').hidden=!teacher;$('tutor-shortcuts').hidden=!teacher;$('mode-hint').textContent=serious?'Evidence-driven advanced study / Depth never changes lab permissions':$('mode').value==='teacher'?'Use x.x for a one-turn, very simple explanation from the beginning':'Technical analysis, hypotheses & reproducible lab methods';}
function scroll() {chatScroll.changed();}
function setRunning(value) {running=value;$('image-attach').disabled=value;$('image-picker').disabled=value;$('image-clear').disabled=value;renderImageQueue();$('send').disabled=value;$('new').disabled=value;$('rename').disabled=value||!current;$('stop').hidden=!value;$('mode').disabled=value||!!current;$('tools').disabled=value;$('teaching-level').disabled=value;$('technical-depth').disabled=value;$('explanation-depth').disabled=value;for(const b of document.querySelectorAll('[data-navigation]'))b.disabled=value||!current||!hasLesson;for(const b of $('tutor-shortcuts').querySelectorAll('button'))b.disabled=value;for(const b of $('sessions').querySelectorAll('.conversation-open'))b.disabled=value;}
async function status() {try {const s=await api('/api/status');$('composer-status').textContent=s.model+' ? '+(s.status==='ready'?'Ready':'Offline');$('composer-status').title=$('composer-status').textContent;window.mycyberaiServerVersion=s.version;window.mycyberaiSeriousEnabled=!!s.serious_mode;const seriousOption=$('mode').querySelector('[value=serious]');seriousOption.hidden=!s.serious_mode;seriousOption.disabled=!s.serious_mode;document.querySelector('.version').textContent='v'+s.version.split('.').slice(0,2).join('.');window.dispatchEvent(new CustomEvent('mycyberai-status',{detail:s}));$('status-text').textContent=`${s.model} · ${s.status==='ready'?'Ready':s.status==='model_missing'?'Model missing':'Offline'}`;$('status').classList.toggle('offline',s.status!=='ready');}catch{$('status-text').textContent='Server unavailable';$('status').classList.add('offline');}}
$('composer').onsubmit=async e=>{
  e.preventDefault();const message=$('prompt').value.trim()||(pendingImages.length?'Describe the attached image evidence and explain any visible errors.':'');if(!message||running)return;notice();streamCompletion=new Promise(resolve=>{resolveStream=resolve;});setRunning(true);let body,content='',done=false,streamError=false,failureMessage='';
  try {
    if(!current){const c=await api('/api/conversations',{method:'POST',body:JSON.stringify({mode:$('mode').value,teaching_level:$('teaching-level').value,technical_depth:$('technical-depth').value,explanation_depth:$('explanation-depth').value})});current=c.id;chatScroll.switchTo(current);$('messages').replaceChildren();}
    showChat();
    controller=new AbortController();
    const imageIds=[];
    for(const file of pendingImages){const upload=await fetch(`/api/conversations/${current}/images`,{method:'POST',body:file,signal:controller.signal});const data=await upload.json();if(!upload.ok)throw Error(data.detail||'Image rejected');imageIds.push(data.id);}
    const response=await fetch(`/api/conversations/${current}/messages`,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({message,action:pendingAction,images:imageIds}),signal:controller.signal});
    if(!response.ok){const d=await response.json();throw new Error(typeof d.detail==='string'?d.detail:'Message rejected');}
    if($('messages').querySelector('.welcome'))$('messages').replaceChildren();
    imageHistory(bubble('user',message),imageIds);clearImages();$('prompt').value='';resizeComposer();body=bubble('assistant','Thinking…');scroll();
    const reader=response.body.getReader(),decoder=new TextDecoder();let buffer='', answerModel=null;
    function process(line){if(!line.trim())return;const event=JSON.parse(line);if(event.type==='start')answerModel=event.model;if(event.type==='live_teacher')window.LiveTeacherUI?.mount(body.parentElement,event.session,current,()=>chatScroll.changed());if(event.type==='demonstration')ChatDemonstrations.mount(body.parentElement,event.session,current,()=>chatScroll.changed());if(event.type==='token'){content+=event.content;latestRender=()=>{chatScroll.mutate(()=>markdown(body,content));scroll();};if(!renderFrame)renderFrame=requestAnimationFrame(()=>{renderFrame=null;latestRender?.();});}if(event.type==='error'){streamError=true;failureMessage=event.message;notice(event.message);}if(event.type==='done'){done=true;if(answerModel&&content)body.previousElementSibling.textContent=answerModel;if(event.continuation_available)notice('This response reached its length limit. Continue lesson resumes it; no tools were run.');if(event.accuracy&&window.AccuracyUI){const note=AccuracyUI.render(body.parentElement,event.accuracy,document);if(note){body.parentElement.append(note);if(AccuracyUI.isFlagged(event.accuracy))notice(AccuracyUI.summary(event.accuracy));chatScroll.changed();}}}}
    while(true){const r=await reader.read();buffer+=decoder.decode(r.value||new Uint8Array(),{stream:!r.done});let pos;while((pos=buffer.indexOf('\n'))>=0){process(buffer.slice(0,pos));buffer=buffer.slice(pos+1);}if(r.done)break;}if(buffer.trim())process(buffer);
    if(!done&&!streamError)throw new Error('Response interrupted. Your partial response is saved.');
    if(!content)markdown(body,streamError?(failureMessage||'Inference failed; no response available.'):'The model returned an empty response.');
  }catch(err){controller?.abort();notice(err.name==='AbortError'?'Generation stopped. Partial output is saved.':err.message);if(body&&!content)markdown(body,'Response interrupted.');}
  finally {pendingAction='ask';if(renderFrame){cancelAnimationFrame(renderFrame);renderFrame=null;}latestRender?.();latestRender=null;controller=null;setRunning(false);await sessions().catch(e=>notice(e.message));if(current){try{const c=await api('/api/conversations/'+current);$('heading').textContent=c.title;hasLesson=c.messages.some(m=>m.role==='assistant'&&m.status==='complete');setRunning(false);}catch{}}status();if(chatScroll.isFollowing())$('prompt').focus({preventScroll:true});resolveStream?.();resolveStream=null;}
};
$('prompt').onkeydown=e=>{if(e.key==='Enter'&&!e.shiftKey&&!e.isComposing){e.preventDefault();$('composer').requestSubmit();}};
$('stop').onclick=()=>controller?.abort();
$('new').onclick=()=>{if(running)return;clearImages();$('prompt').value='';resizeComposer();chatScroll.switchTo(null);current=null;hasLesson=false;for(const b of document.querySelectorAll('[data-navigation]'))b.disabled=true;$('explanation-depth').value='deep';savedExplanation='deep';$('technical-depth').value='advanced';savedDepth='advanced';$('teaching-level').value='intermediate';savedLevel='intermediate';hint();$('heading').textContent='Security starts with understanding';$('mode').disabled=false;$('rename').disabled=true;notice();showChat();welcome();sessions().catch(e=>notice(e.message));$('prompt').focus();};
$('mode').onchange=()=>{hint();if(!current)welcome();};
$('technical-depth').onchange=async()=>{
 const depth=$('technical-depth').value;if(!current){savedDepth=depth;return;}
 setRunning(true);notice();try{const c=await api(`/api/conversations/${current}/depth`,{method:'PATCH',body:JSON.stringify({technical_depth:depth})});savedDepth=c.technical_depth;await sessions();}catch(e){$('technical-depth').value=savedDepth;notice(e.message);}finally{setRunning(false);}
};
$('teaching-level').onchange=async()=>{
  const level=$('teaching-level').value;
  if(!current){savedLevel=level;return;}
  setRunning(true);notice();
  try{const c=await api(`/api/conversations/${current}/level`,{method:'PATCH',body:JSON.stringify({teaching_level:level})});savedLevel=c.teaching_level;notice(`Teaching level changed to ${level}.`);await sessions();}
  catch(e){$('teaching-level').value=savedLevel;notice(e.message);}
  finally{setRunning(false);}
};
for(const button of $('tutor-shortcuts').querySelectorAll('button'))button.onclick=()=>{if(running)return;$('prompt').value=button.dataset.command;$('composer').requestSubmit();};
$('rename').onclick=async()=>{if(!current||running)return;const title=window.prompt('Conversation title (up to 80 characters)',$('heading').textContent);if(title===null)return;try{await api('/api/conversations/'+current,{method:'PATCH',body:JSON.stringify({title})});await load(current);}catch(e){notice(e.message);}};
$('menu').onclick=()=>document.body.classList.toggle('sidebar-open');
$('status').onclick=status;
function renderTools() {const filter=$('tool-search').value.toLowerCase();$('tool-cards').replaceChildren();for(const t of tools.filter(t=>`${t.name} ${t.category} ${t.description}`.toLowerCase().includes(filter))){const card=el('article',undefined,'tool-card');card.append(el('span',t.category.toUpperCase(),'eyebrow'),el('h2',t.name),el('p',t.description));const pre=el('pre');pre.append(el('code',t.example));card.append(pre);const link=el('a','Read documentation ↗');link.href=t.docs;link.target='_blank';link.rel='noopener noreferrer';card.append(link);const learn=el('button','Learn step by step');learn.onclick=()=>openLesson(t.id).catch(e=>notice(e.message));card.append(learn);$('tool-cards').append(card);}if(!$('tool-cards').children.length)$('tool-cards').append(el('p','No matching tools.'));}
$('tools').onclick=async()=>{try{$('lab-view').hidden=true;tools=(await api('/api/tools')).tools;renderTools();$('explorer-view').hidden=true;$('intelligence-view').hidden=true;$('chat-view').hidden=true;$('catalog-view').hidden=false;document.body.classList.remove('sidebar-open');}catch(e){notice(e.message);}};
$('back').onclick=showChat;$('tool-search').oninput=renderTools;
hint();welcome();$('rename').disabled=true;sessions().catch(e=>notice(e.message));status();setInterval(status,30000);

async function attachStudy(lesson){
  lesson.study=null;lesson.savedNotes=[];
  try{
    const progress=await api('/api/learning/progress');
    if(progress.execution_enabled!==false||progress.graded!==false||progress.mastery_claimed!==false||progress.native_execution===true)throw Error('Progress refused: notes are not a grade and nothing may execute.');
    if(typeof progress.study_meaning==='string'&&!progress.study_meaning.includes('not a grade'))throw Error('Progress refused: the reading log must say it is not a grade.');
    const row=(progress.tools||[]).find(item=>item.tool_id===lesson.tool_id);
    if(row){
      if(row.mastery!==false||row.graded!==false||!catalogStudyLabel[row.study_status])throw Error('Progress refused: unknown study status.');
      lesson.study=row;
    }
    const notes=await api('/api/learning/notes?tool_id='+encodeURIComponent(lesson.tool_id)+'&limit=50');
    if(notes.execution_enabled!==false||notes.graded!==false)throw Error('Notes refused: they are not a grade and nothing may execute.');
    const saved=[];
    for(const note of notes.notes||[]){
      if(note.graded!==false||note.execution_enabled!==false)throw Error('A study note was marked as a grade or as executable.');
      if(note.source==='catalog_lesson')saved.push(note);
    }
    lesson.savedNotes=saved;
  }catch(e){notice(e.message);}
}
async function openLesson(id){
  activeLesson=await api(`/api/tools/${id}/lesson`);lessonStep=0;lessonAnswers=[];await attachStudy(activeLesson);renderLesson();$('tool-lesson').scrollIntoView({block:'start',behavior:'smooth'});
}
function renderLesson(){
  const panel=$('tool-lesson'), section=activeLesson.sections[lessonStep];panel.hidden=false;panel.replaceChildren();
  panel.append(el('span',`${activeLesson.name} / Step ${lessonStep+1} of ${activeLesson.sections.length}`,'eyebrow'),el('h2',section.title),el('p','SIMULATION ONLY: no commands run, no real files or systems accessed.','simulation-label'),el('p',section.text));
  if(activeLesson.curriculum&&activeLesson.curriculum.execution_enabled===false)panel.append(el('p',`Curriculum risk placeholder: ${activeLesson.curriculum.risk_class}. Simulated lesson; nothing runs.`,'lesson-help'));
  if(activeLesson.study){const label=catalogStudyLabel[activeLesson.study.study_status];panel.append(el('p',`Simulated lesson: ${label}. ${activeLesson.study.open_count} open${activeLesson.study.open_count===1?'':'s'}, ${activeLesson.study.notes} study note${activeLesson.study.notes===1?'':'s'}. This reading log is study history, not a grade, not mastery, and not permission.`,'lesson-help'));}
  if(section.code){panel.append(el('p',section.label,'simulation-label'));const pre=el('pre');pre.append(el('code',section.code));panel.append(pre);}
  const label=el('label',section.question);label.htmlFor='lesson-answer';const answer=el('textarea');answer.id='lesson-answer';answer.rows=2;answer.maxLength=2000;answer.placeholder='Try an answer in your own words, or write what is unclear.';answer.value=lessonAnswers[lessonStep]||'';
  panel.append(label,answer,el('p','Think about one question before continuing. Save note to history keeps the text in this app\'s local database. Notes are not graded, and nothing is executed.','lesson-help'));
  const stepNotes=(activeLesson.savedNotes||[]).filter(note=>note.section_index===lessonStep);
  if(stepNotes.length){panel.append(el('p','Notes you saved on this step. They are not graded.','lesson-help'));for(const note of stepNotes)panel.append(el('p',note.note));}
  const actions=el('div',undefined,'lesson-actions'),prev=el('button','Previous'),next=el('button','Next step'),discuss=el('button','Discuss with tutor'),save=el('button','Save note to history'),close=el('button','Close lesson');
  const saved=el('p','','lesson-help');saved.id='lesson-note-status';
  save.type='button';save.onclick=async()=>{const text=answer.value.trim();if(!text){saved.textContent='Write a note before saving. Notes are not graded.';return;}try{const row=await api('/api/learning/notes',{method:'POST',body:JSON.stringify({tool_id:activeLesson.tool_id,source:'catalog_lesson',section_index:lessonStep,note:text})});if(row.execution_enabled!==false||row.graded!==false)throw Error('Saved note was not marked as study-only.');activeLesson.savedNotes=[row,...(activeLesson.savedNotes||[])];saved.textContent=`Saved note ${row.id} for this step. This is study history, not a grade, not mastery, and not permission. Nothing was executed.`;if(typeof refreshCatalogOverview==='function'){try{await refreshCatalogOverview();}catch(e){notice(e.message);}}}catch(e){saved.textContent=e.message;}};
  prev.disabled=lessonStep===0;prev.onclick=()=>{lessonAnswers[lessonStep]=answer.value;lessonStep--;renderLesson();};
  next.disabled=!answer.value.trim();next.hidden=lessonStep===activeLesson.sections.length-1;next.onclick=()=>{lessonAnswers[lessonStep]=answer.value;lessonStep++;renderLesson();};
  answer.oninput=()=>{lessonAnswers[lessonStep]=answer.value;next.disabled=!answer.value.trim();};
  discuss.onclick=()=>{
    if(running)return;
    if($('mode').value!=='teacher'){$('new').click();$('mode').value='teacher';hint();}
    const evidence=activeLesson.sections.filter(s=>s.code).map(s=>`${s.label}:\n${s.code}`).join('\n');
    $('prompt').value=`Help me with ${activeLesson.name}: ${section.title}. Stay on this one step. All results below are fictional simulations; do not run commands.\n${section.text}\n${evidence}\nQuestion: ${section.question}\nMy answer or confusion: ${answer.value.trim()||'Please explain this step more simply.'}`;
    showChat();$('prompt').focus();notice('Lesson question prepared. Press Send to discuss it with your tutor.');
  };
  close.onclick=()=>{panel.hidden=true;};
  if(typeof openCurriculum==='function'){const jump=el('button','Open simulated lesson');jump.type='button';jump.onclick=async()=>{try{await $('explorer').onclick();await openCurriculum(activeLesson.tool_id);}catch(e){notice(e.message);}};actions.append(jump);}
  actions.append(prev,next,save,discuss,close);panel.append(saved,actions);
}

$('explanation-depth').onchange=async()=>{const value=$('explanation-depth').value;if(!current){savedExplanation=value;return;}setRunning(true);try{const c=await api(`/api/conversations/${current}/explanation-depth`,{method:'PATCH',body:JSON.stringify({explanation_depth:value})});savedExplanation=c.explanation_depth;}catch(e){$('explanation-depth').value=savedExplanation;notice(e.message);}finally{setRunning(false);}};
for(const button of document.querySelectorAll('[data-navigation]')){button.disabled=!current||!hasLesson;button.onclick=()=>{if(running||!current)return;pendingAction=button.dataset.navigation;$('prompt').value={continue:'Continue lesson',next:'Next chapter',previous:'Previous chapter'}[pendingAction];$('composer').requestSubmit();};}

$('image-picker').onchange=e=>{queueImages(e.target.files);e.target.value='';};
$('image-clear').onclick=clearImages;
$('composer').addEventListener('dragover',e=>e.preventDefault());
$('composer').addEventListener('drop',e=>{e.preventDefault();queueImages(e.dataTransfer.files);});
$('prompt').addEventListener('paste',e=>{const files=[...e.clipboardData.items].filter(i=>i.kind==='file').map(i=>i.getAsFile()).filter(Boolean);if(files.length){e.preventDefault();queueImages(files);}});
fetch('/api/vision/status').then(r=>r.json()).then(s=>{$('vision-status').textContent=`Vision: ${s.model} ? ${s.available&&s.decoder_available?'ready':'model or decoder unavailable'}`;}).catch(()=>{$('vision-status').textContent='Vision status unavailable';});

$('image-attach').onclick=()=>{if(!running)$('image-picker').click();};
$('prompt').addEventListener('input',resizeComposer);
resizeComposer();

$('prompt').addEventListener('focus',resizeComposer);
$('composer-info').addEventListener('keydown',event=>{if(event.key==='Escape'){$('composer-info').open=false;$('composer-info').querySelector('summary').focus();}});

async function renameConversation(conversation){
 const title=window.prompt('Rename conversation',conversation.title);if(title===null)return;
 try{await api('/api/conversations/'+conversation.id,{method:'PATCH',body:JSON.stringify({title})});if(current===conversation.id)$('heading').textContent=title;await sessions();}catch(e){notice('Rename failed: '+e.message);}
}
async function deleteConversation(conversation){
 if(!window.confirm(`Permanently delete "${conversation.title}" and its messages and images? This cannot be undone.`))return;
 try{
  if(current===conversation.id&&running){
    controller?.abort();let timer;
    try{await Promise.race([streamCompletion,new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('Stream cancellation not confirmed; conversation retained.')),5000);})]);}
    finally{clearTimeout(timer);}
  }
  await api('/api/conversations/'+conversation.id,{method:'DELETE'});
  if(current===conversation.id){setRunning(false);$('new').click();}
  await sessions();notice('Conversation deleted.');
 }catch(e){notice('Deletion failed: '+e.message);}
}
