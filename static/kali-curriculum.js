const KALI_STUDY_POINT_IDS=['what_and_why','problems_solved','when_to_use','beginner_through_advanced','install_and_dependencies','syntax_and_flags','safe_examples','internals','output_and_errors','mistakes_and_troubleshooting','authorized_defensive_use','legal_and_ethical','exercises','sources'];
'use strict';
let curriculumCard=null;
const STUDY_LABEL={not_opened:'Not opened',opened:'Opened',walkthrough_marked:'Walkthrough marked'};
const curriculumNotice=text=>{$('kali-curriculum-notice').textContent=text||'';};
function curriculumRefuse(reason){curriculumNotice(reason);throw Error(reason);}
function studyLabel(row){
  const label=STUDY_LABEL[row.study_status];
  if(!label)curriculumRefuse('Progress refused: unknown study status.');
  if(row.mastery!==false||row.graded!==false)curriculumRefuse('Progress refused: a lesson cannot be a grade.');
  if(typeof row.notes!=='number'||typeof row.open_count!=='number')curriculumRefuse('Progress refused: missing reading log.');
  return label;
}
function acceptReadingLog(payload,what){
  if(!payload||payload.execution_enabled!==false||payload.graded!==false||payload.mastery_claimed===true||payload.native_execution===true)curriculumRefuse(what);
  if(typeof payload.study_meaning!=='string'||!payload.study_meaning.includes('not a grade'))curriculumRefuse(what);
}
function acceptVisit(row){
  if(!row||row.execution_enabled!==false||row.native_execution!==false||row.graded!==false||row.mastery!==false)curriculumRefuse('Reading log refused: a visit is not a grade and nothing may execute.');
  if(row.study_status!=='opened'&&row.study_status!=='walkthrough_marked')curriculumRefuse('Reading log refused: unknown study status.');
}
function acceptOverview(overview){
  if(!overview||overview.execution_enabled!==false||overview.native_execution!==false||overview.graded!==false||overview.mastery!==false||overview.mastery_claimed!==false||overview.permission!==false||overview.study_history!==true||overview.q1!=='BLOCKED')curriculumRefuse('Overview refused: this is study history, not a grade, and nothing may execute.');
  if(Object.prototype.hasOwnProperty.call(overview,'score'))curriculumRefuse('Overview refused: study history has no score.');
  const meaning=overview.study_meaning;
  if(typeof meaning!=='string'||!meaning.includes('study history')||!meaning.includes('not a grade')||!meaning.includes('not mastery')||!meaning.includes('not permission'))curriculumRefuse('Overview refused: the study overview must say it is not a grade, not mastery, and not permission.');
  const counts=overview.status_counts;
  if(!counts||typeof overview.lesson_count!=='number')curriculumRefuse('Overview refused: missing lesson counts.');
  for(const key of ['not_opened','opened','walkthrough_marked']){
    if(typeof counts[key]!=='number')curriculumRefuse('Overview refused: missing lesson counts.');
  }
  if(counts.not_opened+counts.opened+counts.walkthrough_marked!==overview.lesson_count)curriculumRefuse('Overview refused: lesson counts do not match the track.');
  if(!Array.isArray(overview.note_counts)||overview.note_counts.length!==overview.lesson_count)curriculumRefuse('Overview refused: missing note counts.');
  let notes=0;
  for(const row of overview.note_counts){
    if(typeof row.notes!=='number'||row.graded!==false||row.mastery!==false||typeof row.title!=='string'||typeof row.tool_id!=='string'||typeof row.order!=='number')curriculumRefuse('Overview refused: a note count was marked as a grade.');
    if(!Object.prototype.hasOwnProperty.call(STUDY_LABEL,row.study_status))curriculumRefuse('Overview refused: unknown study status.');
    if(Object.prototype.hasOwnProperty.call(row,'score'))curriculumRefuse('Overview refused: study history has no score.');
    notes+=row.notes;
  }
  if(notes!==overview.note_count)curriculumRefuse('Overview refused: note counts do not match.');
  if(overview.track_walkthroughs_marked===true){
    if(overview.recommendation!=='walkthroughs_marked'||overview.next_lesson!==null)curriculumRefuse('Overview refused: a finished track has no next lesson.');
    if(counts.not_opened!==0||counts.opened!==0||counts.walkthrough_marked!==overview.lesson_count)curriculumRefuse('Overview refused: a finished track still has an open lesson.');
    return;
  }
  if(overview.track_walkthroughs_marked!==false)curriculumRefuse('Overview refused: unknown recommendation.');
  const next=overview.next_lesson;
  if(!next||next.graded!==false||next.mastery!==false||typeof next.tool_id!=='string'||typeof next.title!=='string'||typeof next.order!=='number')curriculumRefuse('Overview refused: missing next lesson.');
  if(Object.prototype.hasOwnProperty.call(next,'score'))curriculumRefuse('Overview refused: study history has no score.');
  if(overview.recommendation==='not_opened'&&next.study_status!=='not_opened')curriculumRefuse('Overview refused: the next lesson should be the first one not opened.');
  if(overview.recommendation==='opened'&&next.study_status!=='opened')curriculumRefuse('Overview refused: the next lesson should be the first walkthrough not marked.');
  if(overview.recommendation!=='not_opened'&&overview.recommendation!=='opened')curriculumRefuse('Overview refused: unknown recommendation.');
  if(counts.not_opened>0&&overview.recommendation!=='not_opened')curriculumRefuse('Overview refused: an unopened lesson comes first.');
  if(counts.not_opened===0&&overview.recommendation!=='opened')curriculumRefuse('Overview refused: open lessons still need a walkthrough mark.');
}
function overviewMatchesTrack(overview,tools){
  if(!Array.isArray(tools)||overview.lesson_count!==tools.length)curriculumRefuse('Overview refused: the track does not match the reading log.');
  const ids=tools.map(tool=>tool.tool_id).join(',');
  const noteIds=overview.note_counts.map(row=>row.tool_id).join(',');
  if(ids!==noteIds)curriculumRefuse('Overview refused: note counts do not follow the track.');
  const counted={not_opened:0,opened:0,walkthrough_marked:0};
  for(let index=0;index<tools.length;index++){
    const tool=tools[index];
    if(!Object.prototype.hasOwnProperty.call(counted,tool.study_status))curriculumRefuse('Overview refused: unknown study status.');
    counted[tool.study_status]+=1;
    if(overview.note_counts[index].notes!==tool.notes||overview.note_counts[index].study_status!==tool.study_status)curriculumRefuse('Overview refused: note counts do not match the reading log.');
  }
  for(const key of Object.keys(counted)){
    if(counted[key]!==overview.status_counts[key])curriculumRefuse('Overview refused: status counts do not match the reading log.');
  }
  if(overview.track_walkthroughs_marked)return;
  const next=overview.next_lesson;
  const row=tools.find(tool=>tool.tool_id===next.tool_id);
  if(!row||row.study_status!==next.study_status||row.order!==next.order)curriculumRefuse('Overview refused: the next lesson is not in the reading log.');
  const earlier=tools.filter(tool=>tool.order<next.order);
  if(overview.recommendation==='not_opened'&&earlier.some(tool=>tool.study_status==='not_opened'))curriculumRefuse('Overview refused: an earlier lesson is still not opened.');
  if(overview.recommendation==='opened'){
    if(tools.some(tool=>tool.study_status==='not_opened'))curriculumRefuse('Overview refused: an unopened lesson comes first.');
    if(earlier.some(tool=>tool.study_status==='opened'))curriculumRefuse('Overview refused: an earlier walkthrough is still not marked.');
  }
}
function renderStudyOverview(container,overview,where){
  acceptOverview(overview);
  container.replaceChildren(el('h3','Study overview'));
  container.append(el('p',overview.study_meaning,'lesson-help'));
  const counts=overview.status_counts;
  container.append(el('p',`Not opened: ${counts.not_opened}. Opened: ${counts.opened}. Walkthrough marked: ${counts.walkthrough_marked}. Study notes: ${overview.note_count}.`));
  const noteBlock=el('div');noteBlock.className='study-note-counts';
  noteBlock.append(el('p','Note counts','study-note-label'));
  for(const row of overview.note_counts){
    const line=el('div');line.className='study-note-row';
    line.append(
      el('p',`${row.order}. ${row.title}`,'study-lesson-title'),
      el('p','Study status: '+STUDY_LABEL[row.study_status],'study-lesson-status'),
      el('p','Notes: '+row.notes,'study-lesson-notes'),
    );
    noteBlock.append(line);
  }
  container.append(noteBlock);
  if(overview.track_walkthroughs_marked){
    container.append(el('p','Track walkthroughs are marked. Revisit any card.'));
    if(where==='catalog'){
      const show=el('button','Show simulated cards');show.type='button';show.id='catalog-show-simulated-cards';
      show.onclick=()=>{$('explorer').onclick().catch(e=>curriculumNotice(e.message));};
      container.append(show);
    }
    return;
  }
  const next=overview.next_lesson;
  const why=overview.recommendation==='not_opened'
    ?'It is the first lesson that has not been opened.'
    :'Every lesson has been opened. This is the first whose walkthrough is not marked.';
  container.append(el('p',`Next lesson: ${next.order}. ${next.title}. ${why}`));
  const jump=el('button',`Continue with ${next.title}`);jump.type='button';
  jump.id=where==='catalog'?'catalog-study-continue':'kali-curriculum-continue';
  jump.onclick=async()=>{
    try{
      if(where==='catalog')await $('explorer').onclick();
      await openCurriculum(next.tool_id);
    }catch(e){curriculumNotice(e.message);}
  };
  container.append(jump);
}
async function refreshCatalogOverview(){
  const overview=await api('/api/learning/overview');
  renderStudyOverview($('catalog-study-overview'),overview,'catalog');
}
function historyText(event){
  if(event.kind==='opened')return `Opened ${event.title}. Simulated lesson only.`;
  if(event.kind==='reviewed')return `Marked the ${event.title} walkthrough. Not a grade.`;
  if(event.kind==='note'){
    const where=event.source==='catalog_lesson'?'Catalog lesson':'Simulated step';
    return `Note on ${event.title} · ${where} · ${event.section_title}: ${event.note}`;
  }
  curriculumRefuse('History refused: unknown event.');
}
async function refreshCurriculumLists(notice){
  const data=await api('/api/kali/curriculum');
  if(data.execution_enabled!==false||data.native_execution!==false||data.simulation!==true||data.q1!=='BLOCKED')curriculumRefuse('Curriculum refused: execution must stay disabled.');
  const progress=await api('/api/learning/progress');
  acceptReadingLog(progress,'Progress refused: notes are not a grade and nothing may execute.');
  if(progress.mastery_claimed!==false)curriculumRefuse('Progress refused: notes are not a grade and nothing may execute.');
  const history=await api('/api/learning/history?limit=30');
  acceptReadingLog(history,'History refused: the reading log is not a grade and nothing may execute.');
  if(!progress.overview)curriculumRefuse('Overview refused: missing study overview.');
  acceptOverview(progress.overview);
  overviewMatchesTrack(progress.overview,progress.tools||[]);
  const byId=new Map((progress.tools||[]).map(row=>[row.tool_id,row]));
  const list=$('kali-curriculum-list');list.replaceChildren();
  for(const tool of data.tools){
    const study=byId.get(tool.id);
    if(!study)curriculumRefuse('Progress is missing a simulated lesson.');
    const label=studyLabel(study);
    const button=el('button',`${tool.order}. ${tool.title}`);button.type='button';
    button.append(el('small',` ${tool.risk_class} / ${label} / not a grade`));
    button.onclick=()=>openCurriculum(tool.id).catch(e=>curriculumNotice(e.message));
    list.append(button);
  }
  renderStudyOverview($('kali-curriculum-overview'),progress.overview,'curriculum');
  const summary=$('kali-curriculum-progress');summary.replaceChildren(el('h3','Your simulated study'));
  summary.append(el('p',progress.study_meaning,'lesson-help'));
  for(const row of progress.tools){
    const label=studyLabel(row);
    const line=el('div');line.className='study-row';
    const open=el('button',row.study_status==='not_opened'?'Open':'Revisit');open.type='button';
    open.onclick=()=>openCurriculum(row.tool_id).catch(e=>curriculumNotice(e.message));
    const opens=row.study_status==='not_opened'?'':` ${row.open_count} open${row.open_count===1?'':'s'}.`;
    line.append(open,el('p',`${row.order}. ${row.title}: ${label}.${opens} ${row.notes} note${row.notes===1?'':'s'}. Not a grade.`));
    summary.append(line);
  }
  const historyBox=$('kali-curriculum-history');historyBox.replaceChildren(el('h3','Lesson history'));
  historyBox.append(el('p','Newest first. Revisit opens the same simulated lesson. A mark is not a grade.','lesson-help'));
  const events=history.events||[];
  if(!events.length)historyBox.append(el('p','No simulated lesson has been opened yet. Notes you save will appear here too.'));
  for(const event of events){
    if(event.execution_enabled!==false||event.graded!==false||event.mastery!==false)curriculumRefuse('History refused: an event was marked as a grade or as executable.');
    if(!['opened','reviewed','note'].includes(event.kind))curriculumRefuse('History refused: unknown event.');
    if(event.kind==='note'&&(typeof event.note!=='string'||(event.source!=='kali_curriculum'&&event.source!=='catalog_lesson')))curriculumRefuse('History refused: a note needs study text.');
    const row=el('div');row.className='study-row';
    const revisit=el('button','Revisit');revisit.type='button';
    revisit.onclick=()=>openCurriculum(event.tool_id).catch(e=>curriculumNotice(e.message));
    row.append(revisit,el('p',historyText(event)));
    historyBox.append(row);
  }
  curriculumNotice(notice||'Simulated curriculum loaded. No command was run.');
}
function noteLine(note){
  if(note.graded!==false||note.execution_enabled!==false)curriculumRefuse('A study note was marked as a grade or as executable.');
  if(note.source!=='kali_curriculum'&&note.source!=='catalog_lesson')curriculumRefuse('Unknown note source.');
  const where=note.source==='catalog_lesson'?'Catalog lesson':'Simulated step';
  return `${where} · ${note.section_title}: ${note.note}`;
}
function acceptExplanation(payload,card){
  const refuse=reason=>curriculumRefuse('Explanation refused: '+reason);
  if(!payload||typeof payload!=='object')refuse('missing teaching text.');
  if(payload.execution_enabled!==false||payload.native_execution!==false||payload.simulation!==true||payload.q1!=='BLOCKED'||payload.graded!==false||payload.mastery!==false||payload.status!=='TEACHING_TEXT_ONLY')refuse('teaching text is not permission and nothing may execute.');
  if(payload.permission===true||Object.prototype.hasOwnProperty.call(payload,'score'))refuse('teaching text has no score and grants no permission.');
  if(payload.id!==card.id||payload.catalog_id!==card.id)refuse('the teaching text does not match this lesson.');
  if(payload.label!=='TEACHING TEXT - not executed')refuse('unlabeled teaching text.');
  const preview=payload.command_preview;
  if(!preview||preview.label!=='SIMULATED EXAMPLE - not executed'||preview.text!==card.command_preview.text||typeof preview.shell_command!=='boolean'||preview.shell_command!==card.command_preview.shell_command)refuse('the example does not match this lesson.');
  const output=payload.simulated_output;
  if(!output||output.label!=='SIMULATED OUTPUT - not executed'||typeof output.text!=='string'||!output.text)refuse('unlabeled simulated output.');
  if(typeof card.simulated_output.text==='string'&&output.text!==card.simulated_output.text)refuse('the simulated output does not match this lesson.');
  if(!Array.isArray(output.lines)||!Array.isArray(card.simulated_output.lines)||output.lines.length!==card.simulated_output.lines.length)refuse('the simulated lines do not match this lesson.');
  for(let index=0;index<output.lines.length;index++){
    if(output.lines[index].line!==card.simulated_output.lines[index].line||typeof output.lines[index].explanation!=='string')refuse('a simulated line does not match this lesson.');
  }
  if(!Array.isArray(payload.notices)||payload.notices.length<4)refuse('missing notices.');
  const notices=payload.notices.join('\n').toLowerCase();
  if(!notices.includes('the tool was not started')||!notices.includes('q1 remains blocked')||!notices.includes('not permission to execute')||!notices.includes('no score'))refuse('the notices do not keep the lesson closed.');
  if(!Array.isArray(payload.mistakes)||!payload.mistakes.length||payload.mistakes.some(item=>typeof item!=='string'||!item))refuse('missing common mistakes.');
  if(!payload.practice||typeof payload.practice.prompt!=='string'||!payload.practice.prompt||typeof payload.practice.better_answer!=='string'||!payload.practice.better_answer)refuse('missing practice prompt.');
  const levels=payload.levels;
  if(!levels)refuse('missing teaching levels.');
  for(const name of ['beginner','intermediate','advanced']){
    const level=levels[name];
    if(!level||level.execution_enabled!==false||level.native_execution!==false||level.simulation!==true||level.q1!=='BLOCKED'||level.graded!==false||level.mastery!==false||level.status!=='TEACHING_TEXT_ONLY')refuse('a teaching level is not permission and nothing may execute.');
    if(level.permission===true||Object.prototype.hasOwnProperty.call(level,'score'))refuse('a teaching level has no score and grants no permission.');
  }
  const beginner=levels.beginner;
  if(typeof beginner.purpose!=='string'||!beginner.purpose||!Array.isArray(beginner.reading_order)||beginner.reading_order.length!==5||beginner.reading_order.some(step=>typeof step!=='string'||!step))refuse('missing reading order.');
  if(!Array.isArray(beginner.parts)||!Array.isArray(preview.tokens)||beginner.parts.length!==preview.tokens.length||!Array.isArray(beginner.do_not_conclude)||beginner.do_not_conclude.length<2)refuse('missing beginner explanation.');
  for(let index=0;index<beginner.parts.length;index++){
    const part=beginner.parts[index];
    if(!part||part.token!==preview.tokens[index].token||typeof part.plain_language!=='string'||!part.plain_language||typeof part.curriculum_meaning!=='string')refuse('an example part is incomplete.');
  }
  const intermediate=levels.intermediate;
  if(typeof intermediate.how_to_read!=='string'||!intermediate.how_to_read||!Array.isArray(intermediate.line_readings)||intermediate.line_readings.length!==output.lines.length)refuse('missing simulated demonstration.');
  if(intermediate.practice_prompt!==payload.practice.prompt||typeof intermediate.better_answer!=='string'||!intermediate.better_answer)refuse('missing practice prompt.');
  for(let index=0;index<intermediate.line_readings.length;index++){
    const reading=intermediate.line_readings[index];
    if(!reading||reading.line!==output.lines[index].line||typeof reading.observation!=='string'||!reading.observation||typeof reading.guess!=='string'||!reading.guess||typeof reading.curriculum_explanation!=='string')refuse('a simulated line is incomplete.');
  }
  const advanced=levels.advanced;
  if(advanced.options!==undefined&&(typeof advanced.options!=='string'||!advanced.options))refuse('the advanced options note is not text.');
  if(typeof advanced.limits!=='string'||!advanced.limits||typeof advanced.defensive_context!=='string'||!advanced.defensive_context||typeof advanced.not_permission!=='string'||!advanced.not_permission.toLowerCase().includes('not permission'))refuse('missing advanced explanation.');
  const pointIds=KALI_STUDY_POINT_IDS;
  if(!Array.isArray(payload.study_points)||payload.study_points.length!==pointIds.length)refuse('missing teaching points.');
  if(typeof card.docs!=='string'||!card.docs)refuse('missing documentation link.');
  for(let index=0;index<pointIds.length;index++){
    const point=payload.study_points[index];
    if(!point||point.id!==pointIds[index]||typeof point.title!=='string'||!point.title)refuse('a teaching point is missing.');
    if(typeof point.text!=='string'||!point.text.includes(preview.text)||!point.text.toLowerCase().includes('the tool was not started'))refuse('a teaching point is not bound to this example.');
    if(typeof point.still_missing!=='string'||!point.still_missing.trim())refuse('a teaching point hides a gap.');
    const gap=point.still_missing.toLowerCase();
    if(gap.includes('nothing missing')||gap.includes('gap is closed'))refuse('a teaching point claims the gap is closed.');
    if(Object.prototype.hasOwnProperty.call(point,'score')||point.graded===true||point.execution_enabled===true)refuse('a teaching point is not permission and nothing may execute.');
  }
  const sources=payload.study_points.find(point=>point.id==='sources');
  if(!sources||!sources.text.includes(card.docs))refuse('teaching points do not cite this lesson documentation link.');
  if(preview.shell_command===false&&!payload.study_points.some(point=>point.text.toLowerCase().includes('screen description')))refuse('a screen description was presented as a shell command.');
  const exercise=payload.study_points.find(point=>point.id==='exercises');
  if(!exercise||!exercise.text.includes(payload.practice.prompt)||!exercise.text.toLowerCase().includes('no score'))refuse('the exercise point is not the practice prompt.');
}
function acceptTrackPosition(card){
  const order=card.order;
  const count=card.track_count;
  const whole=value=>typeof value==='number'&&Number.isInteger(value);
  if(!whole(order)||!whole(count)||count<1||order<1||order>count)curriculumRefuse('Refusing a curriculum card with no track position.');
  const neighbor=value=>typeof value==='string'&&value.length>0&&value!==card.id;
  if(order===1){
    if(card.previous_id!==null)curriculumRefuse('Refusing a curriculum card with no track position.');
  }else if(!neighbor(card.previous_id))curriculumRefuse('Refusing a curriculum card with no track position.');
  if(order===count){
    if(card.next_id!==null)curriculumRefuse('Refusing a curriculum card with no track position.');
  }else if(!neighbor(card.next_id))curriculumRefuse('Refusing a curriculum card with no track position.');
}
function renderLessonNav(box,card){
  const nav=el('nav');nav.id='kali-curriculum-nav';
  nav.setAttribute('aria-label','Simulated lesson navigation');
  let position=`Lesson ${card.order} of ${card.track_count}.`;
  if(card.order===1)position+=' First lesson in the simulated track.';
  if(card.order===card.track_count)position+=' Last lesson in the simulated track.';
  const label=el('p',position,'lesson-help');label.id='kali-curriculum-position';
  nav.append(label);
  if(card.previous_id){
    const previous=el('button','Previous lesson');previous.type='button';previous.id='kali-curriculum-previous';
    previous.onclick=()=>openCurriculum(card.previous_id).catch(e=>curriculumNotice(e.message));
    nav.append(previous);
  }
  if(card.next_id){
    const next=el('button','Next lesson');next.type='button';next.id='kali-curriculum-next';
    next.onclick=()=>openCurriculum(card.next_id).catch(e=>curriculumNotice(e.message));
    nav.append(next);
  }
  box.append(nav);
}
function renderTeaching(box,teaching){
  const section=el('section');section.id='kali-curriculum-teaching';
  section.append(el('h3','Teaching explanations'),el('p',teaching.label,'simulation-label'));
  section.append(el('p','Switching levels only changes this text. Nothing is executed, and the tool was not started.','lesson-help'));
  const notices=el('ul');notices.id='kali-curriculum-teaching-notices';
  for(const notice of teaching.notices)notices.append(el('li',notice));
  section.append(notices);
  section.append(el('h4','Fixed example'),el('p',teaching.command_preview.label,'simulation-label'));
  if(teaching.command_preview.shell_command===false)section.append(el('p','This is a screen description, not a shell command. The tool was not started.','lesson-help'));
  const preview=el('pre');preview.append(el('code',teaching.command_preview.text));section.append(preview);
  section.append(el('h4','Simulated demonstration'));
  section.append(el('p','These lines are prewritten lesson text. They were not produced by running the tool.','lesson-help'));
  section.append(el('p',teaching.simulated_output.label,'simulation-label'));
  for(const line of teaching.simulated_output.lines)section.append(el('p',`${line.line} — ${line.explanation}`));
  section.append(el('h4','Reading order'));
  const order=el('ol');
  for(const step of teaching.levels.beginner.reading_order)order.append(el('li',step));
  section.append(order,el('h4','Practice prompt'),el('p',teaching.practice.prompt),el('h4','Common mistakes'));
  const mistakes=el('ul');
  for(const mistake of teaching.mistakes)mistakes.append(el('li',mistake));
  section.append(mistakes);
  const study=el('div');study.id='kali-curriculum-study-points';
  study.append(el('h4','Teaching points'));
  study.append(el('p','Each point is study text for the fixed example. The still-missing line is the gap. Nothing here was executed.','lesson-help'));
  const studyList=el('ol');
  for(const point of teaching.study_points){
    const item=el('li');
    item.id='kali-study-point-'+point.id;
    item.append(el('p',point.title),el('p',point.text),el('p','Still missing: '+point.still_missing,'lesson-help'));
    studyList.append(item);
  }
  study.append(studyList);
  section.append(study);
  const levels=el('div');levels.id='kali-curriculum-levels';levels.className='teaching-levels';
  const panel=el('div');panel.id='kali-curriculum-level';
  const names=['beginner','intermediate','advanced'];
  const buttons={};
  const title=name=>name.charAt(0).toUpperCase()+name.slice(1);
  function show(name){
    if(!names.includes(name))curriculumRefuse('Explanation refused: unknown teaching level.');
    const level=teaching.levels[name];
    panel.replaceChildren(el('h4',title(name)));
    if(name==='beginner'){
      panel.append(el('p',level.purpose),el('h4','What each part means'));
      for(const part of level.parts)panel.append(el('p',`${part.token}: ${part.plain_language}`),el('p','Catalog meaning: '+part.curriculum_meaning,'lesson-help'));
      panel.append(el('h4','Do not conclude'));
      const avoid=el('ul');
      for(const item of level.do_not_conclude)avoid.append(el('li',item));
      panel.append(avoid);
    }else if(name==='intermediate'){
      panel.append(el('p',level.how_to_read),el('h4','How to read the simulated lines'));
      for(const reading of level.line_readings){
        panel.append(el('p',reading.line,'simulation-label'),el('p','Observation: '+reading.observation),el('p','Guess: '+reading.guess),el('p','Curriculum explanation: '+reading.curriculum_explanation,'lesson-help'));
      }
      panel.append(el('h4','A better answer'),el('p',level.better_answer));
    }else{
      if(typeof level.options==='string'&&level.options)panel.append(el('h4','Options beyond the example'),el('p',level.options));
      panel.append(el('p',level.limits),el('p',level.defensive_context),el('p',level.not_permission));
    }
    for(const key of names){
      buttons[key].className=key===name?'is-selected':'';
      buttons[key].setAttribute('aria-pressed',key===name?'true':'false');
    }
  }
  for(const name of names){
    const button=el('button',title(name));button.type='button';button.id='kali-curriculum-level-'+name;
    button.onclick=()=>show(name);
    buttons[name]=button;
    levels.append(button);
  }
  section.append(levels,panel);
  show('beginner');
  box.append(section);
}
function acceptWorkflow(row){
  if(!row||row.label!=='SIMULATED'||row.simulation!==true||row.execution_enabled!==false||row.native_execution!==false||row.ran!==false||row.q1!=='BLOCKED'||row.graded!==false||row.mastery!==false)curriculumRefuse('Workflow refused: this lesson stays simulated.');
  if(row.executed===true||row.permission===true||row.observed_on_host===true||row.kali_contacted===true||row.host_contacted===true||row.command_ran===true)curriculumRefuse('Workflow refused: nothing ran on a host.');
  const contacts={stub:['not_contacted','attempted','responded','mocked','unknown'],local_qwen:['responded'],mock:['mocked'],injected:['unknown']};
  if(!contacts[row.teacher]?.includes(row.local_qwen))curriculumRefuse('Workflow refused: unsupported teacher metadata.');
}
const QUIZ_CHOICES=['a','b','c'];
const QUIZ_LEVELS=['beginner','intermediate'];
function acceptQuiz(row){
  if(!row||row.label!=='SIMULATED'||row.simulation!==true||row.execution_enabled!==false||row.native_execution!==false||row.ran!==false||row.executed!==false||row.model!==false||row.q1!=='BLOCKED'||row.graded!==false||row.mastery!==false||row.status!=='QUIZ_PRACTICE_ONLY')curriculumRefuse('Quiz refused: practice questions stay simulated.');
  if(row.permission===true||row.observed_on_host===true||row.kali_contacted===true||row.host_contacted===true||row.command_ran===true)curriculumRefuse('Quiz refused: nothing ran on a host.');
}
function conceptSignalText(concept){
  // t75u item 3: the server's study signal for this lesson. Wording never claims a grade, and only a passed practice set says "understood".
  if(!concept||typeof concept.state!=='string')return '';
  const of=Number.isInteger(concept.questions_correct)&&Number.isInteger(concept.questions_required)?` (${concept.questions_correct} of ${concept.questions_required} practice questions answered correctly)`:'';
  if(concept.state==='understood')return 'Study signal: practice set passed'+of+'. This is a study signal, not a grade or certification.';
  if(concept.state==='confused')return 'Study signal: needs review. A practice answer was wrong or you asked to start again'+of+'. Not a grade.';
  if(concept.state==='in_progress')return 'Study signal: in progress'+of+'. It becomes understood only after the whole practice set is answered correctly; opening a lesson or seeing an answer does not count. Not a grade.';
  return '';
}
function acceptStudyPoint(point){
  if(!point||!KALI_STUDY_POINT_IDS.includes(point.id)||typeof point.title!=='string'||!point.title)curriculumRefuse('Quiz refused: unknown study point.');
}
function quizAttempts(row){
  const rows=Array.isArray(row.attempts)?row.attempts:[];
  for(const item of rows){
    if(!item||typeof item.question_id!=='string'||!QUIZ_CHOICES.includes(item.choice)||!['correct','incorrect'].includes(item.outcome))curriculumRefuse('Quiz refused: unsupported saved answer.');
  }
  return rows;
}
function renderWorkflow(box,card,hooks){
  const section=el('section');section.id='kali-curriculum-workflow';
  section.append(el('h3','Simulated lesson workflow'),el('p','Ask the teacher, approve the fixed simulated demonstration, then save an exercise response. This is study history. It is not a grade, and it does not run a tool.','lesson-help'));
  const question=el('textarea');question.id='kali-workflow-question';question.maxLength=2000;question.rows=2;question.placeholder='Ask about this tool or the current example.';
  const ask=el('button','Ask the teacher');ask.type='button';ask.id='kali-workflow-ask';
  const cancel=el('button','Cancel request');cancel.type='button';cancel.id='kali-workflow-cancel';cancel.hidden=true;
  const restart=el('button','x.x — restart this topic');restart.type='button';restart.id='kali-workflow-restart';
  const teacherOut=el('div');teacherOut.id='kali-workflow-teacher';
  const demonstrate=el('button','Start simulated demonstration');demonstrate.type='button';demonstrate.id='kali-workflow-demonstrate';
  const demoOut=el('div');demoOut.id='kali-workflow-demonstration';
  const exercise=el('textarea');exercise.id='kali-workflow-exercise';exercise.maxLength=500;exercise.rows=2;exercise.placeholder='Answer the practice prompt in your own words. This is not graded.';
  const complete=el('button','Complete exercise');complete.type='button';complete.id='kali-workflow-complete';
  const exerciseOut=el('p','','lesson-help');exerciseOut.id='kali-workflow-exercise-status';
  const quizLoad=el('button','Show practice questions');quizLoad.type='button';quizLoad.id='kali-workflow-quiz-load';
  const quizLoadIntermediate=el('button','Show intermediate practice questions');quizLoadIntermediate.type='button';quizLoadIntermediate.id='kali-workflow-quiz-load-intermediate';
  const quizOut=el('div');quizOut.id='kali-workflow-quiz';
  let sessionId=null;
  let digest=null;
  async function ensureSession(){
    if(sessionId)return sessionId;
    const row=await api('/api/learning/workflow/sessions',{method:'POST',body:JSON.stringify({tool_id:card.id,record_open:false})});
    acceptWorkflow(row);
    if(typeof row.id!=='string'||typeof row.digest!=='string'||row.digest.length!==64)curriculumRefuse('Workflow session refused.');
    if(row.study){acceptVisit(row.study);hooks.paintStudy(row.study);}
    sessionId=row.id;
    digest=row.digest;
    return sessionId;
  }
  // Information only: a model answer that repeats the built-in lesson is still shown. Anything not exactly the expected
  // shape adds no note (and never blocks the answer).
  const REUSE_LABELS={internals:'Internals',options:'Options',limits:'Limits',defender_view:'Defender view',example_parts:'Parts of the example',reading_output:'Reading the output',common_mistake:'Common mistake',text:'the answer'};
  function lessonReuseNote(row){
    const reuse=row.lesson_reuse;
    if(row.teacher_status!=='answered'||!reuse||typeof reuse!=='object'||reuse.repeats_lesson!==true)return null;
    const named=Array.isArray(reuse.repeating_fields)?reuse.repeating_fields.filter(name=>typeof name==='string'&&Object.prototype.hasOwnProperty.call(REUSE_LABELS,name)).map(name=>REUSE_LABELS[name]):[];
    return el('p','Parts of this answer repeat the built-in lesson'+(named.length?' ('+named.join(', ')+')':'')+'. It is still shown as the model wrote it.','lesson-help workflow-reuse-note');
  }
  let inFlight=false;
  function setRequestPending(pending){
    inFlight=pending;
    cancel.hidden=!pending;
    ask.disabled=pending;
    restart.disabled=pending;
  }
  function renderTeacher(row, expectsRestart){
    if(row.recap_only!==false||row.three_sentence_recap!==false)curriculumRefuse('Teacher refused: x.x is not a three-sentence recap.');
    if(expectsRestart&&(row.restart!==true||row.from_beginning!==true||row.simplified!==true))curriculumRefuse('Teacher refused: x.x must restart the topic from the beginning.');
    if(typeof row.text!=='string'||!row.text)curriculumRefuse('Teacher refused: empty explanation.');
    const teacherLabel={stub:'Stub teacher',local_qwen:'Local Qwen teacher',mock:'Mock teacher',injected:'Injected teacher'}[row.teacher];
    const FALLBACKS=['fallback_timeout','fallback_error','fallback_invalid','fallback_undifferentiated','fallback_shallow','fallback_cancelled'];
    if(row.teacher_status!==undefined&&row.teacher_status!=='answered'&&!FALLBACKS.includes(row.teacher_status))curriculumRefuse('Teacher refused: unsupported teacher status.');
    const fellBack=FALLBACKS.includes(row.teacher_status);
    if(fellBack&&row.teacher!=='stub')curriculumRefuse('Teacher refused: fallback text must be labeled as the built-in teacher.');
    let content=[el('p',row.text)];
    const reuse=lessonReuseNote(row);
    if(reuse)content.push(reuse);
    if(expectsRestart){
      if(!Array.isArray(row.sections)||row.sections.some(part=>!part||typeof part.text!=='string'||!part.text))curriculumRefuse('Teacher refused: missing restart sections.');
      const points=row.sections.filter(part=>part.id==='study_point');
      if(points.length!==14||points.some((part,index)=>part.point_id!==KALI_STUDY_POINT_IDS[index]))curriculumRefuse('Teacher refused: restart must include all fourteen study points in order.');
      content=row.sections.map(part=>el('p',part.text,part.id==='study_point'?'workflow-study-point':''));
    }
    teacherOut.replaceChildren(el('p',expectsRestart?'Restarted from the beginning. Simulated teacher. The tool was not started.':teacherLabel+'. Simulated explanation. The tool was not started.'+(fellBack?(row.teacher_status==='fallback_undifferentiated'?' Fallback: the optional model teacher answered this level almost the same as another level, so this is the built-in lesson text for this level.':row.teacher_status==='fallback_shallow'?' Fallback: the optional model teacher left out parts this level needs from the lesson, so this is the built-in lesson text for this level.':row.teacher_status==='fallback_cancelled'?' Fallback: the teacher request was cancelled, so this is the built-in lesson text.':' Fallback: the optional model teacher did not answer, so this is the built-in lesson text.'):''),'simulation-label'),...content);
  }
  async function askTeacher(message, expectsRestart){
    if(inFlight)return;
    expectsRestart=expectsRestart||['x.x','simplify','explain again'].includes(message.trim().toLowerCase());
    const id=await ensureSession();
    setRequestPending(true);
    try{
      const row=await api('/api/learning/workflow/sessions/'+id+'/teacher',{method:'POST',body:JSON.stringify({message})});
      acceptWorkflow(row);
      renderTeacher(row, expectsRestart);
    }finally{
      setRequestPending(false);
    }
  }
  cancel.onclick=async()=>{
    try{
      const id=await ensureSession();
      const row=await api('/api/learning/workflow/sessions/'+id+'/teacher/cancel',{method:'POST'});
      acceptWorkflow(row);
      renderTeacher(row, false);
    }catch(e){curriculumNotice(e.message);}finally{
      setRequestPending(false);
    }
  };
  async function answerQuiz(question,key,feedback){
    const id=await ensureSession();
    feedback.replaceChildren();
    const row=await api('/api/learning/workflow/sessions/'+id+'/quiz/answer',{method:'POST',body:JSON.stringify({question_id:question.id,choice:key})});
    acceptQuiz(row);
    if(row.question_id!==question.id||row.tool_id!==card.id||!['correct','incorrect'].includes(row.outcome)||row.correct!==(row.outcome==='correct')||typeof row.explanation!=='string'||!row.explanation||typeof row.answer!=='string'||row.recorded!==true)curriculumRefuse('Quiz refused: unsupported answer feedback.');
    acceptStudyPoint(row.study_point);
    const link=el('a','Study point: '+row.study_point.title);link.href='#kali-study-point-'+row.study_point.id;
    feedback.replaceChildren(
      el('p','SIMULATED lesson practice. Nothing ran and nothing is graded.','simulation-label'),
      el('p',(row.outcome==='correct'?'Correct. ':'Not quite. ')+row.explanation),
      el('p','Why the right answer is right: '+row.answer),
      link,
      el('p',typeof row.message==='string'?row.message:'','lesson-help'),
      el('p',conceptSignalText(row.concept),'lesson-help study-signal'));
  }
  async function loadQuiz(level){
    level=level||'beginner';
    if(!QUIZ_LEVELS.includes(level))curriculumRefuse('Quiz refused: there are no practice questions at that level.');
    const id=await ensureSession();
    quizOut.replaceChildren();
    const row=await api('/api/learning/workflow/sessions/'+id+'/quiz'+(level==='beginner'?'':'?level='+level));
    acceptQuiz(row);
    if(row.tool_id!==card.id||row.level!==level||!Array.isArray(row.questions)||!row.questions.length)curriculumRefuse('Quiz refused: it does not match this lesson.');
    const attempts=quizAttempts(row);
    quizOut.replaceChildren(el('p','SIMULATED practice questions ('+level+'). Nothing runs and nothing is graded. Your choice is saved as a practice note.','simulation-label'));
    for(const question of row.questions){
      if(typeof question.id!=='string'||typeof question.prompt!=='string'||!question.choices||QUIZ_CHOICES.some(key=>typeof question.choices[key]!=='string'||!question.choices[key]))curriculumRefuse('Quiz refused: malformed question.');
      acceptStudyPoint(question.study_point);
      const block=el('div','','kali-quiz-question');block.id='kali-quiz-'+question.id;
      const feedback=el('div');feedback.id='kali-quiz-feedback-'+question.id;
      block.append(el('p',question.prompt));
      for(const key of QUIZ_CHOICES){
        const choice=el('button',key+'. '+question.choices[key]);choice.type='button';choice.id='kali-quiz-'+question.id+'-'+key;
        choice.onclick=async()=>{try{await answerQuiz(question,key,feedback);}catch(e){curriculumNotice(e.message);}};
        block.append(choice);
      }
      const earlier=attempts.filter(item=>item.question_id===question.id);
      if(earlier.length){
        const last=earlier[earlier.length-1];
        block.append(el('p',`Earlier in this lesson: ${earlier.length} saved answer${earlier.length===1?'':'s'}; the last was ${last.choice} (${last.outcome}).`,'lesson-help'));
      }
      block.append(feedback);
      quizOut.append(block);
    }
  }
  quizLoad.onclick=async()=>{
    try{await loadQuiz('beginner');}catch(e){curriculumNotice(e.message);}
  };
  quizLoadIntermediate.onclick=async()=>{
    try{await loadQuiz('intermediate');}catch(e){curriculumNotice(e.message);}
  };
  ask.onclick=async()=>{
    try{
      if(!question.value.trim()){curriculumNotice('Write a question first.');return;}
      await askTeacher(question.value.trim(),false);
    }catch(e){curriculumNotice(e.message);}
  };
  restart.onclick=async()=>{
    try{await askTeacher('x.x',true);}catch(e){curriculumNotice(e.message);}
  };
  demonstrate.onclick=async()=>{
    try{
      const id=await ensureSession();
      const row=await api('/api/learning/workflow/sessions/'+id+'/demonstration',{method:'POST',body:JSON.stringify({digest,action:'approve'})});
      acceptWorkflow(row);
      if(row.output_attached!==true||row.output_origin!=='prewritten_lesson_text'||row.observed_on_host!==false)curriculumRefuse('Demonstration refused: output must stay prewritten.');
      const output=row.simulated_output;
      if(!output||output.label!=='SIMULATED OUTPUT - not executed'||!Array.isArray(output.lines)||!output.lines.length)curriculumRefuse('Demonstration refused: unlabeled simulated output.');
      demoOut.replaceChildren(el('p',row.disclosure,'simulation-label'));
      if(row.shell_command===false)demoOut.append(el('p','This is a screen description, not a shell command. The tool was not started.','lesson-help'));
      for(const line of output.lines)demoOut.append(el('p',`${line.line} — ${line.explanation}`));
    }catch(e){curriculumNotice(e.message);}
  };
  complete.onclick=async()=>{
    try{
      if(!exercise.value.trim()){curriculumNotice('Write an answer before saving. Answers are not graded.');return;}
      const id=await ensureSession();
      const row=await api('/api/learning/workflow/sessions/'+id+'/exercise',{method:'POST',body:JSON.stringify({answer:exercise.value.trim()})});
      acceptWorkflow(row);
      if(row.completed!==true||row.graded!==false||row.mastery!==false)curriculumRefuse('Exercise refused: saving an answer is not a grade.');
      if(!row.note||row.note.graded!==false||row.note.execution_enabled!==false)curriculumRefuse('Exercise refused: the note was not study history.');
      const rows=[row.note,...hooks.notes().filter(item=>item.id!==row.note.id)];
      hooks.setNotes(rows);
      hooks.paintNotes(rows);
      exercise.value='';
      exerciseOut.textContent=`Saved exercise response ${row.note.id} on “${row.note.section_title}”. Study history only. Nothing was run.`;
      await refreshCurriculumLists(`Saved an exercise response on ${card.title}. Not a grade. Nothing was run.`);
    }catch(e){curriculumNotice(e.message);}
  };
  section.append(question,ask,cancel,restart,teacherOut,demonstrate,demoOut,el('h4','Practice questions'),quizLoad,quizLoadIntermediate,quizOut,el('h4','Exercise'),exercise,complete,exerciseOut);
  box.append(section);
}
async function openCurriculum(id){
  const card=await api('/api/kali/curriculum/'+encodeURIComponent(id));
  if(card.execution_enabled!==false||card.native_execution!==false||card.simulation!==true)curriculumRefuse('Refusing a curriculum card that is not simulation-only.');
  if(!card.command_preview||card.command_preview.label!=='SIMULATED EXAMPLE - not executed')curriculumRefuse('Refusing an unlabeled command preview.');
  if(!card.simulated_output||card.simulated_output.label!=='SIMULATED OUTPUT - not executed')curriculumRefuse('Refusing unlabeled simulated output.');
  acceptTrackPosition(card);
  const teaching=await api('/api/kali/curriculum/'+encodeURIComponent(card.id)+'/explanation');
  acceptExplanation(teaching,card);
  const visit=await api('/api/learning/visits',{method:'POST',body:JSON.stringify({tool_id:card.id,source:'kali_curriculum',kind:'opened'})});
  acceptVisit(visit);
  let savedNotes=[];
  const listed=await api('/api/learning/notes?tool_id='+encodeURIComponent(card.id)+'&limit=50');
  if(listed.execution_enabled!==false||listed.graded!==false)curriculumRefuse('Notes refused: they are not a grade and nothing may execute.');
  savedNotes=listed.notes||[];
  curriculumCard=card;
  const box=$('kali-curriculum-detail');box.replaceChildren();
  box.append(el('span','SIMULATED CURRICULUM','eyebrow'),el('h2',card.title),el('p',card.objective));
  renderLessonNav(box,card);
  box.append(el('p','Risk class placeholder: '+card.risk.class+'. '+card.risk.note,'lesson-help'));
  const study=el('p','','lesson-help');study.id='kali-curriculum-study-status';
  const paintStudy=row=>{study.textContent=`Study status: ${STUDY_LABEL[row.study_status]}. ${row.open_count} open${row.open_count===1?'':'s'}. Marking the walkthrough records that you finished reading these simulated steps. It is not a grade or a score, not mastery, and not permission.`;};
  paintStudy(visit);
  box.append(study);
  for(const item of card.prerequisites)box.append(el('p','Prerequisite: '+item));
  box.append(el('p',card.command_preview.label,'simulation-label'));
  const pre=el('pre');pre.append(el('code',card.command_preview.text));box.append(pre);
  for(const token of card.command_preview.tokens)box.append(el('p',`${token.token}: ${token.meaning}`));
  box.append(el('p',card.simulated_output.label,'simulation-label'));
  for(const line of card.simulated_output.lines)box.append(el('p',`${line.line} — ${line.explanation}`));
  renderTeaching(box,teaching);
  const steps=el('ol');
  for(const step of card.workflow){
    const item=el('li');
    item.append(el('strong',step.title),el('p',step.explanation),el('p','Check: '+step.learner_check,'lesson-help'));
    steps.append(item);
  }
  box.append(el('h3','Walk through it'),steps);
  const mark=el('button','Mark walkthrough reviewed');mark.type='button';
  const markStatus=el('p','','lesson-help');markStatus.id='kali-curriculum-mark-status';
  mark.onclick=async()=>{
    try{
      const row=await api('/api/learning/visits',{method:'POST',body:JSON.stringify({tool_id:card.id,source:'kali_curriculum',kind:'reviewed'})});
      acceptVisit(row);
      paintStudy(row);
      markStatus.textContent=`Walkthrough marked for ${card.title}. This is a reading log, not a grade. Nothing executed.`;
      const extra=row.history_full?' Reading history is full. The current status updated and nothing was deleted.':'';
      await refreshCurriculumLists(`Walkthrough marked for ${card.title}. Not a grade. Nothing was run.${extra}`);
    }catch(e){markStatus.textContent=e.message;}
  };
  box.append(mark,markStatus);
  box.append(el('h3','Notes on this lesson'),el('p','Notes stay with the lesson. They are not graded, and saving one does not mark the walkthrough.','lesson-help'));
  const notesList=el('ul');notesList.id='kali-curriculum-notes';
  const paintNotes=rows=>{
    notesList.replaceChildren();
    if(!rows.length){notesList.append(el('li','No study note on this lesson yet.'));return;}
    for(const note of rows)notesList.append(el('li',noteLine(note)));
  };
  paintNotes(savedNotes);
  box.append(notesList);
  const picker=el('select');picker.id='kali-curriculum-step';picker.setAttribute('aria-label','Curriculum step for this note');
  for(const step of card.workflow){const option=el('option',step.title);option.value=String(step.step-1);picker.append(option);}
  const note=el('textarea');note.id='kali-curriculum-note';note.maxLength=500;note.rows=3;note.placeholder='What did this simulated step show? Notes are not graded.';
  const save=el('button','Save study note');save.type='button';
  const status=el('p','','lesson-help');status.id='kali-curriculum-save-status';
  save.onclick=async()=>{
    try{
      const row=await api('/api/learning/notes',{method:'POST',body:JSON.stringify({tool_id:card.id,source:'kali_curriculum',section_index:Number(picker.value),note:note.value})});
      if(row.execution_enabled!==false||row.graded!==false)curriculumRefuse('Saved note was not marked as study-only.');
      status.textContent=`Saved note ${row.id} on “${row.section_title}”. Study history only. Nothing executed.`;
      note.value='';
      savedNotes=[row,...savedNotes.filter(item=>item.id!==row.id)];
      paintNotes(savedNotes);
      await refreshCurriculumLists(`Saved a study note on ${card.title}. Not a grade. Nothing was run.`);
    }catch(e){status.textContent=e.message;}
  };
  box.append(el('h3','Save a study note'),picker,note,save,status);
  const safety=await api('/api/kali/curriculum/safety');
  if(safety.execution_enabled!==false||safety.q1!=='BLOCKED'||safety.status!=='DESIGN_ONLY')curriculumRefuse('Safety notes refused.');
  const details=el('details');details.append(el('summary','Safety design notes (not live controls)'));
  for(const key of ['approvals','audit_logs','timeouts','emergency_stop','output_explanation'])details.append(el('h3',key.replaceAll('_',' ')),el('p',safety[key]));
  box.append(details,el('p','Official manual, not opened from here: '+card.docs,'lesson-help'));
  renderWorkflow(box,card,{
    paintStudy,
    paintNotes,
    notes:()=>savedNotes,
    setNotes(rows){savedNotes=rows;},
  });
  const full=visit.history_full?' Reading history is full. This open updated the current status and nothing was deleted.':'';
  await refreshCurriculumLists(`Opened ${card.title}. Simulated lesson only. Nothing was run.${full}`);
}
const previousExplorer=$('explorer').onclick;
$('explorer').onclick=async function(event){
  try{return await previousExplorer?.call(this,event);}
  finally{try{await refreshCurriculumLists();}catch(e){curriculumNotice(e.message);}}
};
const previousTools=$('tools').onclick;
$('tools').onclick=async function(event){
  try{return await previousTools?.call(this,event);}
  finally{
    try{await refreshCatalogOverview();}
    catch(e){$('catalog-study-overview').replaceChildren(el('h3','Study overview'),el('p',e.message,'lesson-help'));}
  }
};
