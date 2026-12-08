"use strict";
const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const source=fs.readFileSync('static/mobile/mobile.js','utf8').replaceAll(String.fromCharCode(13),'');
const fragment=source.slice(source.indexOf('  const STORAGE_KEY ='),source.indexOf('  let state ='));
const KEY='mycyberai_mobile_profile_v1';
const valid=()=>({profile_id:'learner',last_active_lesson_id:null,progress_map:{},completed_exercise_ids:[],preferences:{low_memory_mode:false,sync_enabled:false}});
const copy=v=>JSON.parse(JSON.stringify(v));
class Element {
 constructor(){this.style={};this.children=[];this.hidden=false;this.textContent='';this.checked=false;this.handlers={};this.classList={add(){},remove(){},toggle(){}};this.attrs={};this.queries={};}
 addEventListener(name,fn){this.handlers[name]=fn;}
 appendChild(v){this.children.push(v);return v;}
 replaceChildren(...v){this.children=v;}
 querySelector(q){return this.queries[q]??=(new Element());}
 getAttribute(k){return this.attrs[k];}
}
function subject(raw,ui=false){
 const data=new Map();if(raw!==null)data.set(KEY,raw);
 const mode={read:false,write:'',primaryOnly:false,afterRead:false};let writes=0;
 const nodes=new Map(),tiers=['standard','xx','xxx'].map(t=>{const e=new Element();e.attrs['data-tier']=t;return e;});
 const document={getElementById:id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);},
  querySelector:q=>q.includes(':checked')?{value:'0'}:document.getElementById(q),
  querySelectorAll:q=>q==='.tier-btn'?tiers:[],createElement:()=>new Element()};
 let queue=Promise.resolve();
 const context={document,navigator:{locks:{request:(name,options,action)=>{assert.equal(name,KEY);assert.equal(options.mode,'exclusive');const p=queue.then(action);queue=p.catch(()=>{});return p;}}},
  localStorage:{getItem:key=>{if(mode.read)throw new Error('Synthetic read unavailable');if(mode.afterRead&&key===KEY){mode.afterRead=false;throw new Error('Interrupted readback');}return data.has(key)?data.get(key):null;},
   setItem:(key,value)=>{writes++;if(mode.write&&(!mode.primaryOnly||key===KEY)){
     if(mode.write==='quota'){const e=new Error('Synthetic quota');e.name='QuotaExceededError';throw e;}
     if(mode.write==='before')throw new Error('Interrupted before write');
     if(mode.write==='after'){data.set(key,value);throw new Error('Interrupted after write');}
     if(mode.write==='corrupt'){data.set(key,'{truncated');return;}
     if(mode.write==='readback'){data.set(key,value);mode.afterRead=true;return;}
   }data.set(key,value);}},confirm:()=>true,alert:()=>{},console};
 vm.createContext(context);
 const exports='globalThis.audit={loadProfile,saveProfile,recoverProfile,emptyProfile'+(ui?',getState:()=>state,mutateProfile,openLesson,openQuiz,evaluateQuiz,lessons:BUNDLED_LESSONS,initializeProfile':'')+'};';
 vm.runInContext(ui?source.replace('  initializeProfile();\n})();','  initializeProfile();'+exports+'\n})();'):fragment+exports,context,{timeout:1000});
 return {api:context.audit,data,mode,nodes,tiers,writes:()=>writes,context};
}
const checks=[];
async function test(name,fn){await fn();checks.push({name,pass:true});}
(async()=>{
 await test('valid v1 data loads without rewriting or dropping fields',()=>{const raw=JSON.stringify(valid(),null,2),s=subject(raw);assert.deepEqual(copy(s.api.loadProfile()),valid());assert.equal(s.data.get(KEY),raw);assert.equal(s.writes(),0);});
 await test('missing key creates only an unsaved initial profile',()=>{const s=subject(null);assert.equal(s.api.loadProfile().profile_id,'mobile_local_user');assert.equal(s.writes(),0);});
 await test('malformed JSON including empty string blocks ordinary writes',()=>{for(const raw of ['', '{truncated']){const s=subject(raw);assert.throws(()=>s.api.loadProfile(),e=>e.code==='CORRUPT');assert.throws(()=>s.api.saveProfile(valid()),e=>e.code==='BLOCKED');assert.equal(s.data.get(KEY),raw);}});
 await test('invalid schemas and unsafe values preserve original data',()=>{for(const p of [null,[],{...valid(),progress_map:null},{...valid(),preferences:{sync_enabled:'true'}},{...valid(),future:1},{...valid(),progress_map:{x:{status:'<img>',is_bookmarked:false}}},{...valid(),progress_map:{x:{status:'completed',quiz_score:101}}}]){const raw=JSON.stringify(p),s=subject(raw);assert.throws(()=>s.api.loadProfile(),e=>e.code==='SCHEMA');assert.equal(s.data.get(KEY),raw);assert.equal(s.writes(),0);}});
 await test('unavailable reads surface errors without replacing storage',()=>{const raw=JSON.stringify(valid()),s=subject(raw);s.mode.read=true;assert.throws(()=>s.api.loadProfile(),e=>e.code==='UNAVAILABLE');assert.equal(s.data.get(KEY),raw);});
 await test('quota failure occurs on a real attempted write and preserves old bytes',()=>{const raw=JSON.stringify(valid()),s=subject(raw);const p=s.api.loadProfile();p.progress_map.x={status:'completed',quiz_score:95};s.mode.write='quota';assert.throws(()=>s.api.saveProfile(p),e=>e.code==='QUOTA');assert.equal(s.data.get(KEY),raw);assert.equal(s.writes(),1);});
 await test('interrupted primary writes keep last-good snapshot and fail visibly',()=>{for(const fault of ['before','after','corrupt','readback']){const raw=JSON.stringify(valid()),s=subject(raw);const p=s.api.loadProfile();p.progress_map.x={status:'completed',quiz_score:95};s.mode.write=fault;s.mode.primaryOnly=true;assert.throws(()=>s.api.saveProfile(p));assert.equal(s.data.get(KEY+'.last-good'),raw);if(fault==='before')assert.equal(s.data.get(KEY),raw);}});
 await test('stale writer is rejected without clobbering another tab',()=>{const s=subject(JSON.stringify(valid()));const draft=s.api.loadProfile(),other=valid();other.progress_map.other={status:'in-progress'};const raw=JSON.stringify(other);s.data.set(KEY,raw);assert.throws(()=>s.api.saveProfile(draft),e=>e.code==='STALE');assert.equal(s.data.get(KEY),raw);});
 await test('deliberate recovery keeps original and last-good backups',()=>{const raw='{damaged',s=subject(raw),good=JSON.stringify(valid());s.data.set(KEY+'.last-good',good);assert.throws(()=>s.api.loadProfile());assert.throws(()=>s.api.recoverProfile(raw,false),e=>e.code==='CONSENT');assert.equal(s.data.get(KEY),raw);const p=s.api.recoverProfile(raw,true);assert.equal(p.profile_id,'mobile_local_user');const backups=[...s.data.entries()].filter(([k])=>k.includes('.recovery.')).map(([,v])=>v);assert(backups.includes(raw));assert(backups.includes(good));});
 await test('recovery backup failure never resets the original',()=>{const raw='{damaged',s=subject(raw);s.mode.write='quota';assert.throws(()=>s.api.recoverProfile(raw,true),e=>e.code==='BACKUP');assert.equal(s.data.get(KEY),raw);});
 await test('UI blocks invalid loading and displays actionable error',()=>{const s=subject('{damaged',true);assert.equal(s.api.getState().profile,null);assert.equal(s.nodes.get('storage-error').hidden,false);assert.match(s.nodes.get('storage-error-message').textContent,/retained|damaged/);assert.equal(s.nodes.get('.mobile-main').inert,true);});
 await test('failed opening or bookmarking does not publish success state',async()=>{const s=subject(JSON.stringify(valid()),true),before=copy(s.api.getState().profile);s.mode.write='quota';await s.api.openLesson(s.api.lessons[0]);assert.equal(s.api.getState().activeLesson,null);assert.deepEqual(copy(s.api.getState().profile),before);s.mode.write='';await s.api.openLesson(s.api.lessons[0]);const opened=copy(s.api.getState().profile);s.mode.write='quota';await s.nodes.get('reader-bookmark-btn').onclick();assert.deepEqual(copy(s.api.getState().profile),opened);});
 await test('failed quiz save never marks completion or reports saved',async()=>{const s=subject(JSON.stringify(valid()),true);await s.api.openLesson(s.api.lessons[0]);s.api.openQuiz(s.api.lessons[0].quiz);const before=copy(s.api.getState().profile);s.mode.write='quota';await s.api.evaluateQuiz();assert.deepEqual(copy(s.api.getState().profile),before);assert.match(s.nodes.get('quiz-result-banner').textContent,/not saved/);});
 await test('serialized UI updates reload current data and retain both changes',async()=>{const s=subject(JSON.stringify(valid()),true);assert.deepEqual(await Promise.all([s.api.mutateProfile(p=>{p.progress_map.one={status:'in-progress'};}),s.api.mutateProfile(p=>{p.progress_map.two={status:'in-progress'};})]),[true,true]);assert.deepEqual(Object.keys(s.api.getState().profile.progress_map).sort(),['one','two']);});
 await test('browser without Web Locks refuses unsafe updates visibly',async()=>{const raw=JSON.stringify(valid()),s=subject(raw,true);s.context.navigator={};assert.equal(await s.api.mutateProfile(p=>{p.progress_map.x={status:'completed'};}),false);assert.equal(s.data.get(KEY),raw);assert.match(s.nodes.get('storage-error-message').textContent,/Web Locks/);});
 await test('successful save, restart, simplification and export remain compatible',async()=>{const s=subject(JSON.stringify(valid()),true);await s.api.openLesson(s.api.lessons[0]);await s.nodes.get('reader-bookmark-btn').onclick();const standard=s.nodes.get('reader-text').textContent;s.tiers[1].onclick();const simpler=s.nodes.get('reader-text').textContent;s.tiers[2].onclick();assert.notEqual(standard,simpler);assert.notEqual(simpler,s.nodes.get('reader-text').textContent);const restarted=subject(s.data.get(KEY),true);assert.equal(restarted.api.getState().profile.last_active_lesson_id,s.api.lessons[0].lesson_id);assert.equal(restarted.api.getState().profile.progress_map[s.api.lessons[0].lesson_id].is_bookmarked,true);restarted.nodes.get('btn-export-profile').onclick();assert.equal(restarted.nodes.get('export-output').children[1].readOnly,true);});
 await test('all interrupted UI writes keep the prior memory state and avoid success',async()=>{for(const fault of ['before','after','corrupt','readback']){const s=subject(JSON.stringify(valid()),true),before=copy(s.api.getState().profile);s.mode.write=fault;s.mode.primaryOnly=true;await s.api.openLesson(s.api.lessons[0]);assert.deepEqual(copy(s.api.getState().profile),before);assert.equal(s.api.getState().activeLesson,null);assert.equal(s.nodes.get('storage-error').hidden,false);}});
 await test('recovery rejects stale confirmation and ordinary reset retains identity and preferences',async()=>{const raw='{damaged',s=subject(raw);s.data.set(KEY,'{newer-damage');assert.throws(()=>s.api.recoverProfile(raw,true),e=>e.code==='STALE');assert.equal(s.data.get(KEY),'{newer-damage');const ui=subject(JSON.stringify(valid()),true);await ui.api.openLesson(ui.api.lessons[0]);const before=ui.data.get(KEY);await ui.nodes.get('btn-reset-progress').onclick();assert.equal(ui.api.getState().profile.profile_id,'learner');assert.deepEqual(copy(ui.api.getState().profile.preferences),valid().preferences);assert.equal(Object.keys(ui.api.getState().profile.progress_map).length,0);assert([...ui.data.entries()].some(([k,v])=>k.includes('.recovery.')&&v===before));});
 console.log(JSON.stringify({actual_browser:false,actual_network:false,checks,passed:checks.length,failed:0},null,2));
})().catch(error=>{console.error(error.stack);process.exitCode=1;});
