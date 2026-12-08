// Actual controller in DOM/API doubles only. No browser, devices, or network.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const results=[];
class Element {
 constructor(){this.children=[];this.listeners={};this.style={};this.value='';this.innerHTML='';this.textContent='';this.classList={add(){},remove(){},toggle(){}};}
 addEventListener(n,f){this.listeners[n]=f;} setAttribute(){} getAttribute(){return '';}
 appendChild(e){this.children.push(e);} querySelector(){return new Element();}querySelectorAll(){return [];}click(){}focus(){}
}
const flush=()=>new Promise(r=>setImmediate(r));
async function check(name,fn){try{await fn();results.push({name,pass:true});}catch(e){results.push({name,pass:false,error:e.message});}}
async function setup(mode='empty'){
 const nodes=new Map(),calls=[];let ready;const get=id=>{if(!nodes.has(id))nodes.set(id,new Element());return nodes.get(id);};
 const tier={content:'content',standard_summary:'standard',simplified_summary:'simple',eli5_summary:'eli5',worked_example:'example',common_mistakes:[]};
 const lesson={lesson_id:'fixture',title:'Inert fixture',category:'QA',short_description:'fixture',tiers:{beginner:tier},quizzes:[]};
 const doc={getElementById:get,querySelectorAll:()=>[],createElement:()=>new Element(),addEventListener:(n,f)=>{if(n==='DOMContentLoaded')ready=f;}};
 const fetch=async(url,opt={})=>{calls.push({url,method:opt.method||'GET'});if(url==='/api/android/chat')return {ok:mode!=='error',status:mode==='error'?500:200,json:async()=>mode==='error'?{detail:'fixture failure'}:{text:'Safe tutor response'}};return {ok:true,json:async()=>url==='/api/android/lessons'?(mode==='lesson'?[lesson]:[]):url.includes('/complete')?{}:lesson};};
 vm.runInNewContext(fs.readFileSync('static/android_academy.js','utf8'),{document:doc,fetch,console,alert(){},window:{},TextEncoder,Uint8Array,DataView});ready();await flush();await flush();return {get,calls};
}
(async()=>{
 await check('initialization is local-only',async()=>{const s=await setup();assert.equal(s.calls[0].url,'/api/android/lessons');assert(s.calls.every(c=>c.url.startsWith('/api/android/')));});
 await check('untrusted chat text remains literal',async()=>{const s=await setup();s.get('chat-input-field').value='<img src="https://untrusted.example/x">';await s.get('chat-send-btn').listeners.click();assert(!s.get('chat-messages-container').children.some(e=>e.innerHTML.includes('<img')),'User text was interpolated into HTML');});
 await check('HTTP failure produces explicit tutor error',async()=>{const s=await setup('error');s.get('chat-input-field').value='help';await s.get('chat-send-btn').listeners.click();const a=s.get('chat-messages-container').children;assert(a.some(e=>(e.innerHTML+e.textContent).includes('Error')),'HTTP failure detail not shown');});
 await check('rendering alone does not mark mastery complete',async()=>{const s=await setup('lesson');assert(!s.calls.some(c=>c.url.includes('/complete')&&c.method==='POST'),'Opening a lesson automatically completes it');});
 console.log(JSON.stringify({actual_browser:false,checks:results},null,2));process.exitCode=results.some(r=>!r.pass)?1:0;
})();
