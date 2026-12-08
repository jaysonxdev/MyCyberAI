// Actual Academy controller with DOM/API doubles; no browser or services.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Element {
 constructor(){this.children=[];this.dataset={};this.style={};this.hidden=false;this.classList={add(){},remove(){}};}
 appendChild(n){this.children.push(n);return n;} replaceChildren(...n){this.children=n;this.innerHTML='';}
 click(){return this.onclick?.();}
}
const elements={},html=fs.readFileSync('static/academy.html','utf8');
for(const m of html.matchAll(/\bid="([^"]+)"/g)){assert.ok(!elements[m[1]],'unique id');elements[m[1]]=new Element();}
const path={id:'linux',title:'<img src=x>',description:'A path',lessons:[{id:'shell',title:'Shell',order:1}],completed_count:0,lesson_count:1};
const lesson={id:'shell',path_id:'linux',title:'Shell',order:1,summary:'Navigation',active_explanation:'Authored beginner',quiz:[]};
const requests=[],diffs=['beginner','intermediate','advanced'].map(diff=>{const e=new Element();e.dataset.diff=diff;return e;});
let fail=false,count=0;
async function fetch(url,options={}){
 requests.push({url,options});if(fail)return {ok:false,status:503,json:async()=>({detail:'offline failure'})};
 let data;if(url.endsWith('/paths'))data={paths:[path]};
 else if(url.endsWith('/progress'))data={completion_percentage:0,recommended_lessons:['shell']};
 else if(url.includes('/lessons/'))data={...lesson,active_explanation:url.includes('advanced')?'Authored advanced':'Authored beginner'};
 else if(url.endsWith('/chat'))data={response:'### Simpler '+(++count)+'\n\n<script>bad()</script>'};
 else throw Error('unexpected '+url);
 return {ok:true,json:async()=>data};
}
const context=vm.createContext({console,fetch,window:{scrollTo(){}},document:{readyState:'complete',getElementById:id=>{assert.ok(elements[id],'existing '+id);return elements[id];},querySelectorAll:s=>s==='.diff-btn'?diffs:[],createElement:()=>new Element()}});
vm.runInContext(fs.readFileSync('static/academy.js','utf8'),context);
const settle=()=>new Promise(r=>setImmediate(r));
(async()=>{
 await settle();await settle();assert.equal(elements['academy-notice'].textContent,'');
 assert.equal(elements['academy-paths-nav'].children.length,1);assert.equal(elements['dashboard-paths-grid'].children.length,1);
 assert.match(elements['dashboard-paths-grid'].children[0].innerHTML,/&lt;img/);
 elements['btn-resume-next'].click();await settle();assert.equal(elements['lesson-title'].textContent,'Shell');assert.equal(elements['view-lesson'].hidden,false);
 for(let i=1;i<=3;i++){await elements['btn-simplify-xx'].click();assert.match(elements['simplification-container'].children[0].innerHTML,new RegExp('Simpler '+i));assert.doesNotMatch(elements['simplification-container'].children[0].innerHTML,/<script>/);}
 const calls=requests.filter(x=>x.url.endsWith('/chat'));assert.equal(calls.length,3);
 for(const call of calls){const b=JSON.parse(call.options.body);assert.equal(b.lesson_id,'shell');assert.equal(b.message,'x.x');assert.equal(b.session_id,JSON.parse(calls[0].options.body).session_id);}
 diffs[2].click();await settle();assert.equal(elements['lesson-explanation'].textContent,'Authored advanced');
 fail=true;elements['btn-resume-next'].click();await settle();assert.match(elements['academy-notice'].textContent,/offline failure/);
 console.log('PASS: Academy initialization, navigation, depth requests, repeated x.x payload/context, escaped rendering, API errors. DOM/API doubles only.');
})().catch(e=>{console.error(e);process.exitCode=1;});
