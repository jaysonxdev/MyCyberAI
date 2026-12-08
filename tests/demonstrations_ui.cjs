const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const elements={};
function element(id){return elements[id]??=( {hidden:true,disabled:false,value:'',options:[],textContent:'',append(x){this.options.push(x);if(!this.value)this.value=x.value;},addEventListener(){},focus(){}} );}
element('teaching-level').value='beginner';element('explanation-depth').value='deep';
let fail=false,mislabel=false;
const context={document:{getElementById:element,createElement:()=>({})},AbortController,setTimeout,clearTimeout,
fetch:async(path,options)=>{
 if(fail)throw Error('offline');
 const req=options?.body?JSON.parse(options.body):{};
 return {ok:true,json:async()=>path.endsWith('/preview')?{...req,title:'Training <script>',heading:'Observe',source:mislabel?'LIVE':'SIMULATED',execution_enabled:false,explanation:'inert',request:'<img onerror=alert(1)>',response:'fixture',terminal:'SIMULATED',detection:'defend',defense:'fix'}:{topics:[{id:'http',title:'HTTP'}]}};
}};
vm.runInNewContext(fs.readFileSync('static/demonstrations.js','utf8'),context);
const tick=()=>new Promise(r=>setTimeout(r,5));
(async()=>{
 await element('demo-toggle').onclick();await tick();
 assert.equal(element('demo-next').disabled,true);
 element('demo-pause').onclick();await tick();assert.equal(element('demo-next').disabled,false);
 element('demo-next').onclick();await tick();assert.match(element('demo-title').textContent,/2\/4/);
 element('demo-explain').onclick();assert.match(element('prompt').value,/step 2/);
 assert.equal(element('demo-request').textContent,'<img onerror=alert(1)>');
 element('demo-replay').onclick();await tick();assert.match(element('demo-title').textContent,/1\/4/);
 fail=true;element('demo-pause').onclick();await tick();assert.equal(element('demo-explain').disabled,true);assert.equal(element('demo-request').textContent,'');
 fail=false;mislabel=true;element('demo-pause').onclick();await tick();assert.equal(element('demo-explain').disabled,true);
 mislabel=false;element('demo-pause').onclick();await tick();assert.equal(element('demo-explain').disabled,false);
 element('demo-toy-input').value='<script>never runs</script>';element('demo-toy-run').onclick();assert.match(element('demo-toy-output').textContent,/<script>never runs<\/script>/);
 console.log('PASS: pause/resume, step, replay, synchronization, inert text, failure recovery, mislabel denial, toy input');
})().catch(e=>{console.error(e);process.exitCode=1;});
