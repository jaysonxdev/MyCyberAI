// DOM/API doubles only. Models select/optgroup/dataset behavior missing from the legacy test double.
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const elements={};
class Element {
 constructor(tag='div'){this.tagName=tag;this.children=[];this.dataset={};this.hidden=true;this.disabled=false;this.value='';this.textContent='';}
 get options(){return this.children.flatMap(x=>x.tagName==='optgroup'?x.children:[x]);}
 get selectedOptions(){return this.options.filter(x=>x.value===this.value);}
 append(x){this.children.push(x);if(!this.value&&this.options.length)this.value=this.options[0].value;}
 addEventListener(){} focus(){}
}
const element=id=>elements[id]??=(new Element(id==='demo-topic'?'select':'div'));
element('teaching-level').value='beginner';element('explanation-depth').value='deep';
let fail=false,mislabel=false;
const context={document:{getElementById:element,createElement:tag=>new Element(tag)},AbortController,setTimeout,clearTimeout,
 fetch:async(path,options)=>{if(fail)throw Error('fixture offline');const req=options?.body?JSON.parse(options.body):{};return {ok:true,json:async()=>path.endsWith('/preview')?{...req,title:'Training <script>',heading:'Observe',source:mislabel?'LIVE':'SIMULATED',execution_enabled:false,explanation:'inert',request:'<img onerror=alert(1)>',response:'fixture',terminal:'SIMULATED',detection:'defend',defense:'fix'}:path.endsWith('/catalog')?{experiments:[]}:{topics:[{id:'http',title:'HTTP'}]}};}};
vm.runInNewContext(fs.readFileSync('static/demonstrations.js','utf8'),context);
const tick=()=>new Promise(r=>setTimeout(r,5));
(async()=>{
 await element('demo-toggle').onclick();await tick();assert.equal(element('demo-topic').value,'http');assert.equal(element('demo-next').disabled,true);
 element('demo-pause').onclick();await tick();assert.equal(element('demo-next').disabled,false);
 element('demo-next').onclick();await tick();assert.match(element('demo-title').textContent,/2\/4/);
 element('demo-explain').onclick();assert.match(element('prompt').value,/step 2/);assert.equal(element('demo-request').textContent,'<img onerror=alert(1)>');
 fail=true;element('demo-pause').onclick();await tick();assert.equal(element('demo-explain').disabled,true);assert.equal(element('demo-request').textContent,'');
 fail=false;mislabel=true;element('demo-pause').onclick();await tick();assert.equal(element('demo-explain').disabled,true);
 mislabel=false;element('demo-pause').onclick();await tick();assert.equal(element('demo-explain').disabled,false);
 console.log('PASS: grouped catalog, paused/stepped state, inert text, unavailable/mislabeled source denial. DOM/API doubles only.');
})().catch(e=>{console.error(e);process.exitCode=1;});
