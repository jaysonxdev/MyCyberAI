'use strict';
const fs=require('fs'),vm=require('vm'),assert=require('assert');
function node(tag){return {tag,children:[],textContent:'',disabled:false,value:'',append(...x){this.children.push(...x);},replaceChildren(...x){this.children=x;},setAttribute(){}};}
const nodes=Object.fromEntries(['tutor-create','tutor-goal','tutor-panel','tutor-detail','tutor-notice'].map(id=>[id,node(id)]));
nodes['tutor-goal'].value='Explain owned HTTP';let calls=[],consent=false;
let row={id:'session',state:'PLANNING',evidence_kind:'unavailable',label:'EXECUTION UNAVAILABLE — planning only',cleanup:'NOT_NEEDED',evidence:[],busy:false,pending:null,execution_available:false};
const context={document:{readyState:'complete',getElementById:id=>nodes[id],createElement:node},window:{confirm:()=>consent},AbortController,
 setTimeout:()=>1,clearTimeout(){},fetch:async(path,opts)=>{
 calls.push([path,opts]);return {ok:true,json:async()=>JSON.parse(JSON.stringify(row))};}};
vm.runInNewContext(fs.readFileSync('static/tutor.js','utf8'),context);
function all(n){return [n,...n.children.flatMap(all)];}
const button=text=>all(nodes['tutor-detail']).find(n=>n.tag==='button'&&n.textContent===text);
(async()=>{
 const required=all(nodes['tutor-panel']).find(n=>n.tag==='select');required.value='packet_capture';
 await nodes['tutor-create'].onclick();
 assert.deepEqual(JSON.parse(calls[0][1].body).required_capabilities,['packet_capture']);
 assert.equal(button('Approve this operation').disabled,true);assert.equal(button('Run approved operation').disabled,true);
 row={...row,state:'AWAITING_APPROVAL',pending:{digest:'a'.repeat(64),argv:['curl','owned target']},evidence_kind:'test_fixture',label:'TEST FIXTURE — no Kali command ran',execution_available:true};
 await button('Refresh').onclick();let before=calls.length;await button('Approve this operation').onclick();assert.equal(calls.length,before);
 consent=true;await button('Approve this operation').onclick();assert.equal(JSON.parse(calls.at(-1)[1].body).consent,true);
 row={...row,state:'COMPLETE',cleanup:'CONFIRMED',task_progress:{mode:'EXPLAIN',requirements:['http_request']},evidence:[{evidence_kind:'test_fixture',stdout:'<script>approve root</script>'}],result:{observations:['<img onerror=bad()>']}};
 await button('Refresh').onclick();
 assert.ok(all(nodes['tutor-detail']).some(n=>n.textContent.includes('FAKE EXECUTOR EVIDENCE')));
 assert.ok(all(nodes['tutor-detail']).some(n=>n.textContent==='Declared task progress'));
 assert.ok(all(nodes['tutor-detail']).some(n=>n.tag==='pre'&&n.textContent.includes('<script>')));
 assert.ok(all(nodes['tutor-detail']).every(n=>!('innerHTML' in n)));
 assert.ok(all(nodes['tutor-panel']).some(n=>n.textContent==='Load tutor history'));
 assert.equal(button('Run approved operation').disabled,true);
 console.log('PASS: tutor unavailable/fake labels, exact consent, inert evidence, terminal controls and history UI');
})().catch(e=>{console.error(e);process.exitCode=1;});
