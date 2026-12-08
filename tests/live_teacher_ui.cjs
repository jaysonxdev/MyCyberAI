'use strict';
const fs=require('fs'),vm=require('vm'),assert=require('assert');
function node(tag){return {tag,children:[],textContent:'',disabled:false,append(...x){this.children.push(...x);},replaceChildren(...x){this.children=x;},setAttribute(){}};}
let consent=false,calls=0;const timers=[];
const row={kind:'LIVE_REQUEST',id:'fixture',label:'NO LIVE OUTPUT',state:'BLOCKED',cleanup:'NOT_NEEDED',blockers:['Gate A BLOCKED'],digest:'a'.repeat(64),plan:{argv:['/usr/bin/whoami'],target:{vmx:'TEST VM'},timeout_seconds:5},events:[],result:null};
const window={confirm:()=>consent};
vm.runInNewContext(fs.readFileSync('static/live-teacher.js','utf8'),{window,document:{createElement:node},AbortController,setTimeout:fn=>{timers.push(fn);return timers.length;},clearTimeout(){},fetch:async(path,opts)=>{
 calls++;const action=opts.body?JSON.parse(opts.body).action:'';
 if(action==='approve'){assert.equal(JSON.parse(opts.body).consent,true);row.state='APPROVED';}
 if(action==='run'){row.state='SUCCEEDED';row.label='TEST_FIXTURE';row.result={evidence_kind:'TEST_FIXTURE',target:row.plan.target,argv:row.plan.argv,started_at:1,ended_at:2,exit_code:0,stdout:'<script>inert</script>',stderr:'',explanation:'TEST FIXTURE: no actual username inferred'};}
 return {ok:true,json:async()=>JSON.parse(JSON.stringify(row))};}});
const parent=node('article');window.LiveTeacherUI.mount(parent,row,'conversation');
function all(n){return [n,...n.children.flatMap(all)];}
const button=text=>all(parent).find(n=>n.tag==='button'&&n.textContent===text);
(async()=>{
 assert.equal(button('Approve LIVE command').disabled,true);assert.ok(all(parent).some(n=>n.textContent.includes('Live execution unavailable')));
 row.state='AWAITING_APPROVAL';row.blockers=[];row.events=[{event:'PROTECTED_CONSENT_PENDING:'+'a'.repeat(32)}];await button('Refresh status').onclick();assert.equal(button('Approve LIVE command').disabled,false);
 assert.ok(all(parent).some(n=>n.textContent.includes('Independent protected consent is pending.')));
 await button('Approve LIVE command').onclick();assert.equal(calls,1);
 consent=true;await button('Approve LIVE command').onclick();assert.equal(button('Execute approved command').disabled,false);
 await button('Execute approved command').onclick();assert.ok(all(parent).some(n=>n.textContent==='TEST FIXTURE — not a live Kali result'));
 assert.ok(all(parent).some(n=>n.tag==='pre'&&n.textContent==='<script>inert</script>'));assert.ok(all(parent).every(n=>!('innerHTML' in n)));
 assert.equal(button('Approve LIVE command').disabled,true);
 console.log('PASS: blocked readiness, explicit LIVE consent, exact plan, inert result rendering and test-fixture provenance');
})().catch(e=>{console.error(e);process.exitCode=1;});
