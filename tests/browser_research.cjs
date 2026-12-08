// Optional browser smoke test using installed Chrome and Node 22; no npm dependencies.
// Start the app on 127.0.0.1:8765 with a dedicated verification database first.
require('./local_services_gate.cjs').requireLocalServices(__filename); // refuses unless the owner approved local services (docs/TESTING.md)
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const out=path.resolve('artifacts');fs.mkdirSync(out,{recursive:true});
const browser=spawn('C:/Program Files/Google/Chrome/Application/chrome.exe',[
  '--headless=new','--remote-debugging-address=127.0.0.1','--remote-debugging-port=9227',
  '--user-data-dir='+path.join(out,'chrome-research-review-profile'),'--no-first-run','--no-default-browser-check',
  '--disable-background-networking','about:blank'
],{windowsHide:true,stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let ws, seq=0;const pending=new Map(),errors=[];
function call(method,params={}) {return new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});}
async function evaluate(expression) {const r=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
async function waitFor(expression,timeout=30000){const end=Date.now()+timeout;while(Date.now()<end){if(await evaluate(expression))return;await sleep(100);}throw new Error('Timed out: '+expression);}
async function screenshot(name){const r=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(out,name),Buffer.from(r.data,'base64'));}
(async()=>{
try{
 let tabs;for(let i=0;i<100;i++){try{tabs=await(await fetch('http://127.0.0.1:9227/json')).json();break;}catch{await sleep(100);}}
 if(!tabs)throw new Error('Chrome did not start');
 const fresh=await(await fetch('http://127.0.0.1:9227/json/new?about:blank',{method:'PUT'})).json();
 ws=new WebSocket(fresh.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
 ws.onmessage=event=>{const m=JSON.parse(event.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);if(m.error)p.reject(new Error(m.error.message));else p.resolve(m.result);}else if(m.method==='Page.javascriptDialogOpening'){call('Page.handleJavaScriptDialog',{accept:true}).catch(()=>{});}else if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);else if(m.method==='Log.entryAdded'&&m.params.entry.level==='error')errors.push(m.params.entry.text);};
 await call('Page.enable');await call('Runtime.enable');await call('Log.enable');
 await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});


 await call('Page.navigate',{url:'http://127.0.0.1:8893/'});
 await waitFor("window.mycyberaiServerVersion && !document.getElementById('research-workspace').hidden");
 await evaluate("$('research-workspace').click()");
 await waitFor("!$('research-view').hidden");
 await evaluate("(async()=>{window.researchFixture=await api('/api/research/sessions',{method:'POST',body:JSON.stringify({topic:'Browser fixture',objective:'UI only; cancellation before reasoning.',iterations:1})});})()");
 await evaluate("api('/api/research/sessions/'+researchFixture.id+'/cancel',{method:'POST'})");
 await evaluate("researchSelected=researchFixture.id;researchRefresh()");
 await waitFor("$('research-detail').textContent.includes('cancelled')");
 assert.equal(await evaluate("$('research-detail').querySelectorAll('details').length"),4);
 await evaluate("$('research-detail').querySelector('details').open=true;researchRefresh()");
 await sleep(2200);
 assert.equal(await evaluate("$('research-detail').querySelector('details').open"),true);
 await screenshot('research-desktop.png');
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
 assert.equal(await evaluate('document.documentElement.scrollWidth<=window.innerWidth'),true);
 await screenshot('research-mobile.png');
 await evaluate("[...$('research-detail').querySelectorAll('button')].find(b=>b.textContent==='Discuss report in Serious Mode').click()");
 assert.equal(await evaluate("$('mode').value"),'serious');
 assert.equal(await evaluate("$('research-view').hidden"),true);
 assert.ok((await evaluate("$('prompt').value")).includes('untrusted research excerpt'));
 await evaluate("$('research-workspace').click();$('laboratory').click()");
 assert.equal(await evaluate("$('research-view').hidden"),true);
 assert.deepEqual(errors,[]);
 console.log('PASS Research Workspace: session/cancellation, report sections, retained expansion, desktop/mobile layout, Serious draft and lab navigation; clean console. No experiment executed.');
}finally{if(ws?.readyState===WebSocket.OPEN){await call('Browser.close').catch(()=>{});ws.close();}browser.kill();}
})().catch(e=>{console.error(e);process.exitCode=1;});
