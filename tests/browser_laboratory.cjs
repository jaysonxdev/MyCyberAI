// Optional browser smoke test using installed Chrome and Node 22; no npm dependencies.
// Start the app on 127.0.0.1:8765 with a dedicated verification database first.
require('./local_services_gate.cjs').requireLocalServices(__filename); // refuses unless the owner approved local services (docs/TESTING.md)
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const out=path.resolve('artifacts');fs.mkdirSync(out,{recursive:true});
const browser=spawn('C:/Program Files/Google/Chrome/Application/chrome.exe',[
  '--headless=new','--remote-debugging-address=127.0.0.1','--remote-debugging-port=9225',
  '--user-data-dir='+path.join(out,'chrome-lab-review-profile'),'--no-first-run','--no-default-browser-check',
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
 let tabs;for(let i=0;i<100;i++){try{tabs=await(await fetch('http://127.0.0.1:9225/json')).json();break;}catch{await sleep(100);}}
 if(!tabs)throw new Error('Chrome did not start');
 const fresh=await(await fetch('http://127.0.0.1:9225/json/new?about:blank',{method:'PUT'})).json();
 ws=new WebSocket(fresh.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
 ws.onmessage=event=>{const m=JSON.parse(event.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);if(m.error)p.reject(new Error(m.error.message));else p.resolve(m.result);}else if(m.method==='Page.javascriptDialogOpening'){call('Page.handleJavaScriptDialog',{accept:true}).catch(()=>{});}else if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);else if(m.method==='Log.entryAdded'&&m.params.entry.level==='error')errors.push(m.params.entry.text);};
 await call('Page.enable');await call('Runtime.enable');await call('Log.enable');
 await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
 await call('Page.navigate',{url:'http://127.0.0.1:8878/'});
 await waitFor("document.readyState==='complete' && typeof refreshLab==='function' && !document.getElementById('laboratory').hidden");
 await evaluate("document.getElementById('laboratory').click()");
 await waitFor("document.getElementById('lab-status').textContent.includes('DISABLED')");
 await evaluate("window.labFixtureId='ui-loopback-'+Date.now();document.getElementById('lab-target-id').value=labFixtureId;document.getElementById('lab-ip').value='127.0.0.1';document.getElementById('lab-network').value='127.0.0.1/32';document.getElementById('lab-ports').value='8080';document.getElementById('lab-declaration').value='UI fixture only on owned loopback. No runner is configured and no packets will be sent by this verification.';document.getElementById('lab-ports-permission').checked=true;document.getElementById('lab-target-form').requestSubmit()");
 await waitFor("labData.targets.some(t=>t.id===labFixtureId && t.status==='pending')");
 await evaluate("[...document.querySelectorAll('#lab-targets .intel-item')].find(n=>n.textContent.includes(labFixtureId)).querySelector('button').click()");
 await waitFor("labData.targets.some(t=>t.id===labFixtureId && t.status==='approved')");
 await evaluate("document.getElementById('lab-target-select').value=labFixtureId;document.getElementById('lab-kind').value='tcp_ports';document.getElementById('lab-experiment-ports').value='8080';document.getElementById('lab-proposal-form').requestSubmit()");
 await waitFor("labData.runs.some(r=>r.target_id===labFixtureId && r.status==='proposed')");
 await evaluate("[...document.querySelectorAll('#lab-runs .intel-item')].find(n=>n.textContent.includes(labFixtureId)).querySelector('button').click()");
 await waitFor("labData.runs.some(r=>r.target_id===labFixtureId && r.status==='approved')");
 assert.equal(await evaluate("[...document.querySelectorAll('#lab-runs .intel-item')].find(n=>n.textContent.includes(labFixtureId)).querySelector('button').disabled"),true);
 await evaluate("[...document.querySelectorAll('#lab-runs .intel-item')].find(n=>n.textContent.includes(labFixtureId)).querySelectorAll('button')[2].click()");
 await waitFor("document.getElementById('lab-log').textContent.includes('experiment_approved')");
 assert.equal(await evaluate('document.documentElement.scrollWidth<=innerWidth'),true);
 await screenshot('laboratory-desktop.png');
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
 assert.equal(await evaluate('document.documentElement.scrollWidth<=innerWidth'),true);await screenshot('laboratory-mobile.png');
 await evaluate("[...document.querySelectorAll('#lab-runs .intel-item')].find(n=>n.textContent.includes(labFixtureId)).querySelectorAll('button')[3].click()");
 await waitFor("document.getElementById('lab-view').hidden && document.getElementById('prompt').value.includes('not_executed')");
 assert.equal(await evaluate("document.getElementById('mode').value"),'teacher');
 assert.ok((await evaluate("document.getElementById('prompt').value")).includes('not_executed'));
 await evaluate("document.getElementById('laboratory').click();document.getElementById('lab-stop').click()");
 await waitFor("document.getElementById('lab-status').textContent.includes('EMERGENCY STOP ACTIVE')");
 assert.equal(await evaluate("labData.runs.find(r=>r.target_id===labFixtureId).status"),'cancelled');
 await evaluate("document.getElementById('lab-release').click()");await waitFor("!labData.kill_switch");
 assert.equal(await evaluate("labData.runs.find(r=>r.target_id===labFixtureId).status"),'cancelled');
 assert.deepEqual(errors,[]);
 await call('Page.navigate',{url:'http://127.0.0.1:8000/'});
 await waitFor("document.readyState==='complete' && window.mycyberaiServerVersion");
 const productionVersion=await evaluate('window.mycyberaiServerVersion');
 if(String(productionVersion).startsWith('0.3.'))assert.equal(await evaluate("document.getElementById('laboratory').hidden"),true);
 console.log('Existing production backend version:',productionVersion,'(read-only compatibility check; no restart)');
 console.log('PASS: target registration/authorization, exact proposal approval, disabled real execution, live audit events, evidence-to-Teacher handoff, emergency stop/release, desktop/mobile layout, clean console. No scan or capture performed.');
}finally{if(ws?.readyState===WebSocket.OPEN){await call('Browser.close').catch(()=>{});ws.close();}browser.kill();}
})().catch(e=>{console.error(e);process.exitCode=1;});
