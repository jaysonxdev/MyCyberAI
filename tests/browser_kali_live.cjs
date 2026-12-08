// Optional browser smoke test using installed Chrome and Node 22; no npm dependencies.
// Start the app on 127.0.0.1:8765 with a dedicated verification database first.
require('./local_services_gate.cjs').requireLocalServices(__filename); // refuses unless the owner approved local services (docs/TESTING.md)
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const out=path.resolve('artifacts');fs.mkdirSync(out,{recursive:true});
const browser=spawn('C:/Program Files/Google/Chrome/Application/chrome.exe',[
  '--headless=new','--remote-debugging-address=127.0.0.1','--remote-debugging-port=9224',
  '--user-data-dir='+path.join(out,'chrome-kali-live-profile'),'--no-first-run','--no-default-browser-check',
  '--disable-background-networking','about:blank'
],{windowsHide:true,stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
let ws, seq=0;const pending=new Map(),errors=[];
function call(method,params={}) {return new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});}
async function evaluate(expression) {const r=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw new Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
async function waitFor(expression,timeout=30000){const end=Date.now()+timeout;while(Date.now()<end){if(await evaluate(expression))return;await sleep(100);}throw new Error('Timed out: '+expression);}
async function screenshot(name){const r=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(out,name),Buffer.from(r.data,'base64'));}
(async()=>{
  try {
    let tabs;for(let i=0;i<100;i++){try{tabs=await (await fetch('http://127.0.0.1:9224/json')).json();break;}catch{await sleep(100);}}
    if(!tabs)throw new Error('Chrome debugging did not start');
    const fresh=await (await fetch('http://127.0.0.1:9224/json/new?about:blank',{method:'PUT'})).json();
    ws=new WebSocket(fresh.webSocketDebuggerUrl);await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
    ws.onmessage=event=>{const m=JSON.parse(event.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);if(m.error)p.reject(new Error(m.error.message));else p.resolve(m.result);}else if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);else if(m.method==='Log.entryAdded'&&m.params.entry.level==='error')errors.push(m.params.entry.text);};
    await call('Page.enable');await call('Runtime.enable');await call('Log.enable');
    await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
    await call('Page.navigate',{url:'http://127.0.0.1:8876/'});
    await waitFor("document.getElementById('explorer')");
    await evaluate("document.getElementById('explorer').click()");
    await waitFor("document.getElementById('knowledge-status').textContent.includes('completed')");
    assert.ok((await evaluate("document.getElementById('knowledge-status').textContent")).includes('2939'));
    await evaluate("document.getElementById('knowledge-connect').click()");
    await waitFor("document.getElementById('knowledge-status').textContent.includes('verified read session')");
    await evaluate("document.getElementById('knowledge-search').value='nmap';document.getElementById('knowledge-search').dispatchEvent(new Event('input'))");
    await waitFor("[...document.querySelectorAll('#knowledge-list button')].some(b=>b.firstChild?.textContent==='nmap')");
    await evaluate("[...document.querySelectorAll('#knowledge-list button')].find(b=>b.firstChild?.textContent==='nmap').click()");
    await waitFor("document.querySelector('#knowledge-entry h2')?.textContent==='nmap'");
    assert.ok((await evaluate("document.getElementById('knowledge-entry').textContent")).includes('7.991+dfsg-1kali1'));
    assert.ok((await evaluate("document.getElementById('knowledge-entry').textContent")).includes('installed_document:'));
    await evaluate("[...document.querySelectorAll('#knowledge-entry button')].find(b=>b.textContent.includes('package version')).click()");
    await waitFor("document.getElementById('knowledge-notice').textContent.includes('7.991+dfsg-1kali1')");
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'),true);
    await screenshot('kali-live-desktop.png');
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'),true);
    await screenshot('kali-live-mobile.png');
    assert.deepEqual(errors,[]);
    console.log('PASS: live Tools Explorer connected to actual Kali, displayed 2939-package inventory, real Nmap version and installed-document sources, live read-only package version check, responsive layouts and clean console.');
  } finally {if(ws?.readyState===WebSocket.OPEN){await call('Browser.close').catch(()=>{});ws.close();}browser.kill();}
})().catch(e=>{console.error(e);process.exitCode=1;});
