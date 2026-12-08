require('./local_services_gate.cjs').requireLocalServices(__filename);
const {spawn}=require('node:child_process'),fs=require('node:fs'),path=require('node:path'),os=require('node:os'),assert=require('node:assert/strict');
const out=path.resolve('docs/final-integration/browser-final');if(fs.existsSync(out))throw Error('New evidence directory required');fs.mkdirSync(out,{recursive:true});
const profile=fs.mkdtempSync(path.join(os.tmpdir(),'final-chrome-'));
const log=fs.openSync(path.join(out,'server.log'),'a');
const server=spawn('C:/Users/Jayson/Desktop/cybersecurity_AI/.venv/Scripts/python.exe',['-X','utf8','-B','tools/final_browser_server.py'],{windowsHide:true,stdio:['ignore',log,log]});
const chrome=spawn('C:/Program Files/Google/Chrome/Application/chrome.exe',['--headless=new','--remote-debugging-address=127.0.0.1','--remote-debugging-port=9227','--user-data-dir='+profile,'--no-first-run','--no-default-browser-check','--disable-background-networking','--disable-component-update','--disable-sync','--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1','about:blank'],{windowsHide:true,stdio:'ignore'});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));let ws,seq=0;const pending=new Map(),evidence={actual_inference:false,checks:[],errors:[]};
function call(method,params={}){return new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});}
async function evaluate(expression){const r=await call('Runtime.evaluate',{expression,returnByValue:true,awaitPromise:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
async function waitFor(expr){for(let i=0;i<150;i++){if(await evaluate(expr))return;await sleep(100);}throw Error('Timeout: '+expr);}
async function shot(name){const r=await call('Page.captureScreenshot',{format:'png'});fs.writeFileSync(path.join(out,name),Buffer.from(r.data,'base64'));}
(async()=>{try{
 let ready=false;for(let i=0;i<100;i++){try{const r=await fetch('http://127.0.0.1:8767/api/status',{headers:{'x-mycyberai-desktop-token':'Q'.repeat(32)}});if(r.ok){ready=true;break;}}catch{}await sleep(100);}assert(ready,'Studio fixture starts');
 let tab;for(let i=0;i<100;i++){try{tab=await(await fetch('http://127.0.0.1:9227/json/new?about:blank',{method:'PUT'})).json();break;}catch{await sleep(100);}}assert(tab,'Chrome starts');
 ws=new WebSocket(tab.webSocketDebuggerUrl);await new Promise((r,j)=>{ws.onopen=r;ws.onerror=j;});ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(m.error.message)):p.resolve(m.result);}else if(m.method==='Fetch.requestPaused'){call(m.params.request.url.startsWith('http://127.0.0.1:8767/')?'Fetch.continueRequest':'Fetch.failRequest',{requestId:m.params.requestId,...(m.params.request.url.startsWith('http://127.0.0.1:8767/')?{}:{errorReason:'BlockedByClient'})}).catch(()=>{});}else if(m.method==='Runtime.exceptionThrown')evidence.errors.push(m.params.exceptionDetails.text);};
 await call('Fetch.enable',{patterns:[{urlPattern:'*'}]});await call('Page.enable');await call('Runtime.enable');await call('Network.enable');await call('Network.setBlockedURLs',{urls:['http://*','https://*']});
 // Restrict browser navigation/subresources to the approved loopback fixture using Fetch interception.
 await call('Network.setBlockedURLs',{urls:['*google.com*','*googleapis.com*','*gstatic.com*']});
 await call('Network.setExtraHTTPHeaders',{headers:{'x-mycyberai-desktop-token':'Q'.repeat(32)}});
 await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});await call('Page.navigate',{url:'http://127.0.0.1:8767/'});
 await waitFor("document.querySelectorAll('#topic option').length>2");assert(await evaluate('document.documentElement.scrollWidth<=innerWidth'));evidence.checks.push('desktop no horizontal overflow');await shot('desktop.png');
 await evaluate("document.querySelector('[data-mode=teacher]').click();document.getElementById('message').value='Teach me Python loops';document.getElementById('chat').requestSubmit()");
 await waitFor("document.querySelectorAll('.message').length>=2 && !document.getElementById('send').disabled");
 evidence.initial=await evaluate("document.getElementById('messages').textContent");assert(evidence.initial.includes('Python Loops'));evidence.checks.push('real browser to offline authored backend');
 for(let i=0;i<3;i++){await evaluate("document.getElementById('simplify').click()");await waitFor("document.querySelectorAll('.message').length>="+(4+2*i)+" && !document.getElementById('send').disabled");}
 evidence.transcript=await evaluate("document.getElementById('messages').textContent");evidence.checks.push('three simplification actions complete');await shot('conversation.png');
 await evaluate("document.getElementById('message').focus()");assert.equal(await evaluate('document.activeElement.id'),'message');evidence.checks.push('composer keyboard focus');
 await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});assert(await evaluate('document.documentElement.scrollWidth<=innerWidth'));evidence.checks.push('mobile no horizontal overflow');await shot('mobile.png');
 evidence.context=await evaluate("document.getElementById('conversation-topic').textContent");assert(evidence.context.includes('Loops'));evidence.decision='PASS';
 }catch(e){evidence.decision='FAIL';evidence.failure=e.stack;process.exitCode=1;}finally{
 if(ws){try{await call('Browser.close');}catch{}ws.close();}chrome.kill();server.kill();await sleep(600);fs.closeSync(log);
 evidence.processes={chromePid:chrome.pid,serverPid:server.pid,chromeExit:chrome.exitCode,serverExit:server.exitCode};fs.writeFileSync(path.join(out,'result.json'),JSON.stringify(evidence,null,2));console.log(JSON.stringify(evidence));
 }} )();
