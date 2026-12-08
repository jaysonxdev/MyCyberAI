// Optional browser smoke test using installed Chrome and Node 22; no npm dependencies.
// Start the app on 127.0.0.1:8765 with a dedicated verification database first.
require('./local_services_gate.cjs').requireLocalServices(__filename); // refuses unless the owner approved local services (docs/TESTING.md)
const {spawn}=require('node:child_process');
const fs=require('node:fs');
const path=require('node:path');
const assert=require('node:assert/strict');
const out=path.resolve('artifacts');fs.mkdirSync(out,{recursive:true});
const browser=spawn('C:/Program Files/Google/Chrome/Application/chrome.exe',[
  '--headless=new','--remote-debugging-address=127.0.0.1','--remote-debugging-port=9223',
  '--user-data-dir='+path.join(out,'chrome-profile'),'--no-first-run','--no-default-browser-check',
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
    let tabs;
    for(let i=0;i<100;i++){try{tabs=await (await fetch('http://127.0.0.1:9223/json')).json();break;}catch{await sleep(100);}}
    if(!tabs)throw new Error('Chrome debugging endpoint did not start');
    const fresh=await (await fetch('http://127.0.0.1:9223/json/new?about:blank',{method:'PUT'})).json();
    ws=new WebSocket(fresh.webSocketDebuggerUrl);
    await new Promise((resolve,reject)=>{ws.onopen=resolve;ws.onerror=reject;});
    ws.onmessage=event=>{const m=JSON.parse(event.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);if(m.error)p.reject(new Error(m.error.message));else p.resolve(m.result);}else if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);else if(m.method==='Log.entryAdded'&&m.params.entry.level==='error')errors.push(m.params.entry.text);};
    await call('Page.enable');await call('Runtime.enable');await call('Log.enable');
    await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
    await call('Page.navigate',{url:'http://127.0.0.1:8765/'});
    await waitFor("document.getElementById('status-text')?.textContent.includes('Ready')");
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'),true);
    await screenshot('desktop.png');
    await evaluate("document.getElementById('mode').value='research';document.getElementById('prompt').value='In one sentence, explain a TCP handshake.';document.getElementById('composer').requestSubmit()");
    await waitFor("!document.getElementById('send').disabled && document.querySelectorAll('.message').length===2",120000);
    assert.equal(await evaluate("document.getElementById('notice').textContent"),'');
    assert.ok((await evaluate("document.querySelector('.assistant .message-body').textContent")).length>20);
    await screenshot('conversation.png');
    await call('Page.reload');
    await waitFor("document.querySelectorAll('#sessions button').length>0");
    await evaluate("document.querySelector('#sessions button').click()");
    await waitFor("document.querySelectorAll('.message').length===2");
    assert.equal(await evaluate("document.getElementById('mode').value"),'research');
    assert.equal(await evaluate("document.getElementById('teaching-level').hidden"),true);
    await evaluate("document.getElementById('new').click();document.getElementById('mode').value='teacher';document.getElementById('mode').dispatchEvent(new Event('change'))");
    assert.equal(await evaluate("document.getElementById('teaching-level').value"),'beginner');
    await evaluate("document.getElementById('prompt').value='Explain a firewall.';document.getElementById('composer').requestSubmit()");
    await waitFor("!document.getElementById('send').disabled && document.querySelectorAll('.message').length===2",120000);
    console.log('BEGINNER RESPONSE:',await evaluate("document.querySelector('.assistant .message-body').textContent"));
    await evaluate("document.querySelector('[data-command=\"x.x\"]').click()");
    await waitFor("!document.getElementById('send').disabled && document.querySelectorAll('.message').length===4",120000);
    assert.equal(await evaluate("document.getElementById('notice').textContent"),'');
    console.log('SIMPLIFIED RESPONSE:',await evaluate("document.querySelectorAll('.assistant .message-body')[1].textContent"));
    await evaluate("document.getElementById('teaching-level').value='advanced';document.getElementById('teaching-level').dispatchEvent(new Event('change'))");
    await waitFor("!document.getElementById('teaching-level').disabled && document.getElementById('notice').textContent.includes('advanced')");
    await call('Page.reload');await waitFor("document.querySelectorAll('#sessions button').length>0");
    await evaluate("document.querySelector('#sessions button').click()");
    await waitFor("document.querySelectorAll('.message').length===4");
    assert.equal(await evaluate("document.getElementById('teaching-level').value"),'advanced');
    // Exercise the actual renderer with hostile output; markup must remain inert.
    await evaluate("(()=>{const n=document.createElement('div');markdown(n,'<img src=x onerror=alert(1)>\\n[bad](javascript:alert(1))\\n```python\\nprint(1)\\n```');globalThis.renderProbe=n;})()");
    assert.equal(await evaluate("renderProbe.querySelectorAll('img,script').length"),0);
    assert.equal(await evaluate("renderProbe.querySelectorAll('a').length"),0);
    assert.equal(await evaluate("renderProbe.querySelector('pre code').textContent"),'print(1)');
    await evaluate("document.getElementById('tools').click()");
    await waitFor("document.querySelectorAll('.tool-card').length===7");
    await evaluate("document.querySelector('.tool-card button').click()");
    await waitFor("!document.getElementById('tool-lesson').hidden");
    assert.equal(await evaluate("document.querySelector('#tool-lesson h2').textContent"),'What it does');
    assert.equal(await evaluate("document.querySelectorAll('.lesson-actions button')[1].disabled"),true);
    for(let step=0;step<3;step++){
      await evaluate("document.getElementById('lesson-answer').value='My understanding so far';document.getElementById('lesson-answer').dispatchEvent(new Event('input'));document.querySelectorAll('.lesson-actions button')[1].click()");
    }
    assert.equal(await evaluate("document.querySelector('#tool-lesson h2').textContent"),'Example output');
    assert.ok((await evaluate("document.getElementById('tool-lesson').textContent")).includes('SIMULATED OUTPUT - not executed'));
    await screenshot('guided-lesson.png');
    await evaluate("document.getElementById('lesson-answer').value='This is invented output';document.getElementById('lesson-answer').dispatchEvent(new Event('input'));document.querySelectorAll('.lesson-actions button')[1].click()");
    assert.equal(await evaluate("document.querySelector('#tool-lesson h2').textContent"),'Practice exercise');
    assert.equal(await evaluate("document.querySelectorAll('.lesson-actions button')[1].hidden"),true);
    await evaluate("document.querySelectorAll('.lesson-actions button')[2].click()");
    assert.equal(await evaluate("document.getElementById('chat-view').hidden"),false);
    assert.ok((await evaluate("document.getElementById('prompt').value")).includes('fictional simulations'));
    assert.equal(await evaluate("document.getElementById('send').disabled"),false);
    await evaluate("document.getElementById('tools').click()");
    await waitFor("!document.getElementById('catalog-view').hidden");
    await evaluate("document.getElementById('tool-search').value='firmware';document.getElementById('tool-search').dispatchEvent(new Event('input'))");
    assert.equal(await evaluate("document.querySelectorAll('.tool-card').length"),1);
    await screenshot('catalog.png');
    await evaluate("document.getElementById('back').click();document.getElementById('new').click()");
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'),true);
    assert.equal(await evaluate("getComputedStyle(document.getElementById('sidebar')).display"),'none');
    await screenshot('mobile.png');
    await evaluate("document.getElementById('menu').click()");
    assert.notEqual(await evaluate("getComputedStyle(document.getElementById('sidebar')).display"),'none');
    await screenshot('mobile-sidebar.png');
    await evaluate("document.getElementById('menu').click();document.getElementById('mode').value='teacher';document.getElementById('mode').dispatchEvent(new Event('change'))");
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'),true);
    await screenshot('mobile-tutor.png');
    await evaluate("document.getElementById('intelligence').click()");
    await waitFor("document.getElementById('intel-policy').textContent.includes('Maximum 2 hours')");
    assert.equal(await evaluate("document.getElementById('intel-sync').disabled"),true);
    assert.equal(await evaluate("document.querySelectorAll('#intel-feeds .intel-item').length"),3);
    await evaluate("window.previousResearchJob=intelData.jobs[0]?.id;document.getElementById('intel-topic').value='CVE-2099-9999';document.getElementById('intel-cap').value='2';document.getElementById('intel-job-form').requestSubmit()");
    await waitFor("intelData.jobs[0]?.id !== window.previousResearchJob && intelData.jobs[0]?.status === 'completed'");
    assert.equal(await evaluate("document.querySelectorAll('#intel-findings script').length"),0);
    assert.equal(await evaluate("window.sourceInjectionRan === undefined"),true);
    await evaluate("document.getElementById('intel-kill').click()");
    await waitFor("document.getElementById('intel-policy').textContent.startsWith('STOPPED')");
    await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
    await screenshot('intelligence-desktop.png');
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'),true);
    await screenshot('intelligence-mobile.png');
    await evaluate("document.getElementById('intel-kill').click()");
    await waitFor("document.getElementById('intel-policy').textContent.startsWith('Active')");
    await evaluate("document.querySelector('#intel-digest button').click()");
    assert.equal(await evaluate("document.getElementById('mode').value"),'teacher');
    assert.equal(await evaluate("document.getElementById('teaching-level').value"),'beginner');
    assert.equal(await evaluate("document.getElementById('intelligence-view').hidden"),true);
    await evaluate("document.getElementById('explorer').click()");
    await waitFor("document.getElementById('knowledge-status').textContent.includes('SSH: disabled')");
    assert.equal(await evaluate("document.getElementById('knowledge-connect').disabled"),true);
    await evaluate("document.getElementById('knowledge-search').value='nmap';document.getElementById('knowledge-search').dispatchEvent(new Event('input'))");
    await waitFor("document.querySelector('#knowledge-list button')?.textContent.includes('nmap')");
    await evaluate("document.querySelector('#knowledge-list button').click()");
    await waitFor("document.querySelector('#knowledge-entry h2')?.textContent==='nmap'");
    assert.equal(await evaluate("document.querySelectorAll('#knowledge-entry script').length"),0);
    await evaluate("document.getElementById('knowledge-level').value='advanced';document.getElementById('knowledge-level').dispatchEvent(new Event('change'))");
    assert.ok((await evaluate("document.getElementById('knowledge-entry').textContent")).includes('source provenance'));
    await call('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
    await screenshot('knowledge-desktop.png');
    await call('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});
    assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'),true);
    await screenshot('knowledge-mobile.png');
    await evaluate("[...document.querySelectorAll('#knowledge-entry button')].find(b=>b.textContent.includes('AI explanation')).click()");
    assert.equal(await evaluate("document.getElementById('mode').value"),'teacher');
    assert.equal(await evaluate("document.getElementById('teaching-level').value"),'advanced');
    assert.equal(await evaluate("document.getElementById('explorer-view').hidden"),true);
    assert.deepEqual(errors,[]);
    console.log('PASS: existing chats/levels/x.x/history, guided lessons, research dashboard/kill switch, Tools Explorer/search/level handoff, desktop/mobile layout, safe rendering and browser console.');
  } finally {
    if(ws?.readyState===WebSocket.OPEN){await call('Browser.close').catch(()=>{});ws.close();}
    browser.kill();
  }
})().catch(e=>{console.error(e);process.exitCode=1;});
