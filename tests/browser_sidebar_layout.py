"""Offline native Chrome layout check: no app/server/network or user profile."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

from local_services_gate import require
require('browser_sidebar_layout.py (headless Chrome)')  # refuses unless the owner approved local services (docs/TESTING.md)
ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'artifacts/sidebar-layout';OUT.mkdir(parents=True,exist_ok=True)
chrome=Path('C:/Program Files/Google/Chrome/Application/chrome.exe')
if not chrome.exists():raise SystemExit('BLOCKED: native Chrome unavailable')
checks=r'''
const list=document.getElementById('sessions');
for(const [id,name] of [['normal','HTTP basics'],['long','A deliberately long conversation title that must truncate only at the available sidebar boundary']]){
 const item=conversationActions({id,title:name},{open(){},rename(){},delete(){}});item.row.id=id;
 const sub=document.createElement('small');sub.textContent='Teacher / beginner';item.open.append(sub);list.append(item.row);
}
requestAnimationFrame(()=>requestAnimationFrame(()=>{
 const results=[];
 for(const id of ['normal','long']){
  const row=document.getElementById(id),open=row.querySelector('.conversation-open'),title=row.querySelector('.conversation-title'),more=row.querySelector('.conversation-more'),sub=row.querySelector('small');
  results.push({id,row:row.getBoundingClientRect().width,open:open.getBoundingClientRect().width,title:title.clientWidth,titleScroll:title.scrollWidth,more:more.getBoundingClientRect().width,subtitle:sub.clientWidth});
 }
 const expected=list.clientWidth;
 const pass=results.every(r=>Math.abs(r.row-expected)<=2&&r.title>=140&&r.subtitle>=140&&r.more===32)
   &&results[0].titleScroll<=results[0].title+1&&results[1].titleScroll>results[1].title;
 document.body.dataset.layout=pass?'PASS':'FAIL';
 const out=document.createElement('pre');out.id='layout-results';out.textContent=JSON.stringify({pass,viewport:innerWidth,results});document.body.append(out);
}));
'''
with tempfile.TemporaryDirectory(prefix='sidebar-layout-') as folder:
    folder=Path(folder)
    html='<html><head><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="stylesheet" href="'+(ROOT/'static/style.css').as_uri()+'"></head><body class="sidebar-open"><div class="shell"><aside id="sidebar"><nav id="sessions"></nav></aside><main>Offline layout fixture</main></div><script>'+(ROOT/'static/conversation-menu.js').read_text(encoding='utf-8')+'</script><script>'+checks+'</script></body></html>'
    fixture=folder/'fixture.html';fixture.write_text(html,encoding='utf-8')
    for label,size in [('desktop','1280,900'),('mobile','390,844')]:
        try:
            result=subprocess.run([str(chrome),'--headless=new','--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND','--user-data-dir='+str(folder/label),'--window-size='+size,'--virtual-time-budget=1500','--dump-dom',fixture.as_uri()],capture_output=True,timeout=25,creationflags=getattr(subprocess,'CREATE_NO_WINDOW',0))
        except subprocess.TimeoutExpired:raise SystemExit('BLOCKED: native Chrome timeout; no sandbox bypass attempted')
        output=result.stdout.decode('utf-8',errors='replace')
        (OUT/(label+'.html')).write_text(output,encoding='utf-8');(OUT/(label+'-stderr.log')).write_bytes(result.stderr)
        if not re.search(r'data-layout="PASS"',output):raise SystemExit('FAIL/BLOCKED: native layout result unavailable or failed; inspect '+str(OUT))
        print(label+': '+re.search(r'<pre id="layout-results">(.*?)</pre>',output,re.S)[1])
