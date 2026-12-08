"""Actual headless DOM smoke, file:// fixture + mocked fetch; no server/model."""
import json
from pathlib import Path
import re
import subprocess
import tempfile

from local_services_gate import require
require('browser_v05_offline.py (headless Chrome)')  # refuses unless the owner approved local services (docs/TESTING.md)
ROOT=Path(__file__).resolve().parents[1]
chrome=Path('C:/Program Files/Google/Chrome/Application/chrome.exe')
if not chrome.exists():
    raise SystemExit('BLOCKED: installed Chrome unavailable')
html=(ROOT/'static/index.html').read_text(encoding='utf-8')
html=re.sub(r'<script\b[^>]*>.*?</script>','',html,flags=re.S)
html=html.replace('href="/static/style.css"','href="'+(ROOT/'static/style.css').as_uri()+'"')
html=html.replace('href="/static/favicon.svg"','href="'+(ROOT/'static/favicon.svg').as_uri()+'"')
mock='''
window.setInterval=()=>0;
const saved={id:'saved',title:'Offline lesson',mode:'teacher',teaching_level:'beginner',technical_depth:'advanced',explanation_depth:'mastery',messages:[{role:'user',content:'TCP',status:'complete'},{role:'assistant',content:'## Chapter 1\\n\\n```sh\\necho "safe"\\n```',status:'complete',finish_reason:'length'}]};
window.fetch=async(path,options={})=>{let value;if(path==='/api/status')value={version:'0.5.0',serious_mode:true,teaching_depth:true,model:'fixture',status:'ready'};else if(path==='/api/conversations')value=[saved];else if(path.endsWith('/explanation-depth')){saved.explanation_depth=JSON.parse(options.body).explanation_depth;value=saved;}else value=saved;return {ok:true,json:async()=>value};};
'''
checks='''
(async()=>{try{
const assert=(ok,label)=>{if(!ok)throw Error(label);};
await load('saved');
assert(document.getElementById('explanation-depth').value==='mastery','restore depth');
assert([...document.querySelectorAll('[data-navigation]')].every(b=>!b.disabled),'loaded navigation');
assert(document.querySelector('.message-status').textContent.includes('Length limit'),'persisted truncation');
const target=document.createElement('div');document.body.append(target);
SafeMarkdown.render(target,'  ```sh\\necho "<img src=x onerror=alert(1)>"\\n  ```\\n\\n| A | B |\\n| --- | --- |\\n| x | y |');
assert(target.querySelector('pre code')&&target.querySelector('table'),'fences/table');
assert(!target.querySelector('img,script,iframe'),'HTML safe');
SafeMarkdown.render(target,'[bad](javascript:alert(1)) [ok](https://example.com)');
assert(target.querySelectorAll('a').length===1,'safe URLs');
seriousMarkdown(target,'~~~sh\\n~~~not-a-close\\n## Evidence\\necho code\\n~~~\\n## Detection and defense\\nDefend');
assert(target.querySelectorAll('details').length===1,'fence-safe serious sections');
assert(target.querySelector('pre').textContent.includes('## Evidence'),'code preserved');
document.getElementById('explanation-depth').value='quick';await document.getElementById('explanation-depth').onchange();
assert(saved.explanation_depth==='quick','persist depth change');
document.getElementById('new').click();
assert(document.getElementById('explanation-depth').value==='deep','new default');
assert([...document.querySelectorAll('[data-navigation]')].every(b=>b.disabled),'new navigation disabled');
document.body.dataset.v05Result='PASS';
const result=document.createElement('pre');result.id='browser-test-results';result.textContent='PASS: actual Chrome depth restore/change, navigation, truncation, fences/tables, HTML/URL safety, Serious code boundaries';document.body.append(result);
}catch(e){document.body.dataset.v05Result='FAIL';const result=document.createElement('pre');result.textContent='FAIL '+e.message;document.body.append(result);}})();
'''
scripts=[mock,(ROOT/'static/markdown.js').read_text(encoding='utf-8'),(ROOT/'static/app.js').read_text(encoding='utf-8'),checks]
html=html.replace('</body>',''.join('<script>'+s+'</script>' for s in scripts)+'</body>')
with tempfile.TemporaryDirectory(prefix='mycyberai-browser-v05-') as folder:
    path=Path(folder)/'fixture.html';path.write_text(html,encoding='utf-8')
    result=subprocess.run([str(chrome),'--headless=new','--disable-background-networking','--disable-component-update','--disable-sync','--no-first-run','--no-default-browser-check','--host-resolver-rules=MAP * ~NOTFOUND','--user-data-dir='+str(Path(folder)/'profile'),'--virtual-time-budget=3000','--dump-dom',path.as_uri()],capture_output=True,timeout=30)
    output=result.stdout.decode('utf-8',errors='replace')
    if not re.search(r'<body[^>]*data-v05-result="PASS"',output):
        (ROOT/'artifacts/teaching-v05/browser-failure.html').write_text(output,encoding='utf-8')
        (ROOT/'artifacts/teaching-v05/browser-stderr.log').write_bytes(result.stderr)
        print('Chrome exit:',result.returncode)
        print(result.stderr.decode('utf-8',errors='replace')[-1500:])
        raise SystemExit('FAIL/BLOCKED: headless fixture did not pass; inspect browser-failure.html')
    print('PASS: actual headless Chrome offline DOM fixture, no server/model/network fetch')
