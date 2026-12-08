/* Interface only. Never starts SSH or a browser from this client. */
(() => {
 const get=id=>document.getElementById(id);
 let revision=0;
 async function request(path,body){
   const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),5000);
   try{
     const r=await fetch('/api/kali-workspace/'+path,{method:body===undefined?'GET':'POST',headers:{'Content-Type':'application/json'},...(body===undefined?{}:{body:JSON.stringify(body)}),signal:controller.signal});
     const d=await r.json();if(!r.ok)throw Error(d.detail||'Request denied');return d;
   }finally{clearTimeout(timer);}
 }
 async function refresh(){const mine=++revision;
   try{const d=await request('status');if(mine!==revision)return;
     get('kali-connection-status').textContent=JSON.stringify(d.connection,null,2);
     get('kali-browser-state').textContent=d.browser.state+' — '+d.browser.label+' | Gate A BLOCKED; B/C UNAUTHORIZED';
     get('kali-workspace-audit').textContent=d.audit.map(a=>`${a.seq} ${a.at} ${a.event} ${a.label}`).join('\n');
   }catch{get('kali-workspace-notice').textContent='Status unavailable — no verification or observation claimed.';}
 }
 async function action(path,body){
   get('kali-workspace-notice').textContent='Submitting interface request only...';
   try{await request(path,body);get('kali-workspace-notice').textContent='Disconnected. No experiment enabled.';}
   catch(e){get('kali-workspace-notice').textContent=e.name==='AbortError'?'Request timed out; state unverified.':e.message;}
   finally{await refresh();}
 }
 get('kali-status-refresh').onclick=refresh;
 get('kali-check').onclick=()=>{if(window.confirm('Use the existing approved mycyberai_ro helper for one pinned read-only diagnostics request? No lab access or execution is authorized.'))action('connection/check',{consent:true});};
 get('kali-disconnect').onclick=()=>{revision++;get('kali-consent').checked=false;action('disconnect',{});};
 get('kali-session').onclick=()=>{const consent=get('kali-consent').checked;get('kali-consent').checked=false;action('browser/session',{consent,destination:get('kali-destination').value});};
 get('kali-workspace-panel').addEventListener('toggle',()=>{if(get('kali-workspace-panel').open)refresh();});
})();
