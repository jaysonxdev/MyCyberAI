// Execute the existing UI fixture in memory with a3B setting; no browser/server.
const fs=require('node:fs');
let script=fs.readFileSync('tests/learning_studio_ui.cjs','utf8');
script=script.replace("if(key==='settings')return response({provider:'offline',level:'beginner'});","if(key==='settings')return response({provider:'ollama',model:'qwen2.5:3b',level:'beginner'});");
const marker="  console.log('PASS: actual UI controller";
if(!script.includes(marker))throw Error('Fixture changed; review before inspection');
script=script.replace(marker,"  await elements.save.onclick();\n  const setting=requests.filter(r=>r.path==='/api/settings'&&r.options.method==='POST').at(-1);\n  assert.equal(JSON.parse(setting.options.body).model,'qwen2.5:3b');\n  console.log('PASS: saving preferences preserves selected3B model; no network or model used.');\n"+marker);
new Function('require',script)(require);
