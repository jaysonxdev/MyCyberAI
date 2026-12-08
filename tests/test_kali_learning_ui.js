"use strict";
// DOM double only; no browser, network or owner credentials.
const assert = require("node:assert/strict"), fs=require("node:fs"), vm=require("node:vm"), path=require("node:path");
const elements=new Map();
function element() { return {value:"",textContent:"",disabled:false,children:[],replaceChildren(...children){this.children=children;this.value=children[0]?.value||"";}}; }
for(const id of ["package","learn","simplify","lesson","profiles","propose","proposal","ticket","start","refresh","cancel","stop","result","error"]) elements.set(id,element());
elements.get("package").value="coreutils";
let fail=false, calls=[];
const context={document:{getElementById:id=>elements.get(id),createElement:()=>element()},fetch:async(url,options)=>{
 calls.push({url,options});
 if(fail)return {ok:false,json:async()=>({detail:"Synthetic persistence failure"})};
 let value=url.includes("/tools/")?{lesson:{explanation:"<script>untrusted</script>"},profiles:[{id:"simulation.identity.v1",risk:"SIMULATION_ONLY"}]}:
 url.endsWith("/proposals")?{id:"fixture-task",status:"PROPOSED"}:{status:"QUEUED"};
 return {ok:true,json:async()=>value};
},console};
vm.runInNewContext(fs.readFileSync(path.join(__dirname,"../static/kali_learning.js"),"utf8"),context);
(async()=>{
 await elements.get("learn").onclick(); assert.equal(elements.get("lesson").textContent,"<script>untrusted</script>");
 await elements.get("simplify").onclick();assert.ok(calls.at(-1).url.endsWith("confusion=1"));
 await elements.get("propose").onclick();assert.ok(elements.get("proposal").textContent.includes("PROPOSED"));
 elements.get("ticket").value="{}";await elements.get("start").onclick();assert.equal(elements.get("ticket").value,"");
 const previous=elements.get("result").textContent;fail=true;await elements.get("refresh").onclick();
 assert.equal(elements.get("result").textContent,previous);assert.equal(elements.get("error").textContent,"Synthetic persistence failure");
 assert.equal(elements.get("refresh").disabled,false);
 console.log("5 UI checks passed (DOM double; no browser)");
})().catch(error=>{console.error(error);process.exitCode=1;});
