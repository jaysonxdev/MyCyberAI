const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const {conversationActions}=require('../static/conversation-menu.js');
function node(){return {children:[],handlers:{},hidden:false,append(...n){this.children.push(...n);},setAttribute(k,v){this[k]=v;},addEventListener(k,fn){this.handlers[k]=fn;},focus(){global.document.activeElement=this;},contains(n){return this===n||this.children.some(c=>c.contains(n));}};}
global.document={createElement:node,activeElement:null};let opened=0,renamed=0,deleted=0;
const item=conversationActions({id:'a',title:'<script>title</script>'},{open:()=>opened++,rename:()=>renamed++,delete:()=>deleted++});
assert.equal(item.open.children[0].className,'conversation-title');
assert.equal(item.open.children[0].textContent,'<script>title</script>');
// Guard the exact selector regression, without pretending to compute layout.
const css=fs.readFileSync('static/style.css','utf8');
assert.ok(!/#sessions\s+button\s*\{[^}]*width:\s*100%/.test(css),'Generic button width must not resize the action column');
assert.match(css,/#sessions \.conversation-row\{[^}]*grid-template-columns:minmax\(0,1fr\) 32px/);
assert.match(css,/#sessions \.conversation-open\{[^}]*min-width:0/);
assert.match(css,/#sessions \.conversation-more\{[^}]*width:32px/);
item.open.onclick();assert.equal(opened,1);assert.equal(deleted,0);
item.row.oncontextmenu({preventDefault(){}});const menu=item.row.children[2];assert.equal(menu.hidden,false);
menu.children[0].onclick();assert.equal(renamed,1);assert.equal(menu.hidden,true);
item.more.onclick();menu.children[1].onclick();assert.equal(deleted,1);
item.row.handlers.keydown({key:'ContextMenu',preventDefault(){}});assert.equal(menu.hidden,false);
item.row.handlers.keydown({key:'Escape'});assert.equal(menu.hidden,true);
const source=fs.readFileSync('static/app.js','utf8');let accepted=false,fail=false,apiCalls=0,refreshes=0,newChats=0,aborts=0;
const context={setTimeout,clearTimeout,current:'a',running:false,controller:{abort(){aborts++;}},streamCompletion:Promise.resolve(),setRunning(){},
 window:{confirm(text){assert.match(text,/<script>title/);return accepted;}},notice(){},
 $:()=>({click(){newChats++;}}),api:async()=>{apiCalls++;if(fail)throw Error('database unavailable');return {deleted:true};},sessions:async()=>refreshes++};
vm.createContext(context);vm.runInContext(source.slice(source.indexOf('async function renameConversation(')),context);
(async()=>{
 const conversation={id:'a',title:'<script>title</script>'};
 await context.deleteConversation(conversation);assert.equal(apiCalls,0);assert.equal(newChats,0);
 accepted=true;fail=true;await context.deleteConversation(conversation);assert.equal(newChats,0);assert.equal(refreshes,0);
 fail=false;context.running=true;await context.deleteConversation(conversation);assert.equal(aborts,1);assert.equal(newChats,1);assert.equal(refreshes,1);
 console.log('PASS: left/right/three-dot/keyboard, confirmation cancel, failure retention, streaming abort, successful reset');
})().catch(e=>{console.error(e);process.exitCode=1;});
