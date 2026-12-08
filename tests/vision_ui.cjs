const fs=require('node:fs'),vm=require('node:vm'),assert=require('node:assert/strict');
const nodes={};
function node(){return {children:[],_text:'',handlers:{},style:{},scrollHeight:26,hidden:false,disabled:false,
 get textContent(){return this._text+this.children.map(n=>n.textContent).join('');},set textContent(v){this._text=v;this.children=[];},
 append(...n){this.children.push(...n);},replaceChildren(){this.children=[];this._text='';},setAttribute(k,v){this[k]=v;},click(){this.clicked=true;},
 addEventListener(k,fn){this.handlers[k]=fn;}};}
const get=id=>nodes[id]??=node();
const source=fs.readFileSync('static/app.js','utf8');
const header=source.slice(0,source.indexOf('const el ='));
const tail=source.slice(source.indexOf("$('image-picker').onchange"));
const context={createChatScroll:()=>({}),document:{getElementById:get,createElement:node},notice:s=>context.noticeText=s,fetch:async()=>({json:async()=>({model:'fixture',available:false,decoder_available:false})})};
vm.createContext(context);vm.runInContext(header+tail,context);
const file=(type='image/png',size=20,name='<img onerror=x>.png')=>({type,size,name});
get('image-picker').onchange({target:{files:[file()],value:'x'}});
assert.equal(get('image-queue').children[0].children[0].textContent,'<img onerror=x>.png');
assert.equal(get('image-clear').hidden,false);
assert.equal(get('image-queue').hidden,false);
let prevented=false;get('composer').handlers.drop({preventDefault(){prevented=true;},dataTransfer:{files:[file('image/jpeg')]}});assert.ok(prevented);
get('prompt').handlers.paste({preventDefault(){},clipboardData:{items:[{kind:'file',getAsFile:()=>file('image/webp')}]}});
vm.runInContext('if(pendingImages.length!==3)throw Error("image count")',context);
get('image-picker').onchange({target:{files:[file()],value:''}});assert.match(context.noticeText,/Maximum3/);
get('image-clear').onclick();assert.equal(get('image-queue').textContent,'');
get('image-picker').onchange({target:{files:[file('text/html'),file('image/png',4194305)],value:''}});
vm.runInContext('if(pendingImages.length)throw Error("invalid accepted")',context);
get('image-attach').onclick();assert.equal(get('image-picker').clicked,true);
get('prompt').scrollHeight=300;get('prompt').handlers.input();assert.equal(get('prompt').style.height,'160px');assert.equal(get('prompt').style.overflowY,'auto');
get('prompt').scrollHeight=26;get('prompt').handlers.input();assert.equal(get('prompt').style.height,'26px');
get('image-picker').onchange({target:{files:[file(),file('image/jpeg',20,'second.jpg')],value:''}});
get('image-queue').children[0].children[1].onclick();vm.runInContext('if(pendingImages.length!==1)throw Error("remove failed")',context);
get('image-clear').onclick();assert.equal(get('image-clear').hidden,true);assert.equal(get('image-queue').hidden,true);
get('image-picker').onchange({target:{files:[file()],value:''}});
vm.runInContext('running=true;renderImageQueue()',context);assert.equal(get('image-queue').children[0].children[1].disabled,true);
get('image-queue').children[0].children[1].onclick();vm.runInContext('if(pendingImages.length!==1)throw Error("removed while loading")',context);
vm.runInContext('running=false',context);
let sent=0;get('composer').requestSubmit=()=>sent++;
vm.runInContext(source.split('\n').find(line=>line.startsWith("$('prompt').onkeydown")),context);
get('prompt').onkeydown({key:'Enter',shiftKey:true});get('prompt').onkeydown({key:'Enter',isComposing:true});assert.equal(sent,0);
get('prompt').onkeydown({key:'Enter',preventDefault(){}});assert.equal(sent,1);
const html=fs.readFileSync('static/index.html','utf8');
assert.match(html,/<input id="image-picker"[^>]* hidden>/);assert.match(html,/<textarea id="prompt" rows="1"/);
assert.match(html,/id="composer-info"/);assert.match(html,/id="image-attach"[^>]*aria-label="Attach images"/);
console.log('PASS: picker/drop/paste/count/size/type/clear/inert filename');
