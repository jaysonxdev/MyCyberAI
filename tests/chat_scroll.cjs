const assert=require('node:assert/strict');
const {createChatScroll}=require('../static/chat-scroll.js');
function fixture(){
  const handlers={},buttonHandlers={},frames=new Map();let next=0;
  const box={scrollTop:800,scrollHeight:1000,clientHeight:200,children:[],
    addEventListener(k,fn){handlers[k]=fn;},getBoundingClientRect(){return {top:0};},
    querySelectorAll(){return this.children;},contains(n){return this.children.includes(n);}};
  function node(top,height=100){return {tagName:'P',base:top,getBoundingClientRect(){return {top:this.base-box.scrollTop,bottom:this.base+height-box.scrollTop};}};}
  box.children=[node(0,1000)];
  const button={hidden:true,addEventListener(k,fn){buttonHandlers[k]=fn;}};
  const observers=[];
  class Observer{constructor(fn){observers.push(fn);}observe(){}disconnect(){}}
  const env={requestAnimationFrame(fn){frames.set(++next,fn);return next;},cancelAnimationFrame(id){frames.delete(id);},ResizeObserver:Observer,MutationObserver:Observer,addEventListener(){}};
  const control=createChatScroll(box,button,env);
  function flush(){const callbacks=[...frames.values()];frames.clear();for(const f of callbacks)f();}
  return {box,handlers,button,buttonHandlers,control,flush,frames,node,observers};
}
{
 const f=fixture();f.box.scrollHeight=1200;for(let i=0;i<100;i++)f.control.changed();assert.equal(f.frames.size,1);f.flush();assert.equal(f.box.scrollTop,1000);
 f.handlers.wheel({deltaY:-2});assert.equal(f.control.isFollowing(),false);
 f.box.scrollTop=600;f.handlers.scroll();f.box.scrollHeight=1500;f.control.changed();f.flush();assert.equal(f.box.scrollTop,600);assert.equal(f.button.hidden,false);
 f.buttonHandlers.click();f.flush();assert.equal(f.box.scrollTop,1300);assert.equal(f.control.isFollowing(),true);
}
{
 const f=fixture();f.handlers.touchstart({touches:[{clientY:100}]});f.handlers.touchmove({touches:[{clientY:140}]});assert.equal(f.control.isFollowing(),false);
 f.box.scrollTop=500;f.handlers.scroll();f.box.scrollTop=790;f.handlers.scroll();assert.equal(f.control.isFollowing(),true);
 f.handlers.keydown({key:'PageUp',target:{tagName:'DIV'}});assert.equal(f.control.isFollowing(),false);
 f.box.scrollTop=700;f.handlers.scroll();f.box.scrollTop=800;f.handlers.scroll();assert.equal(f.control.isFollowing(),true);
 f.handlers.keydown({key:'ArrowUp',target:{tagName:'TEXTAREA'}});assert.equal(f.control.isFollowing(),true);
}
{
 const f=fixture();f.box.children=[f.node(0,400),f.node(400,600)];f.box.scrollTop=500;f.handlers.wheel({deltaY:-10});
 // Image/table above the visible block grows without user intent.
 f.box.children[1].base+=120;f.box.scrollHeight+=120;f.handlers.load();f.flush();assert.equal(f.box.scrollTop,620);
 // Markdown replaces nodes, preserving the visible block ordinal/offset.
 f.control.mutate(()=>{f.box.children=[f.node(0,600),f.node(600,600)];f.box.scrollHeight=1200;});assert.equal(f.box.scrollTop,700);
}
{
 const f=fixture();f.control.switchTo('a');f.control.changed();f.flush();
 f.box.scrollTop=350;f.handlers.scroll();f.control.switchTo('b');f.box.scrollHeight=700;f.control.changed();f.flush();assert.equal(f.box.scrollTop,500);
 f.control.switchTo('a');f.box.scrollHeight=1000;f.control.changed();f.flush();assert.equal(f.box.scrollTop,350);assert.equal(f.control.isFollowing(),false);
 f.box.scrollHeight=1200;f.observers[0]();f.flush();assert.equal(f.box.scrollTop,350);
}
console.log('PASS: streaming/coalescing, wheel/touch/keyboard, jump/resume, image/table/Markdown expansion, conversation restoration');
