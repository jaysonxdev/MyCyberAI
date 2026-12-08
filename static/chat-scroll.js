/* One owner for chat scrolling. No smooth scrolling during streamed layout. */
(function(root){
  function createChatScroll(box,button,env=root){
    let following=true,lastTop=box.scrollTop,touchY=null,frame=null,anchor=null,current=null,pending=null;
    const positions=new Map();
    const gap=()=>Math.max(0,box.scrollHeight-box.clientHeight-box.scrollTop);
    const candidates=()=>{const blocks=[...box.querySelectorAll('.message-body > *, .chat-demo-card > *')];return blocks.length?blocks:[...box.children];};
    function capture(){
      const edge=box.getBoundingClientRect().top;
      const blocks=candidates();const index=blocks.findIndex(n=>n.getBoundingClientRect().bottom>edge);
      const node=blocks[index];
      anchor=node?{node,index,offset:node.getBoundingClientRect().top-edge}:null;
    }
    function update(){button.hidden=following||gap()<=4;}
    function pause(){following=false;capture();update();}
    function flush(){
      if(frame!==null)env.cancelAnimationFrame(frame);
      frame=null;
      if(pending!==null){box.scrollTop=pending;pending=null;capture();}
      if(following){box.scrollTop=Math.max(0,box.scrollHeight-box.clientHeight);capture();}
      else if(anchor){
        const node=box.contains(anchor.node)?anchor.node:candidates()[anchor.index];
        if(node){const offset=node.getBoundingClientRect().top-box.getBoundingClientRect().top;
          box.scrollTop+=offset-anchor.offset;capture();}
      }
      lastTop=box.scrollTop;update();
    }
    function changed(){if(frame===null)frame=env.requestAnimationFrame(flush);}
    box.addEventListener('scroll',()=>{
      const downward=box.scrollTop>lastTop;
      if(box.scrollTop<lastTop)following=false;
      if(downward&&gap()<=48)following=true;
      lastTop=box.scrollTop;capture();update();
    },{passive:true});
    box.addEventListener('wheel',e=>{if(e.deltaY<0)pause();},{passive:true});
    box.addEventListener('touchstart',e=>{touchY=e.touches[0]?.clientY??null;},{passive:true});
    box.addEventListener('touchmove',e=>{const y=e.touches[0]?.clientY;if(touchY!==null&&y>touchY)pause();touchY=y??null;},{passive:true});
    box.addEventListener('keydown',e=>{
      if(/^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName)||e.target.isContentEditable)return;
      if(['ArrowUp','PageUp','Home'].includes(e.key)||(e.key===' '&&e.shiftKey))pause();
    });
    button.addEventListener('click',()=>{following=true;pending=null;changed();});
    box.addEventListener('load',changed,true); // Image decode/layout completion.
    const resize=env.ResizeObserver?new env.ResizeObserver(changed):null;
    function observe(){if(resize){resize.disconnect();resize.observe(box);for(const child of box.children)resize.observe(child);}changed();}
    const mutation=env.MutationObserver?new env.MutationObserver(observe):null;
    mutation?.observe(box,{childList:true,subtree:true,characterData:true});
    env.addEventListener?.('resize',changed);
    capture();update();
    return {changed,mutate(render){if(!following)capture();render();flush();},
      switchTo(id){
        if(current!==null)positions.set(current,{top:box.scrollTop,following});
        if(positions.size>50)positions.delete(positions.keys().next().value);
        current=id;const saved=positions.get(id);following=saved?saved.following:true;
        pending=saved?saved.top:0;anchor=null;
        if(frame!==null){env.cancelAnimationFrame(frame);frame=null;}update();
      },isFollowing:()=>following};
  }
  root.createChatScroll=createChatScroll;
  if(typeof module!=='undefined')module.exports={createChatScroll};
})(typeof window!=='undefined'?window:globalThis);
