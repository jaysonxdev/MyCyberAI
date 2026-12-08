/* Native confirmation keeps titles as text and supports keyboard/mobile users. */
function conversationActions(conversation, handlers) {
  const row=document.createElement('div');row.className='conversation-row';
  const open=document.createElement('button');open.className='conversation-open';open.type='button';
  const title=document.createElement('span');title.className='conversation-title';title.textContent=conversation.title;open.append(title);
  open.title=conversation.title;open.onclick=()=>handlers.open(conversation.id);
  const more=document.createElement('button');more.type='button';more.textContent='⋯';more.className='conversation-more';
  more.setAttribute('aria-label','Actions for '+conversation.title);more.setAttribute('aria-haspopup','menu');more.setAttribute('aria-expanded','false');
  const menu=document.createElement('div');menu.className='conversation-menu';menu.hidden=true;menu.setAttribute('role','menu');
  const close=()=>{menu.hidden=true;more.setAttribute('aria-expanded','false');};
  const items=[];
  for(const [label,action] of [['Rename',handlers.rename],['Delete',handlers.delete]]){
    const item=document.createElement('button');item.type='button';item.textContent=label;item.setAttribute('role','menuitem');
    item.onclick=()=>{close();action(conversation);};menu.append(item);items.push(item);
  }
  function show(){menu.hidden=false;more.setAttribute('aria-expanded','true');items[0].focus();}
  more.onclick=()=>menu.hidden?show():close();
  row.oncontextmenu=e=>{e.preventDefault();show();};
  row.addEventListener('keydown',e=>{
    if(e.key==='Escape'){close();more.focus();}
    if(e.key==='ContextMenu'||(e.key==='F10'&&e.shiftKey)){e.preventDefault();show();}
    if(!menu.hidden&&['ArrowDown','ArrowUp'].includes(e.key)){e.preventDefault();const index=items.indexOf(document.activeElement);items[(index+(e.key==='ArrowDown'?1:items.length-1))%items.length].focus();}
  });
  row.addEventListener('focusout',e=>{if(!row.contains(e.relatedTarget))close();});
  row.append(open,more,menu);return {row,open,more};
}
if(typeof module!=='undefined')module.exports={conversationActions};
