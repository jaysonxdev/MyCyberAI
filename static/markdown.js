/* DOM-only Markdown subset: no HTML parsing, script execution or remote assets. */
(function(root) {
  'use strict';
  const node=(tag,text)=>{const n=document.createElement(tag);if(text!==undefined)n.textContent=text;return n;};
  function inline(parent,text) {
    const re=/(`[^`\n]+`|\*\*[^*\n]+\*\*|\*[^*\n]+\*|\[[^\]\n]+\]\(https?:\/\/[^\s)]+\))/g;let end=0;
    for(const m of text.matchAll(re)) {
      parent.append(document.createTextNode(text.slice(end,m.index)));const v=m[0];
      if(v[0]==='`')parent.append(node('code',v.slice(1,-1)));
      else if(v.startsWith('**'))parent.append(node('strong',v.slice(2,-2)));
      else if(v[0]==='*')parent.append(node('em',v.slice(1,-1)));
      else {const at=v.indexOf(']('),a=node('a',v.slice(1,at));const url=v.slice(at+2,-1);try {const u=new URL(url);if(!['http:','https:'].includes(u.protocol))throw Error();a.href=u.href;a.target='_blank';a.rel='noopener noreferrer';parent.append(a);}catch{parent.append(document.createTextNode(v));}}
      end=m.index+v.length;
    }
    parent.append(document.createTextNode(text.slice(end)));
  }
  function highlight(code,text) {
    const re=/("(?:[^"\\]|\\.)*"|'[^'\n]*'|#[^\n]*|\b(?:def|class|return|import|from|if|else|for|while|function|const|let|sudo|true|false|None|SELECT|FROM|WHERE)\b|\b\d+\b)/g;let end=0;
    for(const m of text.matchAll(re)){code.append(document.createTextNode(text.slice(end,m.index)));const s=node('span',m[0]);s.className=m[0][0]==='#'?'syntax-comment':/^["']/.test(m[0])?'syntax-string':'syntax-keyword';code.append(s);end=m.index+m[0].length;}code.append(document.createTextNode(text.slice(end)));
  }
  const cells=line=>line.trim().replace(/^\|/,'').replace(/\|$/,'').split(/(?<!\\)\|/).map(c=>c.trim().replace(/\\\|/g,'|'));
  function render(target,input) {
    target.replaceChildren();const lines=String(input).replace(/\r\n?/g,'\n').split('\n');let i=0;
    while(i<lines.length){const line=lines[i];
      const fence=line.match(/^ {0,3}(`{3,}|~{3,})([^\n]*)$/);
      if(fence){const marker=fence[1],lang=fence[2].trim(),body=[];i++;while(i<lines.length&&!new RegExp('^ {0,3}'+marker[0]+'{'+marker.length+',}\\s*$').test(lines[i]))body.push(lines[i++]);if(i<lines.length)i++;
        const value=body.join('\n'),head=node('div');head.className='code-head';head.append(node('span',/^[A-Za-z0-9_+-]{1,30}$/.test(lang)?lang:'code'));const copy=node('button','Copy');copy.type='button';copy.onclick=async()=>{try{await navigator.clipboard.writeText(value);copy.textContent='Copied';}catch{copy.textContent='Select code to copy';}};head.append(copy);const pre=node('pre'),code=node('code');code.className='highlighted-code';highlight(code,value);pre.append(code);target.append(head,pre);continue;}
      if(!line.trim()){i++;continue;}
      if(i+1<lines.length&&line.includes('|')&&/^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$/.test(lines[i+1])){
        const wrap=node('div'),table=node('table'),thead=node('thead'),tr=node('tr'),headers=cells(line);wrap.className='markdown-table';headers.forEach(c=>{const th=node('th');th.scope='col';inline(th,c);tr.append(th);});thead.append(tr);table.append(thead);const tbody=node('tbody');i+=2;while(i<lines.length&&lines[i].includes('|')&&lines[i].trim()){const tr=node('tr'),row=cells(lines[i++]);headers.forEach((_,j)=>{const td=node('td');inline(td,row[j]||'');tr.append(td);});tbody.append(tr);}table.append(tbody);wrap.append(table);target.append(wrap);continue;}
      const h=line.match(/^ {0,3}(#{1,6})\s+(.*)$/);if(h){const n=node('h'+h[1].length);inline(n,h[2]);target.append(n);i++;continue;}
      const bullet=line.match(/^\s*(?:([-*+])|(\d+)[.)])\s+(.*)$/);
      if(bullet){const ordered=!!bullet[2],list=node(ordered?'ol':'ul');if(ordered)list.start=Number(bullet[2]);while(i<lines.length){const b=lines[i].match(/^\s*(?:([-*+])|(\d+)[.)])\s+(.*)$/);if(!b||!!b[2]!==ordered)break;const li=node('li');inline(li,b[3]);list.append(li);i++;}target.append(list);continue;}
      if(/^>\s?/.test(line)){const q=node('blockquote');inline(q,line.replace(/^>\s?/,''));target.append(q);i++;continue;}
      const paragraph=[line];i++;while(i<lines.length&&lines[i].trim()&&!/^\s*(?:#{1,6}\s|`{3,}|~{3,}|[-*+]\s|\d+[.)]\s|>)/.test(lines[i])&&!(i+1<lines.length&&lines[i].includes('|')&&lines[i+1].includes('---')))paragraph.push(lines[i++]);const p=node('p');inline(p,paragraph.join('\n'));target.append(p);
    }
  }
  root.SafeMarkdown={render,inline};
})(typeof window!=='undefined'?window:globalThis);
