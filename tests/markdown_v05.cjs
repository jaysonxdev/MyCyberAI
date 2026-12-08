// Dependency-free DOM fixture: exercises real renderer without parsing raw HTML.
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
class Node {
  constructor(tag,text=''){this.tagName=tag;this.children=[];this.value=text;this.className='';}
  set textContent(v){this.value=String(v);this.children=[];}
  get textContent(){return this.value+this.children.map(n=>n.textContent).join('');}
  append(...n){this.children.push(...n);}
  replaceChildren(){this.value='';this.children=[];}
  querySelectorAll(selector){if(selector==='details[open]')return [];return this.children.flatMap(n=>[...(n.tagName===selector?[n]:[]),...n.querySelectorAll(selector)]);}
}
global.document={createElement:tag=>new Node(tag),createTextNode:text=>new Node('#text',text)};
global.window={};vm.runInThisContext(fs.readFileSync('static/markdown.js','utf8'));
const render=text=>{const n=new Node('div');window.SafeMarkdown.render(n,text);return n;};
const all=n=>[n,...n.children.flatMap(all)];
let n=render('  ```sh\nsudo echo "<script>alert(1)</script>"\n  ```');
assert.equal(all(n).filter(x=>x.tagName==='pre').length,1);
assert.ok(n.textContent.includes('<script>alert(1)</script>'));assert.ok(all(n).some(x=>x.className==='syntax-keyword'));
assert.ok(!all(n).some(x=>['script','img','iframe'].includes(x.tagName)));
n=render('~~~ini\n[section]\nkey=value');assert.ok(all(n).some(x=>x.tagName==='pre'));assert.ok(n.textContent.includes('key=value'));
n=render('# Heading\n\nA paragraph with `inline` and **bold**.\n\n1. First\n2. Second\n\n| A | B |\n| --- | --- |\n| x | y |');
for(const tag of ['h1','p','code','strong','ol','li','table','th','td'])assert.ok(all(n).some(x=>x.tagName===tag),tag);
n=render('<img src=x onerror=alert(1)> [unsafe](javascript:alert(1)) [safe](https://example.com)');
const links=all(n).filter(x=>x.tagName==='a');assert.equal(links.length,1);assert.equal(links[0].rel,'noopener noreferrer');
const streamed='## Lesson\n\n```python\nprint("safe")\n```\n\nDone.';
for(let i=1;i<=streamed.length;i++)render(streamed.slice(0,i));
assert.ok(render(streamed).textContent.endsWith('Done.'));
global.el=(tag,text,cls)=>{const n=new Node(tag,text===undefined?'':text);n.className=cls||'';return n;};
const app=fs.readFileSync('static/app.js','utf8');
vm.runInThisContext(app.slice(app.indexOf('function seriousMarkdown('),app.indexOf('async function api(')));
n=new Node('div');seriousMarkdown(n,'~~~sh\n~~~not-a-close\n## Evidence\necho code\n~~~\n## Detection and defense\nDefend');
assert.equal(all(n).filter(x=>x.tagName==='details').length,1,'only actual outside-code section');
assert.ok(all(n).find(x=>x.tagName==='pre').textContent.includes('## Evidence'),'preserve tilde-fenced heading');
console.log('PASS: fences, open fences, streamed prefixes, safe literal HTML/URLs, tables, headings, lists, inline code, highlighting');
