(function(root){
  'use strict';
  // Automatic answer check (heuristic). The text comes from the server report; nothing here claims an answer is verified.
  function isFlagged(report){return Boolean(report&&report.checked&&report.flagged);}
  function summary(report){
    if(!report||!report.checked)return '';
    return report.flagged?'Automatic check flagged possible issues. It is a heuristic, so verify the answer yourself.':'Automatic check found no flags. It is a heuristic, not a verification.';
  }
  function render(parent,report,document){
    if(!report||!report.checked)return null;
    const flagged=isFlagged(report),box=document.createElement('div');
    box.className='accuracy-note '+(flagged?'accuracy-warning':'accuracy-clear');
    box.setAttribute('role',flagged?'alert':'status');
    if(flagged){const head=document.createElement('strong');head.textContent='Warning: automatic check flagged possible issues';box.append(head);}
    const text=document.createElement('p');text.textContent=String(report.message||summary(report));box.append(text);
    return box;
  }
  root.AccuracyUI={isFlagged,summary,render};
})(typeof window!=='undefined'?window:globalThis);
