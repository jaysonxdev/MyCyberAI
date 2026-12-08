"""Manual, pinned Gate B port. Plan every write before mutation; never merge a tree."""
import argparse,difflib,hashlib,json,os,re,stat,subprocess
from pathlib import Path,PurePosixPath
ROOT=Path(__file__).resolve().parents[1]
MASTER='bf594c7d8fdcad85dcb429c4d46f16c764dd1084'
PREP='689f1075baddabe55f45a4652f8d8fd6f5f6370b'
BRANCH='integration/phase17-gate-b-candidate'
ACTIONS={'COPY','REPLACE','HAND_MERGE','COPY_AS_IS','DOCS_EVIDENCE_ONLY','GENERATE_EVIDENCE','HISTORICAL','EXCLUDE'}
GIT=['git','-c','safe.directory=*','--no-optional-locks']
API_HOOK=b'    from .unified_agents.adapter import attach_phase17_components\n    attach_phase17_components(app)\n'
INIT='mycyberai/unified_agents/__init__.py'
NAV={'static/index.html','static/academy.html','static/model_training.html','static/release_dashboard.html','static/research_center.html','static/supervised_lab.html','static/tools_hub.html'}
class PortError(ValueError):pass
def sha(data):return hashlib.sha256(data).hexdigest()
def git(*args):return subprocess.check_output(GIT+list(args),cwd=ROOT)
def source(pin,path):
 if not re.fullmatch('[0-9a-f]{7,40}',pin):raise PortError('Unpinned source')
 safe_relative(path)
 mode=git('ls-tree',pin,'--',path).split(b' ',1)[0]
 if mode not in {b'100644',b'100755'}:raise PortError('Missing or non-regular Git source: '+path)
 return git('show',pin+':'+path)
def safe_relative(value):
 if not isinstance(value,str) or not value or any(ord(c)<32 for c in value) or '\\' in value or ':' in value:raise PortError('Unsafe path')
 path=PurePosixPath(value)
 if path.is_absolute() or any(part in {'..','.git'} or part.rstrip(' .')!=part or part.split('.')[0].upper() in {'CON','PRN','AUX','NUL',*[f'COM{i}' for i in range(1,10)],*[f'LPT{i}' for i in range(1,10)]} for part in path.parts):raise PortError('Unsafe path')
 if str(path)!=value:raise PortError('Noncanonical path')
 return path
def destination(root,value):
 path=root.joinpath(*safe_relative(value).parts)
 if not path.resolve().is_relative_to(root.resolve()):raise PortError('Destination escape')
 for item in [root,path,*path.parents]:
  if item==root.parent:break
  if item.exists() or item.is_symlink():
   info=item.lstat()
   if item.is_symlink() or getattr(info,'st_file_attributes',0)&0x400:raise PortError('Linked destination')
   if item==path and (not stat.S_ISREG(info.st_mode) or info.st_nlink>1):raise PortError('Nonexclusive destination')
 return path
def typed_substitution(entry,raw):
 # This order is part of the approved Type-2 contract.
 if sha(raw)!=entry['source_sha256']:raise PortError('Source hash mismatch')
 sub=entry['substitution'];old=sub['target'].encode();new=sub['replacement'].encode()
 if sub['occurrences']!=1 or not old or raw.count(old)!=1:raise PortError('Substitution occurrence mismatch')
 merged=raw.replace(old,new,1)
 endings=entry['line_endings']
 if endings=='LF':valid=b'\r' not in merged
 elif endings=='CRLF':valid=merged.count(b'\n')==merged.count(b'\r\n') and merged.count(b'\r')==merged.count(b'\r\n')
 else:raise PortError('Unknown line ending')
 if not valid:raise PortError('Line-ending mismatch')
 if sha(merged)!=entry['post_merge_sha256']:raise PortError('Post-merge hash mismatch')
 if re.search(rb'qwen3\.5:9b|abliterated',merged,re.I):raise PortError('Prohibited model after merge')
 return merged
def hand_merge(entry,raw,before):
 path=entry['path']
 if path==INIT:
  if before is not None:raise PortError('Unexpected existing init')
  return raw  # Explicit user instruction: source-verified verbatim only.
 if path in {'mycyberai/unified_agents/controller.py','mycyberai/unified_agents/assistant.py'}:
  if before is not None:raise PortError('Unexpected existing Type-2 file')
  return typed_substitution(entry,raw)
 if before is None:raise PortError('Missing master hand-merge target')
 if path=='mycyberai/api.py':
  needle=b"    attach_tools_hub_to_app(app, audit_file=str(Path(settings.database).parent / 'tools_hub_audit.jsonl'))"
  if before.count(needle)!=1 or b'attach_phase17_components' in before:raise PortError('Unexpected API baseline')
  end=before.index(b'\n',before.index(needle))+1
  newline=b'\r\r\n' if before[end-3:end]==b'\r\r\n' else (b'\r\n' if before[end-2:end]==b'\r\n' else b'\n')
  insertion=API_HOOK.replace(b'\n',newline)
  result=before[:end]+insertion+before[end:]
  if result.replace(insertion,b'',1)!=before:raise PortError('Master API lost bytes')
  return result
 if path in NAV:
  if b'/static/agents.html' in before:raise PortError('Unexpected existing navigation')
  newline=b'\r\n' if b'\r\n' in before else b'\n'
  if path=='static/index.html':
   needle=b'<button id="tools">'
   if before.count(needle)!=1:raise PortError('Unexpected workspace navigation')
   at=before.index(needle);link=b'<a id="btn-agents" class="academy-entry" href="/static/agents.html">Agents Studio</a>'
  else:
   matches=list(re.finditer(rb'<a\b[^>]*href="/"[^>]*>',before))
   if len(matches)<2:raise PortError('Unexpected template navigation')
   at=matches[-1].start();link=b'<a class="nav-btn" href="/static/agents.html">Agents Studio</a>'+newline+b'        '
  result=before[:at]+link+before[at:]
  if result.replace(link,b'',1)!=before:raise PortError('Master template lost bytes')
  return result
 raise PortError('Unapproved HAND_MERGE')
def plan(root,entries,read=source,baseline=None):
 outputs=[];seen=set()
 for entry in entries:
  action=entry.get('action');path=entry.get('path')
  if action not in ACTIONS:raise PortError('Unknown action: '+str(action))
  target=destination(root,path)
  if path.casefold() in seen:raise PortError('Duplicate destination')
  seen.add(path.casefold())
  raw=read(entry['source_commit'],entry.get('source_path',path))
  if not re.fullmatch('[0-9a-f]{64}',entry['source_sha256']) or sha(raw)!=entry['source_sha256']:raise PortError('Source hash mismatch: '+path)
  before=None if baseline is None else baseline(path)
  actual=target.read_bytes() if target.exists() else None
  if actual!=before:raise PortError('Unexpected destination contents: '+path)
  if action=='COPY':
   if before is not None:raise PortError('COPY cannot overwrite')
   data=raw
  elif action=='REPLACE':
   if before is None:raise PortError('REPLACE requires master file')
   data=raw
  elif action=='HAND_MERGE':data=hand_merge(entry,raw,before)
  elif action=='COPY_AS_IS':
   if before is not None:raise PortError('COPY_AS_IS cannot overwrite')
   data=raw
  elif action=='DOCS_EVIDENCE_ONLY':
   if not path.startswith('docs/') or before is not None:raise PortError('Invalid evidence destination')
   data=raw
  elif action=='GENERATE_EVIDENCE':
   if not path.startswith('docs/') or before is not None or 'source_path' not in entry:raise PortError('Generated evidence restricted to new docs paths')
   data=raw
  elif action=='HISTORICAL':
   if before is not None:raise PortError('Unexpected existing historical record')
   data=raw
  elif action=='EXCLUDE':continue
  else:raise PortError('Unimplemented action')
  outputs.append((target,data,before,{'path':path,'action':action,'source_sha256':sha(raw),'before_sha256':sha(before) if before is not None else None,'final_sha256':sha(data),'materialized':True}))
 return outputs
def execute(outputs):
 for target,data,before,_ in outputs:
  target=destination(ROOT,str(target.relative_to(ROOT)).replace('\\','/'))
  actual=target.read_bytes() if target.exists() else None
  if actual!=before:raise PortError('Destination changed after planning')
  target.parent.mkdir(parents=True,exist_ok=True)
  if before is None:
   with target.open('xb') as stream:stream.write(data)
  else:target.write_bytes(data)
  if sha(target.read_bytes())!=sha(data):raise PortError('Written hash mismatch')
def main():
 parser=argparse.ArgumentParser();parser.add_argument('--apply',action='store_true');args=parser.parse_args()
 if git('branch','--show-current').decode().strip()!=BRANCH or git('rev-parse','HEAD').decode().strip()!=MASTER:raise PortError('Wrong branch or baseline')
 manifest=source(PREP,'docs/phase17-port/MANIFEST.json')
 if (ROOT/'docs/phase17-port/MANIFEST.json').read_bytes()!=manifest:raise PortError('Manifest changed')
 entries=json.loads(manifest)['files']
 if len(entries)!=167:raise PortError('Wrong entry count')
 baseline_paths=set(git('ls-tree','-r','--name-only',MASTER).decode().splitlines())
 outputs=plan(ROOT,entries,baseline=lambda path:source(MASTER,path) if path in baseline_paths else None)
 receipt={'manifest_commit':PREP,'manifest_sha256':sha(manifest),'entries_verified':167,'actions_supported':sorted(ACTIONS),'all_entries':[r for _,_,_,r in outputs],'applied':args.apply}
 if args.apply:execute(outputs)
 name='PORT_RECEIPT.json' if args.apply else 'DRY_RUN.json';target=ROOT/'docs/gate-b-integration'/name
 with target.open('x',encoding='utf-8') as stream:json.dump(receipt,stream,indent=2)
 print(json.dumps({'entries_verified':167,'outputs':len(outputs),'applied':args.apply}))
if __name__=='__main__':main()
