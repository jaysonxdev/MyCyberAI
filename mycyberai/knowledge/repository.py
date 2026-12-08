import hashlib
import json
import re
import time
from ..catalog import TOOLS
from ..intelligence.feeds import text
from .protocol import PACKAGE, SLUG

class KnowledgeStore:
    def __init__(self,store):self.store=store
    def initialize(self):
        with self.store.connect() as db:
            db.executescript('''
                CREATE TABLE IF NOT EXISTS knowledge_tools (
                  package TEXT PRIMARY KEY,version TEXT,section TEXT NOT NULL DEFAULT '',
                  summary TEXT NOT NULL DEFAULT '',executables TEXT NOT NULL DEFAULT '[]',
                  documents TEXT NOT NULL DEFAULT '[]',installed TEXT NOT NULL DEFAULT 'unknown',
                  inventory_at REAL,official_slug TEXT,category TEXT NOT NULL DEFAULT 'Uncategorized');
                CREATE TABLE IF NOT EXISTS knowledge_docs (
                  id TEXT PRIMARY KEY,package TEXT NOT NULL,source TEXT NOT NULL,
                  source_version TEXT NOT NULL,content_hash TEXT NOT NULL,content TEXT NOT NULL,
                  citation TEXT NOT NULL,retrieved_at REAL NOT NULL,trust TEXT NOT NULL DEFAULT 'untrusted_source',
                  UNIQUE(package,source,source_version,content_hash));
                CREATE TABLE IF NOT EXISTS knowledge_sync (
                  id INTEGER PRIMARY KEY CHECK(id=1),status TEXT NOT NULL,offset INTEGER NOT NULL DEFAULT 0,
                  snapshot TEXT,started_at REAL,deadline REAL,detail TEXT NOT NULL DEFAULT '');
                INSERT OR IGNORE INTO knowledge_sync(id,status) VALUES(1,'never');
                CREATE TABLE IF NOT EXISTS knowledge_stage (package TEXT PRIMARY KEY,payload TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS knowledge_audit (
                  id INTEGER PRIMARY KEY AUTOINCREMENT,operation TEXT NOT NULL,result TEXT NOT NULL,at REAL NOT NULL);
            ''')
            db.execute("UPDATE knowledge_sync SET status='interrupted',detail='Restart interrupted inventory; reconnect and resume manually' WHERE status='running'")
            for tool in TOOLS:
                package={'wireshark':'wireshark','volatility':'volatility3'}.get(tool['id'],tool['id'])
                db.execute('INSERT OR IGNORE INTO knowledge_tools(package,summary,official_slug,category) VALUES (?,?,?,?)',
                           (package,tool['description'],package,tool['category']))
    def audit(self,operation,result):
        with self.store.connect() as db:db.execute('INSERT INTO knowledge_audit(operation,result,at) VALUES (?,?,?)',(operation,result,time.time()))
    def state(self):
        with self.store.connect() as db:
            result=dict(db.execute('SELECT * FROM knowledge_sync WHERE id=1').fetchone())
            result['packages']=db.execute('SELECT count(*) FROM knowledge_tools').fetchone()[0]
            result['documents']=db.execute('SELECT count(*) FROM knowledge_docs').fetchone()[0]
            result['audit']=[dict(r) for r in db.execute('SELECT * FROM knowledge_audit ORDER BY id DESC LIMIT 30')]
            return result
    def begin(self,restart=False):
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM knowledge_sync WHERE id=1').fetchone()
            if restart or row['status'] in {'never','completed'}:
                db.execute('DELETE FROM knowledge_stage')
                db.execute("UPDATE knowledge_sync SET status='running',offset=0,snapshot=NULL,started_at=?,deadline=?,detail='' WHERE id=1",(time.time(),time.time()+7200))
            else:
                if row['deadline'] and time.time()>=row['deadline']:raise ValueError('Original inventory deadline expired. Choose restart.')
                db.execute("UPDATE knowledge_sync SET status='running',detail='' WHERE id=1")
        return self.state()
    def interrupt(self,code):
        with self.store.connect() as db:db.execute("UPDATE knowledge_sync SET status='interrupted',detail=? WHERE id=1 AND status='running'",(code,))
    def stage(self,result):
        items=result.get('packages');offset=result.get('offset');next_offset=result.get('next_offset');snapshot=result.get('snapshot')
        if not isinstance(items,list) or len(items)>50 or not re.fullmatch('[a-f0-9]{64}',str(snapshot)):
            raise ValueError('Invalid inventory page')
        if not isinstance(result.get('total'),int) or not 0<=result['total']<=100000:raise ValueError('Invalid inventory total')
        checked=[]
        for item in items:
            if not isinstance(item,dict) or not PACKAGE.fullmatch(str(item.get('package',''))):raise ValueError('Invalid inventory package')
            if not isinstance(item.get('executables'),list) or not isinstance(item.get('documents'),list):raise ValueError('Invalid package metadata')
            if len(item['executables'])>20000 or len(item['documents'])>20000:raise ValueError('Package metadata too large')
            for document in item['documents']:
                if not isinstance(document,dict) or not re.fullmatch('[a-f0-9]{64}',str(document.get('id'))):raise ValueError('Invalid document')
            checked.append({'package':item['package'],'version':text(item.get('version'),200),'section':text(item.get('section'),120),
                            'source_package':item.get('source_package') if SLUG.fullmatch(str(item.get('source_package',''))) else None,
                            'summary':text(item.get('summary'),2000),
                            'executables':[text(name,300) for name in item['executables'] if isinstance(name,str)],
                            'documents':[{'id':doc['id'],'path':text(doc.get('path'),1000)} for doc in item['documents']]})
        with self.store.connect() as db:
            state=db.execute('SELECT * FROM knowledge_sync WHERE id=1').fetchone()
            if state['status']!='running' or time.time()>=state['deadline']:raise ValueError('Inventory deadline or cancellation')
            if state['offset']!=offset or (state['snapshot'] and state['snapshot']!=snapshot):raise ValueError('Inventory changed; restart required')
            if next_offset is not None and (not items or next_offset!=offset+len(items)):raise ValueError('Invalid page progress')
            if next_offset is None and offset+len(items)!=result['total']:raise ValueError('Incomplete final page')
            for item in checked:db.execute('INSERT OR REPLACE INTO knowledge_stage VALUES (?,?)',(item['package'],json.dumps(item)))
            db.execute('UPDATE knowledge_sync SET offset=?,snapshot=? WHERE id=1',(next_offset if next_offset is not None else offset+len(items),snapshot))
            if next_offset is None:
                count=db.execute('SELECT count(*) FROM knowledge_stage').fetchone()[0]
                if count!=result['total']:raise ValueError('Duplicate/missing inventory packages')
                db.execute("UPDATE knowledge_tools SET installed='not_installed'")
                for row in db.execute('SELECT payload FROM knowledge_stage').fetchall():
                    item=json.loads(row[0]);name=item['package'];section=item['section']
                    db.execute('''INSERT INTO knowledge_tools(package,version,section,summary,executables,documents,installed,inventory_at,category)
                      VALUES (?,?,?,?,?,?,'installed',?,?) ON CONFLICT(package) DO UPDATE SET version=excluded.version,
                      section=excluded.section,summary=excluded.summary,executables=excluded.executables,
                      documents=excluded.documents,installed=excluded.installed,inventory_at=excluded.inventory_at,
                      category=CASE WHEN knowledge_tools.category='Uncategorized' THEN excluded.category ELSE knowledge_tools.category END''',
                      (name,item['version'],section,item['summary'],json.dumps(item['executables']),json.dumps(item['documents']),time.time(),section or 'Uncategorized'))
                    self._put_doc(db,name,'package_metadata',item['version'],item['summary'],'kali-package:'+name)
                    if item.get('source_package'):
                        db.execute('UPDATE knowledge_tools SET official_slug=? WHERE package=?',(item['source_package'],name))
                db.execute("UPDATE knowledge_sync SET status='completed',detail='Complete installed package snapshot committed' WHERE id=1")
    def _put_doc(self,db,package,source,version,content,citation):
        content=text(content,80000);digest=hashlib.sha256(content.encode()).hexdigest()
        ident=hashlib.sha256(json.dumps([package,source,version,digest]).encode()).hexdigest()
        db.execute('INSERT OR IGNORE INTO knowledge_docs(id,package,source,source_version,content_hash,content,citation,retrieved_at) VALUES (?,?,?,?,?,?,?,?)',
                   (ident,package,source,version,digest,content,citation,time.time()))
        return ident
    def put_doc(self,package,source,version,content,citation):
        with self.store.connect() as db:return self._put_doc(db,package,source,version,content,citation)
    def official_entries(self,slugs):
        with self.store.connect() as db:
            for slug in slugs:
                db.execute('INSERT INTO knowledge_tools(package,official_slug) VALUES (?,?) ON CONFLICT(package) DO UPDATE SET official_slug=excluded.official_slug',(slug,slug))
    def search(self,query='',category='',installed='',offset=0):
        with self.store.connect() as db:
            where="instr(lower(package || ' ' || summary || ' ' || executables),lower(?))>0 AND (?='' OR category=?) AND (?='' OR installed=?)"
            args=(query,category,category,installed,installed)
            rows=[dict(r) for r in db.execute('SELECT * FROM knowledge_tools WHERE '+where+' ORDER BY package LIMIT 60 OFFSET ?',args+(offset,))]
            total=db.execute('SELECT count(*) FROM knowledge_tools WHERE '+where,args).fetchone()[0]
            categories=[r[0] for r in db.execute('SELECT DISTINCT category FROM knowledge_tools ORDER BY category')]
        return {'entries':[self.decode(row) for row in rows],'total':total,'offset':offset,'categories':categories}
    def decode(self,row):
        for key in ('executables','documents'):row[key]=json.loads(row[key])
        return row
    def entry(self,package):
        with self.store.connect() as db:
            row=db.execute('SELECT * FROM knowledge_tools WHERE package=?',(package,)).fetchone()
            if not row:return None
            result=self.decode(dict(row))
            result['metadata_provenance']='Installed package metadata (source claims)' if result['inventory_at'] else 'Editorial seed or official index entry; installed metadata not retrieved'
            result['sources']=[dict(r) for r in db.execute('SELECT * FROM knowledge_docs WHERE package=? ORDER BY retrieved_at DESC LIMIT 20',(package,))]
            return result
    def retrieve(self,message,history):
        # Only explicit package/executable matches; short commands reuse the last topic.
        simplified=message.strip().casefold() in {'x.x','simplify','explain again','show example','practice'}
        queries=[message] if not simplified else [item['content'] for item in reversed(history) if item['role']=='user']
        matches=[]
        with self.store.connect() as db:
            entries=[(row['package'],row['package'].split(':')[0],set(json.loads(row['executables']))) for row in db.execute('SELECT package,executables FROM knowledge_tools')]
        for query in queries:
            tokens={token.rstrip('.') for token in re.findall(r'[a-z0-9][a-z0-9+.-]{1,119}',query.casefold())}
            # A named package is more specific than incidental words that happen
            # to be executable names (e.g. LLVM's "not" or a bundled "it").
            direct=[package for package,base,names in entries if base in tokens]
            matches=direct or [package for package,base,names in entries if names & (tokens-{'not','it','true','false','yes','test','read','help','more','less'})]
            if matches:break
        sources=[]
        for package in matches[:3]:
            entry=self.entry(package)
            # Most recent version per source kind, avoiding old revision dominance.
            seen=set()
            for source in entry['sources']:
                if source['source'] in seen:continue
                seen.add(source['source']);sources.append({'package':package,'version':source['source_version'],
                    'source':source['source'],'citation':source['citation'],'content':source['content'][:2200],
                    'installed_state':entry['installed'],'recorded_package_version':entry['version'],
                    'executable_names':entry['executables'][:20],'available_documents':len(entry['documents'])})
                if len(sources)>=4:return sources
        return sources
