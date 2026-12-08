"""Package/document ingestion never invokes a package executable or help command."""
import gzip
import hashlib
import io
import re
from html.parser import HTMLParser
from ..knowledge.protocol import PACKAGE
from ..tutor.contracts import canonical, digest

MAX_SNAPSHOT=16*1024*1024
MAX_DOCUMENT=65536


def package_name(value):
    if type(value) is not str or not PACKAGE.fullmatch(value):
        raise ValueError('Invalid package identifier')
    return value


def plain(value,limit):
    if type(value) is not str:raise ValueError('Text required')
    value=re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',value)
    return ''.join(c for c in value if c in '\n\t' or ord(c)>=32)[:limit]


def parse_status(raw):
    if type(raw) is not bytes or len(raw)>MAX_SNAPSHOT:raise ValueError('Inventory size/type limit')
    records=[];seen=set()
    for stanza in raw.decode('utf-8').replace('\r\n','\n').split('\n\n'):
        if not stanza.strip():continue
        fields={};previous=None
        for line in stanza.splitlines():
            if line.startswith((' ','\t')) and previous:
                fields[previous]+='\n'+line.strip();continue
            if ':' not in line:raise ValueError('Malformed Debian control stanza')
            key,value=line.split(':',1)
            if key in fields:raise ValueError('Duplicate metadata key')
            fields[key]=value.strip();previous=key
        if fields.get('Status')!='install ok installed':continue
        name=package_name(fields.get('Package'))
        if name in seen:raise ValueError('Duplicate package')
        seen.add(name)
        version=plain(fields.get('Version','unknown'),200)
        records.append({'package':name,'version':version,'section':plain(fields.get('Section',''),120),
                        'summary':plain(fields.get('Description',''),2000),'executables':[],'documents':[]})
        if len(records)>50000:raise ValueError('Inventory record limit')
    if not records:raise ValueError('No installed packages; existing inventory preserved')
    return records


def import_status(knowledge,raw):
    records=parse_status(raw)
    snapshot=digest(records)
    knowledge.begin(restart=True)
    for offset in range(0,max(1,len(records)),50):
        page=records[offset:offset+50];end=offset+len(page)
        knowledge.stage({'packages':page,'offset':offset,'next_offset':end if end<len(records) else None,
                         'snapshot':snapshot,'total':len(records)})
    return {'count':len(records),'snapshot_sha256':snapshot,'tool_executed':False,
            'provenance':'UNVERIFIED_OFFLINE_PACKAGE_SNAPSHOT','authorization_granted':False}


class _HTMLText(HTMLParser):
    def __init__(self):super().__init__();self.parts=[];self.hidden=0
    def handle_starttag(self,tag,attrs):
        if tag in {'script','style'}:self.hidden+=1
    def handle_endtag(self,tag):
        if tag in {'script','style'} and self.hidden:self.hidden-=1
    def handle_data(self,data):
        if not self.hidden:self.parts.append(data)


def parse_document(raw,kind):
    if type(raw) is not bytes or len(raw)>262144:raise ValueError('Document input bound')
    if kind=='gzip-man':
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:raw=stream.read(MAX_DOCUMENT+1)
        kind='man'
    if len(raw)>MAX_DOCUMENT:raise ValueError('Document decompression/output bound')
    text=raw.decode('utf-8')
    if kind=='html':
        parser=_HTMLText();parser.feed(text);text='\n'.join(parser.parts)
    elif kind=='man':
        lines=[]
        for line in text.splitlines():
            if line.startswith(('.so ','.mso ')):lines.append('[External include not followed]')
            elif line.startswith('.SH '):lines.append(line[4:].strip('"'))
            elif not line.startswith('.'):lines.append(line)
        text='\n'.join(lines)
        text=re.sub(r'\\f(?:[BIRP]|\[[^]]*\])','',text).replace('\\-','-')
    elif kind not in {'text','help','markdown'}:raise ValueError('Unsupported document format')
    return plain(text,MAX_DOCUMENT)


def import_document(knowledge,package,raw,kind,version):
    package_name(package)
    if knowledge.entry(package) is None:raise ValueError('Unknown package')
    text=parse_document(raw,kind)
    ident=knowledge.put_doc(package,'offline_'+kind,plain(version,200),text,'local-package:'+package)
    return {'id':ident,'sha256':hashlib.sha256(text.encode()).hexdigest(),'tool_executed':False,
            'trust':'untrusted_source','note':'Integrity reference, not external verification'}


def lesson(knowledge,package,level='beginner',confusion=0):
    package_name(package);entry=knowledge.entry(package)
    if entry is None:raise KeyError('Package not inventoried')
    if level not in {'beginner','intermediate','advanced'} or type(confusion) is not int or not 0<=confusion<=3:
        raise ValueError('Invalid teaching level')
    if confusion:level=['advanced','intermediate','beginner','micro'][confusion]
    summary=plain(entry.get('summary','No summary recorded'),700)
    version=entry.get('version') or 'unknown'
    content={
      'beginner':f'{package} is a software package. Think of its manual as an instruction booklet. Its recorded purpose is: {summary} Start by explaining one documented action in your own words; opening a lesson runs nothing.',
      'intermediate':f'For {package}, the snapshot records version {version}. Compare that version with the documentation before interpreting flags. Separate the program, arguments and target in a reviewed profile; then predict its output and one possible error. Metadata does not authorize a run.',
      'advanced':f'Analyze {package} as a versioned dependency: pin the executable and interpreter closure, define input/output contracts and failure behavior, and distinguish a documented capability from observed evidence. Check UID separation, network scope, resource admission and cleanup. A digest detects changed bytes; it does not establish truth or permission.',
      'micro':f'{package} is a program package. Read one instruction, predict what it means, and compare with a simulation. No command has run.'}[level]
    return {'package':package,'level':level,'explanation':content,'question':'What is the difference between reading documentation and authorizing execution?',
            'purpose_category':entry.get('section') or entry.get('category','Uncategorized'),
            'execution_risk':'UNREVIEWED_NATIVE_BLOCKED','provenance':'AUTHORED_METADATA_LESSON','metadata_trust':'untrusted_source','execution_enabled':False}


def import_native_inventory(knowledge):
    """Read Debian's package database, never execute the installed tools (including --help)."""
    import os
    import stat
    import sys
    if sys.platform!='linux':raise PermissionError('Native package snapshot requires Linux')
    descriptor=os.open('/var/lib/dpkg/status',os.O_RDONLY|os.O_NOFOLLOW|os.O_CLOEXEC)
    try:
        info=os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode) or info.st_size>MAX_SNAPSHOT:raise ValueError('Invalid local package database')
        with os.fdopen(descriptor,'rb',closefd=False) as stream:raw=stream.read(MAX_SNAPSHOT+1)
    finally:os.close(descriptor)
    return import_status(knowledge,raw)
