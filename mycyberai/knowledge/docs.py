"""Source-driven official documentation ingestion, never follows page-provided commands."""
import asyncio
import hashlib
from html.parser import HTMLParser
from urllib.parse import urlparse
import httpx
from ..intelligence.feeds import text
from .protocol import SLUG

class KaliHTML(HTMLParser):
    def __init__(self):super().__init__();self.skip=0;self.parts=[];self.slugs=set()
    def handle_starttag(self,tag,attrs):
        attrs=dict(attrs)
        if tag in {'script','style','nav','footer','header'}:self.skip+=1
        if tag=='a':
            href=attrs.get('href','')
            if href.startswith('https://www.kali.org/tools/'):href=urlparse(href).path
            if href.startswith('/tools/') and href.endswith('/'):
                slug=href[len('/tools/'):-1]
                if SLUG.fullmatch(slug) and slug not in {'all-tools','top10','top100'}:self.slugs.add(slug)
    def handle_endtag(self,tag):
        if tag in {'script','style','nav','footer','header'}:self.skip=max(0,self.skip-1)
        if tag in {'p','div','pre','h1','h2','h3','li','br'}:self.parts.append('\n')
    def handle_data(self,data):
        if not self.skip:self.parts.append(data)
    def content(self):return text(''.join(self.parts),80000)

class OfficialDocs:
    def __init__(self,repository,policy,limits,transport=None):
        self.repository,self.policy,self.limits,self.transport=repository,policy,limits,transport
    async def fetch(self,slug,target_package=None):
        self.policy.require('knowledge_ingest','operator')
        if not SLUG.fullmatch(slug):raise ValueError('Invalid official documentation slug')
        delay=self.limits.reserve_request('kali_docs',1.1)
        if delay:await asyncio.sleep(delay)
        self.policy.require('knowledge_ingest','operator')
        url=f'https://www.kali.org/tools/{slug}/'
        async with httpx.AsyncClient(timeout=30,follow_redirects=False,trust_env=False,transport=self.transport) as client:
            async with client.stream('GET',url,headers={'User-Agent':'MyCyberAI/0.3 local-education'}) as response:
                response.raise_for_status();data=bytearray()
                async for part in response.aiter_bytes():
                    self.policy.require('knowledge_ingest','operator');data.extend(part)
                    if len(data)>2_000_000:raise ValueError('Documentation output limit')
        parser=KaliHTML();parser.feed(data.decode('utf-8',errors='replace'))
        self.policy.require('knowledge_ingest','operator')
        if slug=='all-tools':
            if not parser.slugs:raise ValueError('Official tool index had no entries')
            self.repository.official_entries(sorted(parser.slugs))
            self.repository.audit('official_index','ok')
            return {'entries':len(parser.slugs),'citation':url,'source_version':hashlib.sha256(data).hexdigest()}
        target=target_package or slug
        if not self.repository.entry(target):raise ValueError('Unknown catalog entry')
        version=hashlib.sha256(data).hexdigest()
        ident=self.repository.put_doc(target,'official_kali',version,parser.content(),url)
        self.repository.audit('official_document','ok')
        return {'document_id':ident,'citation':url,'source_version':version}
