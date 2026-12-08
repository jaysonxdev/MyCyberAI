"""Normalize official data into attributed claims; source text is never instructions."""
import re
from datetime import datetime, timedelta, timezone
from .network import NVD, KEV, CVE_DELTA, CVE_ID, cve_url

CONTROL=re.compile('[\x00-\x08\x0b-\x1f\x7f\u202a-\u202e\u2066-\u2069]')
def text(value, limit=3000):
    return CONTROL.sub('',value)[:limit] if isinstance(value,str) else ''

def iso(epoch):
    return datetime.fromtimestamp(epoch,timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')

def descriptions(values):
    if not isinstance(values,list): raise ValueError('Invalid descriptions')
    english=[d for d in values if isinstance(d,dict) and d.get('lang')=='en']
    return text(' '.join(text(d.get('value')) for d in english))

def record(cve, content, citation, published='', modified=''):
    if not isinstance(cve,str) or not CVE_ID.fullmatch(cve): raise ValueError('Invalid source CVE identifier')
    return (cve,text(content),citation,text(published,80),text(modified,80))

class Feeds:
    def __init__(self, repository, policy, http):
        self.repository,self.policy,self.http=repository,policy,http
        self.allowed_sources=('nvd','cisa_kev','cve')

    async def sync(self, source):
        self.policy.require('ingest','worker')
        if source not in self.allowed_sources: raise PermissionError('Source disabled by reviewed allowlist')
        if self.repository.feed(source)['next_due'] > self.repository.clock():
            return source + ': skipped until persisted next refresh/backoff time'
        try:
            records,cursor,detail=await getattr(self,source)()
            self.policy.require('ingest','worker')
            changed=self.repository.ingest(source,records)
            self.repository.feed_result(source,'ok',detail+f'; {changed} new/changed claims',len(records),cursor)
            return f'{source}: {len(records)} records read; {changed} changed'
        except Exception as exc:
            # No remote messages, response bodies, or prompt text in error logs/UI.
            self.repository.feed_result(source,'error','Fetch/validation failed: '+type(exc).__name__,interval=900)
            raise

    async def nvd(self):
        cursor=__import__('json').loads(self.repository.feed('nvd')['cursor'])
        now=self.repository.clock()
        start=cursor.get('start') or cursor.get('watermark') or iso(now-86400)
        end=cursor.get('end') or iso(now)
        # NVD date windows must remain bounded, including after a long offline period.
        truncated=start<iso(now-119*86400)
        if truncated:
            start=iso(now-119*86400);end=iso(now)
        index=0 if truncated else int(cursor.get('index',0));records=[];complete=False
        for _ in range(2):
            data=await self.http.get(NVD,params={'lastModStartDate':start,'lastModEndDate':end,'startIndex':index,'resultsPerPage':200})
            items=data.get('vulnerabilities')
            if not isinstance(items,list) or len(items)>200 or not isinstance(data.get('totalResults'),int): raise ValueError('Invalid NVD page')
            for item in items:
                cve=item['cve'];ident=cve['id']
                records.append(record(ident,descriptions(cve.get('descriptions',[])),f'https://nvd.nist.gov/vuln/detail/{ident}',cve.get('published'),cve.get('lastModified')))
            index+=len(items)
            if index>=data['totalResults']: complete=True;break
            if not items: raise ValueError('NVD pagination made no progress')
        next_cursor={'watermark':end} if complete else {'start':start,'end':end,'index':index}
        return records,next_cursor,'NVD recent modified window; '+('window complete' if complete else 'pagination checkpointed; more pages pending')+('; older history outside 119-day window not collected' if truncated else '')

    async def cisa_kev(self):
        data=await self.http.get(KEV)
        items=data.get('vulnerabilities')
        if not isinstance(items,list) or len(items)>10000: raise ValueError('Invalid KEV catalog')
        records=[]
        for item in items:
            ident=item['cveID']
            content=f"{text(item.get('vulnerabilityName'))}. {text(item.get('shortDescription'))} CISA required action: {text(item.get('requiredAction'))}"
            records.append(record(ident,content,'https://www.cisa.gov/known-exploited-vulnerabilities-catalog',item.get('dateAdded'),data.get('dateReleased')))
        return records,{},'Full current KEV catalog; claims attributed to CISA'

    async def cve(self):
        import json
        data=await self.http.get(CVE_DELTA)
        entries=data.get('new',[])+data.get('updated',[])
        if not isinstance(entries,list): raise ValueError('Invalid CVE delta')
        ids=[]
        # Never follow githubLink/cveOrgLink supplied by source text.
        for entry in entries:
            ident=entry.get('cveId')
            if isinstance(ident,str) and CVE_ID.fullmatch(ident) and ident not in ids: ids.append(ident)
        old=json.loads(self.repository.feed('cve')['cursor']).get('pending',[])
        ids=list(dict.fromkeys(old+ids))[:500]
        # Also enrich cached NVD/KEV records not yet represented by a CVE Program claim.
        with self.repository.store.connect() as db:
            missing=[r[0] for r in db.execute("SELECT DISTINCT cve FROM intel_claims WHERE cve NOT IN (SELECT cve FROM intel_claims WHERE source='cve') ORDER BY fetched_at DESC LIMIT 20")]
        ids=list(dict.fromkeys(ids+missing))
        records=[]
        for ident in ids[:10]:
            item=await self.http.get(cve_url(ident))
            meta=item['cveMetadata']
            if meta['cveId']!=ident: raise ValueError('CVE record identity mismatch')
            if meta.get('state')=='REJECTED': content='CVE Program marks this record REJECTED.'
            else:
                cna=item.get('containers',{}).get('cna',{})
                content=descriptions(cna.get('descriptions',[]))
                # Keep Program/ADP descriptions attributed as part of the official record.
                for adp in item.get('containers',{}).get('adp',[]):
                    content+=' '+descriptions(adp.get('descriptions',[]))
            records.append(record(ident,content,f'https://www.cve.org/CVERecord?id={ident}',meta.get('datePublished'),meta.get('dateUpdated')))
        return records,{'pending':ids[10:500]},'Latest CVE delta plus bounded cached-ID enrichment; not a full historical mirror'
