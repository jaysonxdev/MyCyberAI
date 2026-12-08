import json
from datetime import datetime, timedelta, timezone

class Digest:
    def __init__(self, repository, offset_minutes=330):
        self.repository=repository
        self.zone=timezone(timedelta(minutes=offset_minutes))

    def generate(self):
        now=self.repository.clock()
        local=datetime.fromtimestamp(now,self.zone)
        day=local.date().isoformat()
        start=local.replace(hour=0,minute=0,second=0,microsecond=0).timestamp()
        with self.repository.store.connect() as db:
            claims=[dict(r) for r in db.execute("SELECT cve,provenance,citations FROM intel_memory WHERE kind='source_claim' AND created_at>=? ORDER BY created_at DESC LIMIT 100",(start,))]
            count=db.execute("SELECT count(DISTINCT cve) FROM intel_memory WHERE kind='source_claim' AND created_at>=?",(start,)).fetchone()[0]
            observed=db.execute("SELECT count(*) FROM intel_memory WHERE kind='verified_observation' AND created_at>=?",(start,)).fetchone()[0]
            citations=list(dict.fromkeys(url for item in claims for url in json.loads(item['citations'])))
            ids=list(dict.fromkeys(c['cve'] for c in claims))[:10]
            recommendations=[{'title':'Understand security updates','explanation':'A security update is a fix for a known weakness. Learn why keeping software current helps.',
                              'prompt':'Teach me what a security update is, one beginner-friendly concept at a time.'},
                             {'title':'Read a vulnerability report','explanation':'A CVE is an identifier for a reported software weakness. A report is a claim to check, not proof your computer is affected.',
                              'prompt':'Explain what a CVE identifier means using an everyday analogy. Ask me one comprehension question.'}]
            if any(c['provenance']=='cisa_kev' for c in claims):
                recommendations.insert(0,{'title':'Understand exploited vulnerabilities','explanation':'CISA lists weaknesses reported as used in real attacks. Start by learning how defenders decide which fixes matter most.',
                                         'prompt':'Teach me how defenders prioritize security fixes. Keep it beginner-friendly and do not scan anything.'})
            content={'day':day,'utc_offset_minutes':int(self.zone.utcoffset(None).total_seconds()/60),
                     'summary':f'{count} unique CVE identifiers with new or revised cached source claims today; {observed} local evidence observations.',
                     'cves':ids,'citations':citations,'recommendations':recommendations,
                     'caution':'Source claims are untrusted data. Local observations verify cached metadata only, never exploitation or device vulnerability.',
                     'generated_at':now}
            db.execute('INSERT INTO intel_digests VALUES (?,?,?) ON CONFLICT(day) DO UPDATE SET content=excluded.content,created_at=excluded.created_at',(day,now,json.dumps(content)))
        return content

    def latest(self):
        return self.generate()
