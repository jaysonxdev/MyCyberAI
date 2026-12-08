"""Allowlisted metadata reads. No browsing references, redirects, or executable downloads."""
import asyncio
import json
import re
import httpx

NVD='https://services.nvd.nist.gov/rest/json/cves/2.0'
KEV='https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'
CVE_ROOT='https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/'
CVE_DELTA=CVE_ROOT+'delta.json'
OLLAMA_RELEASE='https://api.github.com/repos/ollama/ollama/releases/latest'
PACKAGES=('fastapi','uvicorn','httpx')
CVE_ID=re.compile(r'CVE-\d{4}-\d{4,19}\Z')

def cve_url(cve):
    if not CVE_ID.fullmatch(cve): raise ValueError('Invalid CVE identifier')
    _,year,number=cve.split('-')
    return f'{CVE_ROOT}{year}/{number[:-3]}xxx/{cve}.json'

def permitted_url(url):
    if url in {NVD,KEV,CVE_DELTA,OLLAMA_RELEASE}: return True
    if url in {f'https://pypi.org/pypi/{name}/json' for name in PACKAGES}: return True
    prefix=re.escape(CVE_ROOT)
    return bool(re.fullmatch(prefix+r'\d{4}/\d+xxx/CVE-\d{4}-\d{4,19}\.json',url))

class OfficialHTTP:
    def __init__(self, repository, policy, transport=None):
        self.repository,self.policy,self.transport=repository,policy,transport

    async def get(self, url, *, action='ingest', params=None):
        # A read timeout alone resets after each chunk; bound the whole request
        # including rate-limit waits to reject indefinitely trickling responses.
        async with asyncio.timeout(35):
            return await self._get(url, action=action, params=params)

    async def _get(self, url, *, action='ingest', params=None):
        self.policy.require(action,'worker')
        if not permitted_url(url): raise PermissionError('URL is outside the official metadata allowlist')
        # Persist a reservation BEFORE sending; restart cannot reset the limit.
        bucket='nvd' if url==NVD else ('cve' if url.startswith(CVE_ROOT) else url.split('/')[2])
        delay=self.repository.reserve_request(bucket,6.2 if bucket=='nvd' else 1.1)
        if delay: await asyncio.sleep(delay)
        self.policy.require(action,'worker')
        async with httpx.AsyncClient(timeout=30,follow_redirects=False,trust_env=False,transport=self.transport) as client:
            async with client.stream('GET',url,params=params,headers={'Accept':'application/json','User-Agent':'MyCyberAI/0.3 local-education'}) as response:
                if response.status_code in {429,503}:
                    try: backoff=min(86400,max(60,float(response.headers.get('Retry-After','300'))))
                    except ValueError: backoff=300
                    self.repository.reserve_request(bucket,backoff)
                    raise ValueError('Source rate limited; retry deferred')
                response.raise_for_status()
                data=bytearray()
                async for chunk in response.aiter_bytes():
                    self.policy.require(action,'worker')
                    data.extend(chunk)
                    if len(data)>12_000_000: raise ValueError('Source document exceeds size limit')
                result=json.loads(data)
                if not isinstance(result,dict): raise ValueError('Expected a JSON object')
                if action == 'ingest' and callable(getattr(self.repository, '_record_retrieval', None)):
                    self.repository._record_retrieval(url, result)
                return result
