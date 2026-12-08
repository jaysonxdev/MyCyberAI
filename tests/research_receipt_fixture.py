"""Test-only retained NVD document via MockTransport; no real retrieval occurs."""
import asyncio
import httpx
from mycyberai.storage import Store
from mycyberai.intelligence.repository import IntelligenceStore
from mycyberai.intelligence.network import OfficialHTTP,NVD


def nvd_receipt(db_path):
    store=Store(db_path);store.initialize();repo=IntelligenceStore(store);repo.initialize()
    class Policy:
        def require(self,*args):pass
    payload={'vulnerabilities':[{'cve':{'id':'CVE-2024-4577','descriptions':[{'lang':'en','value':'CVE-2024-4577: PHP CGI argument injection leading to RCE.'}]}}]}
    async def record():
        await OfficialHTTP(repo,Policy(),transport=httpx.MockTransport(lambda req:httpx.Response(200,json=payload))).get(NVD)
    asyncio.run(record())
