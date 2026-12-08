"""Metadata-only update checks; no assets, installers, code, or model downloads."""
import re
from importlib.metadata import version
import httpx
from .network import OLLAMA_RELEASE, PACKAGES

def release_tuple(value):
    match=re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)',str(value))
    return tuple(map(int,match.groups())) if match else None

class UpdateChecker:
    def __init__(self, repository, policy, http, settings):
        self.repository,self.policy,self.http,self.settings=repository,policy,http,settings

    async def check(self):
        self.policy.require('check_updates','worker')
        failures=0
        for name in PACKAGES:
            try:
                data=await self.http.get(f'https://pypi.org/pypi/{name}/json',action='check_updates')
                current=version(name);latest=data['info']['version']
                a,b=release_tuple(current),release_tuple(latest)
                report={'component':name,'installed':current,'available':latest,
                        'update_available': b>a if a and b else None,
                        'citation':f'https://pypi.org/project/{name}/','status':'checked',
                        'note':'Metadata only. Review compatibility before any manual installation.'}
            except Exception:
                failures+=1;report={'component':name,'status':'unavailable','note':'Metadata check failed; nothing installed.'}
            self.policy.require('check_updates','worker')
            self.repository.save_update(name,report)
        try:
            data=await self.http.get(OLLAMA_RELEASE,action='check_updates')
            async with httpx.AsyncClient(timeout=5,trust_env=False) as client:
                response=await client.get(self.settings.ollama_url+'/api/version');response.raise_for_status()
                current=response.json()['version']
            latest=data['tag_name'];a,b=release_tuple(current),release_tuple(latest)
            report={'component':'ollama','installed':current,'available':latest,
                    'update_available':b>a if a and b else None,'status':'checked',
                    'citation':'https://github.com/ollama/ollama/releases','note':'Release metadata only; no assets downloaded.'}
        except Exception:
            failures+=1;report={'component':'ollama','status':'unavailable','note':'Local version or release metadata unavailable.'}
        self.policy.require('check_updates','worker')
        self.repository.save_update('ollama',report)
        self.repository.save_update('model',{'component':'model','installed':self.settings.model,'status':'not_checked',
                                           'note':'No model registry or model download is contacted.'})
        self.repository.save_update('mycyberai',{'component':'mycyberai','installed':'0.3.0-phase1','status':'not_configured',
                                               'note':'No upstream application release repository is configured.'})
        return f'Metadata checked; {failures} unavailable components; no installations performed'
