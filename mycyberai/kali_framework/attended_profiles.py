"""Attended synthetic registry kept separate from the production service implementation."""
from .native_payload import JOBS
from .profiles import Profile,Registry

def qualification_profiles(config):
    return Registry([Profile('systemd.synthetic.'+job+'.v1','python3','synthetic',(job,config.sha256),
        'Fixed harmless Python '+job+' qualification job. No Kali tool or target.',
        'NATIVE_SYNTHETIC_UNQUALIFIED',deadline_seconds=5.0,output_bytes=4096) for job in sorted(JOBS)])
