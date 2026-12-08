"""Direct-loopback stop engagement/status boundary; never release or execution authority."""
import ipaddress
from urllib.parse import urlsplit
from fastapi import HTTPException

def require_local_engagement(request):
    def deny():raise HTTPException(status_code=403,detail='Local stop access requires a direct loopback same-origin request.')
    try:
        if request.client is None or not ipaddress.ip_address(request.client.host).is_loopback:deny()
    except ValueError:deny()
    if any(name.lower()=='forwarded' or name.lower().startswith('x-forwarded-') or name.lower()=='x-real-ip' for name in request.headers):deny()
    for name in ('host','origin','referer','sec-fetch-site','sec-fetch-mode','sec-fetch-dest'):
        if len(request.headers.getlist(name))>1:deny()
    host=request.headers.get('host','')
    try:
        parsed=urlsplit('http://'+host);parsed.port
        if (parsed.hostname not in {'127.0.0.1','localhost','::1'} or parsed.username or parsed.password
                or parsed.path or parsed.query or parsed.fragment or '\\' in host or any(ord(c)<=32 for c in host)):deny()
    except ValueError:deny()
    base=str(request.base_url).rstrip('/')
    origin=request.headers.get('origin');referer=request.headers.get('referer');trusted_referer=False
    if origin is not None and origin!=base:deny()
    if referer is not None:
        try:
            ref=urlsplit(referer);ref.port
            if (ref.scheme+'://'+ref.netloc!=base or ref.username or ref.password or ref.fragment
                    or '\\' in referer or any(ord(c)<=32 for c in referer)):deny()
            trusted_referer=True
        except ValueError:deny()
    site=request.headers.get('sec-fetch-site')
    mode=request.headers.get('sec-fetch-mode');dest=request.headers.get('sec-fetch-dest')
    if site is not None and site not in {'same-origin','none'}:deny()
    if mode is not None and mode not in {'navigate','cors','same-origin','no-cors'}:deny()
    if dest is not None and dest not in {'','empty','document'}:deny()
    if any(value is not None for value in (site,mode,dest)) and origin is None and not trusted_referer:deny()
