"""Explicit native Linux startup; importing never launches a listener or a worker."""
import argparse
import os
from pathlib import Path
import ssl
import stat
import sys
from .api import create_app
from .config import Settings
from .inference.connection import GatewayConnection
from .kali_framework.service import ToolLearning


def validate_state(directory,service_uid):
    if sys.platform!='linux' or not hasattr(os,'getuid'):raise PermissionError('Native Linux service required')
    if type(service_uid) is not int or service_uid<=0 or os.getuid()!=service_uid or os.geteuid()!=service_uid:
        raise PermissionError('Explicit unprivileged dedicated service UID required')
    path=Path(directory)
    if not path.is_absolute() or path.resolve()!=path:raise PermissionError('State path must be absolute and contain no links')
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=service_uid or stat.S_IMODE(info.st_mode)!=0o700:
        raise PermissionError('Pre-provisioned private service-owned state directory required')
    for child in path.iterdir():
        item=child.lstat()
        if stat.S_ISLNK(item.st_mode) or item.st_uid!=service_uid or stat.S_IMODE(item.st_mode)&0o077:
            raise PermissionError('State contains links or nonprivate/foreign-owned entries')
    return path


def create_native_app(state_directory,service_uid,connection):
    state=validate_state(state_directory,service_uid)
    if type(connection) is not GatewayConnection:raise ValueError('Reviewed gateway configuration required')
    connection.validate()
    os.umask(0o077) # New databases and adjacent state must remain service-private.
    settings=Settings(database=str(state/'chats.sqlite3'),archb_gateway_enabled=True)
    learning=ToolLearning(settings.database) # No native or simulation authority provisioned by startup.
    return create_app(settings,inference_gateway=connection,tool_framework=learning)


def qualification_status():
    # Read-only facts are prerequisites, never containment or custody attestation.
    return {'platform':sys.platform,'cgroups_v2_visible':Path('/sys/fs/cgroup/cgroup.controllers').is_file(),
            'native_execution_enabled':False,'owner_authority':'UNAVAILABLE',
            'containment':'NOT_INDEPENDENTLY_QUALIFIED','worker_identity':'NOT_PROVISIONED'}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--state-directory',required=True)
    parser.add_argument('--service-uid',type=int,required=True)
    parser.add_argument('--gateway-origin',required=True)
    parser.add_argument('--ca',required=True)
    parser.add_argument('--model-digest',required=True)
    parser.add_argument('--port',type=int,required=True)
    parser.add_argument('--prompt-token',action='store_true',required=True)
    args=parser.parse_args()
    if not 1024<=args.port<=65535:parser.error('Explicit unprivileged loopback port required')
    validate_state(args.state_directory,args.service_uid)
    from .inference.launch import prompt_token
    context=ssl.create_default_context(cafile=args.ca)
    connection=GatewayConnection(args.gateway_origin,prompt_token(),args.model_digest,context)
    os.umask(0o077)
    app=create_native_app(args.state_directory,args.service_uid,connection)
    import uvicorn
    uvicorn.run(app,host='127.0.0.1',port=args.port,workers=1,proxy_headers=False,
                access_log=False,limit_concurrency=16,timeout_graceful_shutdown=5)


if __name__=='__main__':main()
