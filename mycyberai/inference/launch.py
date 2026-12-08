"""Manual launchers. Importing does not start a service; activation needs owner approval."""
import argparse
import getpass
import sys
import os
from pathlib import Path
import ssl
import stat
from .connection import GatewayConnection, token_value
from .gateway import GatewayServerConfig, create_gateway


def read_token(fd):
    if type(fd) is not int or fd < 3:
        raise ValueError('Explicit inherited credential pipe required')
    try:
        if not stat.S_ISFIFO(os.fstat(fd).st_mode):
            raise ValueError('Credential descriptor must be a pipe, not a plaintext file')
        os.set_blocking(fd,False)
        try:
            raw = os.read(fd,513)
        except BlockingIOError:
            raise ValueError('Credential pipe must already contain the complete token') from None
        if len(raw) > 512:
            raise ValueError('Credential exceeds limit')
        return token_value(raw.decode('ascii'))
    finally:
        os.close(fd)


def prompt_token():
    if not sys.stdin.isatty() or not sys.stderr.isatty():
        raise ValueError('An attended terminal is required for token injection')
    # This authenticates to the inference gateway, not owner presence or tool authority.
    return token_value(getpass.getpass('Inference gateway token (hidden; not an owner password): '))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('role',choices=['gateway','backend'])
    parser.add_argument('--host',required=True)
    parser.add_argument('--port',type=int,required=True)
    parser.add_argument('--model-digest',required=True)
    credentials=parser.add_mutually_exclusive_group(required=True)
    credentials.add_argument('--token-fd',type=int)
    credentials.add_argument('--prompt-token',action='store_true')
    parser.add_argument('--cert')
    parser.add_argument('--key')
    parser.add_argument('--gateway-origin')
    parser.add_argument('--ca')
    parser.add_argument('--database')
    args=parser.parse_args()
    if not 1024 <= args.port <= 65535:
        parser.error('Explicit unprivileged listener port required')
    token=prompt_token() if args.prompt_token else read_token(args.token_fd)
    if args.role=='gateway':
        config=GatewayServerConfig(args.host,token,args.model_digest)
        if not args.cert or not args.key:
            parser.error('Gateway TLS certificate/key required')
        app=create_gateway(config)
        tls_args={'ssl_certfile':args.cert,'ssl_keyfile':args.key,
                  'ssl_version':ssl.PROTOCOL_TLS_SERVER}
    else:
        import ipaddress
        if not ipaddress.ip_address(args.host).is_loopback:
            parser.error('Backend UI/API must remain loopback-only')
        if not args.gateway_origin or not args.ca or not args.database:
            parser.error('Gateway origin, trusted CA and explicit database required')
        from ..config import Settings
        from ..api import create_app
        context=ssl.create_default_context(cafile=args.ca)
        config=GatewayConnection(args.gateway_origin,token,args.model_digest,context)
        settings=Settings(archb_gateway_enabled=True,database=str(Path(args.database).resolve()))
        app=create_app(settings,inference_gateway=config)
        tls_args={}
    import uvicorn
    uvicorn.run(app,host=args.host,port=args.port,workers=1,access_log=False,
                log_level='warning',timeout_graceful_shutdown=5,proxy_headers=False,
                limit_concurrency=16,timeout_keep_alive=2,**tls_args)


if __name__=='__main__':
    main()
