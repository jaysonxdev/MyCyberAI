"""Bind localhost before app startup so a port collision cannot touch application state."""
import argparse
from pathlib import Path
import socket
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
import uvicorn

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--port',type=int,default=8000);args=parser.parse_args()
    if not 1024<=args.port<=65535:parser.error('Port must be 1024-65535')
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        if hasattr(socket,'SO_EXCLUSIVEADDRUSE'):listener.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        try:listener.bind(('127.0.0.1',args.port))
        except OSError:
            print(f'Cannot bind 127.0.0.1:{args.port}. Existing service left untouched; application startup was not run.',file=sys.stderr)
            return 2
        uvicorn.Server(uvicorn.Config('app:app',host='127.0.0.1',port=args.port,workers=1)).run(sockets=[listener])
    return 0
if __name__=='__main__':sys.exit(main())
