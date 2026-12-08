"""Manual deployment renderer. Prints nonsecret candidates; never applies rules or writes policy."""
import argparse
import json
from pathlib import Path
import sys
import time
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from lab_runner.containment import identity,profile,PORT
from lab_runner.protocol import validate_target

def render(kind,target=None):
    uid,gid=identity()
    boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    if kind=='rules':
        objects=profile(uid)['nftables']
        for item in objects:
            for expression in item.get('rule',{}).get('expr',[]):
                if expression=={'counter':None}:expression['counter']={'packets':0,'bytes':0}
        return {'nftables':[{'add':item} for item in objects]}
    targets={}
    if target is not None:
        validate_target(target,time.time())
        if target['ip']!='127.0.0.1' or target['network']!='127.0.0.1/32' or target['allowed_ports']!=[PORT] or target['expires_at']>time.time()+900:
            raise ValueError('Only a fresh 15-minute fixed-port loopback grant is permitted')
        targets[target['id']]=target
    return {'isolated_lab':True,'targets':targets,
            'containment':{'profile':'loopback-v1','uid':uid,'gid':gid,'boot_id':boot}}

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--kind',choices=['rules','policy'],required=True)
    parser.add_argument('--target-file',type=Path);args=parser.parse_args()
    if args.kind=='rules' and args.target_file:parser.error('Target input is only for policy rendering')
    target=None
    if args.target_file:
        if args.target_file.stat().st_size>8192:raise ValueError('Target grant too large')
        target=json.loads(args.target_file.read_text())
    print(json.dumps(render(args.kind,target),indent=2))
if __name__=='__main__':main()
