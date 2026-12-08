"""Disabled local recovery entry point. No privileged recovery authority is enrolled."""
import argparse
import json

def request_recovery(database=None,authorization=None):
    # A path, local identity label or the audit key is never recovery authorization.
    return {'status':'DENIED','reason':'RECOVERY_AUTHORITY_NOT_CONFIGURED',
            'changed':False,'emergency_stop_release':False,'recovery_enabled':False}

def main(argv=None):
    parser=argparse.ArgumentParser(description='Offline audit recovery is disabled pending trusted authorization enrollment.')
    parser.add_argument('--database');parser.add_argument('--authorization')
    parser.parse_args(argv)
    print(json.dumps(request_recovery()))
    return 3

if __name__=='__main__':raise SystemExit(main())
