"""Manual Phase 12 offline matrix runner; existing expectations remain unchanged."""
import argparse,json,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
def main():
 p=argparse.ArgumentParser();p.add_argument('--prefix',required=True);a=p.parse_args()
 if not a.prefix.replace('-','').isalnum():raise ValueError('Simple new output prefix required')
 evidence=ROOT/'docs/final-integration';out=evidence/a.prefix
 codes=[]
 for group in ['python','additional','security']:
  old=json.loads((evidence/('phase11-repair-committed-'+group+'.json')).read_text(encoding='utf-8'));modules=old['modules'][:]
  if group=='python':modules+=['test_research_orchestration','test_phase12_integration','test_phase12_repair','test_phase12_reviewer_integrity','test_legacy_regression_investigation','test_master_contracts','test_model_training_eval','test_phase13_preflight','test_phase13_security_repair','test_phase13_integration','test_mobile_companion','test_mobile_security_preflight','test_mobile_security_repair','test_mobile_protocol_v3','test_mobile_persistence','test_mobile_sqlite_lifecycle','test_phase14_integration','test_release_engineering','test_release_integrity_preflight','test_phase15_repair','test_phase15_integration','test_tools_hub','test_tools_hub_integrity_preflight','test_phase16_repair','test_phase16_integration']
  r=subprocess.run([sys.executable,'-X','utf8','-B','tools/final_strict.py','--output',str(out)+'-'+group+'.json',*modules],cwd=ROOT);codes.append(r.returncode)
 return max(codes)

if __name__=='__main__':raise SystemExit(main())
