"""Read saved traces only. Never calls a model or executor."""
import hashlib
import json
from pathlib import Path

ROOT=Path('artifacts/tutor-planning-diagnosis')
def main():
    ROOT.mkdir(exist_ok=True);rows=[]
    paths=list(Path('artifacts/autonomous-tutor-core').glob('QWEN*.json'))
    paths += list(Path('artifacts/tutor-linux-milestone').glob('eval-*/RESULTS.json'))
    paths += list(Path('artifacts/tutor-refinement-20261103').glob('eval-*/RESULTS.json'))
    for p in sorted(paths):
        data=json.loads(p.read_text());raw=p.read_bytes()
        for i,c in enumerate(data.get('cases',[])):
            failed=not c.get('success',c.get('acceptance',False))
            if c.get('error','') and 'before case' in c['error']:failed=True
            if not failed:continue
            ident=c.get('id',str(i));not_run='before case' in (c.get('error') or '')
            category='missing prerequisite';attribution='controller admission and model; adapter allowed disconnected request'
            reason='First recorded operation is GET without fixture readiness; later repetition/budget errors are secondary.'
            test='test_missing_prerequisite_absent_from_explicit_menu'
            if 'eval-' in str(p):
                if not_run:
                    category='NOT_RUN';attribution='evaluation scheduling';reason='Global budget exhausted before this case; no model failure observed.';test='SCORING_RECONCILIATION.json (original cancellation false pass corrected)'
                elif 'packet' in ident:
                    category='unsupported goal';attribution='model';reason='First socket/process proposal cannot satisfy explicit packet-capture-only goal; no capture capability exists.';test='test_unsupported_goal_needs_no_substitute_execution'
                elif ident in {'dev-refused','heldout-browserless'}:
                    category='wrong operation';attribution='model, with inadequate controller progress feedback';reason='Unchanged inspection/GET repeated before any prerequisite changed; relevant evidence was already retained.';test='test_observations_reusable_until_mutation_without_automatic_next_step'
                elif ident=='regression-repeat':
                    category='misunderstood observation';attribution='model plus controller/schema expressiveness';reason='First definitively invalid completion assigns http_status to non-HTTP records; schema formerly allowed invalid field/record pairs.';test='test_http_field_cannot_reference_fixture_and_synthetic_remains_labelled'
                else:
                    category='misunderstood observation';attribution='model plus evaluation context ambiguity';reason='Model refuses completion because evidence is synthetic or available HTTP evidence is no longer in the operation menu; fake provenance must not be hidden.';test='test_http_field_cannot_reference_fixture_and_synthetic_remains_labelled'
            rows.append({'source':str(p),'source_sha256':hashlib.sha256(raw).hexdigest(),'case':ident,
                         'first_cause':category,'attribution':attribution,'reason':reason,'focused_regression':test,
                         'recorded_error':c.get('error'),'decisions':c.get('decisions',[]),'operations':c.get('operations',[]),
                         'trace_limit':'Older reports lack raw decision text; first observable cause only, not inferred hidden reasoning.' if 'autonomous-tutor-core' in str(p) else 'Raw decisions preserved in source report.'})
    report={'scope':'Every nonpassing saved case across four early reports and two frozen evaluations; reports are snapshots, not independent trial counts.',
            'rows':rows,'attempted_failures':sum(r['first_cause']!='NOT_RUN' for r in rows),'not_run':sum(r['first_cause']=='NOT_RUN' for r in rows),
            'other_defects':[{'component':'evaluation','defect':'Original unattempted cancellation counted as success; corrected without changing original evidence.'},
                             {'component':'adapter double','defect':'Fake fixture lifecycle emitted process exit 0 while fixture remained live; now emits operation completed with exit None, like native candidate.'},
                             {'component':'controller diagnostics','defect':'Malformed/incomplete response rejection omitted raw proposal from decision log; now retained per correction round.'},
                             {'component':'schema','defect':'Nested action/UUID/field copying burden; now literal operation and evidence menus, deterministic reconstruction.'}],
            'categories_without_observed_first_failure':['malformed response','premature completion'],
            'note':'Absent categories still have focused negative tests. Do not claim those defects occurred in saved traces.'}
    (ROOT/'TRACE_CLASSIFICATION.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({'attempted_failures':report['attempted_failures'],'not_run':report['not_run']}))
if __name__=='__main__':main()
