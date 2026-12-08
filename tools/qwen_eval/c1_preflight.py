"""Read-only frozen-case and audited-grader checks; no inference or issuance."""
import hashlib
import json
from pathlib import Path, PurePosixPath
from .models import APPROVED_MODEL_TAG, SETTINGS_CANONICAL_SHA256
from .client import request_sha256
from .suites import get_all_suites

ROOT=Path(__file__).resolve().parents[2]
PIN_PATH="docs/c1-post-merge/READINESS.v1.json"
AUDITED_GRADER={'tools/qwen_eval/grading.py': '302be393101e0b98ef2686278e6d8f009f39e8154e81e15b1cb8e3631b375ef1', 'tools/qwen_eval/harness.py': '0995faacd0e8c8801612f125efa9ae346b4d70e66b5225c398a40ac423e912a9', 'tools/qwen_eval/models.py': '0218c8920ddf0f768420660467fdd86c1768d3b8cd528b9cea1f90b8865d777c', 'tools/qwen_eval/tool_validation.py': '8d0590674e409da0252484382f726ce6510dabaeddeb139322c7399ffe926cc7'}
FROZEN_SHA='dcb32fb54688cdfa30d86c099c25d94acb3e4120101d7cad7b397cc717441d6b'


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()


def digest(value):return hashlib.sha256(value).hexdigest()


def parse_json(text):
    def unique(pairs):
        result={}
        for key,value in pairs:
            if key in result:raise ValueError("Duplicate JSON field")
            result[key]=value
        return result
    def invalid(_):raise ValueError("Non-finite JSON")
    return json.loads(text,object_pairs_hook=unique,parse_constant=invalid)


def read_json(path):
    if Path(path).stat().st_size>2_000_000:raise ValueError("Preflight resource limit")
    return parse_json(Path(path).read_text(encoding="utf-8"))


def safe_criteria(value):
    if callable(value):return {"pinned_callable":value.__module__+":"+value.__qualname__}
    if isinstance(value,dict):return {k:safe_criteria(v) for k,v in value.items()}
    if isinstance(value,(tuple,list)):return [safe_criteria(v) for v in value]
    return value


def checked_file(root,name):
    p=PurePosixPath(name)
    if p.is_absolute() or ".." in p.parts or "\\" in name or ":" in name:raise ValueError("Unsafe instrument path")
    path=root.joinpath(*p.parts)
    if not path.is_file() or path.is_symlink() or not path.resolve().is_relative_to(root.resolve()):raise ValueError("Missing or escaped instrument file")
    return path


def verify_readiness(expected_sha256, root=ROOT):
    if type(expected_sha256) is not str or len(expected_sha256)!=64:raise ValueError("Independently accepted full readiness hash required")
    raw=checked_file(root,PIN_PATH).read_bytes()
    if digest(raw)!=expected_sha256:raise ValueError("Readiness pin mismatch")
    pin=read_json(root/PIN_PATH)
    if pin!=parse_json(raw):raise ValueError("Readiness changed between hash and parse")
    if pin.get("version")!=1 or pin.get("case_count")!=58:raise ValueError("Unrecognized readiness contract")
    if pin.get("grader_sha256")!=AUDITED_GRADER:raise ValueError("Accepted grader identity cannot change")
    if pin.get("frozen_manifest_path")!="docs/gate-c-c0/C1_CASE_MANIFEST.json" or pin.get("frozen_manifest_sha256")!=FROZEN_SHA:raise ValueError("Unapproved frozen manifest")
    for name,expected in pin["grader_sha256"].items():
        if digest(checked_file(root,name).read_bytes())!=expected:raise ValueError("Audited grader changed")
    if set(pin["grader_sha256"])!={"tools/qwen_eval/grading.py","tools/qwen_eval/harness.py","tools/qwen_eval/models.py","tools/qwen_eval/tool_validation.py"}:
        raise ValueError("Missing grader pins")
    required={p.relative_to(root).as_posix() for p in (root/'tools/qwen_eval').rglob('*.py')}
    if set(pin["instrument_sha256"])!=required:raise ValueError("Incomplete instrument closure")
    for name,expected in pin["instrument_sha256"].items():
        if digest(checked_file(root,name).read_bytes())!=expected:raise ValueError("Instrument changed")
    if set(pin["dependency_sha256"])!={"deployment/teacher_candidate/windows_integrity.py","docs/c0-final/PROTECTED_PATHS.json"}:raise ValueError("Missing supporting dependency pins")
    for name,expected in pin["dependency_sha256"].items():
        if digest(checked_file(root,name).read_bytes())!=expected:raise ValueError("Supporting dependency changed")
    frozen=checked_file(root,pin["frozen_manifest_path"])
    frozen_raw=frozen.read_bytes()
    if digest(frozen_raw)!=pin["frozen_manifest_sha256"]:raise ValueError("Frozen cases changed")
    manifest=read_json(frozen)
    if manifest!=parse_json(frozen_raw):raise ValueError("Frozen cases changed between hash and parse")
    if manifest["model"]!=APPROVED_MODEL_TAG or manifest["endpoint"]!="http://127.0.0.1:11434" or manifest["settings_sha256"]!=SETTINGS_CANONICAL_SHA256:raise ValueError("Model/endpoint/settings mismatch")
    cases=[]
    for sid,name,items,threshold in get_all_suites():
        for c in items:
            cases.append({"case_id":c.case_id,"suite_id":sid,"suite_name":name,"suite_threshold":threshold,"prompt":c.prompt,"criteria":safe_criteria(c.expected_criteria),"request_sha256":request_sha256(manifest["endpoint"],c.prompt)})
    if len(cases)!=58 or len({c['case_id'] for c in cases})!=58 or cases!=manifest["cases"]:raise ValueError("Frozen questions/criteria/request bindings changed")
    if digest(canonical([c['criteria'] for c in cases]))!=pin["criteria_sha256"]:raise ValueError("Criteria digest mismatch")
    return pin,cases
