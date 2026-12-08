"""Load owner-provisioned authority material; never create keys or reset replay state."""
import json
from pathlib import Path
from .approval_authority import ApprovalAuthority
from .paths import external_path


def read_json(path):
    path = external_path(path, must_exist=True)
    if path.stat().st_size > 2_000_000:
        raise ValueError("Authority/approval document exceeds the resource bound")
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("Duplicate JSON keys are not allowed")
            result[key] = value
        return result
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)


def load_authority(config_path):
    config = read_json(config_path)
    if type(config) is not dict or config.get("version") != 2:
        raise ValueError("Explicit v2 authority provisioning is required")
    issuers = config.get("trusted_issuers")
    if not isinstance(issuers, list) or not issuers or any(type(v) is not str or not v.strip() for v in issuers):
        raise ValueError("Owner-configured trusted issuers are required")
    for name in ("key_file", "state_file"):
        if type(config.get(name)) is not str or not Path(config[name]).is_absolute():
            raise ValueError("Absolute external authority paths are required")
    key_path = external_path(config["key_file"], must_exist=True)
    method = config.get("key_protection")
    if method is not None:
        from .key_custody import METHOD, unseal
        if method != METHOD or not 1 <= key_path.stat().st_size <= 16384:
            raise ValueError("Unsupported or corrupt protected key")
        key = unseal(key_path.read_bytes(), config.get("owner_sid"), key_path.parent, config.get("readiness_sha256"))
    else:
        # Legacy data remains readable for explicit revocation; the C1 lifecycle rejects it for dispatch.
        if key_path.stat().st_size != 32:
            raise ValueError("Owner key must contain exactly 32 securely generated binary bytes")
        key = key_path.read_bytes()
    authority = ApprovalAuthority(key, set(issuers), external_path(config["state_file"], must_exist=True), require_existing_store=True)
    authority.live_store_id()
    return authority


def load_records(path):
    bundle = read_json(path)
    if type(bundle) is not dict or bundle.get("protocol_version") != 2 or type(bundle.get("records")) is not dict:
        raise ValueError("An explicit v2 per-case approval bundle is required")
    records = bundle["records"]
    if not records or any(type(k) is not str or type(v) is not dict for k, v in records.items()):
        raise ValueError("Approval bundle must map exact case IDs to records")
    return records
