"""Mandatory per-dispatch frozen integrity; owner-approved signed pins, no network."""
from contextlib import closing
from .c1_preflight import verify_readiness


class IntegrityError(RuntimeError):
    """No transport is permitted when frozen integrity cannot be established."""


def verify_source(record, case_id, request_hash):
    """Check current bytes, criteria and exact case against the signed source pin."""
    try:
        if type(record) is not dict:
            raise ValueError('Missing signed source binding')
        pin, cases = verify_readiness(record.get('readiness_sha256'))
        cid = record.get('case_id')
        case = next((c for c in cases if c['case_id'] == cid), None)
        if (case is None or (case_id is not None and case_id != cid)
                or case['request_sha256'] != request_hash
                or record.get('request_sha256') != request_hash
                or record.get('frozen_manifest_sha256') != pin['frozen_manifest_sha256']
                or record.get('criteria_sha256') != pin['criteria_sha256']
                or record.get('human_review_required') is not True
                or record.get('acceptance_scope') != 'SUPERVISED_C1_ONLY'):
            raise ValueError('Frozen case/source binding mismatch')
        return pin, cases
    except (ValueError, TypeError, KeyError, OSError, RuntimeError, StopIteration) as exc:
        raise IntegrityError('Frozen integrity refused; no model transport permitted') from exc


def verify_dispatch(authority, record, case_id, request_hash):
    """Repeat integrity after authorization, and verify the active issued lifecycle."""
    try:
        # Lazy import avoids the issuance -> client -> integrity import cycle.
        from . import c1_issuance as issuer
        pin, cases = verify_source(record, case_id, request_hash)
        if authority.state_file is None:
            raise ValueError('Missing durable authority store')
        root, owner = issuer.owner_workspace(authority.state_file.parent, record['readiness_sha256'])
        issuer.verified(owner, record)
        with closing(issuer.database(root, readonly=True)) as db:
            db.execute('BEGIN')
            current = issuer.state(db, owner)
            bundle = issuer.bundle_check(root, owner, pin, cases, db, current, check_unused=False)
            if bundle['records'][record['case_id']] != record:
                raise ValueError('Approval is not the current issued record')
            consumed = db.execute('SELECT approval_id FROM consumed_nonces WHERE nonce=?',
                                  (record['nonce'],)).fetchone()
            if consumed != (record['approval_id'],):
                raise ValueError('Request was not durably authorized')
        # Re-read after lifecycle/file I/O; never cache an earlier source verdict.
        verify_source(record, case_id, request_hash)
    except Exception as exc:
        raise IntegrityError('Dispatch integrity refused; no model transport permitted') from exc
