"""Permissions are application code, never inferred from text or model output."""
from types import MappingProxyType

class PolicyDenied(PermissionError):
    pass

class Policy:
    GRANTS = MappingProxyType({
        'operator': frozenset({'enqueue', 'cancel', 'kill_switch', 'kali_read', 'knowledge_ingest'}),
        'worker': frozenset({'review', 'ingest', 'check_updates', 'observe'}),
        'model': frozenset(),
        'source': frozenset(),
    })
    def __init__(self, repository):
        self.repository = repository

    def require(self, action, actor):
        if action not in self.GRANTS.get(actor, frozenset()):
            raise PolicyDenied('Action is not permitted for this actor')
        if action not in {'kill_switch', 'cancel'} and self.repository.killed():
            raise PolicyDenied('Research kill switch is active')

    def snapshot(self):
        return {'kill_switch': self.repository.killed(), 'max_session_seconds': 7200,
                'max_experiments': 10, 'external_scanning': False,
                'kali_execution': False, 'automatic_installation': False,
                'model_can_change_permissions': False,
                'allowed_work': ['cached_evidence_review', 'official_feed_reads', 'update_metadata']}
