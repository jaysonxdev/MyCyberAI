"""No source or model output can grant capabilities."""
from types import MappingProxyType
class LabDenied(PermissionError):pass
class LabPolicy:
    GRANTS=MappingProxyType({'operator':frozenset({'registry','propose','approve','execute','cancel'}),
                             'model':frozenset({'propose'}),'source':frozenset()})
    def __init__(self,intelligence):self.intelligence=intelligence
    def require(self,action,actor):
        if action not in self.GRANTS.get(actor,frozenset()):raise LabDenied('Laboratory permission denied')
        if action!='cancel' and self.intelligence.killed():raise LabDenied('Global kill switch is active')
