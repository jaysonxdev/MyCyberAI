"""GB-17 inference eligibility. Catalog membership does not grant runtime permission."""
APPROVED_MODEL = 'qwen2.5:7b'
RUNTIME_MODELS = frozenset({APPROVED_MODEL})

class ModelPolicyError(ValueError):
    """The requested model is not approved for runtime use."""

def require_runtime_model(name):
    # Exact tags only: never resolve namespaces, aliases, case or implicit :latest.
    if type(name) is not str or name not in RUNTIME_MODELS:
        raise ModelPolicyError('Runtime policy permits only the exact model tag qwen2.5:7b; aliases and other models are not approved.')
    return name
