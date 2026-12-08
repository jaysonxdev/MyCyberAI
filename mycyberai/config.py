import os
from .model_policy import APPROVED_MODEL, require_runtime_model
from dataclasses import dataclass, field
import re
from pathlib import Path
from urllib.parse import urlparse
ROOT = Path(__file__).resolve().parent.parent
def _gateway_feature():
    value = os.getenv('MYCYBERAI_ARCHB_GATEWAY', '0')
    if value not in {'0','1'}:raise ValueError('Invalid gateway feature gate')
    return value == '1'

@dataclass(frozen=True)
class Settings:
    cors_origins: tuple[str, ...] = field(default_factory=lambda: tuple(
        part.strip() for part in os.getenv('MYCYBERAI_CORS_ORIGINS', '').split(',') if part.strip()))
    cors_credentials: bool = field(default_factory=lambda: os.getenv('MYCYBERAI_CORS_CREDENTIALS', '0') == '1')
    ollama_url: str = os.getenv('OLLAMA_URL', 'http://127.0.0.1:11434').rstrip('/')
    model: str = field(default_factory=lambda: os.getenv('MYCYBERAI_MODEL', APPROVED_MODEL))
    vision_model: str | None = field(default_factory=lambda: os.getenv('MYCYBERAI_VISION_MODEL'))
    vision_timeout: float = float(os.getenv('MYCYBERAI_VISION_TIMEOUT','180'))
    vision_sequential: bool = os.getenv('MYCYBERAI_VISION_SEQUENTIAL','1') == '1'
    database: str = os.getenv('MYCYBERAI_DATABASE', str(ROOT / 'data' / 'chats.sqlite3'))
    timeout: float = float(os.getenv('MYCYBERAI_TIMEOUT', '180'))
    context_messages: int = int(os.getenv('MYCYBERAI_CONTEXT_MESSAGES', '20'))
    log_level: str = os.getenv('MYCYBERAI_LOG_LEVEL', 'INFO')
    research_online: bool = os.getenv('MYCYBERAI_RESEARCH_ONLINE', '0') == '1'
    research_scheduler_enabled: bool = os.getenv('MYCYBERAI_RESEARCH_SCHEDULER', '0') == '1'
    research_sources: tuple[str, ...] = field(default_factory=lambda: tuple(
        item.strip() for item in os.getenv('MYCYBERAI_RESEARCH_SOURCES', 'nvd,cisa_kev,cve').split(',') if item.strip()))
    digest_offset_minutes: int = int(os.getenv('MYCYBERAI_DIGEST_UTC_OFFSET_MINUTES', '330'))
    kali_ssh_enabled: bool = os.getenv('MYCYBERAI_KALI_SSH_ENABLED', '0') == '1'
    kali_host: str = '192.168.236.131'
    kali_port: int = 22
    kali_user: str = os.getenv('MYCYBERAI_KALI_USER', 'mycyberai_ro')
    kali_key_file: str = os.getenv('MYCYBERAI_KALI_KEY_FILE', '')
    kali_known_hosts: str = os.getenv('MYCYBERAI_KALI_KNOWN_HOSTS', '')
    kali_host_fingerprint: str = os.getenv('MYCYBERAI_KALI_HOST_FINGERPRINT', '')
    kali_ssh_timeout: float = float(os.getenv('MYCYBERAI_KALI_SSH_TIMEOUT', '30'))
    lab_enabled: bool = os.getenv('MYCYBERAI_LAB_ENABLED', '0') == '1'
    live_teacher_enabled: bool = os.getenv('MYCYBERAI_LIVE_TEACHER_ENABLED', '0') == '1'
    lab_user: str = os.getenv('MYCYBERAI_LAB_USER', 'mycyberai_lab')
    lab_key_file: str = os.getenv('MYCYBERAI_LAB_KEY_FILE', '')
    lab_known_hosts: str = os.getenv('MYCYBERAI_LAB_KNOWN_HOSTS', '')
    lab_host_fingerprint: str = os.getenv('MYCYBERAI_LAB_HOST_FINGERPRINT', '')
    lab_approval_key_file: str = os.getenv('MYCYBERAI_LAB_APPROVAL_KEY_FILE', '')
    archb_gateway_enabled: bool = field(default_factory=_gateway_feature)
    def __post_init__(self):
        if type(self.archb_gateway_enabled) is not bool:raise ValueError("Invalid gateway feature gate")
        require_runtime_model(self.model)
        # No vision model is approved by default; an explicit configuration is checked too.
        if self.vision_model is not None: require_runtime_model(self.vision_model)
        if (type(self.research_sources) is not tuple or len(set(self.research_sources)) != len(self.research_sources)
                or any(s not in {'nvd','cisa_kev','cve'} for s in self.research_sources)):
            raise ValueError('Research sources must be an explicit subset of reviewed source IDs')
        if not 10 <= self.vision_timeout <= 300:raise ValueError('Vision timeout must be10–300seconds')
        if type(self.cors_origins) is not tuple or len(self.cors_origins)>8 or type(self.cors_credentials) is not bool:
            raise ValueError('Invalid CORS configuration')
        for origin in self.cors_origins:
            if not isinstance(origin,str) or not re.fullmatch(r'https?://(?:localhost|127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}',origin):
                raise ValueError('CORS requires exact loopback HTTP(S) origins with explicit ports')
            if not 1 <= urlparse(origin).port <= 65535:
                raise ValueError('Invalid CORS port')
        url = urlparse(self.ollama_url)
        if url.scheme != 'http' or url.hostname not in {'localhost', '127.0.0.1', '::1'} or url.username or url.password:
            raise ValueError('OLLAMA_URL must be a local HTTP endpoint')
        if self.timeout <= 0 or self.context_messages < 1:
            raise ValueError('Timeout and context limit must be positive')
        if not -720 <= self.digest_offset_minutes <= 840:
            raise ValueError('Digest UTC offset is outside the supported range')
        if not 0 < self.kali_ssh_timeout <= 60:
            raise ValueError('SSH request timeout must be between 0 and 60 seconds')
