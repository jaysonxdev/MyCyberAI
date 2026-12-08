"""Offline fixture provider pins. Missing or unqualified providers fail, never skip."""
import hashlib
import sys
from pathlib import Path

PINS={'win32':(r'C:\Program Files\Git\usr\bin\openssl.exe','f24f34dfd6dc0c0a81bab29b2047c218c5f08ddf7000b29fe6ea31b30d6b8640')}

def fixture_openssl():
    if sys.platform=='linux':
        raise AssertionError('Linux /usr/bin/openssl needs an independently reviewed offline SHA256 pin; no Linux provider was available at development time')
    if sys.platform not in PINS:raise AssertionError('Unsupported offline crypto fixture OS')
    path,pin=PINS[sys.platform];binary=Path(path)
    if not binary.is_file():raise AssertionError('Required offline OpenSSL is absent; never skip')
    if hashlib.sha256(binary.read_bytes()).hexdigest()!=pin:raise AssertionError('Offline OpenSSL SHA256 mismatch')
    return binary
