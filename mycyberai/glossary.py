"""Beginner glossary for plain-language definitions (offline data; no model)."""
import re

# Wording for host, port, service, probe, process, working directory and absolute path is copied from the fixed lessons in
# kali_desktop/studio_teaching.py (NMAP / LINUX); tests pin that so the two cannot drift.
GLOSSARY = {
    'host': 'A host is a computer on a network.',
    'port': 'A port is a numbered service endpoint.',
    'service': 'A service is a program accepting requests.',
    'probe': 'A probe is a diagnostic network request.',
    'process': 'A process is a running program.',
    'working directory': 'Its working directory is the location it uses to interpret relative paths.',
    'absolute path': 'An absolute path starts at /.',
    'relative path': 'A relative path starts from the working directory.',
    'firmware': 'Firmware is the small program stored inside a device that makes the hardware work.',
    'jpeg': 'A JPEG is a compressed image file format.',
    'binary': 'A binary file stores raw bytes rather than readable text.',
    'byte': 'A byte is eight bits.',
    'hash': 'A hash is a fixed-size fingerprint computed from content.',
    'digest': 'A digest is the fixed-size value a hash function produces.',
    'encryption': 'Encryption hides plaintext with a key.',
    'plaintext': 'Plaintext is readable data before encryption.',
    'signature': 'A signature is a known byte pattern that identifies a file type or a threat.',
    'packet': 'A packet is a small chunk of data sent across a network.',
    'protocol': 'A protocol is an agreed set of rules for how computers talk.',
    'tcp': 'TCP is a protocol that delivers data in order and checks it arrived.',
    'ip address': 'An IP address identifies a network interface.',
    'subnet': 'A subnet is a smaller block of addresses inside a network.',
    'firewall': 'A firewall is a filter that allows or blocks network traffic by rules.',
    'vulnerability': 'A vulnerability is a weakness that could be misused.',
    'exploit': 'An exploit is a technique that takes advantage of a vulnerability.',
    'malware': 'Malware is software written to cause harm.',
    'static analysis': 'Static analysis examines a file without running it.',
    'forensics': 'Digital forensics preserves and examines evidence from computers.',
    'memory dump': 'A memory dump is a saved copy of what was in a computer\'s memory.',
    'yara rule': 'A YARA rule describes patterns used to match files.',
    'permission': 'A permission limits which identity may read, write or execute a resource.',
    'least privilege': 'Least privilege grants only the access that is necessary.',
    'sandbox': 'A sandbox is an isolated space where a program cannot affect the rest of the system.',
    'authentication': 'Authentication checks who you are.',
    'authorization': 'Authorization decides what an identified user may do.',
    'payload': 'A payload is the part of an attack or message that carries the harmful or useful data.',
    'reverse engineering': 'Reverse engineering studies a finished program to learn how it works.',
    'disassembler': 'A disassembler turns machine code into readable assembly instructions.',
    'pcap': 'A pcap is a file of captured network packets.',
    'log': 'A log is a record of observed events.',
    'sudo': 'sudo runs one command with administrator privileges.',
    'root': 'root is the all-powerful administrator account on Linux.',
}
_ORDER = sorted(GLOSSARY, key=lambda t: -len(t))
_MARKERS = re.compile(r"\b(?:is|are|means|stands for|refers to|called)\b|\(|\u2014|:| - ", re.I)


def terms_in(text, limit=6):
    """Glossary terms that appear in text, in order of first appearance, longest match first."""
    found = []
    lowered = text.lower()
    taken = []
    for term in _ORDER:
        for m in re.finditer(r'(?<![a-z0-9])' + re.escape(term) + r'(?:s|es)?(?![a-z0-9])', lowered):
            if any(a <= m.start() < b for a, b in taken):
                continue
            taken.append((m.start(), m.end()))
            found.append((m.start(), term))
            break
    return [term for _, term in sorted(found)][:limit]


def glossary_note(*texts, level='beginner'):
    """Prompt text with plain definitions for the terms a beginner question uses; '' for other levels or no terms."""
    if level != 'beginner':
        return ''
    terms = []
    for text in texts:
        for term in terms_in(text or ''):
            if term not in terms:
                terms.append(term)
    terms = terms[:8]
    if not terms:
        return ''
    return ('Beginner glossary: when these terms first appear in your answer, explain them in these plain words before using them: '
            + ' '.join(GLOSSARY[t] for t in terms))


def unexplained_terms(answer):
    """Glossary terms that appear in an answer without a nearby definition marker (heuristic quality check)."""
    out = []
    lowered = answer.lower()
    for term in terms_in(answer, limit=50):
        m = re.search(r'(?<![a-z0-9])' + re.escape(term), lowered)
        window = answer[max(0, m.start() - 60): m.end() + 90]
        if not _MARKERS.search(window):
            out.append(term)
    return out