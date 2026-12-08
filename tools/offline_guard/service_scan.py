"""Static scan for anything in tests/ or tools/ that could start a local service, a browser or a listening socket.

Pure text analysis: nothing here imports, runs or connects to anything. It backs tests/test_service_launch_safeguards.py and
the suite-runner refusals in run_offline_strict.py / run_milestone_suites.ps1 (t82u).

Rules (a "finding" is (rule, line number); comments are ignored):
  uvicorn         uvicorn.run/Server/Config, an `import uvicorn`, `-m uvicorn`
  http-server     http.server, HTTPServer, socketserver, TCPServer, serve_forever
  async-server    start_server / start_unix_server / create_server / create_datagram_endpoint
  socket-listen   any `.bind(` or `.listen(` call (Python sockets and Node servers)
  node-server     createServer, net.Server
  browser         remote-debugging, chrome.exe, msedge, chromium, --headless, puppeteer, playwright, selenium, webbrowser.open
  start-process   Start-Process in a .ps1/.cmd/.bat/.sh file (elsewhere the word is just data, e.g. a deny-list)
  browser-script  a line naming a browser_*.cjs/.py/.js file or the glob browser_* (a launcher for it); never excused by the gate
  browser-file    a file called browser_* that does not call the approval gate
  dynamic-import  __import__/import_module('uvicorn' | http.server | socketserver | subprocess | webbrowser | playwright | ...)
  dynamic-attr    getattr(x, 'bind' | 'listen' | 'serve_forever' | 'start_server' | 'create_server' | 'startfile' | 'Popen' | 'system' | 'popen')
  process-launch  (Python AST, real calls only) os.startfile/system/popen/exec*/spawn*, asyncio.create_subprocess_*, pty.spawn
  launcher-token  (Python AST, real calls only) subprocess/os.system/Popen whose command names node, powershell, pwsh, cmd.exe or Start-Process

A file with findings is an offender unless it imports/requires tests/local_services_gate (an import/require statement, NOT a comment or a string
that merely contains the name) or is on ALLOWLIST with a written reason. browser-script and browser-file findings are never excused by the gate.

WHAT THIS IS: a tripwire for honest mistakes, copy-paste and lazy shortcuts (including the obvious evasions below). It is NOT a sandbox and
cannot stop a deliberately hidden launcher. It also covers only files under tests/ and tools/ with the suffixes in SCAN_SUFFIXES.
Also caught (t82u cross-review): __import__/import_module of a server or launcher module, getattr(x, 'bind'|'listen'|...), `.bind`/`.listen` split
across lines or used without a call in Python, os.startfile/system/popen/exec*/spawn*, subprocess/os.system code that names Start-Process,
node, powershell, pwsh or cmd, and string literals joined with `+` or by implicit adjacency before matching ('brow' + 'ser_x.cjs').
RESIDUAL LIMITS (not caught): strings built at run time (''.join, chr(), base64, environment variables, file contents read then exec'd), launchers in
files outside tests/ and tools/ that a test imports, shell scripts calling other scripts, binaries started by their own names (e.g. a compiled helper),
and anything in a suffix not listed. Review of new test files is still required. A runtime bind/listen/spawn tripwire in the strict runner would
close part of this gap but changes a safety control and needs the owner's approval (see docs/NIGHTSHIFT_RELEASE_CHECKLIST.md, proposal P-1).
"""
import ast
import io
import re
import tokenize
from pathlib import Path

SCAN_DIRS = ('tests', 'tools')
SCAN_SUFFIXES = ('.py', '.cjs', '.js', '.mjs', '.ps1', '.sh', '.cmd', '.bat')

RULES = {
    'uvicorn': re.compile(r'\buvicorn\s*\.\s*(?:run|Server|Config)\s*\(|^\s*(?:import|from)\s+uvicorn\b|-m\s+uvicorn\b', re.M),
    'http-server': re.compile(r'\bhttp\.server\b|\bHTTPServer\b|\bsocketserver\b|\bTCPServer\b|\bserve_forever\b'),
    'async-server': re.compile(r'\b(?:start_server|start_unix_server|create_server|create_datagram_endpoint)\s*\('),
    # Python: any `.bind`/`.listen` attribute (a call, a split call, or a stored reference); elsewhere (Node) only calls, because fn.bind(this) is everywhere
    'socket-listen': {'.py': re.compile(r'\.\s*(?:bind|listen)\b(?!\s*\.\s*(?:call_args\w*|call_count|called\w*|assert_\w+|return_value|side_effect|mock_calls))'), None: re.compile(r'\.\s*(?:bind|listen)\s*\(')},
    'node-server': re.compile(r'\bcreateServer\b|\bnet\.Server\b'),
    'browser': re.compile(r'remote-debugging|chrome\.exe|msedge|\bchromium\b|--headless|puppeteer|playwright|selenium|webbrowser\.open', re.I),
    'browser-script': re.compile(r'''\bbrowser_(?:[A-Za-z0-9_]+\.(?:cjs|js|mjs|py|ps1)\b|\*|\{|%|[A-Za-z0-9_]*['"]\s*\+)'''),
    'start-process': {('.ps1', '.cmd', '.bat', '.sh'): re.compile(r'\bStart-Process\b', re.I)},     # elsewhere the word is just data (e.g. a deny-list)
    'dynamic-import': re.compile(r'''(?:__import__|import_module)\s*\(\s*['"](?:uvicorn|http\.server|socketserver|subprocess|webbrowser|playwright|selenium|pyppeteer|wsgiref)'''),
    'dynamic-attr': re.compile(r'''getattr\s*\([^)]*,\s*['"](?:bind|listen|serve_forever|start_server|create_server|startfile|Popen|system|popen)['"]'''),
}
GATE_USE = re.compile(
    r'^\s*(?:from|import)\s+(?:tests\.)?local_services_gate\b'
    r'''|require\(\s*['"]\.{1,2}/(?:tests/)?local_services_gate(?:\.cjs)?['"]\s*\)''', re.M)

# Files that legitimately contain these patterns, each with the reason. Keep this list short and reviewed.
ALLOWLIST = {
    'tests/local_services_gate.py': 'the gate itself (describes what it guards)',
    'tests/local_services_gate.cjs': 'the gate itself (describes what it guards)',
    'tests/test_local_services_gate.py': 'runs the gated scripts only behind a tripwire that exits 99 on any spawn/bind/listen; the gate must exit 3 first',
    'tests/test_service_launch_safeguards.py': 'fixtures are strings that must trip these rules',
    'tools/offline_guard/service_scan.py': 'defines the patterns',
    'tools/offline_guard/job_sandbox.py': 't83u: runs ONLY refusal-expected browser_* scripts, suspended inside a one-process Windows Job Object (the OS refuses any child process)',
    'tools/offline_guard/test_strict_guard.py': 'guard self-test: one ephemeral 127.0.0.1 listener proves loopback is still allowed',
    'tools/offline_guard/run_offline_strict.py': 'the runner refuses browser_* names and must name them to do so',
    'tools/offline_guard/run_milestone_suites.ps1': 'the suite runner refuses browser_* names and must name them to do so',
}


def _py_without_comments(text):
    lines = text.split('\n')
    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT:
                row, col = tok.start
                lines[row - 1] = lines[row - 1][:col]
        return '\n'.join(lines)
    except (tokenize.TokenError, IndentationError, SyntaxError):
        return '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))


def strip_comments(name, text):
    """Remove comments so a mention in a comment neither trips a rule nor counts as using the gate."""
    suffix = Path(name).suffix.lower()
    if suffix == '.py':
        return _py_without_comments(text)
    if suffix in ('.cjs', '.js', '.mjs'):
        text = re.sub(r'/\*.*?\*/', lambda m: '\n' * m.group(0).count('\n'), text, flags=re.S)
        return re.sub(r'(?m)^\s*//.*$|\s//\s.*$', '', text)
    if suffix in ('.cmd', '.bat'):
        return '\n'.join(l for l in text.split('\n') if not re.match(r'\s*(?:rem\b|::)', l, re.I))
    if suffix == '.ps1':
        text = re.sub(r'<#.*?#>', lambda m: '\n' * m.group(0).count('\n'), text, flags=re.S)
    return '\n'.join(l for l in text.split('\n') if not l.lstrip().startswith('#'))


_JOIN = re.compile(r"""(['"])([ \t\r\n]*\+?[ \t\r\n]*)(['"])""")


def join_literals(text):
    """Join string literals written as 'a' + 'b' or 'a' 'b' so a split name still matches.
    Returns (joined_text, removed) where removed = [(offset_in_joined_text, newlines_removed_there)] for exact line numbers."""
    out, removed, last = [], [], 0
    pos = 0
    for m in _JOIN.finditer(text):
        gap = m.group(2)
        if gap == '':
            continue
        out.append(text[last:m.start()])
        pos += len(out[-1])
        if '\n' in gap:
            removed.append((pos, gap.count('\n')))
        last = m.end()
    out.append(text[last:])
    return ''.join(out), removed


_SPAWN_OS = {'startfile', 'system', 'popen', 'execl', 'execle', 'execlp', 'execlpe', 'execv', 'execve', 'execvp', 'execvpe',
             'spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe'}
_SUBPROCESS = {'run', 'Popen', 'call', 'check_call', 'check_output', 'getoutput', 'getstatusoutput'}
_LAUNCHER = re.compile(r'(?i)^\s*(?:node|node\.exe|powershell|powershell\.exe|pwsh|pwsh\.exe|cmd\.exe)(?:\s|$)|start-process')


def _fold(node):
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left, right = _fold(node.left), _fold(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _strings(node):
    for sub in ast.walk(node):
        value = _fold(sub)
        if value is not None:
            yield value


def python_call_findings(text):
    """[(rule, line)] from real Python calls (strings, comments and mocks are ignored; import aliases are resolved)."""
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return []
    modules, names = {}, {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                modules[(a.asname or a.name).split('.')[0]] = a.name.split('.')[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            for a in node.names:
                names[a.asname or a.name] = (node.module.split('.')[0], a.name)
    found = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn, module, attr = node.func, None, None
        if isinstance(fn, ast.Attribute):
            attr = fn.attr
            if isinstance(fn.value, ast.Name):
                module = modules.get(fn.value.id, fn.value.id)
        elif isinstance(fn, ast.Name):
            module, attr = names.get(fn.id, (None, fn.id))
        launches = ((module == 'os' and attr in _SPAWN_OS) or attr in ('create_subprocess_exec', 'create_subprocess_shell')
                    or (module == 'pty' and attr == 'spawn'))
        if launches:
            found.append(('process-launch', node.lineno))
        if launches or (module == 'subprocess' and attr in _SUBPROCESS) or attr == 'Popen':
            commands = list(node.args[:1]) + [k.value for k in node.keywords if k.arg in ('args', 'command', 'cmd')]
            if any(_LAUNCHER.search(v) for c in commands for v in _strings(c)):
                found.append(('launcher-token', node.lineno))
    return found


def uses_gate(name, text):
    return bool(GATE_USE.search(strip_comments(name, text)))


def _pattern_for(rule, suffix):
    spec = RULES[rule]
    if not isinstance(spec, dict):
        return spec
    for key, pattern in spec.items():
        if key is not None and (suffix == key or (isinstance(key, tuple) and suffix in key)):
            return pattern
    return spec.get(None)


def scan_text(name, text):
    """Return [(rule, line_no), ...] for one file's text: comments ignored, split string literals joined, multi-line matches found,
    Python process launches found from the AST."""
    path = Path(name)
    suffix = path.suffix.lower()
    body = strip_comments(name, text)
    removed = []
    scan_body = body
    if suffix in ('.py', '.cjs', '.js', '.mjs'):
        scan_body, removed = join_literals(body)
    found = set()
    for rule in RULES:
        pattern = _pattern_for(rule, suffix)
        if pattern is None:
            continue
        for match in pattern.finditer(scan_body):
            if rule == 'browser-script' and match.group(0).startswith(path.stem):    # a script naming itself (its own gate message)
                continue
            line = scan_body.count('\n', 0, match.start()) + 1 + sum(n for off, n in removed if off <= match.start())
            found.add((rule, line))
    if suffix == '.py':
        found.update(python_call_findings(text))
    if path.name.startswith('browser_') and not GATE_USE.search(body):
        found.add(('browser-file', 1))
    return sorted(found, key=lambda f: (f[1], f[0]))


def offenders_for(name, text, allowlist=ALLOWLIST):
    """Findings that are NOT excused for this file (empty list = fine)."""
    if name.replace('\\', '/') in allowlist:
        return []
    findings = scan_text(name, text)
    if not findings:
        return []
    gated = uses_gate(name, text)
    return [(rule, no) for rule, no in findings if rule in ('browser-script', 'browser-file') or not gated]


def iter_files(root):
    root = Path(root)
    for d in SCAN_DIRS:
        base = root / d
        if not base.is_dir():
            continue
        for path in sorted(base.rglob('*')):
            if path.is_file() and path.suffix.lower() in SCAN_SUFFIXES and '__pycache__' not in path.parts:
                yield path


def scan_tree(root, allowlist=ALLOWLIST):
    """{relative posix path: [(rule, line), ...]} for every offending file under root/tests and root/tools."""
    out = {}
    for path in iter_files(root):
        rel = path.relative_to(root).as_posix()
        found = offenders_for(rel, path.read_text(encoding='utf-8', errors='replace'), allowlist)
        if found:
            out[rel] = found
    return out


GLOB_CHARS = re.compile(r'[*?\[\]]')


def refused_suite_names(names):
    """Names a suite runner must refuse: browser_* scripts, globs, JS files. Returns [(name, reason)]."""
    bad = []
    for raw in names:
        name = str(raw)
        base = re.split(r'[\\/]', name)[-1]
        stem = re.sub(r'\.(?:py|cjs|js|mjs)$', '', base, flags=re.I)
        if any(part.lower().startswith('browser_') for part in stem.split('.')):      # also dotted module paths: tests.browser_smoke
            bad.append((name, "browser test scripts need the owner's explicit approval and are never run by the offline runners"))
        elif GLOB_CHARS.search(name):
            bad.append((name, 'wildcards are not accepted; name each reviewed module explicitly'))
        elif re.search(r'\.(?:cjs|js|mjs)$', name, re.I):
            bad.append((name, 'the strict runner runs Python unittest modules only'))
    return bad