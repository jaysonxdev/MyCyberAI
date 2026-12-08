param(
    [ValidateRange(1024,65535)][int]$Port = 8000,
    [string]$Database = (Join-Path $PSScriptRoot 'data\chats.sqlite3'),
    # Opt-in only. Needs its own explicit authorization and a provisioned read-only account.
    # Never used for ordinary study sessions.
    [switch]$EnableKaliSsh
)
$ErrorActionPreference = 'Stop'

# Safe defaults: ordinary study is simulation-only. Kali SSH, the laboratory and the live
# teacher stay off, even if the parent shell had them switched on.
$env:MYCYBERAI_KALI_SSH_ENABLED = '0'
$env:MYCYBERAI_LAB_ENABLED = '0'
$env:MYCYBERAI_LIVE_TEACHER_ENABLED = '0'
$env:MYCYBERAI_DATABASE = [IO.Path]::GetFullPath($Database)

if ($EnableKaliSsh) {
    Write-Warning 'Kali SSH requested with -EnableKaliSsh. This is not part of ordinary study and needs separate authorization.'
    $env:MYCYBERAI_KALI_USER = 'mycyberai_ro'
    $env:MYCYBERAI_KALI_KEY_FILE = Join-Path $env:USERPROFILE '.ssh\mycyberai_kali_ro'
    $env:MYCYBERAI_KALI_KNOWN_HOSTS = Join-Path $env:USERPROFILE '.ssh\mycyberai_kali_known_hosts'
    $env:MYCYBERAI_KALI_HOST_FINGERPRINT = 'SHA256:REPLACE_WITH_YOUR_LAB_HOST_KEY_FINGERPRINT'
    foreach ($dedicatedFile in @($env:MYCYBERAI_KALI_KEY_FILE, $env:MYCYBERAI_KALI_KNOWN_HOSTS)) {
        if (-not (Test-Path -LiteralPath $dedicatedFile -PathType Leaf)) { throw 'A required dedicated SSH file is missing or inaccessible.' }
    }
    # File existence only; private-key contents are never read here.
    $env:MYCYBERAI_KALI_SSH_ENABLED = '1'
}

$python = Join-Path $PSScriptRoot '.venv\Scripts\python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) { throw 'No .venv in this checkout. See docs\WINDOWS_STARTUP.md to create one.' }
& $python (Join-Path $PSScriptRoot 'scripts\run_local.py') --port $Port
