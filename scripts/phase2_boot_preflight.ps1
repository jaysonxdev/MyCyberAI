# Read-only host checkpoint AFTER normal VMware exit. Never boots or edits a VM.
$ErrorActionPreference = 'Stop'
$root = 'C:\Users\Example\Documents\Virtual Machines\MyCyberAI-Kali-Lab'
$vmx = Join-Path $root 'MyCyberAI-Kali-Lab.vmx'
$expected = 'a41fdba734037ffa24b52303a48a70ada2a5afae35eb26b28d77731106e5bd49'
try {
    $part = $root
    while ($part) {
        if ((Get-Item -LiteralPath $part -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse ancestor' }
        $next = Split-Path -Parent $part
        if ($next -eq $part) { break }
        $part = $next
    }
    if ((Get-Item -LiteralPath $vmx -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse VMX' }
    $processes = @(Get-CimInstance Win32_Process -OperationTimeoutSec 10 | Where-Object {$_.Name -match '^(vmware(-vmx[^.]*)?|vmplayer|vmrest)\.exe$'})
    if ($processes.Count) { throw 'VMware still open: normal File > Exit, then retry once; do not kill processes' }
    if (@(Get-ChildItem -LiteralPath $root -Recurse -Force | Where-Object {$_.Name -like '*.lck'}).Count) { throw 'Remaining locks: retain STOP; never delete them' }
    if (@(Get-ChildItem -LiteralPath $root -File -Force | Where-Object {$_.Extension -in @('.vmss','.vmem')}).Count) { throw 'Suspend/memory state requires review' }
    if ((Get-FileHash -LiteralPath $vmx -Algorithm SHA256).Hash.ToLowerInvariant() -ne $expected) { throw 'VMX differs from reviewed hardened revision' }
    $status = @(& 'C:\Program Files (x86)\VMware\VMware Workstation\vmrun.exe' list)
    if ($LASTEXITCODE -ne 0 -or $status.Count -ne 1 -or $status[0].Trim() -ne 'Total running VMs: 0') { throw 'Running VM or incomplete VMware query' }
    Write-Output ('HOST_CHECKPOINT PASS at=' + (Get-Date -Format o) + ' running=0 locks=0 hardened_vmx_match=TRUE')
    Write-Output 'BOOT_AUTHORIZATION NOT_GRANTED; operator must separately approve runbook scope and exceptions'
    exit 0
} catch {
    Write-Output ('HOST_CHECKPOINT STOP reason=' + $_.Exception.Message)
    Write-Output 'Do not boot, remove locks, change settings or bypass permissions'
    exit 2
}
