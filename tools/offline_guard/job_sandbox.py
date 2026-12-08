"""Windows Job Object sandbox for running a refusal-expected script with an OS-enforced "no child process" limit (t83u).

Used ONLY to prove that a gated script (tests/browser_*.cjs / .py) refuses before it starts Chrome or anything else. The process is created
SUSPENDED, put into a job whose ActiveProcessLimit is 1 (so the OS refuses any CreateProcess from inside it) and only then resumed. If the job
cannot be set up, the process is terminated and never runs. After the run the job's accounting shows how many processes ever existed in it
(TotalProcesses must be 1: only the script's own interpreter). This is stronger than the in-process tripwires in test_local_services_gate.py,
which patch spawn/listen in the script's own runtime and cannot see a native or reflective escape.

It does NOT stop a socket bind (a job object has no network rule); the proof for listeners is a before/after listener snapshot (see
`snapshot_listeners`) plus the script's exit code 3 before any import that could bind. No network, no browser, no local service is started here.
Not Windows: `available()` is False and callers skip.
"""
import json
import os
import subprocess
import sys

IS_WINDOWS = os.name == 'nt'

if IS_WINDOWS:
    import ctypes
    from ctypes import wintypes as wt

    _k32 = ctypes.WinDLL('kernel32', use_last_error=True)
    _nt = ctypes.WinDLL('ntdll')
    _JOB_BASIC_ACCOUNTING = 1
    _JOB_EXTENDED_LIMIT = 9
    _LIMIT_ACTIVE_PROCESS = 0x8
    _LIMIT_KILL_ON_CLOSE = 0x2000
    _CREATE_SUSPENDED = 0x4
    _DETACHED_PROCESS = 0x00000008      # no console, so no conhost.exe joins the job and the count below is exact

    class _BASIC_LIMIT(ctypes.Structure):
        _fields_ = [('PerProcessUserTimeLimit', ctypes.c_longlong), ('PerJobUserTimeLimit', ctypes.c_longlong),
                    ('LimitFlags', wt.DWORD), ('MinimumWorkingSetSize', ctypes.c_size_t), ('MaximumWorkingSetSize', ctypes.c_size_t),
                    ('ActiveProcessLimit', wt.DWORD), ('Affinity', ctypes.c_size_t), ('PriorityClass', wt.DWORD), ('SchedulingClass', wt.DWORD)]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in ('ReadOps', 'WriteOps', 'OtherOps', 'ReadBytes', 'WriteBytes', 'OtherBytes')]

    class _EXT_LIMIT(ctypes.Structure):
        _fields_ = [('Basic', _BASIC_LIMIT), ('Io', _IO_COUNTERS), ('ProcessMemoryLimit', ctypes.c_size_t), ('JobMemoryLimit', ctypes.c_size_t),
                    ('PeakProcessMemoryUsed', ctypes.c_size_t), ('PeakJobMemoryUsed', ctypes.c_size_t)]

    class _ACCOUNTING(ctypes.Structure):
        _fields_ = [('TotalUserTime', ctypes.c_longlong), ('TotalKernelTime', ctypes.c_longlong), ('ThisPeriodTotalUserTime', ctypes.c_longlong),
                    ('ThisPeriodTotalKernelTime', ctypes.c_longlong), ('TotalPageFaultCount', wt.DWORD), ('TotalProcesses', wt.DWORD),
                    ('ActiveProcesses', wt.DWORD), ('TotalTerminatedProcesses', wt.DWORD)]

    _k32.CreateJobObjectW.restype = wt.HANDLE
    _k32.CreateJobObjectW.argtypes = [wt.LPVOID, wt.LPCWSTR]
    _k32.SetInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD]
    _k32.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, wt.LPVOID, wt.DWORD, wt.LPVOID]
    _k32.AssignProcessToJobObject.argtypes = [wt.HANDLE, wt.HANDLE]
    _k32.CloseHandle.argtypes = [wt.HANDLE]
    _nt.NtResumeProcess.argtypes = [wt.HANDLE]


def available():
    return IS_WINDOWS


def run_no_spawn(argv, env=None, cwd=None, timeout=60):
    """Run argv under a one-process job. Returns dict(returncode, stdout, stderr, total_processes). Raises RuntimeError (process never resumed) if the job fails."""
    if not IS_WINDOWS:
        raise RuntimeError('job_sandbox needs Windows')
    job = _k32.CreateJobObjectW(None, None)
    if not job:
        raise RuntimeError('CreateJobObject failed %d' % ctypes.get_last_error())
    proc = None
    try:
        info = _EXT_LIMIT()
        info.Basic.LimitFlags = _LIMIT_ACTIVE_PROCESS | _LIMIT_KILL_ON_CLOSE
        info.Basic.ActiveProcessLimit = 1
        if not _k32.SetInformationJobObject(job, _JOB_EXTENDED_LIMIT, ctypes.byref(info), ctypes.sizeof(info)):
            raise RuntimeError('SetInformationJobObject failed %d' % ctypes.get_last_error())
        proc = subprocess.Popen(argv, env=env, cwd=cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                creationflags=_CREATE_SUSPENDED | _DETACHED_PROCESS)
        handle = wt.HANDLE(int(proc._handle))
        if not _k32.AssignProcessToJobObject(job, handle):
            raise RuntimeError('AssignProcessToJobObject failed %d (the script was NOT resumed)' % ctypes.get_last_error())
        _nt.NtResumeProcess(handle)
        try:
            out, err = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            proc.kill()
            out, err = proc.communicate()
            raise RuntimeError('timed out; killed')
        acct = _ACCOUNTING()
        if not _k32.QueryInformationJobObject(job, _JOB_BASIC_ACCOUNTING, ctypes.byref(acct), ctypes.sizeof(acct), None):
            raise RuntimeError('QueryInformationJobObject failed %d' % ctypes.get_last_error())
        return dict(returncode=proc.returncode, stdout=out.decode('utf-8', 'replace'), stderr=err.decode('utf-8', 'replace'),
                    total_processes=int(acct.TotalProcesses))
    except BaseException:
        if proc is not None and proc.poll() is None:
            proc.kill()
        raise
    finally:
        _k32.CloseHandle(job)       # KILL_ON_JOB_CLOSE: nothing can outlive this call


def snapshot_listeners():
    """Sorted list of "address:port:pid" strings for every TCP listener (read-only PowerShell Get-NetTCPConnection). Used only by the evidence script, not by the unit tests."""
    out = subprocess.run(['powershell', '-NoProfile', '-Command',
                          'Get-NetTCPConnection -State Listen | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort):$($_.OwningProcess)" } | Sort-Object'],
                         capture_output=True, text=True, timeout=60)
    return sorted(x.strip() for x in out.stdout.splitlines() if x.strip())


if __name__ == '__main__':
    # python tools/offline_guard/job_sandbox.py <script> ...   (prints the JSON result; the script is expected to refuse with exit 3)
    print(json.dumps(run_no_spawn(sys.argv[1:]), indent=2))