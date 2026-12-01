"""Native supervision for the pinned renderer, not a renderer or a sandbox."""
from __future__ import annotations

import errno
import os
from pathlib import Path
import signal
import stat
import subprocess
import sys
import time


def plain_path(path):
    """Reject symlinks and Windows reparse points, including ancestors."""
    path = Path(path)
    if not path.is_absolute():
        return False
    for part in (path, *path.parents):
        info = part.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            return False
    return True


def native_env(home, temp):
    """Only trusted runtime PATH and OS essentials; no V1 user state."""
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home),
           "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
           "TMPDIR": str(temp), "TMP": str(temp), "TEMP": str(temp),
           "PYTHONDONTWRITEBYTECODE": "1", "PYTHONUTF8": "1",
           "OPENBLAS_NUM_THREADS": "1", "OMP_NUM_THREADS": "1",
           "ZUCKER_NO_PROBE_STORE": "1", "LANG": "C.UTF-8"}
    if sys.platform == "win32":
        for name in ("SystemRoot", "WINDIR", "ComSpec", "PATHEXT"):
            if name in os.environ:
                env[name] = os.environ[name]
        if not env.get("SystemRoot"):
            raise OSError("Windows runtime requires SystemRoot")
        for name, path in (("USERPROFILE", home), ("APPDATA", home / "Roaming"),
                           ("LOCALAPPDATA", home / "Local")):
            path.mkdir(exist_ok=True)
            env[name] = str(path)
    return env


class NativeStopped(RuntimeError):
    """Stop observed; no live process remains in the supervised tree."""


class NativeTimeoutDrained(subprocess.TimeoutExpired):
    """Supervised command deadline expired and its owned tree is drained."""


class NativeStopUnconfirmed(RuntimeError):
    """Cannot establish termination; preserve workspace and reservation."""


def check_stop(stop_requested):
    if stop_requested is None:
        return
    try:
        stopped = stop_requested()
    except Exception as exc:
        # A failed local authorization observer is not permission to continue.
        raise NativeStopped("Stop observer failed") from exc
    if stopped:
        raise NativeStopped("Local stop requested")


def _group_live(pgid):
    denied = False
    try:
        os.killpg(pgid, 0)
    except ProcessLookupError:
        return False
    except PermissionError as exc:
        # Darwin's killpg(0) excludes zombies: a zombie-only group can yield
        # EPERM, just like a genuinely inaccessible live group. Never infer
        # drainage from EPERM alone or change the SIGKILL path below.
        if sys.platform != "darwin" or exc.errno != errno.EPERM:
            raise
        denied = True
    # Dead children may remain as zombies until their parent/init reaps them.
    # A zombie cannot write or create a child. Never signal unrelated PIDs.
    executable = "/bin/ps" if sys.platform == "darwin" else "ps"
    rows = subprocess.check_output([executable, "-axo", "pgid=,stat="],
                                   text=True, timeout=2).splitlines()
    observed = live = False
    for row in rows:
        group, state = row.split()
        if int(group) == pgid:
            observed = True
            live |= not state.startswith("Z")
    # EPERM and no matching row is not positive proof: retry within the
    # existing bounded wait, until ESRCH or a valid zombie-only observation.
    return live or (denied and not observed)


def _wait_group(pgid, seconds):
    deadline = time.monotonic() + seconds
    while _group_live(pgid):
        if time.monotonic() >= deadline:
            return False
        time.sleep(.05)
    return True


def run_native(argv, *, cwd, env, log, timeout, stop_requested=None, stderr=None):
    """Supervise a trusted command. Callback must be local and nonblocking.

    No network calls, retry, or claim/receipt logic here. Normal return and
    NativeStopped and NativeTimeoutDrained require no live members of the
    owned job/group. Other TimeoutExpired exceptions do not prove this.
    """
    check_stop(stop_requested)
    if sys.platform == "win32":
        return _windows_job(argv, cwd, env, log, timeout, stop_requested, stderr)
    if sys.platform not in ("darwin", "linux"):
        raise OSError("Unsupported native platform")
    proc = subprocess.Popen(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                            stdout=log, stderr=stderr if stderr is not None else subprocess.STDOUT,
                            start_new_session=True)
    deadline_expired = False
    try:
        deadline = time.monotonic() + timeout
        while True:
            check_stop(stop_requested)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                deadline_expired = True
                raise subprocess.TimeoutExpired(argv, timeout)
            try:
                code = proc.wait(timeout=min(.2, remaining))
                break
            except subprocess.TimeoutExpired:
                continue
        if not _wait_group(proc.pid, 2):
            raise OSError("Renderer left descendants in its process group")
        check_stop(stop_requested)
        return code
    except BaseException:
        try:
            # Only the group created by this invocation, not arbitrary PIDs.
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            proc.wait(timeout=10)
            if not _wait_group(proc.pid, 10):
                raise OSError("Renderer process group did not drain")
        except Exception as exc:
            raise NativeStopUnconfirmed("Cannot confirm process group stopped") from exc
        if deadline_expired:
            # Do not expose private argv in the public exception chain.
            raise NativeTimeoutDrained("supervised command", timeout) from None
        raise


def _windows_job(argv, cwd, env, log, timeout, stop_requested, stderr):
    """Create suspended, assign a non-breakaway Job Object, then resume.

    An explicit inherited-handle list carries only NUL and the private log.
    No race with the venv redirector or early FFmpeg child. Fail closed if
    the host's enclosing job prevents nested assignment.
    """
    import ctypes as ct
    from ctypes import wintypes as w
    import msvcrt

    k = ct.WinDLL("kernel32", use_last_error=True)
    size_t = ct.c_size_t
    class Basic(ct.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ct.c_int64), ("PerJobUserTimeLimit", ct.c_int64),
                    ("LimitFlags", w.DWORD), ("MinimumWorkingSetSize", size_t),
                    ("MaximumWorkingSetSize", size_t), ("ActiveProcessLimit", w.DWORD),
                    ("Affinity", size_t), ("PriorityClass", w.DWORD), ("SchedulingClass", w.DWORD)]
    class Io(ct.Structure):
        _fields_ = [(name, ct.c_uint64) for name in
                    ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                     "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]
    class Extended(ct.Structure):
        _fields_ = [("BasicLimitInformation", Basic), ("IoInfo", Io),
                    ("ProcessMemoryLimit", size_t), ("JobMemoryLimit", size_t),
                    ("PeakProcessMemoryUsed", size_t), ("PeakJobMemoryUsed", size_t)]
    class Accounting(ct.Structure):
        _fields_ = [(name, ct.c_int64) for name in ("TotalUserTime", "TotalKernelTime",
                    "ThisPeriodTotalUserTime", "ThisPeriodTotalKernelTime")] + [
                    (name, w.DWORD) for name in ("TotalPageFaultCount", "TotalProcesses",
                                                "ActiveProcesses", "TotalTerminatedProcesses")]
    class Startup(ct.Structure):
        _fields_ = [("cb", w.DWORD), ("lpReserved", w.LPWSTR), ("lpDesktop", w.LPWSTR),
                    ("lpTitle", w.LPWSTR)] + [(name, w.DWORD) for name in
                    ("dwX", "dwY", "dwXSize", "dwYSize", "dwXCountChars", "dwYCountChars",
                     "dwFillAttribute", "dwFlags")] + [("wShowWindow", w.WORD),
                    ("cbReserved2", w.WORD), ("lpReserved2", ct.POINTER(ct.c_byte)),
                    ("hStdInput", w.HANDLE), ("hStdOutput", w.HANDLE), ("hStdError", w.HANDLE)]
    class StartupEx(ct.Structure):
        _fields_ = [("StartupInfo", Startup), ("lpAttributeList", ct.c_void_p)]
    class ProcessInfo(ct.Structure):
        _fields_ = [("hProcess", w.HANDLE), ("hThread", w.HANDLE),
                    ("dwProcessId", w.DWORD), ("dwThreadId", w.DWORD)]

    def bind(name, result, args):
        f = getattr(k, name)
        f.restype, f.argtypes = result, args
        return f
    H, D, B, P = w.HANDLE, w.DWORD, w.BOOL, ct.c_void_p
    create_job = bind("CreateJobObjectW", H, [P, w.LPCWSTR])
    set_job = bind("SetInformationJobObject", B, [H, D, P, D])
    query_job = bind("QueryInformationJobObject", B, [H, D, P, D, P])
    assign = bind("AssignProcessToJobObject", B, [H, H])
    terminate_job = bind("TerminateJobObject", B, [H, D])
    close = bind("CloseHandle", B, [H])
    terminate = bind("TerminateProcess", B, [H, D])
    wait = bind("WaitForSingleObject", D, [H, D])
    resume = bind("ResumeThread", D, [H])
    exit_code = bind("GetExitCodeProcess", B, [H, ct.POINTER(D)])
    init_attrs = bind("InitializeProcThreadAttributeList", B, [P, D, D, ct.POINTER(size_t)])
    update_attrs = bind("UpdateProcThreadAttribute", B, [P, D, size_t, P, size_t, P, P])
    delete_attrs = bind("DeleteProcThreadAttributeList", None, [P])
    create = bind("CreateProcessW", B, [w.LPCWSTR, w.LPWSTR, P, P, B, D, P,
                    w.LPCWSTR, ct.POINTER(StartupEx), ct.POINTER(ProcessInfo)])

    def check(ok):
        if not ok:
            raise ct.WinError(ct.get_last_error())

    job = create_job(None, None)
    check(job)
    pi = ProcessInfo()
    assigned = False
    attrs = None
    initialized = False
    deadline_expired = False
    try:
        limits = Extended()
        limits.BasicLimitInformation.LimitFlags = 0x2000  # KILL_ON_JOB_CLOSE
        check(set_job(job, 9, ct.byref(limits), ct.sizeof(limits)))
        with open(os.devnull, "rb") as null:
            # Duplicate descriptors so the original log stays non-inheritable.
            fds = []
            try:
                for source in (null, log, stderr if stderr is not None else log):
                    fd = os.dup(source.fileno())
                    fds.append(fd)
                    os.set_inheritable(fd, True)
                handles = (H * 3)(*(msvcrt.get_osfhandle(fd) for fd in fds))
                length = size_t()
                init_attrs(None, 1, 0, ct.byref(length))
                attrs = ct.create_string_buffer(length.value)
                check(init_attrs(attrs, 1, 0, ct.byref(length)))
                initialized = True
                check(update_attrs(attrs, 0, 0x20002, ct.byref(handles), ct.sizeof(handles), None, None))
                startup = StartupEx()
                startup.StartupInfo.cb = ct.sizeof(startup)
                startup.StartupInfo.dwFlags = 0x100  # STARTF_USESTDHANDLES
                startup.StartupInfo.hStdInput = handles[0]
                startup.StartupInfo.hStdOutput = handles[1]
                startup.StartupInfo.hStdError = handles[2]
                startup.lpAttributeList = ct.cast(attrs, P)
                cmd = ct.create_unicode_buffer(subprocess.list2cmdline([str(x) for x in argv]))
                env_block = ct.create_unicode_buffer("\0".join(f"{a}={b}" for a,b in sorted(env.items(), key=lambda x:x[0].upper())) + "\0\0")
                # SUSPENDED | UNICODE_ENVIRONMENT | NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT
                check(create(str(argv[0]), cmd, None, None, True, 0x08080404,
                             env_block, str(cwd), ct.byref(startup), ct.byref(pi)))
            finally:
                for fd in fds:
                    os.close(fd)
        check(assign(job, pi.hProcess))
        assigned = True
        check_stop(stop_requested)
        check(resume(pi.hThread) != 0xffffffff)
        deadline = time.monotonic() + timeout
        while True:
            check_stop(stop_requested)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                deadline_expired = True
                raise subprocess.TimeoutExpired(argv, timeout)
            result = wait(pi.hProcess, max(1, min(200, int(remaining * 1000))))
            if result == 258:
                continue
            check(result == 0)
            break
        code = D()
        check(exit_code(pi.hProcess, ct.byref(code)))
        # Process handle signal may precede the job accounting update.
        # Do not accept a candidate until the kernel reports zero members.
        accounting = Accounting()
        deadline = time.monotonic() + 2
        while True:
            check_stop(stop_requested)
            check(query_job(job, 1, ct.byref(accounting), ct.sizeof(accounting), None))
            if not accounting.ActiveProcesses:
                break
            if time.monotonic() >= deadline:
                raise OSError("Renderer left active descendants")
            time.sleep(.025)
        check_stop(stop_requested)
        return code.value
    except BaseException:
        if pi.hProcess:
            try:
                if assigned:
                    # If already empty, no termination request is necessary.
                    accounting = Accounting()
                    check(query_job(job, 1, ct.byref(accounting), ct.sizeof(accounting), None))
                    if accounting.ActiveProcesses:
                        check(terminate_job(job, 1))
                    deadline = time.monotonic() + 10
                    while True:
                        check(query_job(job, 1, ct.byref(accounting), ct.sizeof(accounting), None))
                        if not accounting.ActiveProcesses:
                            break
                        if time.monotonic() >= deadline:
                            raise OSError("Renderer job did not drain")
                        time.sleep(.05)
                else:
                    check(terminate(pi.hProcess, 1))
                check(wait(pi.hProcess, 10000) == 0)
            except Exception as exc:
                raise NativeStopUnconfirmed("Cannot confirm Windows job stopped") from exc
            if assigned and deadline_expired:
                raise NativeTimeoutDrained("supervised command", timeout) from None
        raise
    finally:
        if initialized:
            delete_attrs(attrs)
        if pi.hThread:
            close(pi.hThread)
        if pi.hProcess:
            close(pi.hProcess)
        close(job)
