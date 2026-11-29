"""Restart-aware process sampling for the single-process NIDS deployment."""
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import os
import re

import psutil


@dataclass(frozen=True)
class ProcessSample:
    cpu: float | None = None
    memory_mib: float | None = None
    status: str = "stopped"
    pid: int | None = None
    start_time: str | None = None


def is_python(command):
    return re.fullmatch(r"python(?:\d+(?:\.\d+)*)?", Path(command).name) is not None


def command_matches(argv, kind):
    """Match the project's documented launch forms, not substrings."""
    if not argv:
        return False
    if kind == "agent":
        return (len(argv) >= 2 and is_python(argv[0])
                and Path(argv[1]).name == "agent.py")
    if kind == "server":
        if Path(argv[0]).name == "uvicorn":
            args = argv[1:]
        elif is_python(argv[0]) and len(argv) >= 2:
            if Path(argv[1]).name == "uvicorn":
                args = argv[2:]
            elif argv[1:3] == ["-m", "uvicorn"]:
                args = argv[3:]
            else:
                return False
        else:
            return False
        return bool(args) and args[0] == "server:app"
    raise ValueError(f"Unknown process kind: {kind}")


class ProcessMonitor:
    """Discover one matching process in a specific working directory.

    A fresh scan each sample detects accidental duplicate instances as well
    as replacements. Keep the same psutil object only for the same process
    identity, so nonblocking CPU samples never span two process lifetimes.
    """
    def __init__(self, kind, working_dir, initial_pid=None):
        self.kind = kind
        self.working_dir = Path(working_dir).resolve()
        self.process = None
        if initial_pid is not None:
            # Legacy PID arguments are optional startup checks, not pins.
            try:
                candidate = psutil.Process(initial_pid)
                if not self.matches(candidate):
                    raise ValueError(f"PID {initial_pid} is not the expected {kind} in {self.working_dir}")
            except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
                raise ValueError(f"Cannot validate initial {kind} PID {initial_pid}") from exc

    def matches(self, process):
        argv = process.cmdline()
        if not command_matches(argv, self.kind):
            return False
        cwd = Path(process.cwd()).resolve()
        if cwd != self.working_dir:
            return False
        if self.kind == "agent" and (cwd / argv[1]).resolve() != (cwd / "agent.py").resolve():
            return False
        return process.is_running() and process.status() != psutil.STATUS_ZOMBIE

    def discover(self):
        candidates = []
        inaccessible = False
        for process in psutil.process_iter(["cmdline"], ad_value=None):
            if process.pid == os.getpid():
                continue
            try:
                if not command_matches(process.info["cmdline"], self.kind):
                    continue
                # Fresh object, including creation time, for PID-reuse safety.
                candidate = psutil.Process(process.pid)
                if self.matches(candidate):
                    candidates.append(candidate)
            except (psutil.NoSuchProcess, psutil.ZombieProcess):
                continue
            except psutil.AccessDenied:
                inaccessible = True
        if len(candidates) > 1:
            return None, "ambiguous"
        if inaccessible:
            return None, "access_denied"
        if not candidates:
            return None, "stopped"
        return candidates[0], "running"

    def sample(self):
        candidate, status = self.discover()
        if candidate is None:
            self.process = None
            return ProcessSample(status=status)
        fresh = self.process is None or self.process != candidate
        if fresh:
            self.process = candidate
        sample = sample_process(self.process, fresh)
        if sample.status != "running":
            self.process = None
        return sample


def sample_process(process, fresh):
    try:
        if not process.is_running() or process.status() == psutil.STATUS_ZOMBIE:
            return ProcessSample(status="stopped")
        cpu = process.cpu_percent(interval=None)
        memory = process.memory_info().rss / (1024 ** 2)
        started = datetime.fromtimestamp(process.create_time(), timezone.utc).isoformat(timespec="milliseconds")
        if not process.is_running():
            return ProcessSample(status="stopped")
        return ProcessSample(None if fresh else cpu, round(memory, 2),
                             "running", process.pid, started)
    except (psutil.NoSuchProcess, psutil.ZombieProcess):
        return ProcessSample(status="stopped")
    except psutil.AccessDenied:
        return ProcessSample(status="access_denied")


class FixedProcessMonitor:
    """Optional Suricata monitoring; intentionally not rediscovered."""
    def __init__(self, pid):
        self.pid = pid
        self.process = None
        self.fresh = True
        self.status = "not_monitored" if pid is None else "stopped"
        if pid is not None:
            try:
                self.process = psutil.Process(pid)
            except psutil.NoSuchProcess:
                pass
            except psutil.AccessDenied:
                self.status = "access_denied"

    def sample(self):
        if self.process is None:
            return ProcessSample(status=self.status)
        result = sample_process(self.process, self.fresh)
        self.fresh = result.status != "running"
        if result.status == "stopped":
            self.process = None
            self.status = "stopped"
        return result
