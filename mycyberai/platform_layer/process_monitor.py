"""OS process inventory and socket connection monitor."""

from __future__ import annotations

import csv
import io
import os
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

from .system import is_linux, is_windows


@dataclass
class ProcessConnection:
    protocol: str
    local_host: str
    local_port: int
    remote_host: str
    remote_port: int
    state: str
    is_loopback: bool


@dataclass
class ProcessEntry:
    pid: int
    image_name: str
    connections: List[ProcessConnection]


class ProcessMonitor(ABC):
    """Abstract base class for process and network monitoring."""

    @abstractmethod
    def snapshot(self, target_pid: int) -> Dict[str, Any]:
        """Collects a read-only snapshot of running processes and network sockets."""
        pass


class LinuxProcessMonitor(ProcessMonitor):
    """Linux process monitor parsing /proc and standard POSIX tools."""

    def snapshot(self, target_pid: int) -> Dict[str, Any]:
        observed_pids = []
        violations = []
        connections_by_pid: Dict[int, List[Dict[str, Any]]] = {}
        established_outbound: List[Dict[str, Any]] = []

        # 1. Inspect both established and listening TCP/UDP sockets (IPv4 and IPv6)
        try:
            res = subprocess.run(["ss", "-tanup"], capture_output=True, text=True, timeout=5)
            lines = res.stdout.splitlines()[1:] if res.returncode == 0 else []
        except Exception:
            lines = []

        ui_port_observed = False
        ui_pids = set()

        for line in lines:
            parts = line.split()
            if len(parts) >= 6:
                proto = parts[0]
                state = parts[1]
                local_addr = parts[4]
                remote_addr = parts[5]

                # Extract pid
                conn_pid = None
                if "pid=" in line:
                    for token in line.split("pid=")[1:]:
                        pid_str = token.split(",")[0].split(")")[0]
                        if pid_str.isdigit():
                            conn_pid = int(pid_str)
                            break

                conn_info = {
                    "proto": proto,
                    "state": state,
                    "local": local_addr,
                    "remote": remote_addr,
                    "pid": conn_pid,
                }

                if conn_pid is not None:
                    connections_by_pid.setdefault(conn_pid, []).append(conn_info)

                if state == "ESTAB" and remote_addr not in ("0.0.0.0:*", "[::]:*", "*:*"):
                    established_outbound.append(conn_info)

                if ":58093" in local_addr:
                    ui_port_observed = True
                    if conn_pid:
                        ui_pids.add(conn_pid)

        # Check process table in /proc
        try:
            for pid_dir in os.listdir("/proc"):
                if pid_dir.isdigit():
                    pid_num = int(pid_dir)
                    comm_path = os.path.join("/proc", pid_dir, "comm")
                    if os.path.exists(comm_path):
                        with open(comm_path, "r", errors="ignore") as f:
                            name = f.read().strip()
                            observed_pids.append({"pid": pid_num, "name": name})
        except Exception:
            pass

        return {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "target_pid": target_pid,
            "platform": "linux",
            "ui_port_58093": {
                "pids": sorted(ui_pids),
                "status": "OBSERVED" if ui_port_observed else "NOT_OBSERVED_IN_THIS_SNAPSHOT",
            },
            "established_outbound": established_outbound,
            "connections_by_pid": {str(k): v for k, v in connections_by_pid.items()},
            "target_pid_connections": connections_by_pid.get(target_pid, []),
            "stop_observations": violations,
            "network_isolation_verified": False,
            "claim": "READ_ONLY_POINT_IN_TIME_SNAPSHOT_NOT_NETWORK_ISOLATION_PROOF",
        }


class WindowsProcessMonitor(ProcessMonitor):
    """Windows process monitor delegating to netstat and tasklist."""

    def snapshot(self, target_pid: int) -> Dict[str, Any]:
        try:
            from tools.qwen_eval import monitor
            return monitor.snapshot(target_pid)
        except Exception as e:
            return {
                "timestamp_utc": datetime.now(timezone.utc).isoformat(),
                "target_pid": target_pid,
                "platform": "windows",
                "error": str(e),
                "network_isolation_verified": False,
                "claim": "READ_ONLY_POINT_IN_TIME_SNAPSHOT_NOT_NETWORK_ISOLATION_PROOF",
            }


def get_process_monitor() -> ProcessMonitor:
    """Returns the process monitor for the current platform."""
    if is_linux():
        return LinuxProcessMonitor()
    return WindowsProcessMonitor()
