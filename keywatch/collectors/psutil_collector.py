"""Live process and network collectors, built on psutil."""

from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any

import psutil

from keywatch.collectors.base import BaseCollector
from keywatch.models import (
    NETWORK,
    PARTIAL,
    PROCESSES,
    ConnectionRecord,
    ProcessRecord,
    SignalResult,
)


def parent_pids() -> dict[int, int]:
    """Return every parent PID at once, or nothing if psutil cannot do that.

    On Windows, Process.ppid() lists all processes on every call, which takes about
    ten seconds in total on a busy computer. This is the map that psutil's own
    children() uses. It is private, so the collector falls back to ppid().
    """
    try:
        return dict(psutil._ppid_map())
    except Exception:
        return {}


class ProcessCollector(BaseCollector):
    """Lists processes. Command lines are not read: they can contain secrets."""

    signal = PROCESSES

    def __init__(
        self,
        process_iter: Callable[[], Iterable[Any]] = psutil.process_iter,
        list_parents: Callable[[], dict[int, int]] = parent_pids,
    ) -> None:
        self._process_iter = process_iter
        self._list_parents = list_parents

    def _gather(self, result: SignalResult) -> None:
        hidden = 0
        parents = self._list_parents()
        for process in self._process_iter():
            if process.pid == 0:
                continue  # Windows' idle process and the Linux scheduler are not programs.
            denied: list[str] = []
            try:
                with process.oneshot():
                    record = ProcessRecord(
                        pid=process.pid,
                        name=_read(process.name, denied) or "(unknown)",
                        exe=_read(process.exe, denied) or None,
                        user=_read(process.username, denied) or None,
                        ppid=(
                            parents[process.pid]
                            if process.pid in parents
                            else _read(process.ppid, denied)
                        ),
                    )
            except psutil.NoSuchProcess:  # It ended while we were looking at it.
                continue
            result.records.append(record)
            hidden += bool(denied)
        if hidden:
            result.status = PARTIAL
            result.issues.append(f"access denied to some details of {hidden} processes")


class ConnectionCollector(BaseCollector):
    """Lists sockets that have a remote address."""

    signal = NETWORK

    def __init__(
        self, net_connections: Callable[..., Iterable[Any]] = psutil.net_connections
    ) -> None:
        self._net_connections = net_connections

    def _gather(self, result: SignalResult) -> None:
        try:
            connections = list(self._net_connections(kind="inet"))
        except psutil.AccessDenied as exc:
            raise PermissionError("listing sockets needs elevated rights here") from exc
        ownerless = 0
        for connection in connections:
            if not connection.raddr:
                continue
            # Closed sockets in TIME_WAIT no longer have an owner, which is normal.
            if not connection.pid and connection.status != psutil.CONN_TIME_WAIT:
                ownerless += 1
            result.records.append(
                ConnectionRecord(
                    remote_ip=connection.raddr.ip,
                    remote_port=connection.raddr.port,
                    status=connection.status,
                    pid=connection.pid or None,
                    protocol="tcp" if connection.type == 1 else "udp",  # SOCK_STREAM
                )
            )
        if ownerless:
            result.status = PARTIAL
            result.issues.append(f"the owner of {ownerless} open sockets is hidden")


def _read(getter: Callable[[], Any], denied: list[str]) -> Any:
    """Call a psutil getter, recording a refusal instead of raising it."""
    try:
        return getter()
    except (psutil.AccessDenied, PermissionError):
        denied.append(getattr(getter, "__name__", "field"))
        return None
