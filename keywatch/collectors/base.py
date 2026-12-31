"""The collector interface.

A collector gathers one signal, read-only. Being refused access is normal for a
user-mode tool, so it is reported as part of the result instead of raised.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable
from typing import Any, ClassVar

from keywatch.models import (
    DENIED,
    ERROR,
    PARTIAL,
    UNSUPPORTED,
    FormatError,
    SignalResult,
)


class AccessDenied(Exception):
    """The operating system refused access to a data source."""


class Unsupported(Exception):
    """There is no safe way to collect this signal on this platform."""


class BaseCollector(ABC):
    """Collects one signal."""

    signal: ClassVar[str]

    def collect(self) -> SignalResult:
        """Collect the signal. Only a malformed fixture raises."""
        result = SignalResult(self.signal)
        try:
            self._gather(result)
        except FormatError:
            raise
        except (AccessDenied, PermissionError) as exc:
            result.status = PARTIAL if result.records else DENIED
            result.issues.append(f"access denied: {exc}" if str(exc) else "access denied")
        except Unsupported as exc:
            result.status = UNSUPPORTED
            result.issues.append(str(exc))
        except Exception as exc:  # One broken source must not end the whole scan.
            result.status = ERROR
            result.issues.append(f"collection failed: {type(exc).__name__}: {exc}")
        return result

    @abstractmethod
    def _gather(self, result: SignalResult) -> None:
        """Add records to `result`, plus a status and issues if incomplete."""


class SourcesCollector(BaseCollector):
    """Collects a signal from several sources, surviving the loss of any of them."""

    def __init__(self, sources: dict[str, Callable[[], Iterable[Any]]]) -> None:
        self._sources = sources

    def _gather(self, result: SignalResult) -> None:
        failures: list[str] = []
        for label, read in self._sources.items():
            try:
                result.records.extend(read())
            except (AccessDenied, PermissionError):
                failures.append(DENIED)
                result.issues.append(f"{label}: access denied")
            except Exception as exc:
                failures.append(ERROR)
                result.issues.append(f"{label}: {type(exc).__name__}: {exc}")
        if len(failures) == len(self._sources) and failures:
            result.status = DENIED if set(failures) == {DENIED} else ERROR
        elif failures:
            result.status = PARTIAL


class UnsupportedCollector(BaseCollector):
    """Stands in for a signal that cannot be collected, and says why."""

    def __init__(self, signal: str, reason: str) -> None:
        self.signal = signal  # type: ignore[misc]
        self._reason = reason

    def _gather(self, result: SignalResult) -> None:
        raise Unsupported(self._reason)
