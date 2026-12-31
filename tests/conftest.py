"""Shared fixtures. No test may read or change the real computer."""

import socket
import subprocess
from pathlib import Path

import pytest

import keywatch.collectors
from keywatch.collectors import take_snapshot

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture(autouse=True)
def isolated(monkeypatch):
    """Fail any test that uses the network, starts a program or scans live."""

    def refuse(*args, **kwargs):
        raise AssertionError("tests must not touch the real system")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(keywatch.collectors, "live_collectors", refuse)


@pytest.fixture
def snapshot():
    """Load a fixture directory by name."""
    return lambda name: take_snapshot(FIXTURES / name)
