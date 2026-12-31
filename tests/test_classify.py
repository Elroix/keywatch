"""Paths, commands and addresses."""

import pytest

from keywatch.classify import (
    command_program,
    imitates_system_program,
    is_external,
    is_script_host,
    location_of,
    normalize_path,
)


@pytest.mark.parametrize(
    ("path", "platform", "expected"),
    [
        (r"C:\Users\pat\AppData\Local\Temp\a.exe", "windows", "volatile"),
        ("c:/users/pat/downloads/a.exe", "windows", "volatile"),
        (r"C:\Windows\Temp\a.exe", "windows", "volatile"),
        (r"C:\Users\Public\a.exe", "windows", "volatile"),
        (r"C:\Users\pat\AppData\Roaming\a.exe", "windows", "user-writable"),
        (r"C:\ProgramData\x\a.exe", "windows", "user-writable"),
        (r"C:\ProgramData\Microsoft\Windows Defender\a.exe", "windows", "other"),
        (r"C:\Program Files\Temperature\a.exe", "windows", "other"),
        (r"wscript.exe C:\Users\pat\AppData\Local\Temp\a.vbs", "windows", "volatile"),
        ("/dev/shm/x", "linux", "volatile"),
        ("/bin/sh /tmp/x.sh", "linux", "volatile"),
        ("/home/sam/bin/x", "linux", "user-writable"),
        ("/opt/tmp/x", "linux", "other"),
        ("/usr/bin/x", "linux", "other"),
        ("", "linux", "other"),
    ],
)
def test_location(path, platform, expected):
    assert location_of(path, platform) == expected


@pytest.mark.parametrize(
    ("command", "platform", "expected"),
    [
        (r'"C:\Program Files\A B\a.exe" -x', "windows", r"C:\Program Files\A B\a.exe"),
        (r"C:\Program Files\A B\a.exe -x", "windows", r"C:\Program Files\A B\a.exe"),
        (r"C:\a.exe.d\b.exe", "windows", r"C:\a.exe.d\b.exe"),
        ("rundll32.exe x.dll,Run", "windows", "rundll32.exe"),
        ("tool /x", "windows", "tool"),
        ("(COM handler {123})", "windows", ""),
        ("", "windows", ""),
        ("env LANG=C /usr/bin/x -d", "linux", "/usr/bin/x"),
        ("-/usr/bin/x -d", "linux", "/usr/bin/x"),
        ("'/opt/a b/x' -d", "linux", "/opt/a b/x"),
        ("/usr/bin/x 'unclosed", "linux", "/usr/bin/x"),
        ("", "linux", ""),
    ],
)
def test_command_program(command, platform, expected):
    assert command_program(command, platform) == expected


@pytest.mark.parametrize(
    ("address", "expected"),
    [
        ("203.0.113.5", True),
        ("8.8.8.8", True),
        ("::ffff:8.8.8.8", True),
        ("2001:db8::1", True),
        ("10.1.2.3", False),
        ("192.168.1.1", False),
        ("172.31.0.1", False),
        ("172.32.0.1", True),
        ("127.0.0.1", False),
        ("::ffff:127.0.0.1", False),
        ("::1", False),
        ("fe80::1%eth0", False),
        ("0.0.0.0", False),
        ("not an address", False),
    ],
)
def test_is_external(address, expected):
    assert is_external(address) is expected


def test_system_name_imitation():
    assert imitates_system_program("SVCHOST.exe", r"C:\Windows\Temp\svchost.exe", "windows")
    assert not imitates_system_program("svchost.exe", r"c:\windows\SYSTEM32\svchost.exe", "windows")
    assert not imitates_system_program("explorer.exe", r"C:\Windows\explorer.exe", "windows")
    assert not imitates_system_program("svchost.exe", None, "windows")
    assert not imitates_system_program("svchost.exe", "/tmp/svchost.exe", "linux")


def test_paths_compare_by_the_snapshots_platform():
    assert normalize_path(r"\\?\C:\A\.\b.EXE", "windows") == r"c:\a\b.exe"
    assert normalize_path("/a//b/../C", "linux") == "/a/C"


def test_script_hosts():
    assert is_script_host(r"C:\Python312\pythonw.exe", "windows")
    assert is_script_host("/usr/bin/python3.12", "linux")
    assert not is_script_host("/usr/bin/firefox", "linux")
