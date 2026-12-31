"""Pure helpers that interpret paths, commands and addresses.

They follow the platform a snapshot came from, not the one keywatch runs on, so
a Windows snapshot gives the same answers when it is analyzed on Linux.
"""

from __future__ import annotations

import ipaddress
import ntpath
import posixpath
import re
import shlex

# Places any program can write to and that are routinely emptied.
_VOLATILE = {
    "windows": re.compile(
        r"\\(temp|tmp|downloads|inetcache|\$recycle\.bin)\\|\\users\\public\\"
    ),
    "posix": re.compile(r"(?:^|[\s\"'=:])/(tmp|var/tmp|dev/shm|run/user/\d+)/"),
}
# Places a normal user can write to, but where plenty of real software lives.
_USER_WRITABLE = {
    "windows": re.compile(r"\\appdata\\|\\programdata\\(?!microsoft\\)"),
    "posix": re.compile(r"(?:^|[\s\"'=:])/(home/[^/]+|root)/"),
}

# Windows components that malware likes to imitate, and where they really live.
_SYSTEM_NAMES = frozenset(
    "svchost.exe lsass.exe csrss.exe winlogon.exe services.exe smss.exe wininit.exe"
    " taskhostw.exe dwm.exe conhost.exe ctfmon.exe runtimebroker.exe spoolsv.exe"
    " explorer.exe".split()
)
_SYSTEM_PATH = re.compile(
    r"^[a-z]:\\windows\\(system32\\|syswow64\\|winsxs\\|explorer\.exe$)"
)

# Programs that run whatever they are pointed at, so their own path proves little.
_SCRIPT_HOSTS = frozenset(
    "powershell pwsh cmd wscript cscript mshta rundll32 regsvr32 python pythonw py pyw"
    " node perl ruby java javaw sh bash dash zsh env".split()
)

# Not reachable across the internet. Listed here, rather than using
# ipaddress.is_private, because that also covers the documentation ranges that
# the fixtures use as stand-ins for real internet addresses.
_INTERNAL_NETWORKS = [
    ipaddress.ip_network(cidr)
    for cidr in (
        "0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12"
        " 192.168.0.0/16 224.0.0.0/4 255.255.255.255/32"
        " ::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8"
    ).split()
]


def normalize_path(path: str, platform: str) -> str:
    """Return a path in a form that can be compared for equality."""
    if platform == "windows":
        return ntpath.normpath(path.removeprefix("\\\\?\\")).lower()
    return posixpath.normpath(path)


def base_name(path: str, platform: str) -> str:
    """Return the file name part of a path."""
    return (ntpath if platform == "windows" else posixpath).basename(path)


def program_key(name: str, exe: str | None, platform: str) -> str:
    """Identify a program by its path, or by its name when the path is hidden."""
    if exe:
        return normalize_path(exe, platform)
    return "name:" + normalize_name(name, platform)


def normalize_name(name: str, platform: str) -> str:
    """Return a program name in a form that can be compared for equality."""
    return name.lower() if platform == "windows" else name


def location_of(text: str, platform: str) -> str:
    """Classify a path, or any path inside a command.

    Returns "volatile", "user-writable" or "other".
    """
    family = "windows" if platform == "windows" else "posix"
    if family == "windows":
        text = text.lower().replace("/", "\\")
    if _VOLATILE[family].search(text):
        return "volatile"
    return "user-writable" if _USER_WRITABLE[family].search(text) else "other"


def imitates_system_program(name: str, exe: str | None, platform: str) -> bool:
    """Whether a Windows system program's name is used outside its real folder."""
    return (
        platform == "windows"
        and exe is not None
        and name.lower() in _SYSTEM_NAMES
        and not _SYSTEM_PATH.match(normalize_path(exe, platform))
    )


def is_script_host(program: str, platform: str) -> bool:
    """Whether a program is an interpreter or launcher for other code."""
    name = base_name(program, platform).lower().removesuffix(".exe")
    return name in _SCRIPT_HOSTS or re.fullmatch(r"python[\d.]+", name) is not None


def command_program(command: str, platform: str) -> str:
    """Return the program part of a command line, or "" if there is none."""
    command = command.strip()
    if command.startswith("(COM handler "):  # A scheduled task without a command.
        return ""
    if platform == "windows":
        quoted = re.match(r'"([^"]+)"', command)
        if quoted:
            return quoted.group(1)
        # Windows allows unquoted paths with spaces: stop at the first extension.
        bare = re.match(
            r"(.+?\.(?:exe|com|bat|cmd|ps1|vbs|js|scr|pif|lnk))(?=[\s,]|$)", command, re.I
        )
        return bare.group(1) if bare else command.partition(" ")[0]
    try:
        words = shlex.split(command.lstrip("-@:+!"))  # systemd's ExecStart prefixes
    except ValueError:
        words = command.split()
    for word in words:
        if word != "env" and not re.match(r"[A-Za-z_]\w*=", word):
            return word
    return ""


def is_external(ip: str) -> bool:
    """Whether an address is on the internet rather than this host or its LAN."""
    try:
        address = ipaddress.ip_address(ip.partition("%")[0])
    except ValueError:
        return False
    address = getattr(address, "ipv4_mapped", None) or address
    return not any(
        address in network
        for network in _INTERNAL_NETWORKS
        if network.version == address.version
    )
