# keywatch

A command-line tool that looks for signs of a keylogger and explains, point by point, why something looks suspicious.

A keylogger usually has to do several things: get access to the keyboard, start again after a reboot, and send what it captured somewhere. Each of these is also done by ordinary software. keywatch collects all of them, compares the computer with a snapshot taken when it was clean, and scores the combinations.

```text
### svchost.exe: high risk, 100/100

- Path: C:\Users\pat\AppData\Local\Temp\svchost.exe
- Confidence: high (4 independent kinds of evidence)

Why:

- `+25` has a system-wide keyboard hook (WH_KEYBOARD_LL)
- `+30` is named like the Windows program svchost.exe but runs from C:\Users\pat\...
- `+10` is connected to 203.0.113.45:8443 (ESTABLISHED)
- `+20` combination: can read input and send data to the internet
```

(Shortened output from the included, made-up test data.)

**keywatch only observes.** It does not block, change or remove anything, it never opens an input device, and it never reads a keystroke. It contains no keylogging, hooking or evasion code.

> **It cannot prove a computer is clean.** keywatch runs as a normal program, so anything with deeper access can hide from it. On Windows, live scans cannot see keyboard hooks at all. Read [Limitations and blind spots](#limitations-and-blind-spots) before relying on a result.

## Install

Requires Python 3.10 or later. From a copy of this repository:

```bash
pip install .
```

## Try it safely first

`--fixture-dir` is a dry run. It replays JSON files instead of looking at your computer, and needs no administrator rights:

```bash
keywatch baseline --fixture-dir tests/fixtures/windows_clean --output demo.json
keywatch scan --fixture-dir tests/fixtures/windows_suspicious --baseline demo.json --allowlist tests/fixtures/allowlist.json
```

There are `linux_clean` and `linux_suspicious` fixtures too, and `windows_denied`, which shows what a scan looks like when the system refuses access.

## Baseline workflow

1. **Start clean.** Take the baseline right after setting up the computer, or when you have good reason to trust it. Open the programs you normally use, so they are included.

   ```bash
   keywatch baseline
   ```

   This writes `keywatch-baseline.json` and prints its SHA-256. If something already looks suspicious, it warns you.
2. **Protect it.** Copy the file to another device or read-only storage and write down the SHA-256. Malware that can edit the baseline can add itself to it. Every report repeats the SHA-256 so you can compare.
3. **Scan later**, with the same privileges as the baseline:

   ```bash
   keywatch scan --baseline keywatch-baseline.json --allowlist allowlist.json
   ```

4. **Review the findings.** For a legitimate program, add an allowlist entry that says why.
5. **Renew the baseline** after planned changes, such as major updates, once the findings are explained. Use `--force` to replace the old file.

## Usage

```bash
keywatch baseline [--output FILE] [--force] [--fixture-dir DIR]
keywatch scan [--baseline FILE] [--allowlist FILE] [--json | --markdown]
              [--output FILE] [--fixture-dir DIR]
```

`python -m keywatch` works the same way. Markdown is the default format. The JSON report has everything, including low scores that the Markdown leaves out.

Baselines and reports list your programs, user names, startup commands and network addresses. Startup commands sometimes contain passwords or tokens. Treat both files as sensitive.

### Exit codes

| Code | Meaning |
| ---- | ------- |
| `0` | Every signal was fully collected and nothing reached medium risk. |
| `1` | Error: bad arguments, or an unreadable or invalid file. |
| `2` | At least one finding of medium or high risk. |
| `3` | Nothing reached medium risk, but some data could not be collected. |

`3` exists so that a scan that was refused access is never mistaken for a clean one. Live scans on Windows return `2` or `3`, never `0`, because keyboard hooks cannot be checked.

## How it works

```mermaid
flowchart LR
    subgraph Collectors["Collectors (read-only)"]
        P[Processes]
        I[Input access]
        S[Startup entries]
        N[Network sockets]
    end
    OS[(This computer)] --> Collectors
    F[(Fixture files)] -. dry run .-> Collectors
    Collectors --> SN[Snapshot]
    SN -- keywatch baseline --> B[(Baseline JSON)]
    SN --> D[Diff]
    B --> D
    D --> R[Scoring rules]
    SN --> R
    A[(Allowlist JSON)] --> R
    R --> O[JSON or Markdown report]
```

### What is collected

| Signal | Windows | Linux | macOS |
| ------ | ------- | ----- | ----- |
| Processes: PID, name, path, user, parent | Yes | Yes | Yes |
| Input access | **Not available** | Open `/dev/input/event*` and `/dev/hidraw*` devices | Not available |
| Startup | Run and RunOnce registry keys, Startup folders, scheduled tasks | Autostart folders, systemd units in `/etc/systemd/system` and the user's folder, system crontabs | Not available |
| Sockets with a remote address | Yes | Yes | Needs root |

Windows has no documented way for a normal program to list other programs' keyboard hooks or raw input registrations. keywatch says so in the report instead of guessing. The scoring rules do understand those indicators, so they can be supplied in a fixture, for example from an EDR export.

If the system refuses access, the scan continues and the report's Coverage table shows what is missing. A signal that is missing from either snapshot is not compared, so a gap never shows up as a list of "new" items.

### What counts as a change

PIDs change constantly, so programs are matched by name and path. The diff lists new programs, known names running from a new path, new input access, new or changed startup entries, and new external destinations. Local network and loopback addresses are not external.

### Scoring

A program's score is the sum of the rules it matches, kept within 0 to 100. Every rule that matched is listed in the report with its evidence.

| Rule | Points | Matches when the program |
| ---- | ------ | ------------------------ |
| `input-access` | +25 | can read keyboard input |
| `new-input-access` | +15 | did not have that access in the baseline |
| `volatile-path` | +20 | runs from a temporary, download or shared folder |
| `user-writable-path` | +5 | runs from another folder a normal user can write to |
| `system-name-imitation` | +30 | uses a Windows system program's name outside its real folder |
| `path-change` | +20 | has a name from the baseline but a different path |
| `new-program` | +5 | was not running in the baseline |
| `external-connection` | +10 | is connected to an internet address |
| `first-external-connection` | +10 | had no internet connections in the baseline |
| `persistence` | +10 | starts on its own |
| `new-persistence` | +15 | has a startup entry that is not in the baseline |
| `changed-persistence` | +15 | has a startup entry whose command changed |
| `volatile-path+external-connection` | +15 | does both |
| `input-access+persistence` | +20 | does both |
| `input-access+external-connection` | +20 | does both |
| `unchanged-since-baseline` | -30 | looks the same as in the baseline |

Unchanged programs get a deduction, not a free pass, because the baseline itself could have been taken on an infected computer.

| Risk | Score |
| ---- | ----- |
| High | 65 or more |
| Medium | 40 to 64 |
| Low | 20 to 39 |
| Info | under 20 |

**Confidence** is separate from risk. It says how well supported the score is: one kind of evidence is low, two is medium, three or more is high. It drops one tier if there is no baseline, and one more if keyboard access could not be fully checked and none was seen.

The weights and limits are judgment calls. They have not been measured against real malware.

### Allowlist

Screen readers, password managers, hotkey tools and remote-support programs do many of the same things as a keylogger. Document them instead of ignoring them:

```json
{
  "version": 1,
  "entries": [
    {
      "id": "nvda-screen-reader",
      "program": "NVDA screen reader",
      "path": "C:\\Program Files\\NVDA\\nvda.exe",
      "allow": ["input", "persistence"],
      "justification": "Screen reader used by Pat. It needs a keyboard hook for its shortcuts.",
      "expires": "2027-06-30"
    }
  ]
}
```

- `justification` is required, and must be at least 15 characters.
- `path` must be a full path, because names are easy to imitate. `*` can stand for all or part of one folder name, such as a version number.
- `allow` lists the evidence to excuse: `input`, `network`, `persistence` or `change` (a new program). Running from a suspicious place can never be excused.
- `expires` is optional. An expired entry is ignored, with a warning.

Nothing excused is hidden. The report lists each program, the points removed and the justification, and marks its items in the diff.

An entry trusts a path, not a file. Anything that can replace the file at that path inherits the exception, so avoid allowlisting folders that normal users can write to. Allowlisting an interpreter such as `python.exe` excuses every script it runs, and keywatch warns about that.

### Layout

| File | Purpose |
| ---- | ------- |
| `keywatch/models.py` | Data structures and strict JSON validation. |
| `keywatch/collectors/base.py` | The `BaseCollector` interface and access-denied handling. |
| `keywatch/collectors/psutil_collector.py` | Live processes and sockets. |
| `keywatch/collectors/input_collector.py` | Live input access on Linux, and stubs for the rest. |
| `keywatch/collectors/persistence_collector.py` | Live startup entries. |
| `keywatch/collectors/fixture_collector.py` | Replays JSON files. |
| `keywatch/classify.py` | Interprets paths, commands and addresses. |
| `keywatch/baseline.py` | Saves, loads and compares snapshots. |
| `keywatch/rules.py` | Scoring rules and the allowlist. |
| `keywatch/report.py` | JSON and Markdown output, and the exit code. |
| `keywatch/cli.py` | The command line. |

## Limitations and blind spots

keywatch runs in **user mode**, like any other program, and believes what the operating system tells it. A clean result means "nothing was visible to keywatch", not "there is no keylogger".

**It cannot detect**

- **Kernel rootkits and malicious drivers.** They can hide processes, files and sockets from every user-mode program, and read the keyboard below the level keywatch can see.
- **Hardware keyloggers and USB sniffers.** A device between the keyboard and the computer, or inside the keyboard, is invisible to software. Look at the cable and ports.
- **Wireless keystroke capture.** Someone recording an insecure wireless keyboard by radio never touches the computer.
- **Firmware, bootkit and hypervisor-level malware**, for the same reason as rootkits.
- **Capture elsewhere:** cameras, microphones, a compromised remote desktop host, or a phishing page.

**It can easily miss**

- **Keyboard hooks on Windows.** Live scans cannot see them, so a Windows keylogger is only noticed through its path, startup entry, network use or being new.
- **Code inside a trusted program,** such as an injected DLL or a malicious browser extension. The trusted program gets the credit.
- **Scripts.** Command lines are not collected, because they can contain secrets, so a running script appears only as `python.exe` or `powershell.exe`.
- **Input methods other than device files on Linux,** including X11 snooping, `LD_PRELOAD`, accessibility interfaces and PAM modules.
- **Other startup methods,** including Windows services, WMI subscriptions, Winlogon and browser extensions. Shortcuts in the Startup folder are listed but not followed.
- **Indirect exfiltration:** through a device on the local network, a proxy, DNS, or a trusted program. Outgoing UDP usually shows no remote address.
- **Anything inactive during the scan.** A scan is one moment. A keylogger that connects for a second each hour will probably be missed.

**It will raise false alarms** for new software, programs that run from a temporary folder (installers, AppImages), updaters whose path contains a version number, and games or tools that use raw input. On Linux, any open input device counts, including a mouse.

**Without administrator or root rights** it sees less. Many system processes hide their path, and on Linux other users' open devices and sockets are hidden.

**The baseline is trusted.** If the computer was already infected, the infection gets the "unchanged" deduction. Someone who can edit the baseline or allowlist can hide things in it.

If you seriously suspect an infection, use a trusted device to change your passwords, get help from your IT or security team, and scan from bootable rescue media. Reinstalling is safer than cleaning. Multi-factor authentication limits what a stolen password is worth.

## Testing against suspicious software: isolated VM required

**Never run real or suspected malware to test keywatch on a computer you use, or on a work or school network.** The included tests need none: they run on made-up data. Any test with live samples **must** be done in an isolated virtual machine, and only if you are authorized to do it:

1. Use a dedicated VM with nothing personal in it: no real accounts, passwords or files.
2. Turn off shared folders, shared clipboard, drag and drop, and USB passthrough.
3. Disconnect the network adapter, or use an internal network with no route to the internet or your LAN.
4. Install keywatch, take a baseline, then take a VM snapshot.
5. Run the test, scan, and copy out only the report. Treat it as untrusted text.
6. Go back to the VM snapshot afterwards. Never reuse the VM for anything else.

You rarely need malware at all. In a Linux VM, this harmless command holds an input device open without reading from it, which is enough to trigger `input-access`:

```bash
sudo sh -c 'sleep 600 < /dev/input/event0'
```

Then run `sudo keywatch scan` in another terminal. The live Linux collectors have so far only been tested with fake system calls, so try this in the VM before relying on them.

## Development

```bash
pip install -e ".[dev]"
pytest
```

The tests run offline and need no special rights. They use fixture files and fake system calls, including access-denied errors, and a fixture fails any test that tries to use the network, start a program or scan the real computer.

## License

[MIT](LICENSE)
