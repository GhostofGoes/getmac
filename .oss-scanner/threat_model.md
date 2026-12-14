<!--
SPDX-FileCopyrightText: 2017-2026 Christopher Goes
SPDX-License-Identifier: MIT
-->

# getmac threat model

This is for Anthropic's OSS Scanner. It says what getmac does, where untrusted input comes in, and how we rate the severity of a finding.

## What getmac does

getmac is a pure-Python library and command-line tool that gets the MAC address of a local network interface or of a host on the local network. It has no runtime dependencies. It gets MACs by running platform commands (`ip`, `arp`, `ifconfig`, `netstat`, `ndp`, `arping`, `ipconfig.exe`, `netsh.exe` and others), reading files such as `/proc/net/arp` and `/sys/class/net/<name>/address`, and a few `fcntl`/`ctypes` calls. Then it parses the output with regular expressions.

It's used as a library much more than as a CLI. Home automation and network inventory tools call `get_mac_address()` with addresses and hostnames they found on the network, often in a long-running process and sometimes as root.

## Where untrusted input comes in

1. **Arguments to `get_mac_address()`**: `interface`, `ip`, `ip6` and `hostname`, as `str`, `bytes` or `ipaddress` objects. Treat these as untrusted. Callers pass values that came from the network, a config file or a user, often without checking them first.
2. **Command-line arguments** to the `getmac` CLI (`getmac/__main__.py`). Same as above, since scripts and other programs build these.
3. **Output of the commands getmac runs, and the files it reads.** Mostly trusted, since it comes from the OS. But some of it is influenced by other hosts (ARP and neighbor table entries, interface names set by drivers or containers), and its format varies a lot between platforms and versions. Parsing it must not crash, hang, or return a MAC for the wrong host or interface.
4. **The environment**: `PATH`, the current working directory, and environment variables getmac copies and passes to the commands it runs. A local user who can write to the current directory or a `PATH` entry is a realistic attacker on shared systems and on Windows.
5. **Network traffic**: getmac sends one UDP packet (to port 55555 by default) to get a host into the ARP/NDP table, and resolves hostnames with the system resolver. It doesn't listen on any port or read replies itself.

## Security goals

- A value from 1 or 2 must never change which program runs or which options it runs with, and must never read or write a file other than the one getmac meant to.
- getmac only runs the system's own commands, never one found in the current directory or picked up from a relative `PATH` entry.
- A lookup returns the MAC of the host or interface that was asked for, or `None`. A wrong answer is a bug, and a security bug when an attacker on the network can cause it on purpose.
- One bad input shouldn't break later lookups in the same process.
- A lookup always finishes. Commands are killed after `settings.COMMAND_TIMEOUT` (15 seconds by default).

## Components that matter most

- `getmac/getmac.py`: `get_mac_address()`, `get_by_method()`, the method cache and fallback logic, and every `Method` subclass. The Linux, Windows and macOS methods matter most, since that's where nearly all users are.
- `getmac/utils.py`: `check_command()`, `popen()`, `call_proc()` (how commands are found and run), `read_file()`, `search()` and `clean_mac()`.
- `getmac/variables.py`: how `PATH` and the environment are copied and changed.
- `getmac/__main__.py`: the CLI.

## Less important or out of scope

- `scripts/` (sample collection and VM setup scripts for maintainers), `docs/`, `packaging/` and `.github/` are lower priority. Report a real problem in them, but rate it lower.
- `tests/samples/` holds recorded command output. `tests/samples/third_party/` is under other licenses.
- getmac sends a UDP packet and may run `arping` on purpose. That's documented behavior (turned off with `network_request=False` or `--no-network-request`), not a finding.
- MAC addresses are spoofable. getmac reports what the OS sees and doesn't try to detect spoofing.
- A caller who can already run arbitrary Python in the process, or who controls `settings`, `METHODS` or a custom `Method`, is trusted.

## How to exercise it

The image has getmac installed in editable mode in `/src/.venv`, which is on `PATH`.

- Tests: `pytest` from `/src` (or `pdm run test`). Methods are tested against the recorded output in `tests/samples/` by mocking `utils.popen`, `utils.check_command` and file reads (see `tests/test_methods.py`, `tests/test_getmac.py`, `tests/test_utils.py`). `tests/test_fuzz.py` has Hypothesis tests of the parsers.
- Real lookups on Linux: `getmac -d -i eth0`, `getmac -d --ip 127.0.0.1`, `getmac --list-methods`, or `python -c "import getmac; print(getmac.get_mac_address(interface='eth0'))"`. `-d` (or `-dd`) logs which methods run and the exact commands. `ip`, `arp`, `ifconfig`, `netstat` and `arping` are installed.
- Other platforms can be simulated with `settings.OVERRIDE_PLATFORM` or `--override-platform`, or by mocking the command output as the tests do.
- Static checks: `mypy getmac` and `ruff check getmac`.

## How we rate severity

- **Critical:** a remote attacker on the network, with no help from the caller, can run code or commands on the host running getmac.
- **High:** a value passed to `get_mac_address()` or the CLI can run a different program, add options to a command, or read or write a file that getmac didn't mean to. Also high: getmac runs a program from the current directory or a relative `PATH` entry.
- **Medium:** an attacker can make getmac return the wrong MAC for a host or interface on purpose, or one bad input breaks later lookups in the process. Also medium: a hang or large slowdown (well past `COMMAND_TIMEOUT`) caused by an input or by command output.
- **Low:** a crash (an exception other than the documented `ValueError`/`RuntimeError`) from malformed command output, information leaks in debug logs, and issues that need the attacker to already control the system's commands or `/proc`.

When a finding needs a specific platform, say which one, and rate it for that platform. Rate it lower if it needs root, a non-default setting, or a caller doing something the docs say not to do.
