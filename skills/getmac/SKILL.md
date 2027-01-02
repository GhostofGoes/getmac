---
name: getmac
description: Look up the MAC address of a local network interface, or of a remote host on the LAN by IP or hostname, using the `getmac` Python package (CLI or library). Use whenever a task needs a MAC/hardware address, from the shell or from Python code.
license: MIT
---

`getmac` is a pure-Python, dependency-free package (`pip install getmac`,
Python 3.9+) with one job: given a local interface name, an IPv4/IPv6
address, or a hostname, return its MAC address. The common cases need no
root/admin. Full docs: https://ghostofgoes.github.io/getmac/

This skill covers **getmac 1.x**. Check the installed version with
`python -m getmac --version`. If it reports 0.9.x, see
[Older 0.9.x releases](#older-09x-releases) at the end.

## CLI

Prefer `python -m getmac` over the bare `getmac` command: on Windows, the
built-in `C:\Windows\System32\getmac.exe` usually shadows it on `PATH`.

The lookup modes are mutually exclusive, so pass at most one:

```bash
python -m getmac                    # MAC of the default interface
python -m getmac -i eth0            # local interface
python -m getmac -4 192.168.1.1     # remote IPv4 host
python -m getmac -6 fe80::1         # remote IPv6 host
python -m getmac -n router.lan      # hostname (resolved to IPv4 via DNS, then looked up)
python -m getmac -D                 # NAME of the default interface (e.g. eth0), not a MAC
```

**Output contract:** on success, stdout contains only the MAC (lowercase,
colon-separated, e.g. `00:0c:29:be:5c:9e`) and the exit code is `0`. If
getmac finds nothing, stdout is empty and the exit code is `1` (with `--json`,
stdout has a JSON object in which `mac` is `null`). If the arguments are not
valid or conflict, the exit code is `2` (usage on stderr). If the lookup fails
with an error (for example, no methods work on this platform), stdout is empty
and the exit code is `3`. A `getmac: error: ...` line goes to stderr.
Check the exit code instead of matching text:

```bash
if mac=$(python -m getmac -i "$IFACE"); then
  echo "Found: $mac"
else
  echo "No MAC found for $IFACE" >&2
fi
```

Other flags:

| Flag | Effect |
|---|---|
| `-N`, `--no-net` | Don't run `arping` or send a UDP packet to refresh the ARP table first; only use what's cached. Faster, but likely to find nothing for a host not recently contacted. |
| `-v` / `-d` / `-dd` | Log progress / debug detail to **stderr**. stdout still carries only the MAC. |
| `--override-port PORT` | UDP port used to provoke an ARP entry (default `55555`). |
| `--arp-timeout SECONDS` | After the UDP packet, keep re-checking the ARP table for the host for up to this long (default `0`, check once). Helps with hosts that are slow to reply; misses take this much longer. |
| `--command-timeout SECONDS` | Stop a command getmac runs (e.g. `arp`, `ipconfig.exe`) after this long and try the next method (default `15`). `0` waits for as long as the command takes. |
| `--exclude-method METHOD` | Don't use this method (case-insensitive). getmac uses the next method that works instead. Repeatable. An unknown name exits with code `2`. |
| `--json` | Print the result as one line of JSON: `mac` (`null` if not found), `lookup`, `target`, `method` (the method that found it), and `platform`. With `-D`, the only keys are `interface` (`null` if not found), `method`, and `platform`. It also works with `--list-methods`. |
| `--list-methods` | Print the methods for each lookup type on this platform, in the order getmac tries them. Each one is `primary`, a `fallback`, or `doesn't work here (test() failed)`. Run this first when a lookup fails unexpectedly. |
| `--override-platform`, `--force-method` | Debugging aids only. `--override-platform` replaces the detected platform (methods are still tested). `--force-method` skips the method's test, and has no fallback. Neither will make an unsupported lookup work. An unknown name exits with code `2`. |

## Python API

```python
from getmac import get_mac_address, get_default_interface

get_mac_address()                     # default interface
get_mac_address(interface="eth0")
get_mac_address(ip="192.168.1.1")
get_mac_address(ip6="fe80::1")
get_mac_address(hostname="router.lan")
get_mac_address(ip="10.0.0.1", network_request=False)  # skip the ARP-refresh probe

get_default_interface()               # e.g. "eth0" or "Ethernet 2" (name, not MAC)
```

Pass at most one of `interface` / `ip` / `ip6` / `hostname`. Inputs can be
`str` or `bytes` (decoded as UTF-8). `ip` and `ip6` also accept `ipaddress`
objects:

```python
import ipaddress

get_mac_address(ip=ipaddress.ip_address("192.168.1.1"))
get_mac_address(ip=ipaddress.ip_interface("192.168.1.1/24"))  # uses the host part
get_mac_address(ip=ipaddress.ip_address("fe80::1"))           # IPv6 object -> treated as ip6
```

A *string* passed to `ip` is always treated as IPv4; use `ip6` for IPv6
strings.

### Failures and exceptions

- **A lookup that finds nothing returns `None`.** This covers an unknown
  interface, an unreachable host and an unresolvable hostname. Errors inside
  the platform lookup methods are caught and logged, so check for `None`.
- **`ValueError`** means a bad argument: an `IPv4Network`/`IPv6Network`
  (getmac needs a host, not a network) or an unsupported type such as `int`.
- **`RuntimeError`** means getmac has no working lookup method for this kind
  of request on this platform, e.g. none of the commands it relies on are
  available. Retrying won't help; it's an environment problem, or a bug worth
  reporting upstream.
- **`RuntimeWarning`** is shown when getmac has no methods for the platform and
  falls back to the generic ones. It's only an exception if warnings are errors.

### Settings

Settings live on the `getmac.settings` object. Set them before calling:

```python
import getmac

getmac.settings.DEBUG = 2     # 0 (default) to ~4; logs via the "getmac" logger
getmac.settings.PORT = 44444  # UDP port for the ARP-refresh probe
getmac.settings.ARP_TIMEOUT = 1.0  # seconds to keep re-checking after the probe (default 0)
```

To see the debug output, configure `logging` (e.g. `logging.basicConfig()`).
`settings` also has `OVERRIDE_PLATFORM` and `FORCE_METHOD`, the library
equivalents of the CLI debugging flags. On Linux, the `ARP_PATH` environment
variable (read at import) changes the ARP table file from `/proc/net/arp`.

## Gotchas

- **The target must be on the local network.** MACs aren't visible across
  routers, so `-4 8.8.8.8` returning nothing is expected, not a bug.
- **You cannot tell "not found" failures apart.** An interface that does not
  exist and a host that is unreachable both give `None` / exit code 1 with empty
  stdout (`"mac": null` with `--json`). Arguments that are not valid exit with
  2, and errors (`RuntimeError` in Python) exit with 3.
- **`hostname="localhost"` (`-n localhost`) and `ip="127.0.0.1"` (`-4 127.0.0.1`)
  return `00:00:00:00:00:00`.** Other spellings (`::1`, `127.0.0.2`, `LOCALHOST`,
  the host's own name) aren't short-circuited and return `None`.
- **No arguments means the default interface.** If it can't be found (e.g. no
  routes) or has no MAC (e.g. a VPN tunnel), the first non-loopback interface
  with a MAC is used, and `None` if there isn't one (except on Windows, which
  only uses the default interface).
- **The first call is slower.** getmac probes which platform commands work
  and caches the result for the rest of the process, so later calls are
  faster.

## Older 0.9.x releases

If 0.9.x is installed (the last line supporting Python 2.7–3.8), the core
`get_mac_address()` call and CLI flags are the same, except:

- There's no `get_default_interface()` or `getmac.settings`. Set
  `getmac.getmac.DEBUG` / `getmac.getmac.PORT` module attributes instead.
- `ipaddress` objects aren't accepted. Pass strings.
- On Python 2, the console script is `getmac2`.
