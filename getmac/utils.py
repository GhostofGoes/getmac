# SPDX-FileCopyrightText: 2017-2026 Christopher Goes
# SPDX-License-Identifier: MIT

"""
Utility and helper functions. These are basic in functionality
and should be relatively standalone. They are intended for
internal use by getmac.
"""

import math
import os
import re
import shlex
import shutil
import socket
import subprocess
from typing import Optional, Union

from .variables import consts, gvars, settings

# A clean MAC: lowercase hexadecimal digits in six colon-separated pairs.
# Compiled once, since clean_mac() checks every MAC that getmac returns.
_CLEAN_MAC_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){5}")

# The most that's read from a file, in characters. /proc/net/arp with a full
# neighbor table is well under this.
_MAX_FILE_SIZE = 4 * 1024 * 1024

# Longer than this isn't a useful timeout, and very large numbers can't be waited for
_MAX_TIMEOUT = 24 * 60 * 60


def _seconds_or_none(value: object) -> Optional[float]:
    """
    A timeout setting as a number of seconds that's safe to wait for, or :obj:`None`
    for no timeout: zero, a negative number, infinity, "not a number", something that
    isn't a number, or more than :data:`_MAX_TIMEOUT` seconds.
    """
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if not math.isfinite(value) or value <= 0 or value > _MAX_TIMEOUT:
        return None
    return float(value)


def check_command(command: str) -> bool:
    """
    Check if a command exists using :func:`shutil.which`. The result of the check
    is cached in a global :class:`dict` to speed up subsequent lookups.

    Args:
        command: command to check

    Returns:
        If the command exists
    """
    if command not in gvars.CHECK_COMMAND_CACHE:
        gvars.CHECK_COMMAND_CACHE[command] = bool(shutil.which(command, path=gvars.PATH_STR))
    return gvars.CHECK_COMMAND_CACHE[command]


def check_path(filepath: str) -> bool:
    """
    Check if the file pointed to by ``filepath`` exists and is readable.

    Args:
        filepath: absolute path of file to check

    Returns:
        If the filepath exists and is readable
    """
    return os.path.exists(filepath) and os.access(filepath, os.R_OK)


def clean_mac(mac: Union[str, bytes, None]) -> Optional[str]:
    """
    Check and format a string result to be lowercase colon-separated MAC.

    It will clean out any garbage and ensure the length, colons and hexadecimal digits are correct,
    and replace ``-`` characters with ``:`` characters.

    If string is invalid after as much cleanup as possible, then :obj:`None`
    is returned. The specific issue is logged as a warning.

    Args:
        mac: MAC address string to clean (``bytes`` are decoded as UTF-8)

    Returns:
        Cleaned and formatted MAC address string, or :obj:`None` if
        validation failed.
    """
    if mac is None:
        return None

    # Handle cases where it's bytes
    if isinstance(mac, bytes):
        mac = mac.decode("utf-8")

    # Strip bad characters
    for garbage_string in ["\\n", "\\r"]:
        mac = mac.replace(garbage_string, "")

    # Remove trailing whitespace, make lowercase, remove spaces,
    # and replace dashes '-' with colons ':'.
    mac = mac.strip().lower().replace(" ", "").replace("-", ":")

    # Fix cases where there are no colons
    if ":" not in mac and len(mac) == 12:
        gvars.log.debug(f"Adding colons to MAC {mac}")
        mac = ":".join(mac[i : i + 2] for i in range(0, len(mac), 2))

    # Pad single-character octets with a leading zero (e.g. Darwin's ARP output)
    elif len(mac) < 17:
        gvars.log.debug(
            f"Length of MAC {mac} is {len(mac)}, padding single-character octets with zeros"
        )
        parts = mac.split(":")
        new_mac = []
        for part in parts:
            if len(part) == 1:
                new_mac.append("0" + part)
            else:
                new_mac.append(part)
        mac = ":".join(new_mac)

    # MAC address should ALWAYS be 17 characters before being returned
    if len(mac) != 17:
        gvars.log.warning(f"MAC address {mac} is not 17 characters long!")
        mac = None
    elif mac.count(":") != 5:
        gvars.log.warning(f"MAC address {mac} is missing colon (':') characters")
        mac = None
    elif not _CLEAN_MAC_RE.fullmatch(mac):
        gvars.log.warning(f"MAC address {mac} has characters that aren't hexadecimal digits")
        mac = None
    return mac


def read_file(filepath: str) -> Optional[str]:
    """
    Open and read a file.

    Args:
        filepath: Absolute path of the file to read

    Returns:
        Text contents of the file, or :obj:`None` if opening
        the file failed.
    """
    try:
        # Only regular files: opening something like a named pipe would wait forever
        if not os.path.isfile(filepath):
            gvars.log.debug(f"Could not find file: '{filepath}'")
            return None
        # The files getmac reads are a few kilobytes. Bytes that aren't UTF-8 (e.g. in the
        # name of an interface) are replaced, so the rest of the file can still be used.
        with open(filepath, encoding="utf-8", errors="replace") as f:
            return f.read(_MAX_FILE_SIZE)
    except (OSError, ValueError):
        gvars.log.debug(f"Could not read file: '{filepath}'")
        return None


def search(regex: str, text: str, group_index: int = 0, flags: int = 0) -> Optional[str]:
    """
    Search for a regular expression in a string, and return the specified group.
    This is thin wrapper around :func:`re.search` with some error handling.

    Args:
        regex: regular expression
        text: data to search
        group_index: index into ``match.groups()`` of the value to return
            (``0`` is the first capture group)
        flags: flags to :mod:`re` functions, e.g. :data:`re.IGNORECASE`

    Returns:
        The result, or :obj:`None` if the parsing failed
        or nothing was specified to search.
    """
    if not text:
        if settings.DEBUG:
            gvars.log.debug("No text to _search()")
        return None

    match = re.search(regex, text, flags)
    if match:
        return match.groups()[group_index]

    return None


def popen(command: str, args: str) -> str:
    """
    Execute a command with arguments and return the stdout (stderr is discarded).

    Wrapper around :func:`getmac.utils.call_proc`, with checks
    to ensure the command exists and is executable and some debug
    logging. This should be used instead of
    :func:`getmac.utils.call_proc`.

    Args:
        command: command to run, e.g. ``ping`` or ``ping.exe``
        args: arguments to pass to the command, or empty string
            if there are no arguments.

    Returns:
        stdout from the command (stderr is discarded)

    Raises:
        subprocess.CalledProcessError: the command failed to execute
        subprocess.TimeoutExpired: the command took longer than
            :attr:`~getmac.variables.Settings.COMMAND_TIMEOUT` seconds, and was stopped
    """
    for directory in gvars.PATH:
        executable = os.path.join(directory, command)
        # TODO: cache the result of these checks? these are system calls
        # and they can add up.
        if (
            os.path.exists(executable)
            and os.access(executable, os.F_OK | os.X_OK)
            and not os.path.isdir(executable)
        ):
            break
    else:
        executable = command

    if settings.DEBUG >= 3:
        gvars.log.debug(f"Running: '{executable} {args}'")

    return call_proc(executable, args)


def call_proc(executable: str, args: str) -> str:
    """
    Wrapper around :func:`subprocess.check_output` with some
    logging and type conversion.

    The reason this and :func:`getmac.utils.popen` are separate
    functions is to make it easier to mock for unit tests.

    Args:
        executable: command to run
        args: arguments to the command

    Returns:
        stdout from the command (stderr is discarded)

    Raises:
        subprocess.CalledProcessError: the command failed to execute
        subprocess.TimeoutExpired: the command took longer than
            :attr:`~getmac.variables.Settings.COMMAND_TIMEOUT` seconds, and was stopped
    """
    cmd: Union[str, list[str]]
    if consts.WINDOWS:
        # Quote the path, otherwise CreateProcess splits one with spaces and could run
        # e.g. "C:\Program.exe" instead of "C:\Program Files\...\arp.exe".
        # Windows paths can't contain quotes, so wrapping it is always safe.
        cmd = f'"{executable}" {args}'
    else:
        cmd = [executable, *shlex.split(args)]

    output: Union[str, bytes] = subprocess.check_output(
        cmd,
        # Commands don't get the standard input of the program using getmac
        stdin=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        env=gvars.ENV,
        timeout=_seconds_or_none(settings.COMMAND_TIMEOUT),
    )

    if settings.DEBUG >= 4:
        gvars.log.debug(f"Output from '{executable}' command: {output!s}")

    if isinstance(output, str):
        return output

    try:
        return output.decode("utf-8")
    except UnicodeDecodeError:
        # Windows commands print in the console's OEM code page (e.g. cp850 on
        # French or Spanish systems), not UTF-8. Characters that still can't be
        # decoded are replaced, so the rest of the output can be parsed.
        return output.decode("oem" if consts.WINDOWS else "utf-8", errors="replace")


def fetch_ip_using_dns() -> str:
    """
    Determine the IP address of the default network interface.

    Connects a UDP socket to Cloudflare's DNS (``1.1.1.1:53``), which should go
    through the default interface. Nothing is sent, since connecting a UDP socket
    only picks the route. That populates the source address of the socket,
    which we then inspect and return.

    Returns:
        IP address of this system's default network interface as a string
    """
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect(("1.1.1.1", 53))
        address: str = s.getsockname()[0]
        return address
