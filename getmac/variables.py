"""
Global variables, constants, and settings for the getmac package.
"""

import logging
import ntpath
import os
import platform
import sys
from typing import Final, Optional


class VarsClass:
    pass


class Settings(VarsClass):
    """
    User-configurable settings.
    """

    DEBUG: int = 0
    """
    Debugging level. A higher value means more output. 4 is roughly the highest.

    - ``0`` (the default): warnings and errors, plus a few debug messages, such as
      when a cache is built and the raw MAC that was found.
    - ``1``: the methods that failed their test, the contents of the caches, each
      lookup attempt, and how long the lookup took.
    - ``2``: the methods left after filtering by type, by platform, and by their test.
    - ``3``: every command that's run.
    - ``4``: the output of every command, and the full list of methods.

    Nothing is shown until logging is configured, e.g. with :func:`logging.basicConfig`.
    On the command line, use ``-d`` (once per level, e.g. ``-dddd`` for level 4).
    """

    PORT: int = 55555
    """
    UDP port to use for populating the ARP table (IPv4) or NDP list (IPv6)
    when looking up MACs for hosts or IPs. On the command line, use ``--override-port``.
    """

    # TODO: This will change to a function argument in 1.0.0
    OVERRIDE_PLATFORM: str = ""
    """
    User-configurable override to force a specific platform.

    Methods for this platform are used instead of the methods for the detected
    platform, :attr:`~getmac.variables.Constants.PLATFORM`. Use a platform
    identifier such as ``"linux"`` or ``"wsl"``, or any value returned by
    :func:`platform.system`, such as ``"Darwin"``. Case and surrounding
    whitespace are ignored. An empty string (the default) means no override.

    It's only read when the method cache for a lookup type is built, so set it
    before the first lookup (or reset the caches).
    On the command line, use ``--override-platform``. It accepts only the names from
    :func:`~getmac.getmac.get_platform_names`.
    """

    FORCE_METHOD: str = ""
    """
    Force a specific method to be used for all lookups.
    Used for debugging and testing.

    The value is a method class name, e.g. ``"IpNeighborShow"``, matched ignoring case.
    It's checked on every lookup. When it's set:

    - A new instance of the method is created for each lookup.
    - :meth:`~getmac.getmac.Method.test` is not called, and the method type
      and platforms of the method are ignored.
    - There's no fallback, and exceptions raised by the method are not caught.
    - If no method has that name, an error is logged and :obj:`None` is returned.

    On the command line, use ``--force-method``.
    """

    # Added for https://github.com/GhostofGoes/getmac/issues/101
    ARP_TIMEOUT: float = 0
    """
    How long to keep checking the ARP table (IPv4) or NDP list (IPv6) for a host,
    in seconds, after sending the UDP packet to populate it
    (see :attr:`~getmac.variables.Settings.PORT`).

    The host's entry is only added once it replies, which often takes longer than
    getmac takes to check the table. If it isn't there, getmac checks again with
    short, growing delays until the host is found or this much time has passed.
    Lookups of hosts that don't reply take this much longer.
    ``0`` (the default) checks once, without waiting.

    This doesn't apply when getmac sends an ARP request itself and waits for the reply
    instead (:class:`~getmac.getmac.ArpingHost` or :class:`~getmac.getmac.CtypesHost`).
    On the command line, use ``--arp-timeout``.
    """

    COMMAND_TIMEOUT: Optional[float] = 15.0
    """
    How long to wait for a command that getmac runs (e.g. ``arp`` or ``ipconfig.exe``)
    to finish, in seconds. A command that takes longer is stopped, and the method that
    ran it is treated as failed, so the next method is tried.

    This keeps a lookup from hanging forever on a command that never exits.
    Commands usually finish in well under a second, but some, such as ``arp`` without
    ``-n`` on macOS, can be slow due to DNS lookups.
    :obj:`None` or ``0`` waits for as long as the command takes, and so does a value
    that can't be waited for (negative, infinity, or more than a day).
    On the command line, it's ``--command-timeout``.
    """


class Constants(VarsClass):
    """
    Platform identifiers and other constants.
    """

    _UNAME: Final[platform.uname_result] = platform.uname()
    _SYST: Final[str] = _UNAME.system

    WINDOWS: Final[bool] = _SYST == "Windows"
    DARWIN: Final[bool] = _SYST == "Darwin"
    OPENBSD: Final[bool] = _SYST == "OpenBSD"
    FREEBSD: Final[bool] = _SYST == "FreeBSD"
    NETBSD: Final[bool] = _SYST == "NetBSD"
    DRAGONFLY: Final[bool] = _SYST == "DragonFly"
    SOLARIS: Final[bool] = _SYST == "SunOS"
    HPUX: Final[bool] = _SYST == "HP-UX"

    BSD: Final[bool] = OPENBSD or FREEBSD or NETBSD or DRAGONFLY
    """
    .. note::
       This doesn't include Darwin or Solaris as a "BSD".

    :meta hide-value:
    """

    WSL1: Final[bool] = (
        _SYST == "Linux" and "Microsoft" in _UNAME.version and "-WSL2" not in _UNAME.release
    )
    """
    Windows Subsystem for Linux (WSL) version 1.
    The version that's a very cool abstraction layer
    remapping Linux syscalls to Windows syscalls.

    Its kernel release and version contain ``Microsoft``, e.g. ``4.4.0-19041-Microsoft``.
    On WSL1, :attr:`~getmac.variables.Constants.PLATFORM` is ``"wsl"``
    and :attr:`~getmac.variables.Constants.LINUX` is :obj:`False`.

    :meta hide-value:
    """

    WSL2: Final[bool] = (
        _SYST == "Linux"
        and "Microsoft" not in _UNAME.version
        and ("-WSL2" in _UNAME.release or "microsoft-standard" in _UNAME.release)
    )
    """
    Windows Subsystem for Linux (WSL) version 2.
    The version that's basically a fancy Linux VM on Hyper-V.

    Its kernel release ends with ``-microsoft-standard-WSL2``, or with
    ``-microsoft-standard`` on older (4.19) kernels. WSL2 uses the Linux methods,
    so :attr:`~getmac.variables.Constants.PLATFORM` is ``"linux"``
    and :attr:`~getmac.variables.Constants.LINUX` is :obj:`True`.

    :meta hide-value:
    """

    LINUX: Final[bool] = _SYST in ("Linux", "Android") and not WSL1
    """
    If the system is running Linux (excluding WSL1), including Android.

    :meta hide-value:
    """

    ANDROID: Final[bool] = hasattr(sys, "getandroidapilevel") or "ANDROID_STORAGE" in os.environ
    """
    .. note::
       "Linux" methods apply to Android without modifications.
       If there's Android-specific stuff then we can add a platform
       identifier for it.

    :meta hide-value:
    """

    # TODO: change "wsl" to "wsl1", since WSL2 method should just work like normal linux
    # Android uses the Linux methods. platform.system() is "Linux" on Android before
    # Python 3.13, and "Android" on Python 3.13 and newer.
    PLATFORM: Final[str] = "wsl" if WSL1 else "linux" if _SYST == "Android" else _SYST.lower()
    """
    Generic platform identifier used for filtering methods.

    Possible values:

    - wsl (WSL1 only, see :attr:`~getmac.variables.Constants.WSL1`. WSL2 is ``linux``.)
    - linux (including Android)
    - windows
    - darwin
    - openbsd
    - freebsd
    - netbsd
    - dragonfly
    - sunos
    - hp-ux
    - Any other values that can be returned by :func:`platform.system`,
        converted to lowercase.

    :meta hide-value:
    """

    MAC_RE_COLON: Final[str] = r"([0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5})"
    """
    Regular expression pattern for MAC addresses with ``:`` (colon) characters.
    """

    MAC_RE_DASH: Final[str] = r"([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})"
    """
    Regular expression pattern for MAC addresses with ``-`` (dash) characters.
    """

    MAC_RE_SHORT: Final[str] = r"([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})"
    """
    On OSX, some MACs in ``arp`` output may have a single digit instead of two.
    This can also happen on other platforms, like Solaris.

    Examples:

    - ``18:4f:32:5a:64:5``  (note the ``:5`` at the end)
    - ``14:cc:20:1a:99:0`` (note the ``:0`` at the end)
    """


class Variables(VarsClass):
    """
    Things that can change.

    Essentially most of the global variables in getmac.
    """

    PATH: list[str] = os.environ.get("PATH", os.defpath).split(os.pathsep)
    """
    Get and cache the configured system PATH environment variable on import.
    The process environment does not change after a process is started.

    getmac uses this copy to find commands, and it doesn't change the real ``PATH``.
    On POSIX systems, ``/sbin`` and ``/usr/sbin`` are added to it. On Windows, Python
    ``Scripts`` directories are removed from it, so Windows' own ``getmac.exe``
    is run instead of this package's script. Changing ``os.environ`` after
    getmac is imported has no effect.

    :meta hide-value:
    """

    PATH_STR: str = os.pathsep.join(PATH)
    """
    The :attr:`~getmac.variables.Variables.PATH` as a string.
    Used for lookups by :func:`getmac.utils.check_command`,
    which uses :func:`shutil.which` under the hood.

    :meta hide-value:
    """

    ENV: dict[str, str] = dict(os.environ)
    """
    Use a copy of the environment so any modifications that need to be made
    for operation of getmac doesn't modify the process's current environment.

    ``LC_ALL`` is set to ``C`` in the copy, and it's passed to every command getmac runs.
    This stops commands from translating their output on POSIX systems, so it can be parsed.
    It has no effect on Windows.

    :meta hide-value:
    """

    CHECK_COMMAND_CACHE: dict[str, bool] = {}
    """
    Cache of commands that have been checked for existence by
    :func:`~getmac.utils.check_command`. This speeds up subsequent
    lookups of the same command. The key is the command name, and
    the value is a boolean indicating if it exists.
    """

    log: logging.Logger = logging.getLogger("getmac")
    """
    Global logger for getmac. The logger name is `getmac`.

    :meta hide-value:
    """

    DEFAULT_IFACE: str = ""
    """
    Name of the local host's default network interface.
    """

    LAST_METHOD: str = ""
    """
    Name of the method that found the result of the last lookup, for example
    ``"SysIfaceFile"``. The result is a MAC, or the name of the default interface.
    The value is empty if the lookup found nothing, or if no method found the result (for
    example, for ``localhost``). The ``--json`` option of the ``getmac`` command uses this
    value.

    All threads share this value. If more than one thread does lookups at the same time,
    the value can be the method of a lookup in a different thread.
    """

    def __init__(self) -> None:
        super().__init__()

        if not self.log.handlers:
            self.log.addHandler(logging.NullHandler())

        self.ENV["LC_ALL"] = "C"  # Ensure ASCII output so we parse correctly

        if not Constants.WINDOWS:
            self.PATH.extend(("/sbin", "/usr/sbin"))
        else:
            # Remove Python "Scripts" folders, e.g. ...\\Python\\Python313\\Scripts or a
            # virtual environment's .venv\\Scripts. Otherwise our script "getmac.exe"
            # could be found ahead of the actual Windows getmac.exe, and something like
            # a pip-installed "ping.exe" could be used instead of the Windows ping.exe.
            self.PATH = [
                path
                for path in self.PATH
                if ntpath.basename(ntpath.normpath(path)).lower() != "scripts"
            ]

        # Rebuild the combined PATH string after modifications are made
        # This will be used with shutil.which() for PATH lookups
        self.PATH_STR = os.pathsep.join(self.PATH)


settings: Final[Settings] = Settings()
consts: Final[Constants] = Constants()
gvars: Final[Variables] = Variables()
