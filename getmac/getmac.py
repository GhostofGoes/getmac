"""
Get the MAC address of remote hosts or network interfaces.

It provides a platform-independent interface to get the MAC addresses of:

- System network interfaces (by interface name)
- Remote hosts on the local network (by IPv4/IPv6 address or hostname)

The key function is :func:`~getmac.get_mac_address`.

.. code-block:: python
   :caption: Examples

   from getmac import get_mac_address

   eth_mac = get_mac_address(interface="eth0")
   win_mac = get_mac_address(interface="Ethernet 3")
   ip_mac = get_mac_address(ip="192.168.0.1")
   ip6_mac = get_mac_address(ip6="fe80::1")
   host_mac = get_mac_address(hostname="home.router")
   updated_mac = get_mac_address(ip="10.0.0.1", network_request=True)

"""

# https://web.archive.org/web/20140718071917/http://multivax.com/last_question.html

import csv
import ctypes
import errno
import os
import re
import socket
import struct
import time
import traceback
import warnings
from ipaddress import (
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    IPv6Address,
    IPv6Interface,
    IPv6Network,
    ip_address,
)
from subprocess import CalledProcessError
from typing import Final, Optional, Union

from . import utils
from .variables import consts, gvars, settings

#: Current version of getmac package
__version__ = "1.0.0b1"


class Method:
    """
    Base class defining a method to get a MAC address.
    Subclasses should implement the :meth:`test` and :meth:`get` methods.
    """

    VALID_PLATFORM_NAMES: Final[set[str]] = {
        "android",
        "darwin",
        "linux",
        "windows",
        "wsl",
        "openbsd",
        "freebsd",
        "netbsd",
        "dragonfly",
        "sunos",
        "hp-ux",
        "other",
    }
    """
    The valid platform identifier strings, used to match
    methods to the appropriate platform.
    """

    platforms: set[str] = set()
    """
    Platforms supported by a method.
    """

    method_type: str = ""
    """
    The type of method, e.g. does it get the MAC of a interface.

    Allowed values:

    - ip
    - ip4
    - ip6
    - iface
    - default_iface
    """

    network_request: bool = False
    """
    If the method makes a network request as part of the check.
    """

    unusable: bool = False
    """
    Marks the method as unable to be used, e.g. if there was a runtime
    error indicating the method won't work on the current platform.
    """

    def test(self) -> bool:
        """
        Low-impact test that the method is feasible, e.g. a command exists.
        """
        return False  # pragma: no cover

    # TODO: automatically clean MAC on return
    def get(self, arg: str) -> Optional[str]:  # noqa: ARG002
        """
        Core logic of the method that performs the lookup.

        .. warning::
           If the method itself fails to function an exception will be raised!
           (for instance, if some command arguments are invalid, or there's an
           internal error with the command, or a bug in the code).

        Args:
            arg: What the method should get, such as an IP address
                or interface name. In the case of ``default_iface`` methods,
                this is not used and defaults to an empty string.

        Returns:
            The raw value the technique found, or :obj:`None` if nothing was found.
            It isn't cleaned up, so it may not be a lowercase colon-separated MAC
            (:func:`~getmac.get_mac_address` runs it through
            :func:`~getmac.utils.clean_mac`). For ``default_iface`` methods,
            it's the name of an interface instead of a MAC.
        """
        return None  # pragma: no cover

    @classmethod
    def __str__(cls) -> str:
        return cls.__name__


# A MAC that isn't followed by more octets. Otherwise the start of a longer
# hardware address, like InfiniBand's 20 bytes, would match as a MAC.
_MAC_END: Final[str] = r"(?!:?[0-9a-fA-F])"


class ArpFile(Method):
    """
    Use the contents of ``/proc/net/arp`` to find the MAC address of a host.

    Only complete entries are used. Incomplete, failed and proxy ARP entries are
    ignored, since the kernel keeps the last known (possibly stale) MAC for failed
    entries, and proxy ARP entries don't have a real MAC.

    The file is ``/proc/net/arp`` unless the ``ARP_PATH`` environment variable
    is set, which is useful in containers. It's read once, when getmac is imported,
    so set it in the process environment or before ``import getmac``.
    """

    platforms = {"linux"}
    method_type = "ip4"

    _path: Final[str] = os.environ.get("ARP_PATH", "/proc/net/arp")

    # ATF_COM, "completed entry (ha valid)", from include/uapi/linux/if_arp.h.
    # The kernel sets it for entries with a usable MAC (0x2), along with ATF_PERM
    # for permanent entries (0x6). Incomplete and failed entries are 0x0, and
    # proxy ARP entries are 0xc (ATF_PUBL | ATF_PERM) with an all-zero MAC.
    # The net-tools and BusyBox "arp" commands use this flag the same way.
    _ATF_COM: Final[int] = 0x02

    def test(self) -> bool:
        return utils.check_path(self._path)

    def get(self, arg: str) -> Optional[str]:
        if not arg:
            return None

        data = utils.read_file(self._path)

        if data is None:
            self.unusable = True
            return None

        # Columns: IP address, HW type, Flags, HW address, Mask, Device
        # The IP must be the whole first column, otherwise a search for 192.168.16.2
        # would match 192.168.16.254 (or 92.168.16.2 match 192.168.16.2) if it comes first!
        regex = (
            r"^"
            + re.escape(arg)
            + r"[ \t]+\S+[ \t]+(0x[0-9a-fA-F]+)[ \t]+"
            + consts.MAC_RE_COLON
            + r"\s"
        )

        # An IP can have entries on more than one interface, use the first complete one
        for match in re.finditer(regex, data, re.MULTILINE):
            flags, mac = match.groups()
            if int(flags, 16) & self._ATF_COM:
                return mac
            if settings.DEBUG:
                gvars.log.debug(
                    f"ArpFile: ignoring entry without a valid MAC for {arg} (flags: {flags})"
                )

        return None


class ArpFreebsd(Method):
    """
    Use the ``arp`` command to find the MAC address of a host on FreeBSD, NetBSD
    and DragonFly BSD.
    """

    platforms = {"freebsd", "netbsd", "dragonfly"}
    method_type = "ip"

    def test(self) -> bool:
        return utils.check_command("arp")

    def get(self, arg: str) -> Optional[str]:
        regex = r"\(" + re.escape(arg) + r"\)\s+at\s+" + consts.MAC_RE_COLON + _MAC_END
        # -n: don't look up the name of the host, which can take a long time
        return utils.search(regex, utils.popen("arp", f"-n {arg}"))


class ArpOpenbsd(Method):
    """
    Use the ``arp`` command to find the MAC address of a host on OpenBSD.
    """

    platforms = {"openbsd"}
    method_type = "ip"

    _regex: Final[str] = r"[ ]+" + consts.MAC_RE_COLON

    def test(self) -> bool:
        return utils.check_command("arp")

    def get(self, arg: str) -> Optional[str]:
        return utils.search(re.escape(arg) + self._regex, utils.popen("arp", "-an"))


class NdpNeighbors(Method):
    """
    Use the ``ndp -an`` command to find the MAC address of an IPv6 host
    in the NDP neighbor cache on macOS, FreeBSD, NetBSD, OpenBSD and DragonFly BSD.

    A link-local address can include a zone, as the interface name (``fe80::1%en0``)
    or index (``fe80::1%2``).
    """

    platforms = {"darwin", "freebsd", "netbsd", "openbsd", "dragonfly"}
    method_type = "ip6"

    def test(self) -> bool:
        return utils.check_command("ndp")

    def get(self, arg: str) -> Optional[str]:
        if not arg:
            return None

        # Link-local addresses have the interface appended, e.g. "fe80::2%wm0".
        # Match it if it's part of the argument, or allow any interface if it isn't.
        ip, has_scope, scope = arg.partition("%")
        if scope.isdigit():
            # ndp shows interface names, so "fe80::2%1" has to be "fe80::2%wm0"
            try:
                scope = socket.if_indextoname(int(scope))
            except (OSError, OverflowError):
                pass
        regex = r"^" + re.escape(ip)
        regex += r"%" + re.escape(scope) if has_scope else r"(?:%\S+)?"

        # Columns: Neighbor, Linklayer Address, Netif, Expire, S, Flags
        # Incomplete entries have "(incomplete)" instead of a MAC, so they don't match.
        # macOS and DragonFly BSD leave out leading zeros, e.g. "2:0:5e:a:b:c".
        return utils.search(
            regex + r"[ \t]+" + consts.MAC_RE_SHORT + r"[ \t]",
            utils.popen("ndp", "-an"),
            flags=re.MULTILINE | re.IGNORECASE,
        )


class ArpVariousArgs(Method):
    """
    Use the ``arp`` command to find the MAC address of a host on various platforms.
    """

    platforms = {"linux", "darwin", "freebsd", "sunos", "other"}
    method_type = "ip"

    _regex_std: Final[str] = r"\)\s+at\s+" + consts.MAC_RE_COLON + _MAC_END
    _regex_darwin: Final[str] = r"\)\s+at\s+" + consts.MAC_RE_SHORT + _MAC_END
    _regex_table: Final[str] = r"[ \t]+\S+[ \t]+" + consts.MAC_RE_COLON + r"\s"

    # Possible arp arguments to try
    # Second element indicates whether to include IP as argument
    _args = (
        # -n: don't look up the names of hosts. That's a DNS request for each
        # lookup, and it can take a long time if the DNS server doesn't reply.
        ("-n", True),  # "arp -n 192.168.1.1"
        # Solaris "arp" only has -n with -a
        ("", True),  # "arp 192.168.1.1"
        # Linux
        # NOTE: "arp -an" was also used by uuid._arp_getnode() in CPython
        ("-an", False),  # "arp -an"
        ("-an", True),  # "arp -an 192.168.1.1"
        # Darwin, WSL, Linux distros???
        ("-a", False),  # "arp -a"
        ("-a", True),  # "arp -a 192.168.1.1"
    )

    # If arguments have been tested
    _args_tested: bool = False
    # arguments that worked
    _good_pair: tuple[str, bool] = ("", False)

    def test(self) -> bool:
        return utils.check_command("arp")

    def get(self, arg: str) -> Optional[str]:
        if not arg:
            return None

        # Ensure output from testing command on first call isn't wasted
        command_output = ""

        # Test which arguments are valid to the command
        # This will NOT test which regex is valid
        if not self._args_tested:
            for pair_to_test in self._args:
                try:
                    cmd_args = [pair_to_test[0]]

                    # if True, then include IP as a command argument
                    if pair_to_test[1]:
                        cmd_args.append(arg)

                    command_output = utils.popen("arp", " ".join(cmd_args))
                    self._good_pair = pair_to_test
                    break
                except CalledProcessError as ex:
                    if settings.DEBUG:
                        gvars.log.debug(
                            f"ArpVariousArgs pair test failed for "
                            f"({pair_to_test[0]}, {pair_to_test[1]}): {ex}"
                        )
            else:
                # if no valid argument pair was found, mark unusable
                self.unusable = True
                return None

            # Mark args as tested to prevent re-testing on subsequent calls
            self._args_tested = True

        # If tests aren't run (e.g. they ran previously), then run the good pair now
        if not command_output:
            # if True, then include IP as a command argument
            cmd_args = [self._good_pair[0]]

            if self._good_pair[1]:
                cmd_args.append(arg)

            command_output = utils.popen("arp", " ".join(cmd_args))

        # Do this here for testing reasons
        if consts.DARWIN or consts.SOLARIS:
            regex = r"\(" + re.escape(arg) + self._regex_darwin
        else:
            regex = r"\(" + re.escape(arg) + self._regex_std

        result = utils.search(regex, command_output)
        if result:
            return result

        # The Linux "arp" from net-tools prints a table instead, e.g. for "arp 10.0.2.2":
        #   Address                  HWtype  HWaddress           Flags Mask            Iface
        #   10.0.2.2                 ether   52:54:00:12:35:02   C                     eth0
        # Incomplete entries have "(incomplete)" instead of a MAC, so they don't match.
        return utils.search(
            r"^" + re.escape(arg) + self._regex_table, command_output, flags=re.MULTILINE
        )


class ArpExe(Method):
    """
    Query the Windows ARP table using ``arp.exe`` to find the MAC address of a remote host.
    This only works for IPv4, since the ARP table is IPv4-only.

    Microsoft Documentation: `arp <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/arp>`
    """

    platforms = {"windows", "wsl"}
    method_type = "ip4"

    def test(self) -> bool:
        # NOTE: specifying "arp.exe" instead of "arp" lets this work
        # seamlessly on WSL1 as well. On WSL2 it doesn't matter, since
        # it's basically just a Linux VM with some lipstick.
        return utils.check_command("arp.exe")

    def get(self, arg: str) -> Optional[str]:
        return utils.search(consts.MAC_RE_DASH, utils.popen("arp.exe", f"-a {arg}"))


class NetshNeighbors(Method):
    """
    Use ``netsh.exe`` to find the MAC address of a host in the Windows neighbor cache
    (the ARP table for IPv4, and the NDP neighbor cache for IPv6).

    Microsoft Documentation: `netsh <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh>`__
    """

    platforms = {"windows"}
    method_type = "ip"

    def test(self) -> bool:
        return utils.check_command("netsh.exe")

    def get(self, arg: str) -> Optional[str]:
        version = "ipv6" if ":" in arg else "ipv4"
        command_output = utils.popen("netsh.exe", f"int {version} show neigh")

        # Columns: Internet Address, Physical Address, Type
        mac = utils.search(
            r"^[ \t]*" + re.escape(arg) + r"[ \t]+" + consts.MAC_RE_DASH + r"[ \t]",
            command_output,
            flags=re.MULTILINE | re.IGNORECASE,
        )

        # Unreachable and incomplete entries don't have a MAC
        if mac == "00-00-00-00-00-00":
            return None

        return mac


class NetstatNetToMedia(Method):
    """
    Use ``netstat -p`` to find the MAC address of a host in the "Net to Media Table"
    (the ARP table for IPv4, and the NDP neighbor cache for IPv6) on Solaris and illumos.

    Unlike ``arp``, this works for IPv6, and doesn't fail when the host isn't in the table.
    It doesn't need root.

    A link-local IPv6 address can include a zone, as the interface name (``fe80::1%net0``)
    or index (``fe80::1%2``).

    illumos Documentation: `netstat <https://illumos.org/man/8/netstat>`__
    """

    platforms = {"sunos"}
    method_type = "ip"

    def test(self) -> bool:
        return utils.check_command("netstat")

    def get(self, arg: str) -> Optional[str]:
        family = "inet6" if ":" in arg else "inet"
        command_output = utils.popen("netstat", f"-pn -f {family}")

        # Link-local IPv6 addresses can have the interface appended (e.g. "fe80::1%net0").
        # The same address can be on more than one link (e.g. a router on each one),
        # so if it's there, only that interface's entries match.
        ip, _, zone = arg.partition("%")
        try:
            target = ip_address(ip)
        except ValueError:
            return None
        if zone.isdigit():
            # The table has interface names, so "fe80::1%2" has to be "fe80::1%net0"
            try:
                zone = socket.if_indextoname(int(zone))
            except (OSError, OverflowError):
                pass

        # The columns are different for IPv4 and IPv6, and the flags column for IPv4
        # is empty for most entries, so the number of fields varies:
        #   IPv4: Device, IP Address, Mask, Flags, Phys Addr
        #     net0   192.168.122.2        255.255.255.255          52:55:c0:a8:7a:02
        #   IPv6: If, Physical Address, Type, State, Destination/Mask
        #     net0  52:54:00:12:34:56  local   REACHABLE    fe80::5054:ff:fe12:3456
        # Unresolved IPv4 entries don't have a MAC, and incomplete
        # IPv6 entries have "00:00:00:00:00:00", so they're skipped.
        for line in command_output.splitlines():
            fields = line.split()
            if len(fields) < 2 or not (
                _is_same_ip(fields[1], target) or _is_same_ip(fields[-1], target)
            ):
                continue
            if zone and fields[0] != zone:
                continue
            for field in (fields[-1], fields[1]):
                if (
                    re.fullmatch(consts.MAC_RE_SHORT, field)
                    and utils.clean_mac(field) != "00:00:00:00:00:00"
                ):
                    return field

        return None


class ArpingHost(Method):
    """
    Use ``arping`` command to determine the MAC of a host
    on Linux and Darwin (MacOS).

    This method supports three variants of ``arping``:

    - "habets" arping by Thomas Habets
        (`GitHub <https://github.com/ThomasHabets/arping>`__)
        On Debian-based distros, ``apt install arping`` will install
        Habets arping.
    - "iputils" arping, from the
        `iputils-arping package <https://packages.debian.org/sid/iputils-arping>`__
    - "busybox" arping, included with BusyBox (a small executable "distro")
        (`further reading <https://boxmatrix.info/wiki/Property:arping>`__)

    BusyBox's arping quite similar to iputils-arping. The arguments for
    our purposes are the same, and the output is also the same.
    There's even a TODO in BusyBox's arping code referencing iputils arping.
    There are several differences:

    - The return code from bad arguments is 1, not 2 like for iputils-arping
    - The MAC address in output is lowercase (vs. uppercase in iputils-arping)

    This was a pain to obtain samples for busybox on Windows. I recommend
    using WSL and arping'ing the Docker gateway (for WSL2 distros).
    Note, it must be run as root using ``sudo busybox arping``.
    """

    platforms = {"linux", "darwin"}
    method_type = "ip4"
    network_request = True

    _is_iputils: bool = True
    _habets_args: Final[str] = "-r -C 1 -c 1"
    _iputils_args: Final[str] = "-f -c 1"

    def test(self) -> bool:
        return utils.check_command("arping")

    def get(self, arg: str) -> Optional[str]:
        # If busybox or iputils, this will just work, and if host ping fails,
        # then it'll exit with code 1 and this function will return None.
        #
        # If it's Habets, then it'll exit code 1 and have "invalid option"
        # and/or the help message in the output.
        # In the case of Habets, set self._is_iputils to False,
        # then re-try with Habets args.
        try:
            if self._is_iputils:
                command_output = utils.popen("arping", f"{self._iputils_args} {arg}")
                if command_output:
                    return utils.search(
                        rf" from {re.escape(arg)} \[({consts.MAC_RE_COLON})\]",
                        command_output,
                    )
            else:
                return self._call_habets(arg)
        except CalledProcessError as ex:
            if ex.output and self._is_iputils:
                if isinstance(ex.output, bytes):
                    output = ex.output.decode("utf-8", errors="replace").lower()
                else:
                    output = str(ex.output).lower()

                if "habets" in output or "invalid option" in output:
                    if settings.DEBUG:
                        gvars.log.debug("Falling back to Habets arping")
                    self._is_iputils = False
                    try:
                        return self._call_habets(arg)
                    except CalledProcessError:
                        pass

        return None

    def _call_habets(self, arg: str) -> Optional[str]:
        command_output = utils.popen("arping", f"{self._habets_args} {arg}")
        if command_output:
            return command_output.strip()
        else:
            return None


class CtypesHost(Method):
    """
    Uses ``SendARP`` from the Windows ``Iphlpapi`` to get the MAC address
    of a remote IPv4 host.

    .. note::
       This doesn't work with IPv6.

    Microsoft Documentation: `SendARP function (iphlpapi.h) <https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-sendarp>`__
    """

    platforms = {"windows"}
    method_type = "ip4"
    network_request = True

    def test(self) -> bool:
        try:
            return ctypes.windll.wsock32.inet_addr(b"127.0.0.1") > 0  # type: ignore[attr-defined,no-any-return]
        except Exception:
            return False

    def get(self, arg: str) -> Optional[str]:
        try:
            # Convert to bytes on Python 3+ (Fixes GitHub issue #7)
            inetaddr = ctypes.windll.wsock32.inet_addr(arg.encode())  # type: ignore[attr-defined]
            if inetaddr in (0, -1):
                raise Exception
        except Exception:
            # TODO: this assumes failure is due to arg being a hostname
            #   We should be explicit about only accepting ipv4 addresses
            #   and handle any hostname resolution in calling code
            hostip = socket.gethostbyname(arg)
            inetaddr = ctypes.windll.wsock32.inet_addr(hostip.encode())  # type: ignore[attr-defined]

        buffer = ctypes.c_buffer(6)
        addlen = ctypes.c_ulong(ctypes.sizeof(buffer))

        # https://docs.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-sendarp
        send_arp = ctypes.windll.Iphlpapi.SendARP  # type: ignore[attr-defined]
        if send_arp(inetaddr, 0, ctypes.byref(buffer), ctypes.byref(addlen)) != 0:
            return None

        # Convert binary data into a string.
        # buffer.raw is the contents as bytes. PyPy 3.11 (8.0+) doesn't accept the
        # ctypes array itself in struct.unpack().
        macaddr = ""
        for intval in struct.unpack("BBBBBB", buffer.raw):
            if intval > 15:
                replacestr = "0x"
            else:
                replacestr = "x"
            macaddr = "".join([macaddr, hex(intval).replace(replacestr, "")])

        return macaddr


class IpNeighborShow(Method):
    """
    Uses the ``ip neighbor show`` command to get the MAC address
    of a remote host.
    """

    platforms = {"linux", "other"}
    method_type = "ip"  # IPv6 and IPv4

    def test(self) -> bool:
        return utils.check_command("ip")

    def get(self, arg: str) -> Optional[str]:
        output = utils.popen("ip", f"neighbor show {arg}")
        if not output:
            return None

        try:
            # NOTE: the space prevents accidental matching of partial IPs
            return output.partition(arg + " ")[2].partition("lladdr")[2].strip().split()[0]
        except IndexError as ex:
            gvars.log.debug(f"IpNeighborShow failed with exception: {ex}")
            return None


class SysIfaceFile(Method):
    """
    Uses the contents of ``/sys/class/net/<iface>/address``
    to get the MAC address of a interface.
    """

    platforms = {"linux", "wsl"}
    method_type = "iface"

    _path: Final[str] = "/sys/class/net/"

    def test(self) -> bool:
        # Imperfect, but should work well enough
        return utils.check_path(self._path)

    def get(self, arg: str) -> Optional[str]:
        data = utils.read_file(self._path + arg + "/address")

        # NOTE: if "/sys/class/net/" exists, but interface file doesn't,
        # then that means the interface doesn't exist
        # Sometimes this can be empty or a single newline character
        return None if data is not None and len(data) < 17 else data


class LanscanIface(Method):
    """
    Uses the ``lanscan`` command to get the MAC address of a network interface on HP-UX.

    This is adopted from Python's :mod:`uuid` module's ``_lanscan_getnode`` function.
    """

    platforms = {"hp-ux"}
    method_type = "iface"

    def test(self) -> bool:
        return utils.check_command("lanscan")

    def get(self, arg: str) -> Optional[str]:
        if not arg:
            return None

        # -a: Display station addresses only. No headings.
        # -i: Display interface names only. No headings.
        output = utils.popen("lanscan", "-ai")
        if not output:
            return None

        # Find the line containing the interface name, e.g. "lan0"
        search_for = arg + " "  # space to prevent partial matches
        for line in output.splitlines():
            fields = line.split()
            if fields and search_for in line:
                # Extract MAC address from the line
                # The raw MAC will be something like "0x0012317D6209"
                # Turn that into a 12-character string, then add colons
                raw_mac = fields[0].replace("0x", "").strip()
                return ":".join(raw_mac[i : i + 2] for i in range(0, len(raw_mac), 2))

        return None


class DladmIface(Method):
    """
    Use the ``dladm`` command to get the MAC address of a network interface on
    Solaris 11 and illumos (e.g. OmniOS, OpenIndiana, SmartOS). Unlike ``ifconfig``,
    which only shows the MAC to root, this works for any user.

    The type of datalink is from ``dladm show-link``, and the MAC is from
    ``dladm show-phys -m`` for physical links (NICs), ``dladm show-vnic`` for
    virtual NICs (VNICs, which zones usually have), and ``dladm show-aggr -x`` for
    link aggregations. A VLAN has the MAC of the link it's on.

    Other types of datalinks (e.g. etherstubs and IP tunnels) don't have a MAC, and
    neither do IPMP groups (e.g. ``ipmp0``), which aren't datalinks, so they're
    :obj:`None`. ``ifconfig`` doesn't show a MAC for any of them either.

    Solaris 10's ``dladm`` doesn't have ``-o``, so this is marked unusable there.

    Documentation: `Oracle Solaris <https://docs.oracle.com/cd/E88353_01/html/E72487/dladm-8.html>`__,
    `illumos <https://illumos.org/man/8/dladm>`__
    """

    platforms = {"sunos"}
    method_type = "iface"

    def test(self) -> bool:
        return utils.check_command("dladm")

    def get(self, arg: str) -> Optional[str]:
        # The datalink of a logical interface (e.g. "net0:1") is the
        # physical interface's datalink (e.g. "net0")
        link = arg.partition(":")[0]
        if not link:
            return None

        try:
            links = utils.popen("dladm", "show-link -p -o link,class,over")
        except CalledProcessError as ex:
            gvars.log.debug(f"DladmIface failed, marking unusable: {ex}")
            self.unusable = True
            return None

        try:
            return self._get_link_mac(link, links)
        except CalledProcessError as ex:
            gvars.log.debug(f"DladmIface failed to get the MAC of '{link}': {ex}")
            return None

    @staticmethod
    def _get_link_mac(link: str, links: str) -> Optional[str]:
        # E.g. "net0:phys:", "vnic0:vnic:net0", "vlan5:vlan:net0",
        # and "aggr0:aggr:net0,net1" ("net0 net1" on Oracle Solaris)
        for line in links.splitlines():
            name, _, rest = line.partition(":")
            if name == link:
                link_class, _, over = rest.partition(":")
                break
        else:
            # E.g. "lo0" and IPMP groups aren't datalinks
            return None

        if link_class == "phys":
            # A NIC can have more than one MAC "slot", only the "primary" one is used
            output = utils.popen("dladm", "show-phys -m -p -o link,slot,address")
            return _parse_dladm(link, output, "primary")
        if link_class == "vnic":
            output = utils.popen("dladm", "show-vnic -p -o link,macaddress")
            return _parse_dladm(link, output)
        if link_class == "aggr":
            # The aggregation's own MAC is on the line without a port, the
            # other lines are the MACs of the links in it
            output = utils.popen("dladm", "show-aggr -x -p -o link,port,address")
            return _parse_dladm(link, output, "")
        if link_class == "vlan" and over and over != link:
            # A VLAN is on a NIC or an aggregation
            return DladmIface._get_link_mac(over, links)
        return None


def _parse_dladm(link: str, command_output: str, slot: Optional[str] = None) -> Optional[str]:
    """
    Get the MAC of a datalink from the parsable output of ``dladm`` (``-p -o link,...``),
    e.g. ``net0:primary:52\\:54\\:0\\:12\\:34\\:56``. The fields are separated by colons,
    and the colons in a MAC are escaped with a backslash. If ``slot`` isn't :obj:`None`,
    the second field has to be the same.
    """
    for line in command_output.splitlines():
        fields = [field.replace("\\:", ":") for field in re.split(r"(?<!\\):", line)]
        if len(fields) < 2 or fields[0] != link or (slot is not None and fields[1] != slot):
            continue
        if re.fullmatch(consts.MAC_RE_SHORT, fields[-1]):
            return fields[-1]
    return None


class FcntlIface(Method):
    """
    Uses :func:`fcntl.ioctl` to get the MAC address of a network
    interface on Linux (including WSL).
    """

    platforms = {"linux", "wsl"}
    method_type = "iface"

    def test(self) -> bool:
        try:
            import fcntl  # noqa: F401

            return True
        except Exception:  # Broad except to handle unknown effects
            return False

    def get(self, arg: str) -> Optional[str]:
        import fcntl

        encoded_arg = os.fsencode(arg)

        # Interface names are at most 15 bytes (IFNAMSIZ - 1). A longer name isn't one,
        # and would be cut off below.
        if len(encoded_arg) > 15:
            gvars.log.warning(
                f"FcntlIface: interface name '{arg}' is longer than 15 bytes, not looking it up"
            )
            return None

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            # 0x8927 = SIOCGIFHWADDR, get the hardware (MAC) address
            try:
                info = fcntl.ioctl(s.fileno(), 0x8927, struct.pack("256s", encoded_arg[:15]))
            except OSError as ex:
                # The interface doesn't exist. That's not a problem with the method,
                # so it isn't raised, which would mark the method unusable.
                if ex.errno == errno.ENODEV:
                    gvars.log.debug(f"FcntlIface failed for '{arg}': {ex}")
                    return None
                raise

        return ":".join(f"{byte:02x}" for byte in info[18:24])


class GetmacExe(Method):
    """
    Uses Windows-builtin ``getmac.exe`` to get a interface's MAC address.

    The interface can be the connection name (e.g. ``Ethernet 2``) or the network
    adapter (e.g. ``Intel(R) Ethernet Connection I217-V``). Case is ignored, like on Windows.

    Microsoft Documentation: `getmac <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/getmac>`__
    """

    platforms = {"windows"}
    method_type = "iface"

    def test(self) -> bool:
        # NOTE: the scripts from this library (getmac) are excluded from the
        # path used for checking variables, in getmac.getmac.PATH (defined
        # at the top of this file). Otherwise, this would get messy quickly :)
        return utils.check_command("getmac.exe")

    def get(self, arg: str) -> Optional[str]:
        try:
            # /NH: Suppresses table headers
            # /V:  Verbose, adds the connection name and network adapter
            # /FO CSV: The table format cuts names off at 15 characters  # codespell:ignore fo
            command_output = utils.popen("getmac.exe", "/NH /V /FO CSV")  # codespell:ignore fo
        except CalledProcessError as ex:
            # This shouldn't cause an exception if it's valid command
            gvars.log.error(f"getmac.exe failed, marking unusable. Exception: {ex}")
            self.unusable = True
            return None

        # Columns: Connection Name, Network Adapter, Physical Address, Transport Name
        # The csv module raises an error for NUL characters before Python 3.11
        lines = command_output.replace("\0", "").splitlines()
        try:
            rows = [row for row in csv.reader(lines) if len(row) >= 3]
        except csv.Error as ex:
            gvars.log.debug(f"Failed to parse the output of getmac.exe: {ex}")
            return None
        name = arg.casefold()

        # Connection names first, since a connection could be named after another adapter
        for column in (0, 1):
            for row in rows:
                if row[column].strip().casefold() == name:
                    # Adapters without a MAC have e.g. "N/A" or "Disabled" instead
                    return utils.search(consts.MAC_RE_DASH, row[2])

        return None


class IpconfigExe(Method):
    """
    Uses ``ipconfig.exe`` to find interface MAC addresses on Windows.

    This is generally pretty reliable and works across a wide array of
    versions and releases. I'm not sure if it works pre-XP though.

    The interface can be the adapter name (e.g. ``Ethernet 3``) or its description
    (e.g. ``Intel(R) Ethernet Connection I217-V``). Case is ignored, like on Windows.

    .. note::
       Adapter names are only found in English output, since the headers are
       translated (e.g. "Ethernet adapter Ethernet 3:" is "Carte Ethernet Ethernet 3 :"
       in French). Descriptions are found if the label is "Description".
       The MAC is found in any language.

    Microsoft Documentation: `ipconfig <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/ipconfig>`__
    """

    platforms = {"windows"}
    method_type = "iface"

    # The "Physical Address" label is translated, so match the value instead. It's the
    # only value that's exactly 6 bytes: the DHCPv6 client DUID is longer, and the 8-byte
    # addresses of tunnel adapters aren't MACs.
    _mac_regex: Final[str] = r"^[^:\r\n]*:[ \t]*" + consts.MAC_RE_DASH + r"[ \t\r]*$"
    _description_regex: Final[str] = r"^\s*Description[ .]*:[ \t]*(.*?)[ \t\r]*$"

    def test(self) -> bool:
        return utils.check_command("ipconfig.exe")

    def get(self, arg: str) -> Optional[str]:
        command_output = utils.popen("ipconfig.exe", "/all")
        name = arg.casefold()

        # Each adapter's section starts with a line that isn't indented, e.g.
        # "Ethernet adapter Ethernet 3:", followed by its indented details
        sections = [
            (header.strip().rstrip(":").rstrip(), details)
            for header, _, details in (
                section.partition("\n") for section in re.split(r"\n(?=\S)", command_output)
            )
        ]

        # Adapter names first, then descriptions
        for header, details in sections:
            if header.casefold().partition(" adapter ")[2] == name:
                return self._find_mac(details)

        for _, details in sections:
            description = utils.search(self._description_regex, details, flags=re.MULTILINE)
            if description and description.casefold() == name:
                return self._find_mac(details)

        return None

    def _find_mac(self, details: str) -> Optional[str]:
        """
        The MAC in an adapter's section. The first lines of a section are the media
        state (if it's disconnected) and the DNS suffix of the connection, which is
        set by the network (DHCP) and could be text that looks like a MAC. The MAC
        comes after those, so a match there is only used if there's no other.
        """
        lines = [line for line in details.splitlines() if line.strip()]
        matches = [
            (index, mac)
            for index, mac in (
                (index, utils.search(self._mac_regex, line)) for index, line in enumerate(lines)
            )
            if mac
        ]
        for index, mac in matches:
            if index >= 2:
                return mac
        return matches[0][1] if matches else None


class WmicExe(Method):
    """
    Use ``wmic.exe`` on Windows to find the MAC address of a network interface.

    Microsoft Documentation: `wmic <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/wmic>`__

    .. warning::
       WMIC is deprecated as of Windows 10 21H1. This method may not work on
       Windows 11 and may stop working at some point on Windows 10 (unlikely,
       but possible).
    """

    platforms = {"windows"}
    method_type = "iface"

    def test(self) -> bool:
        return utils.check_command("wmic.exe")

    def get(self, arg: str) -> Optional[str]:
        command_output = utils.popen(
            "wmic.exe",
            f'nic where "NetConnectionID = \'{arg}\'" get "MACAddress" /value',
        )

        # Negative: "No Instance(s) Available"
        # Positive: "MACAddress=00:FF:E7:78:95:A0"
        # NOTE: .partition() always returns 3 parts,
        # therefore it won't cause an IndexError
        return command_output.strip().partition("=")[2]


class DarwinNetworksetupIface(Method):
    """
    Use ``networksetup`` on MacOS (Darwin) to get the MAC address of a specific interface.

    I think that this is or was a BSD utility, but I haven't seen it on other BSDs
    (FreeBSD, OpenBSD, etc.). So, I'm treating it as a Darwin-specific utility
    until further notice. If you know otherwise, please open a PR :)

    If the command is present, it should always work, though naturally that is contingent
    upon the whims of Apple in newer MacOS releases.

    It only knows about hardware ports (e.g. ``en0``), not other interfaces such as VPN
    tunnels (``utun0``) or ``awdl0``, even if they have a MAC.

    Man page: `networksetup (8) <https://www.manpagez.com/man/8/networksetup/>`__
    """

    platforms = {"darwin"}
    method_type = "iface"

    def test(self) -> bool:
        return utils.check_command("networksetup")

    def get(self, arg: str) -> Optional[str]:
        try:
            command_output = utils.popen("networksetup", f"-getmacaddress {arg}")
        except CalledProcessError as ex:
            # Exit code 4 is networksetup's error for an invalid argument (it isn't
            # documented, but see https://github.com/meow-rs/meow-rs/pull/698). Here,
            # that's an interface that isn't a hardware port, like a VPN tunnel ("utun0",
            # see GitHub issue #91). That's not a problem with the method, so it isn't
            # raised, which would mark the method unusable.
            if ex.returncode == 4:
                return None
            raise
        return utils.search(consts.MAC_RE_COLON, command_output)


_IFCONFIG_MAC_END: Final[str] = _MAC_END

# This only took 15-20 hours of throwing my brain against a wall multiple times
# over the span of 1-2 years to figure out. It works for almost all conceivable
# output from "ifconfig", and probably netstat too. It can probably be made more
# efficient by someone who actually knows how to write regex.
# [: ]\s?(?:flags=|\s)(?:[^\n]|\n(?=\s))*?(?:(?:\w+[: ]\s?flags=)|\s(?:ether|address|HWaddr|hwaddr|lladdr)[ :]?\s?([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})(?!:?[0-9a-fA-F]))  # noqa: E501
IFCONFIG_REGEX: Final[str] = (
    r"[: ]\s?(?:flags=|\s)"
    # Stay within this interface. Its other lines are indented, so a line
    # that isn't is the next interface, and its MAC must not be matched.
    r"(?:[^\n]|\n(?=\s))*?(?:"
    r"(?:\w+[: ]\s?flags=)|"  # Prevent interfaces w/o a MAC from matching
    # The label of the MAC. It starts a line, apart from "HWaddr" (old Linux ifconfig),
    # which is on the same line as the name of the interface. Anywhere else, it's part
    # of some other text, like the name of a Wi-Fi network or a description.
    r"(?:\n[ \t]+(?:ether|address|lladdr)|\s(?:HWaddr|hwaddr))[ :]?\s?"
    # Match the MAC. Octets can be a single digit, e.g. "0:c:29:c1:70:2a" on Solaris.
    r"([0-9a-fA-F]{1,2}(?::[0-9a-fA-F]{1,2}){5})" + _IFCONFIG_MAC_END + r")"
)


def _parse_ifconfig(iface: str, command_output: str) -> Optional[str]:
    if not iface or not command_output:
        return None

    # Sanity check on input e.g. if user does "eth0:" as argument
    iface = iface.strip(":")

    # "(?:^|\s)": prevent an input of "h0" from matching on "eth0"
    search_re = r"(?:^|\s)" + re.escape(iface) + IFCONFIG_REGEX

    return utils.search(search_re, command_output, flags=re.DOTALL)


class IfconfigWithIfaceArg(Method):
    """
    ``ifconfig`` command with the interface name as an argument
    (e.g. ``ifconfig eth0``) to determine MAC address of an interface.
    """

    platforms = {"linux", "wsl", "freebsd", "openbsd", "netbsd", "dragonfly", "sunos", "other"}
    method_type = "iface"

    def test(self) -> bool:
        return utils.check_command("ifconfig")

    def get(self, arg: str) -> Optional[str]:
        try:
            command_output = utils.popen("ifconfig", arg)
        except CalledProcessError as err:
            # Return code of 1 means interface doesn't exist
            if err.returncode == 1:
                return None
            else:
                raise err  # this will cause another method to be used

        return _parse_ifconfig(arg, command_output)


# TODO: combine this with IfconfigWithArg/IfconfigNoArg
#       (need to do live testing on Darwin)
class IfconfigEther(Method):
    """
    Determine interface MAC using ``ifconfig`` command
    on Darwin (MacOS) systems.
    """

    platforms = {"darwin"}
    method_type = "iface"

    _tested_arg: bool = False
    _iface_arg: bool = False

    def test(self) -> bool:
        return utils.check_command("ifconfig")

    def get(self, arg: str) -> Optional[str]:
        # Use "ifconfig <arg>", unless it's known that this version of "ifconfig"
        # doesn't accept an interface argument
        if self._iface_arg or not self._tested_arg:
            try:
                command_output = utils.popen("ifconfig", arg)
            except CalledProcessError:
                # The interface doesn't exist, or the argument isn't accepted
                if self._iface_arg:
                    return None
            else:
                self._tested_arg = True
                self._iface_arg = True
                return _parse_ifconfig(arg, command_output)

        mac = _parse_ifconfig(arg, utils.popen("ifconfig", ""))

        # "ifconfig <arg>" failed, but the interface exists, so the argument isn't accepted.
        # If it doesn't exist, this is checked again on the next lookup.
        if mac and not self._tested_arg:
            self._tested_arg = True
            self._iface_arg = False

        return mac


# TODO: create new methods, IfconfigNoArgs and IfconfigVariousArgs
# TODO: unit tests
class IfconfigOther(Method):
    """
    Wild 'Shot in the Dark' attempt at using ``ifconfig``
    to get interface MAC on unknown platforms.
    """

    platforms = {"linux", "other"}
    method_type = "iface"
    # "-av": Tru64 system?
    _args = (
        ("", (r"(?::| ).*?\sether\s", r"(?::| ).*?\sHWaddr\s")),
        ("-a", r".*?HWaddr\s"),
        ("-v", r".*?HWaddr\s"),
        ("-av", r".*?Ether\s"),
    )
    _args_tested: bool = False
    _good_pair: list[Union[str, tuple[str, str]]] = []

    def test(self) -> bool:
        return utils.check_command("ifconfig")

    def get(self, arg: str) -> Optional[str]:
        if not arg:
            return None

        # Cache output from testing command so first call isn't wasted
        command_output = ""

        # Test which arguments are valid to the command
        if not self._args_tested:
            for pair_to_test in self._args:
                try:
                    command_output = utils.popen("ifconfig", pair_to_test[0])
                    self._good_pair = list(pair_to_test)
                    if isinstance(self._good_pair[1], str):
                        self._good_pair[1] += consts.MAC_RE_COLON + _IFCONFIG_MAC_END
                    break
                except CalledProcessError as ex:
                    if settings.DEBUG:
                        gvars.log.debug(
                            f"IfconfigOther pair test failed for "
                            f"({pair_to_test[0]}, {pair_to_test[1]}): {ex}"
                        )

            if not self._good_pair:
                self.unusable = True
                return None

            self._args_tested = True

        if not command_output and isinstance(self._good_pair[0], str):
            command_output = utils.popen("ifconfig", self._good_pair[0])

        # Handle the two possible search terms
        if isinstance(self._good_pair[1], tuple):
            for term in self._good_pair[1]:
                regex = term + consts.MAC_RE_COLON + _IFCONFIG_MAC_END
                result = utils.search(re.escape(arg) + regex, command_output)

                if result:
                    # changes type from tuple to str, so the else statement
                    # will be hit on the next call to this method
                    self._good_pair[1] = regex
                    return result
            return None
        else:
            return utils.search(re.escape(arg) + self._good_pair[1], command_output)


class NetstatIface(Method):
    """
    Determines interface MAC using the ``netstat`` command.
    """

    platforms = {"linux", "wsl", "other"}
    method_type = "iface"

    def test(self) -> bool:
        return utils.check_command("netstat")

    def get(self, arg: str) -> Optional[str]:
        # NOTE: netstat and ifconfig pull from the same kernel source and
        # therefore have the same output format on the same platform.
        command_output = utils.popen("netstat", "-iae")
        if not command_output:
            gvars.log.warning("no netstat output, marking unusable")
            self.unusable = True
            return None

        return _parse_ifconfig(arg, command_output)


# TODO: Add to IpLinkIface
# TODO: New method for "ip addr"? (this would be useful for CentOS and others as a fallback)
# (r"state UP.*\n.*ether " + consts.MAC_RE_COLON, 0, "ip", ["link","addr"]),
# (r"wlan.*\n.*ether " + consts.MAC_RE_COLON, 0, "ip", ["link","addr"]),
# (r"ether " + consts.MAC_RE_COLON, 0, "ip", ["link","addr"]),
# _regexes = (
#     r".*\n.*link/ether " + consts.MAC_RE_COLON,
#     # Android 6.0.1+ (and likely other platforms as well)
#     r"state UP.*\n.*ether " + consts.MAC_RE_COLON,
#     r"wlan.*\n.*ether " + consts.MAC_RE_COLON,
#     r"ether " + consts.MAC_RE_COLON,
# )  # type: Tuple[str, str, str, str]


class IpLinkIface(Method):
    """
    Determines interface MAC using the ``ip link`` command.
    """

    platforms = {"linux", "wsl", "android", "other"}
    method_type = "iface"

    _regex: Final[str] = r".*\n.*link/ether " + consts.MAC_RE_COLON
    _tested_arg: bool = False
    _iface_arg: bool = False

    def test(self) -> bool:
        return utils.check_command("ip")

    def get(self, arg: str) -> Optional[str]:
        # Check if this version of "ip link" accepts an interface argument
        # Not accepting one is a quirk of older versions of 'iproute2'
        # TODO: is it "ip link <arg>" on some platforms and "ip link show <arg>" on others?
        command_output = ""

        if not self._tested_arg:
            try:
                command_output = utils.popen("ip", "link show " + arg)
                self._iface_arg = True
            except CalledProcessError as err:
                # Output: 'Command "eth0" is unknown, try "ip link help"'
                if err.returncode != 255:
                    raise err
            self._tested_arg = True

        if self._iface_arg:
            if not command_output:  # Don't repeat work on first run
                command_output = utils.popen("ip", "link show " + arg)
            return utils.search(re.escape(arg) + self._regex, command_output)
        else:
            # TODO: improve this regex to not need extra portion for no arg
            # "(?:^|\s)": prevent an input of "h0" from matching on "eth0"
            command_output = utils.popen("ip", "link")
            return utils.search(r"(?:^|\s)" + re.escape(arg) + r":" + self._regex, command_output)


class DefaultIfaceLinuxRouteFile(Method):
    """
    Determine the default interface by parsing the ``/proc/net/route`` file
    on Linux-based platforms (including WSL).

    This is the same source as the ``route`` command, however it's much
    faster to read this file than to call ``route``. If it fails for whatever
    reason, we can fall back on the system commands (e.g for a platform that
    has a route command, but doesn't use ``/proc``, such as BSD-based platforms).
    """

    platforms = {"linux", "wsl"}
    method_type = "default_iface"

    _path: Final[str] = "/proc/net/route"

    def test(self) -> bool:
        return utils.check_path(self._path)

    # Route flags, from include/uapi/linux/route.h
    _RTF_UP: Final[int] = 0x0001
    _RTF_REJECT: Final[int] = 0x0200

    def _is_default(self, fields: list[str]) -> bool:
        """
        If a route to ``00000000`` is a usable default route. Routes like ``0.0.0.0/1``
        (used by VPNs such as OpenVPN, to override the default route without replacing it)
        have a mask that isn't ``00000000``. Unreachable, prohibit and blackhole routes don't
        have an interface (``*``), and unreachable and prohibit routes have the reject flag.
        """
        if fields[0] == "*":
            return False
        # Columns: Iface, Destination, Gateway, Flags, RefCnt, Use, Metric, Mask, ...
        try:
            if len(fields) > 3:
                flags = int(fields[3], 16)
                if not flags & self._RTF_UP or flags & self._RTF_REJECT:
                    return False
        except ValueError:
            return False
        return len(fields) <= 7 or fields[7] == "00000000"

    def get(self, arg: str = "") -> Optional[str]:  # noqa: ARG002
        data = utils.read_file(self._path)

        if data is not None and len(data) > 1:
            for line in data.splitlines()[1:]:
                # Some have tab separators, some have spaces. Skip lines without
                # an interface name and a destination, instead of failing.
                fields = line.split()
                if len(fields) >= 2 and fields[1] == "00000000" and self._is_default(fields):
                    return fields[0]

            if settings.DEBUG:
                gvars.log.debug(
                    "Failed to find default interface in data from "
                    f"'{self._path}', no destination of '00000000' was found"
                )
        elif settings.DEBUG:
            gvars.log.warning(f"No data from {self._path}")

        return None


class DefaultIfaceRouteCommand(Method):
    """
    Determine default interface using the ``route -n`` command.
    """

    platforms = {"linux", "wsl", "other"}
    method_type = "default_iface"

    def test(self) -> bool:
        return utils.check_command("route")

    def get(self, arg: str = "") -> Optional[str]:
        output = utils.popen("route", "-n")

        try:
            return (
                output.partition("0.0.0.0")[2]  # noqa: S104
                .partition("\n")[0]
                .split()[-1]
            )
        except IndexError as ex:
            # index errors means no default route in output?
            gvars.log.debug(f"DefaultIfaceRouteCommand failed for {arg}: {ex}")
            return None


class DefaultIfaceRouteGetCommand(Method):
    """
    Determine default interface using the ``route -n get default`` command
    on BSD-based platforms, including Darwin (MacOS), and on Solaris and illumos.

    ``-n`` skips the reverse DNS lookup of the gateway, which can be slow or
    hang until the command times out when DNS is unreachable.
    """

    platforms = {"darwin", "freebsd", "netbsd", "dragonfly", "sunos", "other"}
    method_type = "default_iface"

    def test(self) -> bool:
        return utils.check_command("route")

    def get(self, arg: str = "") -> Optional[str]:
        output = utils.popen("route", "-n get default")

        if not output:
            return None

        try:
            return output.partition("interface: ")[2].strip().split()[0].strip()
        except IndexError as ex:
            gvars.log.debug(f"DefaultIfaceRouteCommand failed for {arg}: {ex}")
            return None


class DefaultIfaceIpRoute(Method):
    """
    Determine the default interface using the ``ip route`` command.
    """

    # NOTE: this is slightly faster than "route" since
    # there is less output than "route -n"
    platforms = {"linux", "wsl", "other"}
    method_type = "default_iface"

    def test(self) -> bool:
        return utils.check_command("ip")

    def get(self, arg: str = "") -> Optional[str]:  # noqa: ARG002
        output = utils.popen("ip", "route list 0/0")

        if not output:
            if settings.DEBUG:
                gvars.log.debug("DefaultIfaceIpRoute failed: no output")
            return None

        # Use the interface name after "dev". The fields after it vary, e.g.
        # "proto dhcp ...", "onlink" or nothing at all, so don't rely on them.
        return utils.search(r"\bdev\s+(\S+)", output)


class DefaultIfaceOpenBsd(Method):
    """
    Determine the default interface on OpenBSD using the ``route`` command.

    The full command is ``route -nq show -inet -gateway -priority 1``.
    """

    platforms = {"openbsd"}
    method_type = "default_iface"

    def test(self) -> bool:
        return utils.check_command("route")

    def get(self, arg: str = "") -> Optional[str]:  # noqa: ARG002
        output = utils.popen("route", "-nq show -inet -gateway -priority 1")
        return output.partition("127.0.0.1")[0].strip().rpartition(" ")[2]


class DefaultIfaceFreeBsd(Method):
    """
    Determine the default interface on FreeBSD using the ``netstat`` command.

    The full command is ``netstat -rn``. ``-n`` skips the DNS lookups of every
    address in the routing table. This is the fallback if ``route`` fails.
    """

    platforms = {"freebsd"}
    method_type = "default_iface"

    def test(self) -> bool:
        return utils.check_command("netstat")

    def get(self, arg: str = "") -> Optional[str]:  # noqa: ARG002
        output = utils.popen("netstat", "-rn")
        return utils.search(r"default[ ]+\S+[ ]+\S+[ ]+(\S+)[\r\n]+", output)


class DefaultIfaceNetsh(Method):
    """
    Use ``netsh.exe`` to find the default interface on Windows:
    the interface of the IPv4 default route (``0.0.0.0/0``) with the lowest metric.

    Microsoft Documentation: `netsh <https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh>`__
    """

    platforms = {"windows"}
    method_type = "default_iface"

    # Columns: Publish, Type, Met, Prefix, Idx, Gateway/Interface Name
    _regex: Final[str] = (
        r"^[ \t]*\S+[ \t]+\S+[ \t]+(\d+)[ \t]+(\S+)[ \t]+(\d+)[ \t]+(.+?)[ \t\r]*$"
    )

    def test(self) -> bool:
        return utils.check_command("netsh.exe")

    def get(self, arg: str = "") -> Optional[str]:  # noqa: ARG002
        command_output = utils.popen("netsh.exe", "int ipv4 show route")
        routes: list[tuple[str, str, str, str]] = re.findall(
            self._regex, command_output, flags=re.MULTILINE
        )

        # Default routes, lowest metric first
        # A metric is a 32-bit number. Longer isn't one, and int() refuses very long numbers.
        default_routes = sorted(
            (route for route in routes if route[1] == "0.0.0.0/0" and len(route[0]) <= 10),
            key=lambda r: int(r[0]),
        )

        # A default route through a gateway shows the gateway's IP instead of the
        # interface name, so the name comes from another route on the same interface
        # (the same "Idx"), such as the route for its subnet.
        for _, _, default_idx, _ in default_routes:
            for _, _, idx, name in routes:
                if idx == default_idx and not _is_ip_address(name):
                    return name

        return None


def _is_ip_address(text: str) -> bool:
    try:
        ip_address(text)
    except ValueError:
        return False
    return True


def _is_same_ip(text: str, target: Union[IPv4Address, IPv6Address]) -> bool:
    """If ``text`` is the IP address ``target``, ignoring a prefix length (e.g. ``/128``)."""
    try:
        return ip_address(text.partition("/")[0]) == target
    except ValueError:
        return False


# TODO: order methods by effectiveness/reliability
#   Use a class attribute maybe? e.g. "score", then sort by score in cache
METHODS: list[type[Method]] = [
    # NOTE: CtypesHost is faster than ArpExe because of sub-process startup times :)
    CtypesHost,
    ArpFile,
    ArpingHost,
    SysIfaceFile,
    FcntlIface,
    LanscanIface,
    DladmIface,
    GetmacExe,
    IpconfigExe,
    WmicExe,
    ArpExe,
    NetshNeighbors,
    NetstatNetToMedia,
    DarwinNetworksetupIface,
    NdpNeighbors,
    ArpFreebsd,
    ArpOpenbsd,
    IfconfigWithIfaceArg,
    IfconfigEther,
    IfconfigOther,
    IpLinkIface,
    NetstatIface,
    IpNeighborShow,
    ArpVariousArgs,
    DefaultIfaceLinuxRouteFile,
    DefaultIfaceIpRoute,
    DefaultIfaceRouteCommand,
    DefaultIfaceRouteGetCommand,
    DefaultIfaceOpenBsd,
    DefaultIfaceFreeBsd,
    DefaultIfaceNetsh,
]
"""
All of the methods getmac knows about, in the order they're tried.

For each lookup type, the first method that passes its test is the primary
method, and the rest are fallbacks, in this order. The goal is to put them in
order of:

- Platform and version
- Performance (a file read before a command)
- Reliability (how well I know the command works)
"""

# TODO: move to gvars class? gotta love import loops with type annotations.
#   Use deferred annotations/string annotations.
METHOD_CACHE: dict[str, Optional[Method]] = {
    "ip4": None,
    "ip6": None,
    "iface": None,
    "default_iface": None,
}
"""
Primary method to use for a given method type
"""


# TODO: move to gvars class?
FALLBACK_CACHE: dict[str, list[Method]] = {
    "ip4": [],
    "ip6": [],
    "iface": [],
    "default_iface": [],
}
"""
The methods that passed their test but weren't chosen as the primary method,
in the order they appear in :data:`~getmac.getmac.METHODS`
"""


def get_method_by_name(method_name: str) -> Optional[type[Method]]:
    """
    Get a :class:`~getmac.getmac.Method` class from :data:`~getmac.getmac.METHODS` by name.

    The name is matched ignoring case. This is how
    :attr:`~getmac.variables.Settings.FORCE_METHOD` finds its method.

    Args:
        method_name: name of the method class, e.g. ``"IpNeighborShow"``

    Returns:
        The method *class* (not an instance), or :obj:`None` if there isn't one with that name
    """
    for method in METHODS:
        if method.__name__.lower() == method_name.lower():
            return method

    return None


def get_instance_from_cache(method_type: str, method_name: str) -> Optional[Method]:
    """
    Get the cached instance of a named :class:`~getmac.getmac.Method`.

    :data:`~getmac.getmac.METHOD_CACHE` is checked first, and if that fails,
    then any entries in :data:`~getmac.getmac.FALLBACK_CACHE` are checked.
    If both fail, :obj:`None` is returned.

    Args:
        method_type: what cache should be checked.
            Allowed values are:  ``ip4`` | ``ip6`` | ``iface`` | ``default_iface``
        method_name: name of the method class to look for. It has to match exactly,
            including case (see :func:`get_method_by_name` for a lookup that doesn't care)

    Returns:
        The cached method, or :obj:`None` if the method was not found
    """

    if str(METHOD_CACHE[method_type]) == method_name:
        return METHOD_CACHE[method_type]

    for f_meth in FALLBACK_CACHE[method_type]:
        if str(f_meth) == method_name:
            return f_meth

    return None


def _swap_method_fallback(method_type: str, swap_with: str) -> bool:
    if str(METHOD_CACHE[method_type]) == swap_with:
        return True

    found: Optional[Method] = None
    for f_meth in FALLBACK_CACHE[method_type]:
        if str(f_meth) == swap_with:
            found = f_meth
            break

    if not found:
        return False

    curr = METHOD_CACHE[method_type]
    FALLBACK_CACHE[method_type].remove(found)
    METHOD_CACHE[method_type] = found
    FALLBACK_CACHE[method_type].insert(0, curr)  # type: ignore[arg-type]

    return True


def initialize_method_cache(method_type: str, network_request: bool = True) -> bool:
    """
    Initialize the method cache for the given method type.

    Args:
        method_type: method type to initialize the cache for.
            Allowed values are:  ``ip4`` | ``ip6`` | ``iface`` | ``default_iface``
        network_request: if methods that make network requests should be included
            (those methods that have the attribute ``network_request`` set to :obj:`True`)

    Returns:
        If the cache was initialized successfully

    Raises:
        RuntimeError: if no valid methods were found for the given method type
            and the system's platform (or user-defined override platform), or
            if all matching methods failed to test.
    """
    if METHOD_CACHE.get(method_type):
        if settings.DEBUG:
            gvars.log.debug(f"Method cache already initialized for method type '{method_type}'")
        return True

    gvars.log.debug(f"Initializing '{method_type}' method cache (platform: '{consts.PLATFORM}')")

    # Platform identifiers are lowercase, but allow values like "Darwin" from platform.system()
    override_platform = (settings.OVERRIDE_PLATFORM or "").strip().lower()

    if override_platform:
        gvars.log.warning(
            f"Platform override is set, using '{override_platform}' as platform "
            f"instead of detected platform '{consts.PLATFORM}'"
        )
        platform = override_platform
    else:
        platform = consts.PLATFORM

    if settings.DEBUG >= 4:
        meth_strs = ", ".join(m.__name__ for m in METHODS)
        gvars.log.debug(f"{len(METHODS)} methods available: {meth_strs}")

    # Filter methods by the type of MAC we're looking for, such as "ip"
    # for remote host methods or "iface" for local interface methods.
    type_methods: list[type[Method]] = [
        method
        for method in METHODS
        if (method.method_type != "ip" and method.method_type == method_type)
        # Methods with a type of "ip" can handle both IPv4 and IPv6
        or (method.method_type == "ip" and method_type in ["ip4", "ip6"])
    ]

    if not type_methods:
        raise RuntimeError(f"No valid methods matching MAC type '{method_type}'")

    if settings.DEBUG >= 2:
        type_strs = ", ".join(tm.__name__ for tm in type_methods)
        gvars.log.debug(
            f"{len(type_methods)} type-filtered methods for '{method_type}': {type_strs}"
        )

    # Filter methods by the platform we're running on
    platform_methods: list[type[Method]] = [
        method for method in type_methods if platform in method.platforms
    ]

    if not platform_methods:
        # If there isn't a method for the current platform,
        # then fallback to the generic platform "other".
        warn_msg = (
            f"No methods for platform '{platform}'! "
            "Your system may not be supported. "
            "Falling back to platform 'other'."
        )
        gvars.log.warning(warn_msg)
        warnings.warn(warn_msg, RuntimeWarning, stacklevel=2)
        platform_methods = [method for method in type_methods if "other" in method.platforms]

    if settings.DEBUG >= 2:
        plat_strs = ", ".join(pm.__name__ for pm in platform_methods)
        gvars.log.debug(
            f"{len(platform_methods)} platform-filtered methods for '{platform}' "
            f"(method_type='{method_type}'): {plat_strs}"
        )

    if not platform_methods:
        raise RuntimeError(
            f"No valid methods found for MAC type '{method_type}' and platform '{platform}'"
        )

    filtered_methods: list[type[Method]] = platform_methods

    # If network_request is False, then remove any methods that have network_request=True
    if not network_request:
        filtered_methods = [m for m in platform_methods if not m.network_request]

    # Determine which methods work on the current system
    tested_methods: list[Method] = []

    for method_class in filtered_methods:
        method_instance: Method = method_class()
        try:
            test_result = method_instance.test()
        except Exception:
            test_result = False
        if test_result:
            tested_methods.append(method_instance)
            # First successful test goes in the cache
            if not METHOD_CACHE[method_type]:
                METHOD_CACHE[method_type] = method_instance
        elif settings.DEBUG:
            gvars.log.debug(f"Test failed for method '{method_instance!s}'")

    if not tested_methods:
        names = ", ".join(m.__name__ for m in filtered_methods)
        raise RuntimeError(
            f"All {len(filtered_methods)} '{method_type}' methods failed to test! The "
            f"commands or files they use may be missing or not accessible ({names})"
        )

    if settings.DEBUG >= 2:
        tested_strs = ", ".join(str(ts) for ts in tested_methods)
        gvars.log.debug(f"{len(tested_methods)} tested methods for '{method_type}': {tested_strs}")

    # The cache was empty, so the first tested method is the active method in METHOD_CACHE.
    # The rest of the tested methods are the fallbacks.
    FALLBACK_CACHE[method_type] = tested_methods[1:]

    if settings.DEBUG:
        gvars.log.debug(
            "Current method cache: %s",
            str({k: str(v) for k, v in METHOD_CACHE.items()}),
        )
        gvars.log.debug(
            "Current fallback cache: %s",
            str({k: str(v) for k, v in FALLBACK_CACHE.items()}),
        )
    gvars.log.debug(f"Finished initializing '{method_type}' method cache")

    return True


def _remove_unusable(method: Method, method_type: str) -> Optional[Method]:
    if method is METHOD_CACHE[method_type]:
        if not FALLBACK_CACHE[method_type]:
            gvars.log.warning(f"No fallback method for unusable method '{method!s}'!")
            METHOD_CACHE[method_type] = None
        else:
            METHOD_CACHE[method_type] = FALLBACK_CACHE[method_type].pop(0)
            gvars.log.warning(
                f"Falling back to '{METHOD_CACHE[method_type]!s}' for unusable method '{method!s}'"
            )
    elif method in FALLBACK_CACHE[method_type]:
        # E.g. ArpFile, which get_mac_address() uses before the cached method
        FALLBACK_CACHE[method_type].remove(method)
        gvars.log.warning(f"Removed unusable fallback method '{method!s}'")

    return METHOD_CACHE[method_type]


def _select_method(method_type: str, network_request: bool = True) -> Optional[Method]:
    """
    The cached method to use: the one in :data:`~getmac.getmac.METHOD_CACHE`, or if it sends
    network requests and ``network_request`` is :obj:`False`, the first one in
    :data:`~getmac.getmac.FALLBACK_CACHE` that doesn't.
    """
    for method in (METHOD_CACHE[method_type], *FALLBACK_CACHE[method_type]):
        if method and (network_request or not method.network_request):
            return method

    return None


def _attempt_method_get(
    method: Method,
    method_type: str,
    arg: str,
    network_request: bool = True,
    fallback: bool = True,
) -> Optional[str]:
    """
    Attempt to use methods, and if they fail, fallback to the next method in the cache.

    Methods that send network requests aren't used as fallbacks if ``network_request``
    is :obj:`False`. If ``fallback`` is :obj:`False`, a method that fails is still removed
    from the caches, but no other method is tried.
    """
    if not METHOD_CACHE[method_type] and not FALLBACK_CACHE[method_type]:
        raise RuntimeError(f"No usable methods found for MAC type '{method_type}'")

    if settings.DEBUG:
        gvars.log.debug(
            f"Attempting get() (method='{method!s}', method_type='{method_type}', arg='{arg}')"
        )

    result = None
    try:
        result = method.get(arg)
    except CalledProcessError as ex:
        # Don't mark return code 1 on a process as unusable!
        #   Example of return code 1 on ifconfig from WSL:
        #     Blake:goesc$ ifconfig eth8
        #     eth8: error fetching interface information: Device not found
        #     Blake:goesc$ echo $?
        #     1
        # Methods where an exit code of 1 makes it invalid should handle the
        # CalledProcessError, inspect the return code, and set self.unusable = True
        if ex.returncode != 1:
            gvars.log.warning(
                f"Cached Method '{method!s}' failed for '{method_type}' lookup with process exit "
                f"code '{ex.returncode}' != 1, marking unusable. Exception: {ex}"
            )
            method.unusable = True
    except Exception as ex:
        gvars.log.warning(
            f"Cached Method '{method!s}' failed for '{method_type}' "
            f"lookup with unhandled exception: {ex}"
        )
        method.unusable = True

    # When an unhandled exception occurs (or exit code other than 1), remove
    # the method from the cache and reinitialize with next candidate.
    if not result and method.unusable:
        _remove_unusable(method, method_type)
        new_method = _select_method(method_type, network_request) if fallback else None

        if not new_method:
            return None

        return _attempt_method_get(new_method, method_type, arg, network_request)

    return result


def get_by_method(method_type: str, arg: str = "", network_request: bool = True) -> Optional[str]:
    """
    Query for a MAC using a specific method.

    Args:
        method_type: the type of lookup being performed.
            Allowed values are: ``ip4``, ``ip6``, ``iface``, ``default_iface``
        arg: Argument to pass to the method, e.g. an interface name or IP address
        network_request: if methods that make network requests should be included
            (those methods that have the attribute ``network_request`` set to :obj:`True`)

    Returns:
        The raw value the method found (a MAC that hasn't been cleaned up, or for
        ``default_iface``, the name of an interface), or :obj:`None` if nothing
        was found

    Raises:
        RuntimeError: if no method can be used for the given method type, e.g. none of them
            match the platform, or they all failed their test.
    """
    if not arg and method_type != "default_iface":
        gvars.log.error(f"Empty arg for method '{method_type}' (raw value: {arg!r})")
        return None

    if settings.FORCE_METHOD:
        gvars.log.warning(
            f"Forcing method '{settings.FORCE_METHOD}' to be used for "
            f"'{method_type}' lookup (arg: '{arg}')"
        )

        forced_method = get_method_by_name(settings.FORCE_METHOD)

        if not forced_method:
            gvars.log.error(f"Invalid FORCE_METHOD method name '{settings.FORCE_METHOD}'")
            return None

        return forced_method().get(arg)

    # Initialize the cache if it hasn't been already. It always includes the methods that
    # send network requests, otherwise a first lookup with network_request=False would
    # leave them out for every later lookup. They're skipped below if they aren't allowed.
    if not METHOD_CACHE.get(method_type) and not initialize_method_cache(method_type):
        gvars.log.error(
            f"Failed to initialize method cache for method '{method_type}' (arg: '{arg}')"
        )
        return None

    method = _select_method(method_type, network_request)

    if not method:
        gvars.log.error(
            f"No usable methods for '{method_type}' lookups. It may not be supported on this "
            f"platform, or all of its methods send network requests (network_request is False)."
        )
        return None

    result = _attempt_method_get(method, method_type, arg, network_request)

    # Log normal get() failures if debugging is enabled
    if settings.DEBUG and not result:
        gvars.log.debug(f"Method '{method!s}' failed for '{method_type}' lookup")

    return result


ARP_FALLBACK_TIMEOUT: Final[float] = 0.25
"""
Minimum time, in seconds, to wait for a host's ARP entry after the UDP packet is sent
because an ARP request didn't find it (see :func:`~getmac.get_mac_address`).
"""


def _lookup_host(
    method_type: str, host: str, network_request: bool, wait: bool, min_timeout: float = 0.0
) -> Optional[str]:
    """
    Look up a host's MAC. If it isn't found and ``wait`` is :obj:`True` (the UDP packet
    was sent), look it up again until it's found or
    :attr:`~getmac.variables.Settings.ARP_TIMEOUT` seconds (at least ``min_timeout``) have
    passed, waiting longer each time. It takes a moment for the host to reply to the
    request sent for the UDP packet, and for its entry to be added to the table
    (GitHub issue #101).
    """
    mac = get_by_method(method_type, host, network_request)
    # Infinity or "not a number" would wait forever
    timeout = max(utils._seconds_or_none(settings.ARP_TIMEOUT) or 0.0, min_timeout)
    if mac or not wait or timeout <= 0:
        return mac

    deadline = time.monotonic() + timeout
    delay = 0.01

    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            gvars.log.debug(f"Host {host} not found after waiting {timeout}s")
            return None

        time.sleep(min(delay, remaining))
        delay *= 2

        mac = get_by_method(method_type, host, network_request)
        if mac:
            return mac


def _send_udp_packet(host: str) -> bool:
    """
    Send an empty UDP packet to ``host`` (an IPv4 or IPv6 address), so the OS adds it to
    its ARP table (IPv4) or NDP neighbor cache (IPv6). Returns if the packet was sent.
    """
    if settings.DEBUG:
        gvars.log.debug(
            f"Attempting to populate ARP table with UDP packet to {host}:{settings.PORT}"
        )

    family = socket.AF_INET6 if ":" in host else socket.AF_INET

    try:
        # Creating the socket fails if e.g. IPv6 is disabled in the kernel
        sock = socket.socket(family, socket.SOCK_DGRAM)
    except OSError as ex:
        gvars.log.error(f"Failed to create a socket for the ARP table population packet: {ex}")
        return False

    try:
        sock.sendto(b"", (host, settings.PORT))
    except Exception:
        gvars.log.error("Failed to send ARP table population packet")
        if settings.DEBUG:
            gvars.log.debug(traceback.format_exc())
        return False
    finally:
        sock.close()

    return True


def _default_interface_mac(network_request: bool) -> Optional[str]:
    """
    MAC of the default interface, or if it can't be found or doesn't have a MAC
    (e.g. a VPN tunnel), the first interface that isn't a loopback interface and has one.
    """
    if not gvars.DEFAULT_IFACE:
        default_iface = get_by_method("default_iface", network_request=network_request)
        gvars.DEFAULT_IFACE = default_iface.strip() if default_iface else ""

    if gvars.DEFAULT_IFACE:
        mac = get_by_method("iface", gvars.DEFAULT_IFACE, network_request)
        if mac:
            return mac
        gvars.log.debug(f"Default interface '{gvars.DEFAULT_IFACE}' doesn't have a MAC")
    else:
        # E.g. there aren't any routes (GitHub issue #78)
        gvars.log.debug("Failed to find the default interface")

    # On Windows, if_nameindex() names (e.g. "ethernet_32768") aren't the
    # names the methods use (e.g. "Ethernet"), and loopback has no MAC anyway
    if consts.WINDOWS:
        return None

    try:
        interfaces = [name for _, name in socket.if_nameindex()]
    except (AttributeError, OSError) as ex:
        gvars.log.debug(f"Failed to list the interfaces: {ex}")
        return None

    for iface in interfaces:
        # Loopback is "lo" on Linux, "lo0" on macOS, the BSDs, and Solaris
        if iface == gvars.DEFAULT_IFACE or re.fullmatch(r"lo\d*", iface):
            continue

        mac = get_by_method("iface", iface, network_request)
        # An interface with an address that isn't a MAC (e.g. a tunnel) is skipped too
        if mac and utils.clean_mac(mac) not in (None, "00:00:00:00:00:00"):
            gvars.log.debug(f"Using the MAC of the first interface with a MAC, '{iface}'")
            return mac

    return None


def get_mac_address(
    interface: Union[str, bytes, None] = None,
    ip: Union[str, bytes, IPv4Address, IPv4Interface, IPv6Address, IPv6Interface, None] = None,
    ip6: Union[str, bytes, IPv6Address, IPv6Interface, None] = None,
    hostname: Union[str, bytes, None] = None,
    network_request: bool = True,
) -> Optional[str]:
    """
    Get a MAC address from a local interface or remote host.

    Only ONE of the first four arguments may be used:
    ``interface``, ``ip``, ``ip6``, or ``hostname``.
    If none of the arguments are selected, the default network interface for
    the system will be used. If it can't be found or doesn't have a MAC, the first
    interface that has a MAC and isn't a loopback interface is used (except on Windows).

    The MAC is usually a unicast IEEE 802 MAC-48 address.

    .. note::
       ``hostname="localhost"`` and ``ip="127.0.0.1"`` always return ``"00:00:00:00:00:00"``.
       Other spellings, such as ``::1``, ``127.0.0.2``, ``LOCALHOST``, or the host's own
       name, aren't short-circuited like this, and return :obj:`None`.

    .. note::
       It is assumed that the host is using Ethernet or Wi-Fi. While other protocols
       such as Bluetooth may work, this has not been tested and should not be
       relied upon. If this functionality is needed, please open an issue or PR.

    .. note::
       Exceptions raised by *methods* are caught and logged, and the next method is
       tried. The exception is a method forced with
       :attr:`~getmac.variables.Settings.FORCE_METHOD`, whose exceptions are not caught.

    Args:
        interface: Name of a local network interface (e.g "Ethernet 3", "eth0", "ens32")
        ip: Canonical dotted decimal IPv4 address of a remote host (e.g ``192.168.0.1``),
            or a :mod:`ipaddress` object (:class:`~ipaddress.IPv4Address` or
            :class:`~ipaddress.IPv4Interface`). This will also accept
            :class:`~ipaddress.IPv6Address` and :class:`~ipaddress.IPv6Interface`,
            and treat them as if ``ip6`` argument was set instead.
        ip6: Canonical shortened IPv6 address of a remote host (e.g ``fe80::1``),
            or a :mod:`ipaddress` object (:class:`~ipaddress.IPv6Address`
            or :class:`~ipaddress.IPv6Interface`). A link-local address can have a zone
            (``fe80::1%en0``, or ``fe80::1%2`` with the interface's index), which
            macOS, the BSDs, Solaris, and illumos use. On Linux and Windows, pass the
            address without one.
        hostname: DNS hostname of a remote host (e.g "router1.mycorp.com", "localhost")
        network_request: If network requests should be made when attempting to find the
            MAC of a remote host. It does nothing for ``interface``. For ``ip``, ``ip6``
            and ``hostname``, getmac tries to get the host into the ARP/NDP table first:
            it sends an ARP request (IPv4 only, with ``SendARP`` on Windows or ``arping``
            if it's installed), or else an empty UDP packet to the host. The packet is also
            sent if the ARP request doesn't find the host. The port for the packet is
            :attr:`getmac.variables.Settings.PORT` (by default, 55555). To wait for the
            host to reply to it, set :attr:`getmac.variables.Settings.ARP_TIMEOUT`.
            With no arguments on Windows, it also connects a UDP socket to ``1.1.1.1:53``
            (nothing is sent) to find the default interface's IP. If this is :obj:`False`,
            methods that send network requests (such as ``arping``) aren't used. See
            :ref:`the exact sequence <module-api-ipv4-network>`.

    Returns:
        Lowercase colon-separated MAC address. If no MAC was found, or a method raised
        an exception, :obj:`None` is returned. The exception is a method forced with
        :attr:`~getmac.variables.Settings.FORCE_METHOD`, whose exceptions are raised.

    Raises:
        RuntimeError: If no valid methods are found for the type of MAC requested,
            or another critical error occurs (potentially due to a bug in getmac).
        ValueError: If ``ip`` or ``ip6`` is an :mod:`ipaddress` network (getmac needs
            a host, not a network), or if an argument is an unsupported type.

    Warns:
        RuntimeWarning: If there are no methods for the platform and getmac falls
            back to the generic ``other`` methods. This is an exception if warnings
            are errors (e.g. ``python -W error::RuntimeWarning``).
    """

    # If debugging, start the timer
    start_time = time.perf_counter() if settings.DEBUG else 0.0

    # Convert bytes to str, assuming UTF-8 encoding
    if isinstance(interface, bytes):
        interface = interface.decode("utf-8")
    if isinstance(ip, bytes):
        ip = ip.decode("utf-8")
    if isinstance(ip6, bytes):
        ip6 = ip6.decode("utf-8")
    if isinstance(hostname, bytes):
        hostname = hostname.decode("utf-8")

    # Handle ipaddress objects
    # "is not None" check makes mypy happier
    if ip is not None and not isinstance(ip, str):
        # NOTE: IPv4Interface check must be done first,
        # since it's a sub-class of IPv4Address.
        if isinstance(ip, IPv4Interface):
            ip = str(ip.ip)
        elif isinstance(ip, IPv4Address):
            ip = str(ip)
        elif isinstance(ip, IPv4Network):
            raise ValueError(
                "IPv4Network objects are not supported. getmac needs a host address, "
                "not a network. Try IPv4Address or IPv4Interface instead."
            )
        # If IPv6 objects are passed to the ip argument,
        # convert them to strings and assign to ip6, and
        # unassign ip.
        # NOTE: IPv6Interface check must be done first,
        # since it's a sub-class of IPv6Address.
        elif isinstance(ip, IPv6Interface):
            ip6 = str(ip.ip)
            ip = None
        elif isinstance(ip, IPv6Address):
            ip6 = str(ip)
            ip = None
        elif isinstance(ip, IPv6Network):
            raise ValueError(
                "IPv6Network objects are not supported. getmac needs a host address, "
                "not a network. Try IPv6Address or IPv6Interface instead."
            )
        else:
            raise ValueError(f"Unknown type for 'ip' argument: '{ip.__class__.__name__}'")

    if (hostname and hostname == "localhost") or (ip and ip == "127.0.0.1"):
        return "00:00:00:00:00:00"

    # Resolve hostname to an IP address
    if hostname:
        # Exceptions will be handled silently and returned as a None
        try:
            # TODO: can this return a IPv6 address? If so, handle that!
            ip = socket.gethostbyname(hostname)
        except Exception as ex:
            gvars.log.error(f"Could not resolve hostname '{hostname}': {ex}")
            if settings.DEBUG:
                gvars.log.debug(traceback.format_exc())
            return None

    if ip6 is not None:  # "is not None" check makes mypy happier
        if not socket.has_ipv6:
            # TODO: raise exception instead of returning None?
            gvars.log.error(
                "Cannot get the MAC address of a IPv6 host: IPv6 is not supported on this system"
            )
            return None

        # NOTE: IPv6Interface check must be done first,
        # since it's a sub-class of IPv6Address.
        if isinstance(ip6, IPv6Interface):
            ip6 = str(ip6.ip)
        elif isinstance(ip6, IPv6Address):
            ip6 = str(ip6)
        elif isinstance(ip6, IPv6Network):
            raise ValueError(
                "IPv6Network objects are not supported. getmac needs a host address, "
                "not a network. Try IPv6Address or IPv6Interface instead."
            )
        elif not isinstance(ip6, str):
            raise ValueError(f"Unknown type for 'ip6' argument: '{ip6.__class__.__name__}'")

        if ":" not in ip6:
            gvars.log.error(f"Invalid IPv6 address (no ':'): {ip6}")
            return None

    mac = None
    udp_packet_sent = False
    # The method that sends an ARP request instead of the UDP packet, if one is used
    arp_request_method = ""

    if network_request and (ip or ip6):
        send_udp_packet = True

        # If IPv4, use ArpingHost or CtypesHost if they're available instead
        # of populating the ARP table. This provides more reliable results
        # and a ARP packet is lower impact than a UDP packet.
        if ip:
            if not METHOD_CACHE["ip4"]:
                initialize_method_cache("ip4", network_request)

            # If ArpFile succeeds, just use that, since it's
            # significantly faster than arping (file read vs.
            # spawning a process).
            if not settings.FORCE_METHOD or settings.FORCE_METHOD.lower() == "arpfile":
                af_meth = get_instance_from_cache("ip4", "ArpFile")
                if af_meth:
                    # If it fails, it's removed from the caches, but the
                    # cached method isn't used yet (that's done below)
                    mac = _attempt_method_get(af_meth, "ip4", ip, fallback=False)

            # TODO: add tests for this logic (arpfile => fallback)
            # This seems to be a common course of GitHub issues,
            # so fixing it for good and adding robust tests is
            # probably a good idea.

            if not mac:
                for arp_meth in ["CtypesHost", "ArpingHost"]:
                    if settings.FORCE_METHOD and settings.FORCE_METHOD.lower() != arp_meth.lower():
                        continue

                    if arp_meth == str(METHOD_CACHE["ip4"]):
                        send_udp_packet = False
                        arp_request_method = arp_meth
                        break

                    if any(
                        arp_meth == str(x) for x in FALLBACK_CACHE["ip4"]
                    ) and _swap_method_fallback("ip4", arp_meth):
                        send_udp_packet = False
                        arp_request_method = arp_meth
                        break

        # Populate the ARP table by sending an empty UDP packet to a high port
        if send_udp_packet and not mac:
            udp_packet_sent = _send_udp_packet(ip or ip6)  # type: ignore[arg-type]
        elif settings.DEBUG:
            gvars.log.debug(
                f"Not sending UDP packet, using network request "
                f"method '{METHOD_CACHE['ip4']!s}' instead"
            )

    # Setup the address hunt based on the arguments specified
    if not mac:
        if ip6:
            mac = _lookup_host("ip6", ip6, network_request, wait=udp_packet_sent)
        elif ip:
            mac = _lookup_host("ip4", ip, network_request, wait=udp_packet_sent)

            # The ARP request didn't find the host. That's also what happens if it can't be
            # sent, e.g. arping doesn't have permission to (its exit codes don't tell these
            # apart), so populate the table with the UDP packet and check it instead. Wait
            # a little for the reply even if ARP_TIMEOUT is 0, since the ARP request already
            # took far longer than that, and the table is empty when checked right away.
            if (
                not mac
                and arp_request_method
                and not settings.FORCE_METHOD
                and _send_udp_packet(ip)
            ):
                mac = _lookup_host(
                    "ip4", ip, network_request=False, wait=True, min_timeout=ARP_FALLBACK_TIMEOUT
                )
        elif interface:
            mac = get_by_method("iface", interface, network_request)
        # === Default to searching for interface ===
        else:
            if consts.WINDOWS and network_request:
                # The IP of the interface with the default route
                try:
                    default_iface_ip = utils.fetch_ip_using_dns()
                except OSError as ex:
                    gvars.log.warning(f"Failed to get the IP of the default interface: {ex}")
                else:
                    mac = get_by_method("ip4", default_iface_ip, network_request)

            if not mac:
                mac = _default_interface_mac(network_request)

    gvars.log.debug(f"Raw MAC found: {mac}")

    # Log how long it took
    if settings.DEBUG:
        duration = time.perf_counter() - start_time
        gvars.log.debug(f"getmac took {duration:0.4f} seconds")

    return utils.clean_mac(mac)


def get_default_interface() -> Optional[str]:
    """
    Get the name of the default network interface on the system.

    This is essentially a convenience wrapper around
    :func:`~getmac.getmac.get_by_method` with the ``default_iface`` method type.
    The code is literally
    ``return getmac.getmac.get_by_method("default_iface")``.

    Returns:
        The name of the default network interface, or :obj:`None`
        if it could not be found or every candidate method failed.

    Raises:
        RuntimeError: if no method can be used to find the default interface.
    """
    return get_by_method("default_iface")
