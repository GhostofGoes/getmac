#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2017-2026 Christopher Goes
# SPDX-License-Identifier: MIT

import argparse
import logging
import math
import sys

from . import getmac
from .variables import consts, gvars, settings


def _seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number of seconds: '{value}'") from None
    if not math.isfinite(seconds):
        # "inf" and "nan" are numbers to float(), but can't be waited for
        raise argparse.ArgumentTypeError(f"not a number of seconds: '{value}' (use 0 for none)")
    if seconds < 0:
        raise argparse.ArgumentTypeError(f"must be 0 or more seconds: '{value}'")
    return seconds


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="getmac",
        description="Get MAC addresses of network interfaces or LAN hosts",
    )
    parser.add_argument("--version", action="version", version=f"getmac {getmac.__version__}")

    group = parser.add_mutually_exclusive_group(required=False)
    group.add_argument(
        "-i",
        "--interface",
        type=str,
        default=None,
        help="Name of a network interface on the system",
    )
    group.add_argument(
        "-4",
        "--ip",
        type=str,
        default=None,
        help="IPv4 address of a remote host",
    )
    group.add_argument(
        "-6",
        "--ip6",
        type=str,
        default=None,
        help="IPv6 address of a remote host",
    )
    group.add_argument(
        "-n",
        "--hostname",
        type=str,
        default=None,
        help="Hostname of a remote host",
    )
    group.add_argument(
        "-D",
        "--default-interface",
        action="store_true",
        help="Print the name of the default network interface, instead of a MAC",
    )
    group.add_argument(
        "--list-methods",
        action="store_true",
        help="List the methods for each type of lookup on this platform, in the order "
        "getmac tries them, and whether each one works here. Then exit.",
    )

    parser.add_argument(
        "-N",
        "--no-net",
        "--no-network-requests",
        action="store_true",
        dest="NO_NET",
        help="Do not use arping or send a UDP packet to refresh the ARP table",
    )
    parser.add_argument(
        "--arp-timeout",
        type=_seconds,
        default=None,
        metavar="SECONDS",
        help="After sending the UDP packet to refresh the ARP table, keep checking it for "
        "the host for up to this many seconds (default: 0, check once)",
    )
    parser.add_argument(
        "--command-timeout",
        type=_seconds,
        default=None,
        metavar="SECONDS",
        help="Stop a command that getmac runs (e.g. 'arp' or 'ipconfig.exe') if it takes "
        "longer than this many seconds, and try the next method "
        "(default: 15, 0 to wait for as long as it takes)",
    )

    tshooting = parser.add_argument_group("troubleshooting")
    tshooting.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable logging messages (by default, only the MAC is printed to the terminal)",
    )
    tshooting.add_argument(
        "-d",
        "--debug",
        action="count",
        help="Enable debugging output. Add 'd' characters to "
        "increase verbosity of output, e.g. '-dd' to set DEBUG=2.",
    )
    tshooting.add_argument(
        "--override-port",
        type=int,
        metavar="PORT",
        help="Override the default UDP port used to refresh the ARP table "
        "if network requests are enabled and arping is unavailable",
    )
    tshooting.add_argument(
        "--override-platform",
        type=str,
        default=None,
        metavar="PLATFORM",
        help="Override the platform detection with the given value "
        "(e.g. 'linux', 'windows', 'freebsd', etc.). "
        "Any value returned by platform.system() is valid.",
    )
    tshooting.add_argument(
        "--force-method",
        type=str,
        default=None,
        metavar="METHOD",
        help="Force a specific method to be used, e.g. 'IpNeighborShow'. "
        "This will be used regardless of its method type or platform "
        "compatibility, and Method.test() will NOT be checked!",
    )
    tshooting.add_argument(
        "-E",
        "--exclude-method",
        action="append",
        default=None,
        metavar="METHOD",
        help="Don't use this method, e.g. 'ArpFile'. getmac uses the next method "
        "that works instead. Give it more than once to exclude more methods.",
    )

    return parser


def _exclude_methods(parser: argparse.ArgumentParser, names: list[str]) -> None:
    # Check every name before removing any, so a typo doesn't leave METHODS half-changed
    excluded = []
    for name in names:
        method = getmac.get_method_by_name(name.strip())
        if method is None:
            parser.error(f"argument --exclude-method: unknown method '{name}'")
        excluded.append(method)

    for method in excluded:
        if method in getmac.METHODS:  # The same method can be named twice
            getmac.METHODS.remove(method)
            gvars.log.debug(f"Excluding method '{method.__name__}'")


def _list_methods(network_request: bool) -> None:
    """
    Print the methods that would be considered for each type of lookup, the way
    :func:`~getmac.getmac.initialize_method_cache` picks them, and their test results.
    """
    platform = settings.OVERRIDE_PLATFORM.strip().lower() or consts.PLATFORM
    print(f"Platform: {platform}")  # noqa: T201

    for method_type in getmac.METHOD_CACHE:
        type_methods = [
            m
            for m in getmac.METHODS
            if m.method_type == method_type
            or (m.method_type == "ip" and method_type in ("ip4", "ip6"))
        ]
        candidates = [m for m in type_methods if platform in m.platforms] or [
            m for m in type_methods if "other" in m.platforms
        ]

        print(f"\n{method_type}:")  # noqa: T201
        if not candidates:
            print("  (none)")  # noqa: T201
            continue

        chosen = False
        for method_class in candidates:
            if method_class.network_request and not network_request:
                status = "skipped (sends packets, and --no-net is set)"
            else:
                try:
                    works = method_class().test()
                except Exception:
                    works = False

                if not works:
                    status = "doesn't work here (test() failed)"
                elif chosen:
                    status = "fallback"
                else:
                    status = "primary"
                    chosen = True
            print(f"  {method_class.__name__:<28} {status}")  # noqa: T201


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.debug or args.verbose:
        logging.basicConfig(
            format="%(levelname)-8s %(message)s",
            level=logging.DEBUG,
            stream=sys.stderr,
        )

    if args.debug:
        settings.DEBUG = args.debug

    if args.override_port:
        port = int(args.override_port)
        gvars.log.debug(f"Using UDP port {port} (overriding the default port {settings.PORT})")
        settings.PORT = port

    if args.arp_timeout is not None:
        settings.ARP_TIMEOUT = args.arp_timeout

    if args.command_timeout is not None:
        settings.COMMAND_TIMEOUT = args.command_timeout

    if args.override_platform:
        settings.OVERRIDE_PLATFORM = args.override_platform.strip().lower()

    if args.force_method:
        settings.FORCE_METHOD = args.force_method.strip().lower()

    if args.exclude_method:
        _exclude_methods(parser, args.exclude_method)

    if args.default_interface:
        iface = getmac.get_default_interface()
        if iface:
            print(iface)  # noqa: T201
            sys.exit(0)
        sys.exit(1)

    if args.list_methods:
        _list_methods(network_request=not args.NO_NET)
        sys.exit(0)

    mac = getmac.get_mac_address(
        interface=args.interface,
        ip=args.ip,
        ip6=args.ip6,
        hostname=args.hostname,
        network_request=not args.NO_NET,
    )

    if mac is not None:
        print(mac)  # noqa: T201
        sys.exit(0)  # Exit success!
    else:
        sys.exit(1)  # Exit with error since it failed to find a MAC


if __name__ == "__main__":
    main()
