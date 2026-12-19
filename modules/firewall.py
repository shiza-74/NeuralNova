"""Automatic IP blocking with the operating system firewall (FR008, SDD 6).

Windows: Windows Defender Firewall rules created with "netsh advfirewall".
Linux:   iptables rules (useful for testing).
Both need administrator (root) rights, the same as packet capture.

Safety rules (an IP that is never blocked):
* the computer's own addresses and 127.0.0.0/8,
* the default gateway (the router; blocking it would cut the internet),
* multicast, broadcast, 0.0.0.0 and other special addresses,
* any IP listed in PROTECTED_IPS in .env.
"""
from __future__ import annotations

import ipaddress
import logging
import platform
import subprocess
from dataclasses import dataclass

log = logging.getLogger(__name__)

RULE_PREFIX = "NeuralNova-Block-"


class FirewallError(RuntimeError):
    """The firewall rule could not be added or removed."""


@dataclass
class FirewallResult:
    ok: bool
    message: str


def is_special_address(ip: str) -> bool:
    """True for addresses that are not a single real host (loopback, multicast, broadcast, ...)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return (addr.is_loopback or addr.is_multicast or addr.is_unspecified or addr.is_reserved
            or addr.is_link_local or str(addr) == "255.255.255.255" or str(addr).endswith(".255"))


def local_addresses() -> set[str]:
    """IPv4 addresses of this computer and its default gateway (from Scapy's tables)."""
    addresses: set[str] = set()
    try:
        from scapy.all import conf

        for iface in conf.ifaces.values():
            ip = getattr(iface, "ip", None)
            if ip:
                addresses.add(str(ip))
        gateway = conf.route.route("0.0.0.0")[2]
        if gateway and gateway != "0.0.0.0":
            addresses.add(str(gateway))
    except Exception as exc:  # noqa: BLE001 - never let this stop monitoring
        log.warning("Could not read local addresses: %s", exc)
    return addresses


class Firewall:
    """Adds and removes block rules. Use dry_run=True to only record blocks (tests, demos)."""

    def __init__(self, protected_ips: list[str] | None = None, dry_run: bool = False,
                 system: str | None = None):
        self.system = system or platform.system()
        self.dry_run = dry_run
        self.protected = set(protected_ips or []) | local_addresses()

    def refresh_protected(self, extra: list[str] | None = None) -> None:
        self.protected |= local_addresses() | set(extra or [])

    def can_block(self, ip: str) -> tuple[bool, str]:
        if is_special_address(ip):
            return False, f"{ip} is a special address"
        if ip in self.protected:
            return False, f"{ip} is protected (this computer, the router or PROTECTED_IPS)"
        return True, ""

    @staticmethod
    def rule_name(ip: str) -> str:
        return RULE_PREFIX + ip

    def commands(self, ip: str, block: bool) -> list[list[str]]:
        name = self.rule_name(ip)
        if self.system == "Windows":
            if block:
                return [["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=in",
                         "action=block", f"remoteip={ip}", "enable=yes"],
                        ["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=out",
                         "action=block", f"remoteip={ip}", "enable=yes"]]
            return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"]]
        if self.system == "Linux":
            action = "-I" if block else "-D"
            return [["iptables", action, "INPUT", "-s", ip, "-j", "DROP", "-m", "comment", "--comment", name],
                    ["iptables", action, "OUTPUT", "-d", ip, "-j", "DROP", "-m", "comment", "--comment", name]]
        raise FirewallError(f"Automatic blocking is not supported on {self.system}")

    def _run(self, commands: list[list[str]]) -> FirewallResult:
        for cmd in commands:
            try:
                done = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
            except (OSError, subprocess.TimeoutExpired) as exc:
                return FirewallResult(False, f"{cmd[0]} failed: {exc}")
            if done.returncode != 0:
                text = (done.stdout + done.stderr).strip()
                if "administrator" in text.lower() or "permission" in text.lower():
                    text += " (run the backend as administrator)"
                return FirewallResult(False, text or f"{cmd[0]} exit code {done.returncode}")
        return FirewallResult(True, "ok")

    def block(self, ip: str) -> FirewallResult:
        allowed, reason = self.can_block(ip)
        if not allowed:
            return FirewallResult(False, reason)
        if self.dry_run:
            return FirewallResult(True, "dry run: no firewall rule was created")
        result = self._run(self.commands(ip, block=True))
        if not result.ok:                  # do not leave half a rule behind
            self._run(self.commands(ip, block=False))
        return result

    def unblock(self, ip: str) -> FirewallResult:
        if self.dry_run:
            return FirewallResult(True, "dry run")
        result = self._run(self.commands(ip, block=False))
        if not result.ok and self.system == "Windows" and "No rules match" in result.message:
            return FirewallResult(True, "rule was already removed")
        return result
