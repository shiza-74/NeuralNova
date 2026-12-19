"""MOD-01: Network Packet Capture Module (Scapy).

Captures packets from a network interface in a background thread (or reads a
.pcap file) and turns each IPv4 packet into a PacketInfo for MOD-02 (SDD 3.1).

Key classes (SDD 3.1): PacketSniffer, InterfaceSelector, PacketQueue.
Also: PacketParser (bytes -> PacketInfo) and read_pcap() for saved captures.

Packets are parsed from their raw bytes instead of with Scapy's full
dissection: this is several times faster on a slow laptop (NFR005) and gives
exact control over header and payload lengths, which must be measured the same
way as in CICFlowMeter V3 (see modules/features.py).

On Windows, live capture needs Npcap (https://npcap.com) and a Command Prompt
started with "Run as administrator".
"""
from __future__ import annotations

import logging
import queue
import socket
import struct
import threading
import time
from dataclasses import dataclass
from typing import Callable, Iterator

from modules.features import PacketInfo

log = logging.getLogger(__name__)

# pcap link-layer types
DLT_NULL = 0          # BSD loopback (Npcap loopback adapter)
DLT_EN10MB = 1        # Ethernet
DLT_RAW = 101         # raw IPv4/IPv6
DLT_LOOP = 108        # OpenBSD loopback
DLT_LINUX_SLL = 113   # Linux "any" interface
DLT_IPV4 = 228        # raw IPv4

CAPTURE_BUFFER_BYTES = 32 * 1024 * 1024   # kernel buffer for bursts (an nmap scan sends ~2000 packets at once)
ETH_MIN_FRAME = 60    # minimum Ethernet frame on the wire (without the 4-byte FCS)


class PacketParser:
    """Turns raw captured bytes into PacketInfo, measuring lengths like CICFlowMeter V3.

    * Only IPv4 is used (CICIDS2017 flows are IPv4).
    * TCP: header = TCP header length, payload = all bytes after it, including
      Ethernet padding. Frames shorter than 60 bytes are counted as 60 bytes,
      as they were on the wire where CICIDS2017 was recorded.
    * UDP: payload = bytes after the 8-byte UDP header; header = header length
      of the last TCP packet (bug in CICFlowMeter V3, see features.py).
    * Other IPv4 protocols (ICMP, ...): protocol 0, ports 0, lengths 0.
    """

    def __init__(self) -> None:
        self.last_tcp_header = 20

    def parse(self, data: bytes, timestamp_us: int, linktype: int = DLT_EN10MB) -> PacketInfo | None:
        try:
            ip_start, pad_to = self._ip_offset(data, linktype)
        except (IndexError, struct.error):
            return None
        if ip_start is None or len(data) < ip_start + 20:
            return None
        frame_len = max(len(data), pad_to)

        version_ihl = data[ip_start]
        if version_ihl >> 4 != 4:
            return None                                   # not IPv4
        ihl = (version_ihl & 0x0F) * 4
        if ihl < 20 or len(data) < ip_start + ihl:
            return None
        proto = data[ip_start + 9]
        frag = struct.unpack_from("!H", data, ip_start + 6)[0] & 0x1FFF
        src = ".".join(str(b) for b in data[ip_start + 12:ip_start + 16])
        dst = ".".join(str(b) for b in data[ip_start + 16:ip_start + 20])
        t = ip_start + ihl                                # start of TCP/UDP header

        if proto == 6 and frag == 0 and len(data) >= t + 20:
            sport, dport = struct.unpack_from("!HH", data, t)
            thl = (data[t + 12] >> 4) * 4
            flags = data[t + 13]
            window = struct.unpack_from("!H", data, t + 14)[0]
            if thl < 20:
                return None
            self.last_tcp_header = thl
            payload = max(frame_len - t - thl, 0)
            return PacketInfo(timestamp_us, src, dst, sport, dport, 6, payload, thl, window, flags)

        if proto == 17 and frag == 0 and len(data) >= t + 8:
            sport, dport = struct.unpack_from("!HH", data, t)
            payload = max(frame_len - t - 8, 0)
            return PacketInfo(timestamp_us, src, dst, sport, dport, 17, payload, self.last_tcp_header)

        return PacketInfo(timestamp_us, src, dst, 0, 0, 0, 0, 0)

    @staticmethod
    def _ip_offset(data: bytes, linktype: int) -> tuple[int | None, int]:
        """Return (offset of the IP header, minimum frame length) for a link type."""
        if linktype == DLT_EN10MB:
            offset = 12
            ethertype = struct.unpack_from("!H", data, offset)[0]
            while ethertype in (0x8100, 0x88A8):          # VLAN tags
                offset += 4
                ethertype = struct.unpack_from("!H", data, offset)[0]
            return (offset + 2 if ethertype == 0x0800 else None), ETH_MIN_FRAME
        if linktype in (DLT_NULL, DLT_LOOP):
            return 4, 0
        if linktype in (DLT_RAW, DLT_IPV4):
            return 0, 0
        if linktype == DLT_LINUX_SLL:
            return (16 if struct.unpack_from("!H", data, 14)[0] == 0x0800 else None), 0
        return None, 0


def read_pcap(path: str) -> Iterator[PacketInfo]:
    """Read a saved capture (.pcap / .pcapng) and yield PacketInfo objects in order."""
    from scapy.utils import RawPcapReader

    parser = PacketParser()
    with RawPcapReader(path) as reader:          # also opens .pcapng files
        default_linktype = getattr(reader, "linktype", DLT_EN10MB)
        nano = getattr(reader, "nano", False)
        for data, meta in reader:
            if hasattr(meta, "sec"):                       # classic pcap
                ts_us = meta.sec * 1_000_000 + (meta.usec // 1000 if nano else meta.usec)
                linktype = default_linktype
            else:                                          # pcapng
                ts_us = (meta.tshigh << 32 | meta.tslow) * 1_000_000 // meta.tsresol
                linktype = getattr(meta, "linktype", default_linktype)
            info = parser.parse(data, ts_us, linktype)
            if info is not None:
                yield info


class PacketQueue:
    """Thread-safe queue between the sniffer thread and the feature extractor (SDD 3.1)."""

    def __init__(self, maxsize: int = 100_000):
        self._q: queue.Queue[PacketInfo] = queue.Queue(maxsize=maxsize)
        self.dropped = 0

    def put(self, item: PacketInfo) -> None:
        try:
            self._q.put_nowait(item)
        except queue.Full:
            self.dropped += 1             # never block the capture thread

    def get(self, timeout: float | None = None) -> PacketInfo | None:
        try:
            return self._q.get(timeout=timeout)
        except queue.Empty:
            return None

    def get_batch(self, max_items: int = 1000, timeout: float = 0.5) -> list[PacketInfo]:
        first = self.get(timeout)
        if first is None:
            return []
        batch = [first]
        while len(batch) < max_items:
            try:
                batch.append(self._q.get_nowait())
            except queue.Empty:
                break
        return batch

    def qsize(self) -> int:
        return self._q.qsize()


@dataclass
class NetworkInterface:
    name: str          # name used for capturing
    description: str   # human readable name (e.g. "Intel(R) Wi-Fi 6 AX201")
    ip: str            # IPv4 address, "" if none
    friendly_name: str = ""  # short name shown by the OS (e.g. "Wi-Fi", "Ethernet", "eth0")


class InterfaceSelector:
    """Lists network interfaces and picks the one to monitor."""

    @staticmethod
    def list_interfaces() -> list[NetworkInterface]:
        from scapy.all import conf

        result = []
        for iface in conf.ifaces.values():
            ip = getattr(iface, "ip", "") or ""
            result.append(NetworkInterface(str(iface.network_name), str(iface.description or iface.name), ip,
                                           str(iface.name)))
        return result

    @classmethod
    def default_interface(cls) -> NetworkInterface:
        """The interface Windows/Linux uses for the internet (the default route)."""
        from scapy.all import conf

        iface = conf.iface
        for item in cls.list_interfaces():
            if item.name == str(iface.network_name):
                return item
        return NetworkInterface(str(iface.network_name), str(iface.description or iface.name),
                                getattr(iface, "ip", "") or "", str(iface.name))

    @classmethod
    def find(cls, name_or_description: str) -> NetworkInterface:
        """Find an interface by its exact name ("Wi-Fi", "eth0"), or by part of its description."""
        text = name_or_description.lower()
        interfaces = cls.list_interfaces()
        for item in interfaces:
            if text in (item.name.lower(), item.friendly_name.lower(), item.description.lower()):
                return item
        for item in interfaces:
            if text in item.description.lower():
                return item
        raise ValueError(f"Network interface not found: {name_or_description}")


class CaptureError(RuntimeError):
    """Packet capture could not start (no permission, Npcap missing, bad interface)."""


def enlarge_buffer(sock, size: int = CAPTURE_BUFFER_BYTES) -> bool:
    """On Linux the capture socket's default buffer (~200 KB) overflows during a burst and the
    kernel silently drops packets: a 1000-port scan arrived as ~400 of ~2000 packets. Npcap
    (Windows) has its own 1 MB driver buffer, so there the socket has no setsockopt and nothing
    is changed. Returns True when the buffer was enlarged."""
    raw = getattr(sock, "ins", None)
    if raw is None or not hasattr(raw, "setsockopt"):
        return False
    for option in (getattr(socket, "SO_RCVBUFFORCE", None), socket.SO_RCVBUF):
        if option is None:
            continue
        try:
            raw.setsockopt(socket.SOL_SOCKET, option, size)
            return True
        except OSError:          # SO_RCVBUFFORCE needs root; SO_RCVBUF is capped by rmem_max
            continue
    return False


class PacketSniffer:
    """Captures packets in a background thread and puts PacketInfo objects in a PacketQueue.

    Usage:
        sniffer = PacketSniffer(packet_queue, interface="Wi-Fi")
        sniffer.start()
        ...
        sniffer.stop()
    """

    def __init__(self, packet_queue: PacketQueue, interface: str | None = None,
                 on_error: Callable[[Exception], None] | None = None):
        self.queue = packet_queue
        self.interface = interface
        self.on_error = on_error
        self.parser = PacketParser()
        self.packets_seen = 0
        self.packets_ipv4 = 0
        self.error: Exception | None = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._socket = None

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            return
        self._socket = self._open_socket()     # errors are raised here, in the caller's thread
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="PacketSniffer", daemon=True)
        self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout)
        if self._socket is not None:
            try:
                self._socket.close()
            except Exception:  # noqa: BLE001
                pass
        self._socket = None
        self._thread = None

    def _open_socket(self):
        try:
            from scapy.all import conf
        except ImportError as exc:  # pragma: no cover
            raise CaptureError("Scapy is not installed") from exc
        if not conf.use_pcap and conf.L2listen is None:  # pragma: no cover
            raise CaptureError("No packet capture library found. On Windows install Npcap.")
        iface = self.interface or conf.iface
        try:
            sock = conf.L2listen(iface=iface, promisc=True)
            enlarge_buffer(sock)
            return sock
        except PermissionError as exc:
            raise CaptureError("Permission denied: run the backend as administrator (root).") from exc
        except OSError as exc:
            message = str(exc)
            if "No such device" in message or "not found" in message.lower():
                raise CaptureError(f"Network interface not found: {iface}") from exc
            raise CaptureError(f"Could not open {iface}: {message}. On Windows, is Npcap installed?") from exc

    def _run(self) -> None:
        from scapy.all import conf

        sock = self._socket
        link_numbers = conf.l2types.layer2num
        while not self._stop.is_set():
            try:
                layer_class, data, ts = sock.recv_raw()
            except Exception as exc:  # noqa: BLE001 - socket closed or capture failed
                if not self._stop.is_set():
                    self.error = exc
                    log.error("Packet capture stopped: %s", exc)
                    if self.on_error:
                        self.on_error(exc)
                break
            if data is None:
                continue
            self.packets_seen += 1
            ts_us = int(round(float(ts) * 1_000_000)) if ts is not None else int(time.time() * 1_000_000)
            linktype = link_numbers.get(layer_class, DLT_EN10MB)
            info = self.parser.parse(data, ts_us, linktype)
            if info is not None:
                self.packets_ipv4 += 1
                self.queue.put(info)
