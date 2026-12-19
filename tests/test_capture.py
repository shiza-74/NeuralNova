"""Step 4 tests: MOD-01 packet capture (modules/capture.py).

Checks that raw packets are measured exactly like CICFlowMeter V3, that saved
captures (.pcap and .pcapng) can be read, and that the capture thread and queue
work. Live capture on a real network card is tested by hand (see README).

Run from the project root (with venv active):
    pytest -v
"""
import time

import pytest
from scapy.all import ICMP, IP, TCP, UDP, Dot1Q, Ether, IPv6, Raw, wrpcap, wrpcapng

from modules import capture
from modules.capture import (
    DLT_RAW, CaptureError, InterfaceSelector, NetworkInterface, PacketParser, PacketQueue,
    PacketSniffer, read_pcap,
)
from modules.features import ACK, PSH, SYN, PacketInfo

E = Ether(src="00:11:22:33:44:55", dst="66:77:88:99:aa:bb")


def parse(pkt, parser=None, linktype=1):
    return (parser or PacketParser()).parse(bytes(pkt), 123, linktype)


def test_tcp_packet_with_options():
    pkt = E / IP(src="192.168.10.5", dst="8.8.8.8") / TCP(
        sport=50000, dport=443, flags="PA", window=4321,
        options=[("MSS", 1460), ("NOP", None), ("WScale", 7)]) / Raw(b"x" * 100)
    info = parse(pkt)
    assert info == PacketInfo(123, "192.168.10.5", "8.8.8.8", 50000, 443, 6, 100, 28, 4321, PSH | ACK)


def test_small_frame_is_padded_to_60_bytes():
    # 14 + 20 + 20 = 54 bytes -> 60 on the wire, so CICFlowMeter saw 6 payload bytes
    info = parse(E / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(flags="S"))
    assert info.payload_bytes == 6
    assert info.flags == SYN
    # without Ethernet (raw IP link type) there is no padding
    info = parse(IP(src="10.0.0.1", dst="10.0.0.2") / TCP(flags="S"), linktype=DLT_RAW)
    assert info.payload_bytes == 0


def test_udp_uses_header_length_of_last_tcp_packet():
    parser = PacketParser()
    udp = E / IP(src="192.168.10.3", dst="192.168.10.1") / UDP(sport=53000, dport=53) / Raw(b"q" * 30)
    assert parse(udp, parser).header_bytes == 20          # no TCP packet seen yet
    parse(E / IP() / TCP(options=[("NOP", None)] * 12), parser)  # TCP header of 32 bytes
    info = parse(udp, parser)
    assert (info.protocol, info.src_port, info.dst_port) == (17, 53000, 53)
    assert info.header_bytes == 32
    assert info.payload_bytes == 30
    assert info.tcp_window == -1


def test_other_protocols_become_protocol_0():
    info = parse(E / IP(src="192.168.10.7", dst="1.1.1.1") / ICMP() / Raw(b"q" * 56))
    assert info == PacketInfo(123, "192.168.10.7", "1.1.1.1", 0, 0, 0, 0, 0)


def test_fragment_is_not_read_as_tcp():
    info = parse(E / IP(src="10.0.0.1", dst="10.0.0.2", frag=100) / Raw(b"z" * 40))
    assert info.protocol == 0


def test_vlan_tag():
    info = parse(E / Dot1Q(vlan=10) / IP(src="10.10.10.1", dst="10.10.10.2") /
                 TCP(sport=7000, dport=8080, flags="A") / Raw(b"v" * 100))
    assert (info.src_ip, info.dst_port, info.payload_bytes) == ("10.10.10.1", 8080, 100)


@pytest.mark.parametrize("pkt", [
    E / IPv6() / TCP(),                     # IPv6 is not used (CICIDS2017 is IPv4)
    Ether(type=0x0806) / Raw(b"\x00" * 28),  # ARP
    b"\x01\x02\x03",                        # broken / truncated frame
])
def test_unusable_frames_are_skipped(pkt):
    assert PacketParser().parse(bytes(pkt), 0) is None


def test_read_pcap_and_pcapng(tmp_path):
    pkts = [E / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1000, dport=80, flags="S"),
            E / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(sport=80, dport=1000, flags="SA") / Raw(b"a" * 70),
            E / IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=5, dport=53) / Raw(b"b" * 10)]
    for i, p in enumerate(pkts):
        p.time = 1_499_000_000 + i * 0.25 + 0.000001
    wrpcap(str(tmp_path / "a.pcap"), pkts)
    wrpcapng(str(tmp_path / "a.pcapng"), pkts)

    from_pcap = list(read_pcap(str(tmp_path / "a.pcap")))
    from_pcapng = list(read_pcap(str(tmp_path / "a.pcapng")))
    assert from_pcap == from_pcapng
    assert [p.timestamp_us for p in from_pcap] == [1_499_000_000_000_001, 1_499_000_000_250_001,
                                                   1_499_000_000_500_001]
    # frames under 60 bytes are padded: TCP 54 -> 60 (payload 6), UDP 52 -> 60 (payload 10 + 8)
    assert [p.payload_bytes for p in from_pcap] == [6, 70, 18]


def test_packet_queue_never_blocks():
    q = PacketQueue(maxsize=3)
    for i in range(5):
        q.put(i)
    assert q.dropped == 2
    assert q.get_batch(max_items=10, timeout=0.1) == [0, 1, 2]
    assert q.get_batch(timeout=0.05) == []


class FakeSocket:
    """Stands in for Scapy's capture socket: returns raw frames, then fails like a closed socket."""

    def __init__(self, frames):
        self.frames = list(frames)
        self.closed = False

    def recv_raw(self):
        if self.frames:
            return Ether, bytes(self.frames.pop(0)), 1_499_000_000.5
        if self.closed:
            raise OSError("socket closed")
        time.sleep(0.01)
        return None, None, None

    def close(self):
        self.closed = True


def test_sniffer_thread_puts_packets_in_queue(monkeypatch):
    frames = [E / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(flags="S"),
              Ether(type=0x0806) / Raw(b"\x00" * 28),
              E / IP(src="10.0.0.2", dst="10.0.0.1") / TCP(flags="SA")]
    q = PacketQueue()
    sniffer = PacketSniffer(q, interface="test0")
    monkeypatch.setattr(sniffer, "_open_socket", lambda: FakeSocket(frames))
    sniffer.start()
    assert sniffer.running
    batch = []
    deadline = time.time() + 5
    while len(batch) < 2 and time.time() < deadline:
        batch += q.get_batch(timeout=0.1)
    sniffer.stop()
    assert not sniffer.running
    assert [p.src_ip for p in batch] == ["10.0.0.1", "10.0.0.2"]
    assert batch[0].timestamp_us == 1_499_000_000_500_000
    assert (sniffer.packets_seen, sniffer.packets_ipv4) == (3, 2)
    assert sniffer.error is None


def test_sniffer_reports_missing_permission(monkeypatch):
    from scapy.all import conf

    def refuse(**kwargs):
        raise PermissionError("Operation not permitted")

    monkeypatch.setattr(conf, "L2listen", refuse)
    with pytest.raises(CaptureError, match="administrator"):
        PacketSniffer(PacketQueue(), interface="test0").start()


def test_interface_selector_lists_interfaces():
    interfaces = InterfaceSelector.list_interfaces()
    assert isinstance(interfaces, list)
    assert all(isinstance(i, NetworkInterface) for i in interfaces)
    for item in interfaces:
        assert InterfaceSelector.find(item.friendly_name or item.name).name == item.name
    with pytest.raises(ValueError):
        InterfaceSelector.find("no-such-interface-xyz")


def test_module_constants():
    assert capture.ETH_MIN_FRAME == 60


def test_capture_buffer_is_enlarged_on_linux_only():
    import socket as so

    class LinuxSock:                      # scapy L2ListenSocket keeps the real socket in .ins
        def __init__(self):
            self.ins = so.socket(so.AF_INET, so.SOCK_DGRAM)

    s = LinuxSock()
    try:
        before = s.ins.getsockopt(so.SOL_SOCKET, so.SO_RCVBUF)
        assert capture.enlarge_buffer(s, 4 * 1024 * 1024) is True
        assert s.ins.getsockopt(so.SOL_SOCKET, so.SO_RCVBUF) > before
    finally:
        s.ins.close()

    class PcapSock:                       # Windows/Npcap: .ins is a pcap handle, not a socket
        ins = object()

    assert capture.enlarge_buffer(PcapSock()) is False
    assert capture.enlarge_buffer(object()) is False
