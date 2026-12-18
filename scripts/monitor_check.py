"""Manual check of live threat detection (MOD-01 + MOD-02 + MOD-03).

Captures traffic, builds flows and prints the hybrid model decision for every
flow while it happens. On Windows, Npcap must be installed and the Command
Prompt must be started with "Run as administrator".

Run from the project root (with venv active):
    python scripts/monitor_check.py              (default interface, 60 seconds)
    python scripts/monitor_check.py "Wi-Fi" 120  (chosen interface and seconds)
"""
import collections
import sys
import time
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
warnings.filterwarnings("ignore")

from modules.capture import CaptureError, InterfaceSelector, PacketQueue, PacketSniffer  # noqa: E402
from modules.detector import DetectionEngine, ModelBundle, ThreatDetector  # noqa: E402

counts = collections.Counter()


def show(detections):
    for d in detections:
        counts[(d.threat_type, d.final)] += 1
        kind = "final" if d.final else "early"
        flag = "  <-- SUSPICIOUS (models unsure)" if d.suspicious else ""
        print(f"{d.timestamp:%H:%M:%S} {kind}  {d.source_ip}:{d.source_port} -> {d.dest_ip}:{d.dest_port} "
              f"proto {d.protocol} packets {d.packets:>4}  =>  {d.threat_type} ({d.confidence:.0%}) "
              f"[{d.model_used}, {d.severity}, {d.latency_ms:.0f} ms]{flag}", flush=True)


def main() -> int:
    seconds = int(sys.argv[2]) if len(sys.argv) > 2 else 60
    iface = InterfaceSelector.find(sys.argv[1]) if len(sys.argv) > 1 else InterfaceSelector.default_interface()
    print("Loading models (about 10-30 seconds)...", flush=True)
    started = time.perf_counter()
    detector = ThreatDetector(ModelBundle())
    print(f"Models loaded in {time.perf_counter() - started:.1f} s")

    packet_queue = PacketQueue()
    sniffer = PacketSniffer(packet_queue, iface.name)
    engine = DetectionEngine(detector, packet_queue, on_detections=show)
    try:
        sniffer.start()
    except CaptureError as exc:
        print("CAPTURE FAILED:", exc)
        return 1
    engine.start()
    print(f"\nMonitoring {iface.description} (ip {iface.ip or '-'}) for {seconds} seconds.")
    print("A flow is shown when it ends (final), or early when it has been quiet for 5 seconds.\n")
    try:
        time.sleep(seconds)
    except KeyboardInterrupt:
        print("\nStopped by user.")
    sniffer.stop()
    print("\nStopping: classifying flows that are still open...")
    engine.stop()

    print(f"\nPackets: {engine.packets_processed}, dropped: {packet_queue.dropped}, "
          f"final flows: {engine.flows_classified}")
    for (threat, final), n in sorted(counts.items()):
        print(f"  {threat:12s} {'final' if final else 'early'}: {n}")
    if sniffer.error or engine.error:
        print("ERROR:", sniffer.error or engine.error)
        return 1
    print("\nMONITOR CHECK OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
