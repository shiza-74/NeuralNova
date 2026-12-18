"""Manual check of live packet capture (MOD-01 + MOD-02 + models).

Captures traffic for a few seconds, builds flows and shows the Random Forest
prediction for each flow. On Windows, Npcap must be installed and the Command
Prompt must be started with "Run as administrator".

Run from the project root (with venv active):
    python scripts/capture_check.py            (default interface, 20 seconds)
    python scripts/capture_check.py "Wi-Fi" 30 (chosen interface and seconds)
"""
import json
import sys
import time
import warnings
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
warnings.filterwarnings("ignore")

import joblib  # noqa: E402

from modules.capture import CaptureError, InterfaceSelector, PacketQueue, PacketSniffer  # noqa: E402
from modules.features import FeatureExtractor, FeatureNormalizer, FlowAggregator  # noqa: E402


def main() -> int:
    seconds = int(sys.argv[2]) if len(sys.argv) > 2 else 20
    print("Network interfaces:")
    for item in InterfaceSelector.list_interfaces():
        print(f"  - {item.friendly_name}: {item.description}  (ip {item.ip or '-'})")
    iface = InterfaceSelector.find(sys.argv[1]) if len(sys.argv) > 1 else InterfaceSelector.default_interface()
    print(f"\nCapturing on: {iface.description} (ip {iface.ip or '-'}) for {seconds} seconds...")
    print("Open a few websites in your browser now.\n")

    packet_queue = PacketQueue()
    sniffer = PacketSniffer(packet_queue, iface.name)
    try:
        sniffer.start()
    except CaptureError as exc:
        print("CAPTURE FAILED:", exc)
        return 1
    time.sleep(seconds)
    sniffer.stop()
    if sniffer.error:
        print("CAPTURE FAILED:", sniffer.error)
        return 1

    packets = packet_queue.get_batch(max_items=10_000_000, timeout=0.5)
    print(f"Packets seen: {sniffer.packets_seen}, IPv4 packets: {sniffer.packets_ipv4}, "
          f"dropped: {packet_queue.dropped}")
    aggregator = FlowAggregator()
    flows = []
    for packet in packets:
        flows += aggregator.add_packet(packet)
    flows += aggregator.flush()
    print(f"Flows: {len(flows)}\n")
    if not flows:
        print("No flows. Is the right interface selected and is there traffic?")
        return 1

    meta = json.loads((ROOT / "models" / "model_meta.json").read_text())
    scaler = joblib.load(ROOT / "models" / "scaler.pkl")
    rf = joblib.load(ROOT / "models" / "rf_model.pkl")
    x = FeatureNormalizer(scaler).transform(FeatureExtractor.to_matrix(flows))
    for flow, probs in zip(flows, rf.predict_proba(x)):
        best = int(probs.argmax())
        print(f"{flow.src_ip}:{flow.src_port} -> {flow.dst_ip}:{flow.dst_port} proto {flow.protocol} "
              f"packets {flow.packet_count:>4}  =>  {meta['classes'][best]} ({probs[best]:.0%})")
    print("\nCAPTURE CHECK OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
