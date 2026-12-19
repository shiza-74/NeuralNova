"""Manual check of automatic IP blocking (FR008) with the real firewall.

Blocks 203.0.113.77 (a documentation address that belongs to no real computer),
checks that the firewall rule exists, removes it again and checks it is gone.
Also shows which addresses are protected (never blocked).

Needs a Command Prompt started with "Run as administrator".
Run from the project root (with venv active):
    python scripts/firewall_check.py
"""
import platform
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import config  # noqa: E402
from modules.firewall import Firewall  # noqa: E402

TEST_IP = "203.0.113.77"


def rule_exists(fw: Firewall) -> bool:
    if fw.system == "Windows":
        out = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", f"name={fw.rule_name(TEST_IP)}"],
                             capture_output=True, text=True)
        return out.returncode == 0 and TEST_IP in out.stdout
    out = subprocess.run(["iptables", "-S"], capture_output=True, text=True)
    return fw.rule_name(TEST_IP) in out.stdout


def main() -> int:
    fw = Firewall(config.PROTECTED_IPS)
    print(f"System: {platform.system()}")
    print("Protected (never blocked):", ", ".join(sorted(fw.protected)) or "-")
    print(f"\nBlocking test address {TEST_IP} ...")
    result = fw.block(TEST_IP)
    if not result.ok:
        print("FIREWALL CHECK FAILED:", result.message)
        return 1
    if not rule_exists(fw):
        print("FIREWALL CHECK FAILED: the rule was not found after blocking")
        return 1
    print(f"Rule {fw.rule_name(TEST_IP)} exists: OK")
    result = fw.unblock(TEST_IP)
    if not result.ok or rule_exists(fw):
        print("FIREWALL CHECK FAILED: the rule could not be removed:", result.message)
        return 1
    print("Rule removed again: OK")
    for ip in sorted(fw.protected):
        allowed, _ = fw.can_block(ip)
        if allowed:
            print(f"FIREWALL CHECK FAILED: protected address {ip} could be blocked")
            return 1
    print("Protected addresses cannot be blocked: OK")
    print("\nFIREWALL CHECK OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
