"""Step 8 check on the real computer: phishing model + VirusTotal API key.

1. Loads the phishing model and checks a few URLs (no internet needed).
2. Asks VirusTotal about the EICAR test file by its SHA-256 hash only (no file is created or
   uploaded). EICAR is the harmless standard antivirus test file, so VirusTotal must say "Malicious".
   This uses 1 of the 500 free requests per day.

Run (venv active, from the project root):
    python scripts\\scan_check.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import config  # noqa: E402
from modules.malware import VT_GUI, MalwareError, VirusTotalClient, verdict_from_stats  # noqa: E402
from modules.phishing import PhishingDetector, PhishingError  # noqa: E402

EICAR_SHA256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
URLS = {
    "https://github.com/shiza-74/NeuralNova": "Safe",
    "https://outlook.office.com/mail/inbox": "Safe",
    "http://paypal.com.account-verify-login.xyz/signin/": "Phishing",
    "http://192.168.12.45/secure/bank/login.php": "Phishing",
}


def main() -> int:
    ok = True
    print("1) Phishing model")
    try:
        detector = PhishingDetector()
        for url, expected in URLS.items():
            r = detector.check(url)
            good = r.verdict == expected
            ok &= good
            print(f"   {'OK ' if good else 'BAD'} {r.verdict:<8} {r.confidence:.2f} {r.source:<12} {url}")
    except PhishingError as exc:
        print(f"   FAILED: {exc}")
        ok = False

    print("2) VirusTotal")
    if not config.VIRUSTOTAL_API_KEY:
        print("   FAILED: VIRUSTOTAL_API_KEY is empty in .env")
        ok = False
    else:
        print(f"   key found in .env ({len(config.VIRUSTOTAL_API_KEY)} characters)")
        try:
            report = VirusTotalClient(config.VIRUSTOTAL_API_KEY).file_report(EICAR_SHA256)
            if report is None:
                print("   FAILED: VirusTotal does not know the EICAR file (unexpected)")
                ok = False
            else:
                verdict, hits, _, total = verdict_from_stats(report["last_analysis_stats"])
                print(f"   EICAR test file: {verdict}, {hits} of {total} engines  ({VT_GUI}{EICAR_SHA256})")
                ok &= verdict == "Malicious"
        except MalwareError as exc:
            print(f"   FAILED ({exc.code}): {exc}")
            ok = False

    print("\nSCAN CHECK OK" if ok else "\nSCAN CHECK FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
