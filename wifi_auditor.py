#!/usr/bin/env python3
"""Wi-Fi Security Auditor — command-line interface.

Usage:
    python wifi_auditor.py demo
    python wifi_auditor.py audit --ssid "Shop-WiFi" --encryption WPA2 \
        --password-length 14 --wps off --channel 6
    python wifi_auditor.py list
    python wifi_auditor.py report 1 --output report.md

Legal: only audit a Wi-Fi network you own or have written permission to
test. This tool never captures packets and never attacks any network.
The password itself is never typed in — only its strength is estimated
from the length and character classes you describe, or you can pass
--password to check it locally (it is never stored or sent anywhere).
"""
import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))

import db as dbmod  # noqa: E402
from auditor import audit_wifi, render_report_markdown  # noqa: E402


def _print_audit(audit):
    print(f"Network: {audit.ssid}   Score: {audit.score}/100")
    print()
    for c in audit.checks:
        status = "PASS" if c.passed else "FAIL"
        print(f"  [{status}] {c.title} ({c.title_fr}) — {c.evidence}")
        if not c.passed:
            print(f"         Fix: {c.fix}")
            print(f"         Correction : {c.fix_fr}")
    print()


DEMO = {
    "ssid": "Cafe-Atlas-WiFi",
    "encryption": "WPA2",
    "password": "atlas2024",
    "wps_enabled": True,
    "channel": 3,
    "band": "2.4GHz",
    "clients": [
        {"mac": "50:C7:BF:12:34:56", "name": "Router"},
        {"mac": "F4:0B:93:77:88:99", "name": "Unknown phone"},
    ],
    "known_clients": ["50:C7:BF:12:34:56"],
    "nearby_aps": [
        {"ssid": "Cafe-Atlas-WiFi", "bssid": "AA:BB:CC:11:22:33", "channel": 3},
    ],
}


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Wi-Fi Security Auditor (defensive, no packet capture)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("demo", help="Audit the bundled demo network")

    p = sub.add_parser("audit", help="Audit your own Wi-Fi from data you enter")
    p.add_argument("--ssid", required=True)
    p.add_argument("--encryption", default="WPA2",
                   choices=["WPA3", "WPA2", "WPA", "WEP", "OPEN"])
    p.add_argument("--password", default="",
                   help="Your Wi-Fi password (checked locally only, never stored)")
    p.add_argument("--wps", default="off", choices=["on", "off"])
    p.add_argument("--channel", type=int, default=None)
    p.add_argument("--band", default="2.4GHz", choices=["2.4GHz", "5GHz"])
    p.add_argument("--clients", default="",
                   help="Comma-separated MACs of connected devices")
    p.add_argument("--known-clients", default="",
                   help="Comma-separated MACs of devices you recognise")
    p.add_argument("--nearby-ssids", default="",
                   help="Comma-separated SSIDs seen nearby (for rogue AP check)")

    sub.add_parser("list", help="List saved audits")

    p_rep = sub.add_parser("report", help="Show a saved audit as Markdown")
    p_rep.add_argument("audit_id", type=int)
    p_rep.add_argument("--output", help="Write the report to a file")

    args = parser.parse_args(argv)

    if args.command == "demo":
        audit = audit_wifi(**DEMO)
        audit_id = dbmod.save_audit(audit)
        _print_audit(audit)
        print(f"Saved as audit #{audit_id}.")
    elif args.command == "audit":
        clients = [{"mac": m.strip()} for m in args.clients.split(",") if m.strip()]
        known = [m.strip() for m in args.known_clients.split(",") if m.strip()]
        nearby = [{"ssid": s.strip()} for s in args.nearby_ssids.split(",")
                  if s.strip()]
        audit = audit_wifi(
            ssid=args.ssid, encryption=args.encryption,
            password=args.password, wps_enabled=(args.wps == "on"),
            channel=args.channel, band=args.band,
            clients=clients, known_clients=known, nearby_aps=nearby)
        audit_id = dbmod.save_audit(audit)
        _print_audit(audit)
        print(f"Saved as audit #{audit_id}.")
    elif args.command == "list":
        for a in dbmod.list_audits():
            print(f"#{a['id']}  {a['ssid']}  {a['score']}/100  {a['created_at']}")
    elif args.command == "report":
        audit = dbmod.get_audit(args.audit_id)
        if not audit:
            print(f"No audit #{args.audit_id}.")
            return 1
        from auditor import AuditResult, Check
        result = AuditResult(
            ssid=audit["ssid"], score=audit["score"],
            created_at=audit["created_at"],
            checks=[Check(**c) for c in audit["checks"]])
        text = render_report_markdown(result)
        if args.output:
            Path(args.output).write_text(text, encoding="utf-8")
            print(f"Report written to {args.output}")
        else:
            print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
