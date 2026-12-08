#!/usr/bin/env python3
"""Wi-Fi Security Auditor v1 — Flask web UI.

Defensive / legal only. Only audit a Wi-Fi network you own or have written
permission to test. The user types in the network details — the tool never
captures packets, never cracks anything, never attacks any network.
Demo mode works with no real network at all.
"""
from flask import Flask, render_template, request

import db as dbmod
from auditor import (AuditResult, Check, audit_wifi,
                     render_report_markdown)
from wifi_auditor import DEMO

app = Flask(__name__)
app.secret_key = "wifi-auditor-local-only-change-me"


@app.route("/", methods=["GET"])
def index():
    audits = dbmod.list_audits()
    return render_template("index.html", audits=audits, result=None,
                           message=None)


@app.route("/audit", methods=["POST"])
def do_audit():
    mode = request.form.get("mode", "demo")
    message = None
    result = None
    try:
        if mode == "demo":
            audit = audit_wifi(**DEMO)
        else:
            ssid = request.form.get("ssid", "").strip()
            if not ssid:
                raise ValueError("Enter the Wi-Fi name (SSID).")
            channel_raw = request.form.get("channel", "").strip()
            clients = [{"mac": m.strip()} for m in
                       request.form.get("clients", "").split(",") if m.strip()]
            known = [m.strip() for m in
                     request.form.get("known_clients", "").split(",")
                     if m.strip()]
            nearby = [{"ssid": s.strip()} for s in
                      request.form.get("nearby_ssids", "").split(",")
                      if s.strip()]
            audit = audit_wifi(
                ssid=ssid,
                encryption=request.form.get("encryption", "WPA2"),
                password=request.form.get("password", ""),
                wps_enabled=request.form.get("wps") == "on",
                channel=int(channel_raw) if channel_raw else None,
                band=request.form.get("band", "2.4GHz"),
                clients=clients, known_clients=known, nearby_aps=nearby)
        audit_id = dbmod.save_audit(audit)
        result = {"id": audit_id, **audit.to_dict()}
    except ValueError as exc:
        message = str(exc)
    except Exception as exc:  # noqa: BLE001 - show the error in the UI
        message = f"Audit failed: {exc}"
    audits = dbmod.list_audits()
    return render_template("index.html", audits=audits, result=result,
                           message=message)


@app.route("/report/<int:audit_id>", methods=["GET"])
def report(audit_id):
    audit = dbmod.get_audit(audit_id)
    if not audit:
        return "Report not found.", 404
    if request.args.get("format") == "md":
        result = AuditResult(
            ssid=audit["ssid"], score=audit["score"],
            created_at=audit["created_at"],
            checks=[Check(**c) for c in audit["checks"]])
        return render_report_markdown(result), 200, {
            "Content-Type": "text/markdown; charset=utf-8",
            "Content-Disposition": f"attachment; filename=wifi-report-{audit_id}.md",
        }
    return render_template("report.html", audit=audit)


if __name__ == "__main__":
    print("Wi-Fi Security Auditor v1 — http://127.0.0.1:3131")
    print("Defensive use only: only audit Wi-Fi networks you own or have permission for.")
    app.run(host="127.0.0.1", port=3131, debug=False)
