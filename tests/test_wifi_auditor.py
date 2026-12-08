"""Tests for the Wi-Fi Security Auditor v1.

No real network is touched: only user-supplied data is audited.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent.parent))

import db as dbmod  # noqa: E402
from auditor import (audit_wifi, load_common_passwords,  # noqa: E402
                     password_strength, render_report_markdown)


def _check(audit, check_id):
    return next(c for c in audit.checks if c.id == check_id)


def test_encryption_scores():
    assert audit_wifi("A", encryption="WPA3").score >= 60
    open_net = audit_wifi("A", encryption="OPEN", password="")
    assert _check(open_net, "encryption").passed is False
    assert _check(open_net, "encryption").weight == 40
    wep = audit_wifi("A", encryption="WEP")
    assert _check(wep, "encryption").passed is False
    wpa2 = audit_wifi("A", encryption="WPA2")
    assert _check(wpa2, "encryption").passed is True


def test_common_password_list_loads():
    common = load_common_passwords()
    assert "password" in common
    assert "12345678" in common
    assert "maroc123" in common
    assert len(common) >= 30


def test_password_strength():
    score, _, _ = password_strength("12345678")
    assert score == 0  # common password
    score, _, _ = password_strength("password")
    assert score == 0
    score, _, _ = password_strength("")
    assert score == 0
    score, _, _ = password_strength("abc")
    assert score < 50
    strong, _, _ = password_strength("K4d!m-Shop-2026-Secure")
    assert strong >= 80
    medium, _, _ = password_strength("Shop2026!")
    assert 50 <= medium < 100


def test_wps_flagged():
    audit = audit_wifi("A", wps_enabled=True)
    assert _check(audit, "wps").passed is False
    audit2 = audit_wifi("A", wps_enabled=False)
    assert _check(audit2, "wps").passed is True


def test_channel_check():
    assert _check(audit_wifi("A", channel=6), "channel").passed is True
    assert _check(audit_wifi("A", channel=1), "channel").passed is True
    assert _check(audit_wifi("A", channel=11), "channel").passed is True
    assert _check(audit_wifi("A", channel=3), "channel").passed is False
    assert _check(audit_wifi("A", channel=36, band="5GHz"),
                  "channel").passed is True
    assert _check(audit_wifi("A", channel=None), "channel").passed is True


def test_unknown_clients_flagged():
    audit = audit_wifi(
        "A",
        clients=[{"mac": "50:C7:BF:12:34:56"}, {"mac": "F4:0B:93:77:88:99"}],
        known_clients=["50:C7:BF:12:34:56"])
    check = _check(audit, "clients")
    assert check.passed is False
    assert "F4:0B:93:77:88:99" in check.evidence
    audit2 = audit_wifi(
        "A",
        clients=[{"mac": "50:C7:BF:12:34:56"}],
        known_clients=["50:C7:BF:12:34:56"])
    assert _check(audit2, "clients").passed is True


def test_rogue_ap_detection():
    audit = audit_wifi("Shop-WiFi", nearby_aps=[
        {"ssid": "Shop-WiFi", "bssid": "AA:BB:CC:11:22:33"}])
    check = _check(audit, "rogue_ap")
    assert check.passed is False
    assert "AA:BB:CC:11:22:33" in check.evidence
    audit2 = audit_wifi("Shop-WiFi", nearby_aps=[
        {"ssid": "Neighbour", "bssid": "AA:BB:CC:11:22:33"}])
    assert _check(audit2, "rogue_ap").passed is True


def test_perfect_network_scores_100():
    audit = audit_wifi(
        "Shop-WiFi", encryption="WPA3",
        password="K4d!m-Shop-2026-Secure", wps_enabled=False,
        channel=6, clients=[{"mac": "50:C7:BF:12:34:56"}],
        known_clients=["50:C7:BF:12:34:56"], nearby_aps=[])
    assert audit.score == 100
    assert audit.failed == []


def test_bad_network_scores_low():
    audit = audit_wifi(
        "Shop-WiFi", encryption="OPEN", password="", wps_enabled=True,
        channel=3, clients=[{"mac": "F4:0B:93:77:88:99"}],
        known_clients=[], nearby_aps=[{"ssid": "Shop-WiFi"}])
    assert audit.score < 30
    assert len(audit.failed) == 6


def test_demo_audit():
    from wifi_auditor import DEMO
    audit = audit_wifi(**DEMO)
    assert audit.ssid == "Cafe-Atlas-WiFi"
    assert audit.score < 60  # weak password + WPS + bad channel + rogue + unknown
    assert _check(audit, "password").passed is False
    assert _check(audit, "wps").passed is False
    assert _check(audit, "rogue_ap").passed is False


def test_report_markdown_bilingual():
    audit = audit_wifi("Shop-WiFi", encryption="WEP", wps_enabled=True)
    text = render_report_markdown(audit)
    assert "# Wi-Fi Security Audit" in text
    assert "Shop-WiFi" in text
    assert "Corrections en français" in text
    assert "WPS" in text


def test_db_round_trip(tmp_path):
    db_path = tmp_path / "test.db"
    audit = audit_wifi("Shop-WiFi", encryption="WPA2")
    audit_id = dbmod.save_audit(audit, path=db_path)
    assert audit_id == 1
    assert len(dbmod.list_audits(path=db_path)) == 1
    got = dbmod.get_audit(audit_id, path=db_path)
    assert got["ssid"] == "Shop-WiFi"
    assert len(got["checks"]) == 6
    assert dbmod.get_audit(999, path=db_path) is None


def test_flask_index_loads():
    import app as appmod
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert b"Wi-Fi Security Auditor" in resp.data
    assert b"never captures packets" in resp.data
    assert b"KADIM Mohamed" in resp.data


def test_flask_demo_audit(tmp_path, monkeypatch):
    import app as appmod
    monkeypatch.setattr(dbmod, "DB_PATH", tmp_path / "web.db")
    appmod.app.config["TESTING"] = True
    client = appmod.app.test_client()
    resp = client.post("/audit", data={"mode": "demo"})
    assert resp.status_code == 200
    assert b"Cafe-Atlas-WiFi" in resp.data
    assert b"FAIL" in resp.data
