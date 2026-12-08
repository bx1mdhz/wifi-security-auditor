#!/usr/bin/env python3
"""Wi-Fi Security Auditor — audit YOUR OWN Wi-Fi from data you enter.

Defensive / legal only. Only audit a Wi-Fi network you own or have written
permission to test. The user types in the network details (SSID, encryption
type, password length/strength, WPS on/off, channel, list of connected
clients) — the tool never captures packets, never cracks anything, never
attacks any network, and never tries to connect to a network. It only
scores what you tell it and gives fix advice in simple English and French.
"""
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path

COMMON_PASSWORDS_PATH = Path(__file__).parent / "data" / "common_passwords.txt"

# Encryption -> (score out of 40, verdict EN, verdict FR)
ENCRYPTION_SCORES = {
    "WPA3": (40, "WPA3 — the strongest home Wi-Fi encryption.",
             "WPA3 — le chiffrement Wi-Fi le plus fort."),
    "WPA2": (30, "WPA2 — good, but WPA3 is better if your router offers it.",
             "WPA2 — bon, mais WPA3 est mieux si votre routeur le propose."),
    "WPA": (15, "WPA is old and weak — upgrade to WPA2 or WPA3.",
            "WPA est ancien et faible — passez à WPA2 ou WPA3."),
    "WEP": (0, "WEP is broken — it can be cracked in minutes. Stop using it.",
            "WEP est cassé — on peut le craquer en quelques minutes. Ne l'utilisez plus."),
    "OPEN": (0, "No password — anyone nearby can use your Wi-Fi and see "
            "your traffic. Set a password now.",
            "Pas de mot de passe — n'importe qui peut utiliser votre Wi-Fi "
            "et voir votre trafic. Mettez un mot de passe."),
}

# 2.4 GHz channels that do not overlap each other.
GOOD_24GHZ_CHANNELS = {1, 6, 11}


@dataclass
class Check:
    id: str
    title: str
    title_fr: str
    severity: str
    weight: int
    passed: bool
    evidence: str
    evidence_fr: str
    fix: str
    fix_fr: str

    def to_dict(self):
        return asdict(self)


@dataclass
class AuditResult:
    ssid: str
    score: int
    checks: list = field(default_factory=list)
    created_at: str = ""

    def to_dict(self):
        return {"ssid": self.ssid, "score": self.score,
                "created_at": self.created_at,
                "checks": [c.to_dict() for c in self.checks]}

    @property
    def failed(self):
        return [c for c in self.checks if not c.passed]


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def load_common_passwords():
    """Bundled list of common weak passwords (for checking, never for use)."""
    if not COMMON_PASSWORDS_PATH.exists():
        return set()
    return {line.strip().lower() for line in
            COMMON_PASSWORDS_PATH.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")}


def password_strength(password):
    """Score a password 0-100 from its shape only. The password is never
    stored, sent or logged — only its length and character classes count.

    Returns (score, verdict_en, verdict_fr).
    """
    if not password:
        return 0, "No password set.", "Aucun mot de passe."
    common = load_common_passwords()
    if password.lower() in common:
        return 0, ("This password is on the list of the most common passwords "
                   "— anyone can guess it. Change it now."), \
            ("Ce mot de passe est dans la liste des mots de passe les "
             "plus courants — n'importe qui peut le deviner. Changez-le.")
    score = 0
    length = len(password)
    if length >= 16:
        score += 40
    elif length >= 12:
        score += 30
    elif length >= 8:
        score += 15
    else:
        score += 0
    classes = 0
    if re.search(r"[a-z]", password):
        classes += 1
    if re.search(r"[A-Z]", password):
        classes += 1
    if re.search(r"[0-9]", password):
        classes += 1
    if re.search(r"[^a-zA-Z0-9]", password):
        classes += 1
    score += classes * 15  # up to +60
    score = min(100, score)
    if score >= 80:
        verdict = ("Strong password — long and mixed. Keep it secret.",
                   "Mot de passe fort — long et varié. Gardez-le secret.")
    elif score >= 50:
        verdict = ("Medium password — make it longer (12+ characters) and "
                   "mix letters, numbers and symbols.",
                   "Mot de passe moyen — allongez-le (12+ caractères) et "
                   "mélangez lettres, chiffres et symboles.")
    else:
        verdict = ("Weak password — too short or too simple. Use 12+ "
                   "characters with letters, numbers and symbols.",
                   "Mot de passe faible — trop court ou trop simple. "
                   "Utilisez 12+ caractères avec lettres, chiffres et symboles.")
    return score, verdict[0], verdict[1]


def audit_wifi(ssid, encryption="WPA2", password="", wps_enabled=False,
               channel=None, band="2.4GHz", clients=None, known_clients=None,
               nearby_aps=None):
    """Audit one Wi-Fi network from user-supplied data.

    clients: list of {"mac": ..., "name": ...} connected to the network.
    known_clients: list of MACs the user recognises.
    nearby_aps: list of {"ssid": ..., "bssid": ..., "channel": ...} the user
        saw in a Wi-Fi scan (from the phone / laptop Wi-Fi list).
    """
    ssid = (ssid or "").strip()
    encryption = (encryption or "WPA2").strip().upper()
    clients = clients or []
    known = {m.strip().upper() for m in (known_clients or [])}
    nearby_aps = nearby_aps or []
    checks = []

    # 1. Encryption (weight 40)
    enc_score, enc_en, enc_fr = ENCRYPTION_SCORES.get(
        encryption, ENCRYPTION_SCORES["WPA2"])
    checks.append(Check(
        id="encryption", title="Encryption type", title_fr="Type de chiffrement",
        severity="HIGH" if enc_score < 30 else "LOW", weight=40,
        passed=enc_score >= 30,
        evidence=f"{encryption}: {enc_en}", evidence_fr=f"{encryption}: {enc_fr}",
        fix="Set the router to WPA3 (or WPA2 if WPA3 is not available). "
            "Never use WEP or an open network.",
        fix_fr="Réglez le routeur sur WPA3 (ou WPA2 si WPA3 n'est pas "
               "disponible). N'utilisez jamais WEP ni un réseau ouvert."))

    # 2. Password strength (weight 25)
    pw_score, pw_en, pw_fr = password_strength(password)
    checks.append(Check(
        id="password", title="Wi-Fi password strength",
        title_fr="Force du mot de passe Wi-Fi",
        severity="HIGH" if pw_score < 50 else "LOW", weight=25,
        passed=pw_score >= 50,
        evidence=f"Password score {pw_score}/100: {pw_en}",
        evidence_fr=f"Score du mot de passe {pw_score}/100 : {pw_fr}",
        fix="Use a password of 12+ characters with upper and lower case "
            "letters, numbers and a symbol. Never reuse a password and "
            "never use a common one.",
        fix_fr="Utilisez un mot de passe de 12+ caractères avec majuscules, "
               "minuscules, chiffres et un symbole. Ne réutilisez jamais un "
               "mot de passe et n'utilisez pas un mot de passe courant."))

    # 3. WPS (weight 15)
    checks.append(Check(
        id="wps", title="WPS disabled", title_fr="WPS désactivé",
        severity="MEDIUM", weight=15, passed=not wps_enabled,
        evidence=("WPS is OFF." if not wps_enabled
                  else "WPS is ON — it has a known weakness (PIN brute force)."),
        evidence_fr=("WPS est DÉSACTIVÉ." if not wps_enabled
                     else "WPS est ACTIVÉ — il a une faiblesse connue "
                          "(attaque par force brute sur le code PIN)."),
        fix="Turn WPS OFF in the router settings. Use the Wi-Fi password "
            "to connect new devices instead.",
        fix_fr="Désactivez WPS dans les réglages du routeur. Utilisez le "
               "mot de passe Wi-Fi pour connecter les nouveaux appareils."))

    # 4. Channel (weight 5)
    if channel is None:
        ch_passed, ch_en, ch_fr = True, "No channel given — skipped.", \
            "Aucun canal donné — ignoré."
    elif band == "5GHz":
        ch_passed, ch_en, ch_fr = True, \
            f"Channel {channel} on 5 GHz — fine.", \
            f"Canal {channel} en 5 GHz — bien."
    else:
        ch_passed = channel in GOOD_24GHZ_CHANNELS
        ch_en = (f"Channel {channel} — good, it does not overlap other "
                 f"channels." if ch_passed else
                 f"Channel {channel} overlaps channels 1, 6 and 11 — "
                 f"your Wi-Fi will be slower and less stable.")
        ch_fr = (f"Canal {channel} — bien, il ne chevauche pas les autres "
                 f"canaux." if ch_passed else
                 f"Canal {channel} chevauche les canaux 1, 6 et 11 — "
                 f"votre Wi-Fi sera plus lent et moins stable.")
    checks.append(Check(
        id="channel", title="Wi-Fi channel", title_fr="Canal Wi-Fi",
        severity="LOW", weight=5, passed=ch_passed,
        evidence=ch_en, evidence_fr=ch_fr,
        fix="On 2.4 GHz use channel 1, 6 or 11 (whichever is least busy "
            "around you). On 5 GHz any channel is fine.",
        fix_fr="En 2.4 GHz, utilisez le canal 1, 6 ou 11 (le moins occupé "
               "autour de vous). En 5 GHz, n'importe quel canal convient."))

    # 5. Unknown clients (weight 10)
    unknown = [c for c in clients
               if c.get("mac", "").strip().upper() not in known]
    checks.append(Check(
        id="clients", title="Unknown connected devices",
        title_fr="Appareils connectés inconnus",
        severity="MEDIUM" if unknown else "LOW", weight=10,
        passed=not unknown,
        evidence=(f"{len(clients)} device(s) connected, all known."
                  if not unknown else
                  f"{len(unknown)} unknown device(s) connected: "
                  + ", ".join(c.get("mac", "?") for c in unknown)
                  + ". Check who owns them."),
        evidence_fr=(f"{len(clients)} appareil(s) connecté(s), tous connus."
                     if not unknown else
                     f"{len(unknown)} appareil(s) inconnu(s) connecté(s) : "
                     + ", ".join(c.get("mac", "?") for c in unknown)
                     + ". Vérifiez à qui ils appartiennent."),
        fix="Change the Wi-Fi password and, on the router, block the MAC "
            "addresses you do not recognise.",
        fix_fr="Changez le mot de passe Wi-Fi et, sur le routeur, bloquez "
               "les adresses MAC que vous ne reconnaissez pas."))

    # 6. Rogue access point (weight 5)
    rogues = [ap for ap in nearby_aps
              if ap.get("ssid", "").strip().lower() == ssid.lower()]
    checks.append(Check(
        id="rogue_ap", title="Rogue access point check",
        title_fr="Vérification des faux points d'accès",
        severity="HIGH" if rogues else "LOW", weight=5,
        passed=not rogues,
        evidence=("No other network with the same name was reported."
                  if not rogues else
                  f"{len(rogues)} other network(s) use the same name "
                  f"'{ssid}' nearby: "
                  + ", ".join(ap.get("bssid", "?") for ap in rogues)
                  + ". One of them may be a fake copy of your network."),
        evidence_fr=("Aucun autre réseau avec le même nom n'a été signalé."
                     if not rogues else
                     f"{len(rogues)} autre(s) réseau(x) utilisent le même "
                     f"nom '{ssid}' à proximité : "
                     + ", ".join(ap.get("bssid", "?") for ap in rogues)
                     + ". L'un d'eux peut être une fausse copie de votre réseau."),
        fix="If a network copies your SSID, warn your clients not to "
            "connect to it, and report it. Keep your real network on WPA2/WPA3.",
        fix_fr="Si un réseau copie votre SSID, prévenez vos clients de ne "
               "pas s'y connecter, et signalez-le. Gardez votre vrai réseau "
               "en WPA2/WPA3."))

    total = sum(c.weight for c in checks)
    earned = sum(c.weight for c in checks if c.passed)
    score = round(100 * earned / total) if total else 100
    return AuditResult(ssid=ssid or "(no name)", score=score,
                       checks=checks, created_at=_now())


def render_report_markdown(audit):
    lines = ["# Wi-Fi Security Audit — Report", "",
             f"- **Network (SSID):** {audit.ssid}",
             f"- **Score:** {audit.score}/100",
             f"- **Date:** {audit.created_at}", "",
             "| Check | Status | What it means | Fix |",
             "|---|---|---|---|"]
    for c in audit.checks:
        status = "PASS" if c.passed else "FAIL"
        lines.append(f"| {c.title} ({c.title_fr}) | {status} | "
                     f"{c.evidence} | {c.fix} |")
    lines += ["",
              "## Fixes in French / Corrections en français", ""]
    for c in audit.failed:
        lines.append(f"- **{c.title_fr}** : {c.fix_fr}")
    lines += ["",
              "> Legal note: only audit a Wi-Fi network you own or have "
              "written permission to test. This tool never captures packets "
              "and never attacks any network."]
    return "\n".join(lines)
