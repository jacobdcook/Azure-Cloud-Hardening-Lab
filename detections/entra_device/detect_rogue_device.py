"""Rogue Entra ID device detections (device-code phishing campaign, Huntress, 2026-12-03).

The victim approves a device code on the real Microsoft page. The attacker uses the
resulting token to register a fake Windows device and get a Primary Refresh Token
(PRT) for it. That PRT can outlive a password reset, so the device is the persistence.

Input: a JSON list of normalized, synthetic events.
  SigninLogs / AADNonInteractiveUserSignInLogs -> {"table", "ts", "user", "ip", "resource", "protocol",
      "transfer_method", "device_id", "result"}   result "0" = success
  AuditLogs -> {"table", "ts", "operation", "user", "result"}, and for "Add device" also
      {"device_id", "device_name", "os_version", "hardware_ids"}   user = registered owner
"""

import json
import re
import sys
from datetime import datetime, timedelta

SIGNIN_TABLES = ("SigninLogs", "AADNonInteractiveUserSignInLogs")
WINDOW = timedelta(minutes=60)
# Published indicators. Attackers can change all of these, so this rule is medium on its own.
CAMPAIGN_NAME = re.compile(r"MH-[0-9A-F]{16}")
TOOLKIT_BUILDS = re.compile(r"10\.0\.(19041\.928|19045\.2006|19045\.0|26100(\.\d+)?)")
PASSWORD_OPS = {"Reset user password", "Change user password", "Reset password (by admin)",
                "Reset password (self-service)", "Change password (self-service)"}


def _ts(e):
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))


def _signins(events):
    return sorted((e for e in events if e["table"] in SIGNIN_TABLES and e["result"] == "0"), key=_ts)


def _audit(events, operations):
    return sorted((e for e in events if e["table"] == "AuditLogs" and e["operation"] in operations
                   and e["result"] == "success"), key=_ts)


def _same_user(a, b):
    return a["user"].lower() == b["user"].lower()


def _alert(rule, severity, technique, e, **extra):
    return {"rule": rule, "severity": severity, "technique": technique, "ts": e["ts"],
            "user": e["user"], "device_id": e["device_id"], **extra}


def device_code_registration(events):
    """DEV-01: device added within 60 min of a device-code token for Device Registration Service (T1098.005).

    transfer_method stays deviceCodeFlow when the token is refreshed, so a later
    non-interactive redemption from another IP still counts.
    """
    codes = [s for s in _signins(events) if s["resource"] == "Device Registration Service"
             and (s["protocol"] == "deviceCode" or s["transfer_method"] == "deviceCodeFlow")]
    alerts = []
    for d in _audit(events, {"Add device"}):
        hits = [s for s in codes if _same_user(s, d) and timedelta(0) <= _ts(d) - _ts(s) <= WINDOW]
        if hits:
            alerts.append(_alert("entra_device_code_registration", "high", "T1098.005", d,
                                 device_name=d["device_name"], signin_ips=sorted({s["ip"] for s in hits})))
    return alerts


def toolkit_fingerprint(events):
    """DEV-02: campaign device name, or a toolkit default build with no hardware IDs (T1098.005)."""
    return [_alert("entra_toolkit_device_fingerprint", "medium", "T1098.005", d,
                   device_name=d["device_name"], os_version=d["os_version"])
            for d in _audit(events, {"Add device"})
            if CAMPAIGN_NAME.fullmatch(d["device_name"])
            or (TOOLKIT_BUILDS.fullmatch(d["os_version"]) and not d["hardware_ids"])]


def rogue_device_signin(events, flagged):
    """DEV-03: flagged device signs in; critical if the owner's password was already reset (T1078.004).

    One alert per device per severity.
    """
    added = {}
    for a in flagged:
        added.setdefault(a["device_id"], a)
    resets = _audit(events, PASSWORD_OPS)
    alerts, seen = [], set()
    for s in _signins(events):
        d = added.get(s["device_id"])
        if d is None or _ts(s) < _ts(d):
            continue
        survived = any(_same_user(r, d) and _ts(d) < _ts(r) < _ts(s) for r in resets)
        severity = "critical" if survived else "high"
        if (s["device_id"], severity) not in seen:
            seen.add((s["device_id"], severity))
            alerts.append(_alert("entra_rogue_device_signin", severity, "T1078.004", s, ip=s["ip"],
                                 resource=s["resource"], after_password_reset=survived))
    return alerts


def run(events):
    flagged = device_code_registration(events) + toolkit_fingerprint(events)
    return flagged + rogue_device_signin(events, flagged)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "detections/entra_device/fixtures/device_events.json"
    with open(path) as f:
        for a in run(json.load(f)):
            print(json.dumps(a))
