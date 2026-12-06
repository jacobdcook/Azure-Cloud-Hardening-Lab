"""Azure API Management admin-plane abuse detections (CVE-2026-139934, KEV 2026-12-04).

The bug lets an unauthenticated caller run administrative and secrets-management
operations against APIM Classic instances. Microsoft has not published the exact
request shape, so these rules watch what the attacker has to do next: read
secrets, plant admin objects, and use the stolen subscription keys.

Input: a JSON list of normalized events from two Log Analytics tables.
  AzureActivity             -> {"table": "AzureActivity", "ts", "service", "operation", "caller", "caller_ip", "status"}
  ApiManagementGatewayLogs  -> {"table": "ApiManagementGatewayLogs", "ts", "service", "subscription_id", "caller_ip", "url", "status"}
Each detection returns alert dicts.
"""

import ipaddress
import json
import sys
from datetime import datetime, timedelta

# Who is allowed to touch the APIM management plane, and from where.
ADMIN_CALLERS = {"platform-admin@contoso.example", "11111111-2222-3333-4444-555555555555"}  # human admin + CI app id
ADMIN_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "198.51.100.0/24")]  # VNet + corp egress

SECRET_ACTIONS = ("/listsecrets/action", "/listvalue/action", "/listkeys/action", "/generatetoken/action")
ADMIN_WRITES = ("/users/write", "/subscriptions/write", "/backends/write", "/policies/write",
                "/namedvalues/write", "/identityproviders/write", "/apis/write")
WINDOW = timedelta(hours=24)


def _ts(e):
    return datetime.fromisoformat(e["ts"].replace("Z", "+00:00"))


def _alert(rule, severity, technique, e, **extra):
    return {"rule": rule, "severity": severity, "technique": technique,
            "service": e["service"], "ts": e["ts"], **extra}


def _trusted(e):
    """Allowlisted caller AND admin network. A blank caller is never trusted."""
    try:
        ip = ipaddress.ip_address(e.get("caller_ip") or "")
    except ValueError:
        return False
    return e.get("caller") in ADMIN_CALLERS and any(ip in n for n in ADMIN_NETS)


def _activity(events, suffixes):
    for e in events:
        op = e.get("operation", "").lower()
        if e["table"] == "AzureActivity" and e.get("status") == "Succeeded" \
                and op.startswith("microsoft.apimanagement/") and op.endswith(suffixes) and not _trusted(e):
            yield e


def secret_read(events):
    """APIM-01: secrets listed by an unknown caller or from outside admin networks (T1555.006)."""
    return [_alert("apim_untrusted_secret_read", "high", "T1555.006", e, operation=e["operation"],
                   caller=e.get("caller") or "<blank>", caller_ip=e.get("caller_ip"))
            for e in _activity(events, SECRET_ACTIONS)]


def rogue_admin_object(events):
    """APIM-02: users, subscriptions, backends or policies written by an untrusted caller (T1098)."""
    return [_alert("apim_untrusted_admin_write", "high", "T1098", e, operation=e["operation"],
                   caller=e.get("caller") or "<blank>", caller_ip=e.get("caller_ip"))
            for e in _activity(events, ADMIN_WRITES)]


def key_replay(events):
    """APIM-03: a subscription key used from a new IP within 24h after any secret read (T1078.004).

    Baseline = IPs that used that subscription before the first secret read on the service.
    """
    reads = {}
    for e in _activity(events, SECRET_ACTIONS):
        reads[e["service"]] = min(reads.get(e["service"], _ts(e)), _ts(e))
    gw = sorted((e for e in events if e["table"] == "ApiManagementGatewayLogs"), key=_ts)
    alerts, seen = [], set()
    for e in gw:
        first_read = reads.get(e["service"])
        key = (e["service"], e["subscription_id"])
        if first_read is None or _ts(e) < first_read:
            seen.add(key + (e["caller_ip"],))
        elif _ts(e) - first_read <= WINDOW and key + (e["caller_ip"],) not in seen:
            seen.add(key + (e["caller_ip"],))  # one alert per new IP per subscription
            alerts.append(_alert("apim_key_used_from_new_ip", "high", "T1078.004", e,
                                 subscription_id=e["subscription_id"], caller_ip=e["caller_ip"], url=e["url"]))
    return alerts


def chain(alerts):
    """Critical when a secret read is followed by a rogue write or key replay on one service within 24h."""
    out = []
    for svc in sorted({a["service"] for a in alerts}):
        hits = [a for a in alerts if a["service"] == svc]
        reads = sorted((a for a in hits if a["rule"] == "apim_untrusted_secret_read"), key=_ts)
        follow = [a for a in hits if a["rule"] in ("apim_untrusted_admin_write", "apim_key_used_from_new_ip")]
        for r in reads:
            if any(timedelta(0) <= _ts(f) - _ts(r) <= WINDOW for f in follow):
                out.append({"rule": "apim_admin_plane_takeover_chain", "severity": "critical",
                            "service": svc, "ts": r["ts"], "cve": "CVE-2026-139934"})
                break
    return out


DETECTIONS = [secret_read, rogue_admin_object, key_replay]


def run(events):
    alerts = [a for d in DETECTIONS for a in d(events)]
    return alerts + chain(alerts)


if __name__ == "__main__":
    path = sys.argv[1] if len(sys.argv) > 1 else "detections/apim/fixtures/apim_events.json"
    with open(path) as f:
        for a in run(json.load(f)):
            print(json.dumps(a))
