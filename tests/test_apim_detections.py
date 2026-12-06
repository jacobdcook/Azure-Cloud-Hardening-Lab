import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detections" / "apim"))

import detect_apim as da  # noqa: E402

EVENTS = json.loads((ROOT / "detections/apim/fixtures/apim_events.json").read_text())
ATTACK = [e for e in EVENTS if e["label"] == "attack"]
BENIGN = [e for e in EVENTS if e["label"] == "benign"]
P = "Microsoft.ApiManagement/service/"


def rules(alerts):
    return {a["rule"] for a in alerts}


def act(op, caller="", ip="203.0.113.5", svc="s", ts="2026-12-04T00:00:00Z", status="Succeeded"):
    return {"table": "AzureActivity", "ts": ts, "service": svc, "operation": op,
            "caller": caller, "caller_ip": ip, "status": status}


def test_attack_fires_every_rule_and_chain():
    assert rules(da.run(EVENTS)) == {
        "apim_untrusted_secret_read", "apim_untrusted_admin_write",
        "apim_key_used_from_new_ip", "apim_admin_plane_takeover_chain",
    }


def test_benign_admin_ci_failed_and_non_apim_traffic_is_silent():
    assert da.run(BENIGN) == []


def test_alerts_only_land_on_attack_events():
    attack_ts = {e["ts"] for e in ATTACK}
    alerts = [a for a in da.run(EVENTS) if a["rule"] != "apim_admin_plane_takeover_chain"]
    assert alerts and all(a["ts"] in attack_ts for a in alerts)


def test_key_replay_alerts_once_per_new_ip_and_skips_baseline_ip():
    replay = da.key_replay(EVENTS)
    assert [(a["subscription_id"], a["caller_ip"]) for a in replay] == [("sub-partner-01", "203.0.113.77")]


def test_allowlisted_caller_outside_admin_network_still_fires():
    e = act(P + "namedValues/listValue/action", caller="platform-admin@contoso.example", ip="203.0.113.200")
    assert len(da.secret_read([e])) == 1
    e["caller_ip"] = "198.51.100.20"
    assert da.secret_read([e]) == []


def test_blank_or_garbage_ip_is_untrusted():
    e = act(P + "users/write", caller="platform-admin@contoso.example", ip="")
    assert len(da.rogue_admin_object([e])) == 1


def test_chain_needs_follow_up_within_24h_after_read():
    read = {"rule": "apim_untrusted_secret_read", "service": "s", "ts": "2026-12-04T00:00:00Z"}
    late = {"rule": "apim_untrusted_admin_write", "service": "s", "ts": "2026-12-05T00:00:01Z"}
    before = {"rule": "apim_key_used_from_new_ip", "service": "s", "ts": "2026-12-03T23:59:00Z"}
    other = {"rule": "apim_untrusted_admin_write", "service": "t", "ts": "2026-12-04T01:00:00Z"}
    assert da.chain([read, late, before, other]) == []
    late["ts"] = "2026-12-04T23:00:00Z"
    assert len(da.chain([read, late])) == 1
