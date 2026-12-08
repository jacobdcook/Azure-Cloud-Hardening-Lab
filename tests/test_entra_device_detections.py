import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "detections" / "entra_device"))

import detect_rogue_device as rd  # noqa: E402

EVENTS = json.loads((ROOT / "detections/entra_device/fixtures/device_events.json").read_text())
CODE = {"table": "SigninLogs", "ts": "2026-12-03T10:00:00Z", "user": "a@contoso.example", "ip": "192.0.2.1",
        "resource": "Device Registration Service", "protocol": "deviceCode", "transfer_method": "deviceCodeFlow",
        "device_id": "", "result": "0"}
ADD = {"table": "AuditLogs", "ts": "2026-12-03T10:05:00Z", "operation": "Add device", "user": "a@contoso.example",
       "device_id": "d1", "device_name": "LT-1", "os_version": "10.0.22631.1", "hardware_ids": ["[HWID]:h:1"],
       "result": "success"}


def test_attack_story_fires_in_order():
    assert [(a["rule"], a["severity"]) for a in rd.run(EVENTS)] == [
        ("entra_device_code_registration", "high"),
        ("entra_toolkit_device_fingerprint", "medium"),
        ("entra_rogue_device_signin", "high"),
        ("entra_rogue_device_signin", "critical"),
    ]
    assert {a["device_id"] for a in rd.run(EVENTS)} == {"dev-rogue-01"}


def test_benign_events_are_silent():
    assert rd.run([e for e in EVENTS if e["label"] == "benign"]) == []


def test_renamed_device_with_fake_hardware_is_still_caught_by_behavior():
    assert [a["rule"] for a in rd.run([CODE, ADD])] == ["entra_device_code_registration"]


def test_refreshed_token_keeps_device_code_origin():
    refreshed = {**CODE, "protocol": "none", "table": "AADNonInteractiveUserSignInLogs"}
    assert len(rd.device_code_registration([refreshed, ADD])) == 1


@pytest.mark.parametrize("change", [
    {"result": "530036"},
    {"resource": "Azure Resource Manager"},
    {"user": "b@contoso.example"},
    {"protocol": "oAuth2", "transfer_method": "none"},
    {"ts": "2026-12-03T10:06:00Z"},  # sign-in after the registration
    {"ts": "2026-12-03T09:04:59Z"},  # just outside 60 minutes
])
def test_registration_rule_needs_successful_matching_code_signin(change):
    assert rd.device_code_registration([{**CODE, **change}, ADD]) == []


@pytest.mark.parametrize("name,build,hw,hit", [
    ("MH-0123456789ABCDEF", "10.0.22631.1", ["x"], True),
    ("MH-0123456789ABCDEG", "10.0.22631.1", ["x"], False),
    ("LT-1", "10.0.19041.928", [], True),
    ("LT-1", "10.0.19041.928", ["x"], False),
    ("LT-1", "10.0.26100.2454", [], True),
    ("LT-1", "10.0.22631.1", [], False),
])
def test_fingerprint(name, build, hw, hit):
    e = {**ADD, "device_name": name, "os_version": build, "hardware_ids": hw}
    assert bool(rd.toolkit_fingerprint([e])) is hit


def test_only_a_reset_after_registration_raises_critical():
    use = {**CODE, "ts": "2026-12-03T12:00:00Z", "resource": "Office 365 Exchange Online", "device_id": "d1"}
    reset = {"table": "AuditLogs", "operation": "Reset user password", "user": "A@contoso.example", "result": "success"}

    def severities(ts):
        return [a["severity"] for a in rd.run([CODE, ADD, use, {**reset, "ts": ts}])
                if a["rule"] == "entra_rogue_device_signin"]

    assert severities("2026-12-03T11:00:00Z") == ["critical"]
    assert severities("2026-12-03T09:00:00Z") == ["high"]
    assert severities("2026-12-03T13:00:00Z") == ["high"]
