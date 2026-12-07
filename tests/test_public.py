"""Public acceptance tests for pre-authentication."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from krbpreauth import (
    STAGES,
    check_window,
    compile_realm,
    decrypt_timestamp,
    issue_ticket,
    profile,
    run_as_req,
    scan_padata,
    select_etype,
)

REALM = "EXAMPLE.COM"
USER = "alice"
SECRET = "s3cret-pass"
NOW = 1040


def realm(**over):
    raw = {
        "realm": REALM,
        "principals": [[USER, SECRET], ["bob", "other-pass"]],
        "etypes": ["aes256-cts", "rc4-hmac"],
        "max_skew": 300,
        "require_preauth": True,
    }
    raw.update(over)
    return {"realm": raw}


def key(name=USER):
    return hashlib.sha256("{}:{}:{}".format(name, REALM, SECRET).encode("ascii")).digest()


def mac(timestamp=NOW, name=USER):
    material = "ts|{}|{}|{}".format(timestamp, name, REALM)
    return hmac.new(key(name), material.encode("ascii"), hashlib.sha256).hexdigest()


def request(timestamp=NOW, name=USER, **over):
    raw = {
        "principal": name,
        "padata": [
            {"type": "pa-enc-timestamp", "value": {"timestamp": timestamp, "mac": mac(timestamp, name)}},
            {"type": "pa-etype-info", "value": ["aes256-cts", "rc4-hmac"]},
        ],
    }
    raw.update(over)
    return raw


def parsed(**over):
    return compile_realm(realm(**over))


def scanned(**over):
    return scan_padata(parsed(), request(**over))


def decrypted(**over):
    return decrypt_timestamp(scanned(**over))


def windowed(now=NOW, seen=None, **over):
    return check_window(decrypted(**over), now, seen if seen is not None else [])


def etyped(**over):
    return select_etype(windowed(**over))


def test_realm_windows_and_keys():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["skew"] == [0, 300]
    assert compile_realm(realm(max_skew=300))["max_skew"] == 300
    with pytest.raises(ValueError):
        compile_realm(realm(max_skew=301))
    with pytest.raises(ValueError):
        compile_realm(realm(etypes=["aes256-cts", "aes256-cts"]))


def test_padata_carries_one_ordered_timestamp():
    state = scanned()
    assert state["state"] == "scanned" and state["stages"] == ["parse", "padata"]
    assert state["timestamp"] == NOW and state["offered"] == ["aes256-cts", "rc4-hmac"]

    flipped = request()
    flipped["padata"].reverse()
    reordered = scan_padata(parsed(), flipped)
    assert reordered["state"] == "skipped" and reordered["reason"] == "order"

    with pytest.raises(ValueError):
        scan_padata(parsed(), request(padata=[{"type": "pa-enc-timestamp", "value": {"timestamp": NOW, "mac": mac()}}, {"type": "pa-enc-timestamp", "value": {"timestamp": NOW, "mac": mac()}}]))

    empty = request()
    empty["padata"] = [{"type": "pa-etype-info", "value": ["aes256-cts"]}]
    assert scan_padata(parsed(), empty)["reason"] == "preauth"


def test_authenticator_binds_principal_and_realm():
    assert decrypted()["state"] == "decrypted" and decrypted()["stages"] == list(STAGES[:3])

    wrong = request()
    wrong["padata"][0]["value"]["mac"] = mac(NOW, "bob")
    assert decrypt_timestamp(scan_padata(parsed(), wrong))["reason"] == "mac"

    unknown = request(name="carol")
    assert decrypt_timestamp(scan_padata(parsed(), unknown))["reason"] == "principal"

    loose = request()
    loose["padata"][0]["value"]["mac"] = hmac.new(key(), "ts|{}".format(NOW).encode("ascii"), hashlib.sha256).hexdigest()
    assert decrypt_timestamp(scan_padata(parsed(), loose))["reason"] == "mac"


def test_clock_window_is_closed_and_history_is_scanned():
    assert windowed()["state"] == "windowed"
    assert windowed(now=NOW + 300)["state"] == "windowed"
    assert windowed(now=NOW + 301)["reason"] == "skew"
    assert windowed(now=NOW - 301)["reason"] == "skew"

    replay = windowed(seen=[NOW - 5, NOW, NOW + 5])
    assert replay["state"] == "skipped" and replay["reason"] == "replay"
    with pytest.raises(ValueError):
        windowed(seen=["x"])


def test_etype_uses_realm_preference_not_client_order():
    swapped = request()
    swapped["padata"][1]["value"] = ["rc4-hmac", "aes256-cts"]
    chosen = select_etype(check_window(decrypt_timestamp(scan_padata(parsed(), swapped)), NOW, []))
    assert chosen["state"] == "etyped" and chosen["etype"] == "aes256-cts"

    weak = parsed(etypes=["rc4-hmac"])
    state = select_etype(check_window(decrypt_timestamp(scan_padata(weak, request())), NOW, []))
    assert state["etype"] == "rc4-hmac"

    odd = request()
    odd["padata"][1]["value"] = ["des-cbc-md5"]
    with pytest.raises(ValueError):
        select_etype(check_window(decrypt_timestamp(scan_padata(parsed(), odd)), NOW, []))

    ticket = issue_ticket(chosen, swapped)
    assert ticket["state"] == "issued" and ticket["etype"] == "aes256-cts"
    assert ticket["expires_at"] == NOW + 600
    done = run_as_req(realm(), request(), NOW, [])
    assert done["state"] == "issued" and done["stages"] == list(STAGES)