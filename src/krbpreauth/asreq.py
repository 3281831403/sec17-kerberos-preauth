"""Pre-authentication checks for a Kerberos key distribution centre.

Ordered stages: realm parse, padata scan, timestamp decrypt, clock window,
etype choice, ticket issue.  The timestamp is only meaningful when its
authenticator is bound to the principal and realm the realm data knows, and
the ticket type follows the realm preference rather than the client offer.
"""

from __future__ import annotations

import hashlib
import hmac
import re

ERROR = "invalid as request"
STAGES = ("parse", "padata", "decrypt", "window", "etype", "ticket")
PADATA = ("pa-enc-timestamp", "pa-etype-info", "pa-pac-request")
ETYPES = ("aes256-cts", "aes128-cts", "rc4-hmac")
MAX_PADATA = 8
MAX_PRINCIPALS = 4
MAX_SKEW = 300
LIFETIME = 600
REALM = re.compile(r"^[A-Z][A-Z0-9.-]{2,31}$")
PRINCIPAL = re.compile(r"^[a-z][a-z0-9._-]{2,31}$")
SECRET = re.compile(r"^[\x21-\x7e]{8,64}$")
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _object(value, required, optional=()):
    if not isinstance(value, dict):
        _fail()
    if not set(required) <= set(value) <= set(required) | set(optional):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _mac(key, material):
    return hmac.new(key, material.encode("ascii"), hashlib.sha256).hexdigest()


def profile():
    """Report the vocabulary and numeric windows of the realm."""
    return {
        "stages": list(STAGES),
        "padata": list(PADATA),
        "etypes": list(ETYPES),
        "skew": [0, MAX_SKEW],
        "lifetime": LIFETIME,
    }


def compile_realm(document):
    """Validate the realm document and derive one key per principal."""
    if not isinstance(document, dict) or set(document) != {"realm"}:
        _fail()
    raw = _exact(document["realm"], ("realm", "principals", "etypes", "max_skew", "require_preauth"))
    realm = _text(raw["realm"], 32, 3)
    if REALM.match(realm) is None:
        _fail()
    keys = {}
    for item in _items(raw["principals"], 1, MAX_PRINCIPALS):
        pair = _items(item, 2, 2)
        name = _text(pair[0], 32, 3)
        if PRINCIPAL.match(name) is None or name in keys:
            _fail()
        secret = _text(pair[1], 64, 8)
        if SECRET.match(secret) is None:
            _fail()
        material = "{}:{}:{}".format(name, realm, secret)
        keys[name] = hashlib.sha256(material.encode("ascii")).digest()
    etypes = []
    for item in _items(raw["etypes"], 1, len(ETYPES)):
        if item not in ETYPES or item in etypes:
            _fail()
        etypes.append(item)
    skew = _int(raw["max_skew"], 0, MAX_SKEW)
    if not isinstance(raw["require_preauth"], bool):
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "realm": realm,
        "keys": keys,
        "etypes": etypes,
        "max_skew": skew,
        "require_preauth": raw["require_preauth"],
    }


def scan_padata(parsed, request):
    """Scan padata: whitelisted, unique types; the bound timestamp exists
    and precedes the pa-etype-info negotiation entry."""
    if parsed.get("state") != "parsed":
        return parsed
    req = _exact(request, ("principal", "padata"))
    name = _text(req["principal"], 32, 3)
    if PRINCIPAL.match(name) is None:
        _fail()
    entries = _items(req["padata"], 1, MAX_PADATA)
    seen = set()
    ts_pos = None
    info_pos = None
    encrypted = None
    info = None
    for pos, item in enumerate(entries):
        entry = _exact(item, ("type", "value"))
        kind = _text(entry["type"], 32, 3)
        if kind not in PADATA or kind in seen:
            _fail()
        seen.add(kind)
        if kind == "pa-enc-timestamp":
            body = _exact(entry["value"], ("timestamp", "mac"))
            stamp = _int(body["timestamp"], 0, 2 ** 31)
            mac = _text(body["mac"], 64, 64)
            if HEX64.match(mac) is None:
                _fail()
            encrypted = {"timestamp": stamp, "mac": mac}
            ts_pos = pos
        elif kind == "pa-etype-info":
            offered = []
            for name2 in _items(entry["value"], 1, len(ETYPES)):
                text = _text(name2, 16, 3)
                if text in offered:
                    _fail()
                offered.append(text)
            info = offered
            info_pos = pos
        else:
            if not isinstance(entry["value"], bool):
                _fail()
    if encrypted is None:
        return _skip("padata", "preauth")
    if info is None:
        return _skip("padata", "etypes")
    if ts_pos is None or info_pos is None or ts_pos > info_pos:
        return _skip("padata", "order")
    state = dict(parsed)
    state.update(
        {
            "state": "scanned",
            "stage": "padata",
            "stages": list(STAGES[:2]),
            "principal": name,
            "timestamp": encrypted["timestamp"],
            "mac": encrypted["mac"],
            "offered": info,
        }
    )
    return state


def decrypt_timestamp(scanned):
    """Verify the authenticator over timestamp bound to principal and realm.

    The credential is computed over the concatenation of timestamp, principal
    and realm with the realm-derived key and compared in full.
    """
    if scanned.get("state") != "scanned":
        return scanned
    name = scanned["principal"]
    if name not in scanned["keys"]:
        return _skip("decrypt", "principal")
    material = "ts|{}|{}|{}".format(scanned["timestamp"], name, scanned["realm"])
    expect = _mac(scanned["keys"][name], material)
    if not hmac.compare_digest(expect, scanned["mac"]):
        return _skip("decrypt", "mac")
    state = dict(scanned)
    state.update(
        {
            "state": "decrypted",
            "stage": "decrypt",
            "stages": list(STAGES[:3]),
            "stamp": scanned["timestamp"],
        }
    )
    return state


def check_window(decrypted, now, seen):
    """Check the closed clock window and scan the whole replay cache."""
    if decrypted.get("state") != "decrypted":
        return decrypted
    stamp = _int(now, 0, 2 ** 31)
    skew = decrypted["max_skew"]
    if abs(stamp - decrypted["stamp"]) > skew:
        return _skip("window", "skew")
    history = [_int(item, 0, 2 ** 31) for item in _items(seen, 0, 64)]
    if decrypted["stamp"] in history:
        return _skip("window", "replay")
    state = dict(decrypted)
    state.update(
        {
            "state": "windowed",
            "stage": "window",
            "stages": list(STAGES[:4]),
            "now": stamp,
        }
    )
    return state


def select_etype(windowed):
    """Pick the realm-preferred etype from the intersection with the offer.

    Every offered type must be registered; client order is ignored.  An empty
    intersection is refused as no available algorithm.
    """
    if windowed.get("state") != "windowed":
        return windowed
    offered = windowed["offered"]
    for name in offered:
        if name not in ETYPES:
            _fail()
    offered_set = set(offered)
    for candidate in windowed["etypes"]:
        if candidate in offered_set:
            state = dict(windowed)
            state.update(
                {
                    "state": "etyped",
                    "stage": "etype",
                    "stages": list(STAGES[:5]),
                    "etype": candidate,
                }
            )
            return state
    return _skip("etype", "etype")


def issue_ticket(etyped, request):
    """Issue a ticket whose type is the one the realm selected."""
    if etyped.get("state") != "etyped":
        return etyped
    req = _exact(request, ("principal", "padata"))
    name = _text(req["principal"], 32, 3)
    if name != etyped["principal"]:
        return _skip("ticket", "principal")
    material = "{}:{}:{}:{}".format(etyped["realm"], name, etyped["etype"], etyped["now"])
    return {
        "state": "issued",
        "stage": "ticket",
        "stages": list(STAGES),
        "allowed": True,
        "ticket_id": "tgt_" + hashlib.sha256(material.encode("ascii")).hexdigest()[:24],
        "principal": name,
        "realm": etyped["realm"],
        "etype": etyped["etype"],
        "issued_at": etyped["now"],
        "expires_at": etyped["now"] + LIFETIME,
    }


def run_as_req(document, request, now, seen):
    """Drive parse, padata, decrypt, window, etype and ticket in order."""
    try:
        parsed = compile_realm(document)
    except (ValueError, TypeError):
        return _rejected("parse", "malformed_realm")
    try:
        scanned = scan_padata(parsed, request)
    except (ValueError, TypeError, KeyError, AttributeError):
        return _rejected("padata", "malformed_padata")
    if scanned["state"] != "scanned":
        return scanned
    try:
        decrypted = decrypt_timestamp(scanned)
    except (ValueError, TypeError, KeyError):
        return _rejected("decrypt", "malformed_authenticator")
    if decrypted["state"] != "decrypted":
        return decrypted
    try:
        windowed = check_window(decrypted, now, seen)
    except (ValueError, TypeError):
        return _rejected("window", "malformed_clock")
    if windowed["state"] != "windowed":
        return windowed
    try:
        etyped = select_etype(windowed)
    except (ValueError, TypeError):
        return _rejected("etype", "malformed_etype")
    if etyped["state"] != "etyped":
        return etyped
    try:
        return issue_ticket(etyped, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("ticket", "malformed_request")