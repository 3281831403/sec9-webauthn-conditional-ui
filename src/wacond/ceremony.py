"""Conditional UI credential selection for WebAuthn style ceremonies.

A descriptor blob is laid out as

    id | rp (16 bytes, zero padded) | user (8 bytes, zero padded)
       | sign_count (4 bytes, big endian) | flags (1 byte) | used (1 byte)
       | transport codes (one slot per transport the mediation mode allows)

Transport codes are one based indexes into TRANSPORTS, written in ascending
order and followed by zero padding.  A ceremony walks select, parse, bind,
counter, policy and settle; a stage that refuses stops the walk, keeps the
stage list at the stages already walked and hands back no counter or identity.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid webauthn object"

MODES = {
    "conditional": {"id_len": 32, "max_transports": 3},
    "immediate": {"id_len": 16, "max_transports": 2},
}
DEFAULT_MODE = "conditional"
DEFAULT_POLICY = "require_uv"
POLICIES = ("allow_uv_false", "require_uv")
TRANSPORTS = ("ble", "hybrid", "internal", "nfc", "usb")
CORE_STAGES = ("parse", "bind", "counter", "policy")
STAGE_ORDER = ("select",) + CORE_STAGES + ("settle",)
MAX_COUNT = 0xFFFFFFFF
FIXED = (16, 8, 4, 1, 1)


def _digest(label, data):
    return hashlib.sha256(label + b"|" + bytes(data)).digest()


def _mode(mode):
    if mode not in MODES:
        raise ValueError(ERROR)
    return MODES[mode]


def _mode_for_len(length):
    for name, entry in MODES.items():
        if entry["id_len"] + sum(FIXED) + entry["max_transports"] == length:
            return name
    raise ValueError(ERROR)


def _code(name):
    if name not in TRANSPORTS:
        raise ValueError(ERROR)
    return TRANSPORTS.index(name) + 1


def _name(code):
    if not 1 <= code <= len(TRANSPORTS):
        raise ValueError(ERROR)
    return TRANSPORTS[code - 1]


def _pad(text, width):
    if len(text) < 1 or len(text) > width or b"\x00" in text:
        raise ValueError(ERROR)
    return text.ljust(width, b"\x00")


def _unpad(field):
    text = field.rstrip(b"\x00")
    if not text:
        raise ValueError(ERROR)
    try:
        return text.decode("ascii")
    except UnicodeDecodeError as exc:
        raise ValueError(ERROR) from exc


def _fail(result, stage, reason, order=CORE_STAGES):
    result["state"] = "rejected"
    result["stage"] = stage
    result["reason"] = reason
    result["stages"] = list(order[: order.index(stage) + 1])
    return result


def layout(mode=DEFAULT_MODE):
    """Report the byte budget a descriptor of this mediation mode uses."""
    entry = _mode(mode)
    return {
        "mode": mode,
        "id_len": entry["id_len"],
        "max_transports": entry["max_transports"],
        "blob_len": entry["id_len"] + sum(FIXED) + entry["max_transports"],
    }


def encode_descriptor(descriptor, mode=DEFAULT_MODE):
    """Write a canonical descriptor blob, sorting the transport codes."""
    entry = _mode(mode)
    ident = bytes(descriptor["id"])
    if len(ident) != entry["id_len"]:
        raise ValueError(ERROR)
    rp = _pad(str(descriptor["rp"]).encode("ascii"), 16)
    user = _pad(str(descriptor["user"]).encode("ascii"), 8)
    count = int(descriptor["sign_count"])
    if not 0 <= count <= MAX_COUNT:
        raise ValueError(ERROR)
    flags = (1 if descriptor["uv"] else 0) | (2 if descriptor.get("backup") else 0)
    codes = sorted({_code(name) for name in descriptor["transports"]})
    if not 1 <= len(codes) <= entry["max_transports"]:
        raise ValueError(ERROR)
    slots = codes + [0] * (entry["max_transports"] - len(codes))
    return (
        ident
        + rp
        + user
        + count.to_bytes(4, "big")
        + bytes([flags, len(codes)])
        + bytes(slots)
    )


def decode_descriptor(blob):
    """Read a descriptor blob, refusing padding that is not canonical."""
    data = bytes(blob)
    mode = _mode_for_len(len(data))
    entry = MODES[mode]
    pos = entry["id_len"]
    ident = data[:pos]
    rp = data[pos : pos + 16]
    pos += 16
    user = data[pos : pos + 8]
    pos += 8
    count = int.from_bytes(data[pos : pos + 4], "big")
    pos += 4
    flags = data[pos]
    used = data[pos + 1]
    slots = list(data[pos + 2 : pos + 2 + entry["max_transports"]])
    if flags & ~0x03:
        raise ValueError(ERROR)
    if not 1 <= used <= entry["max_transports"]:
        raise ValueError(ERROR)
    codes = slots[:used]
    if list(codes) != sorted(codes) or len(set(codes)) != len(codes):
        raise ValueError(ERROR)
    if any(code < 1 or code > len(TRANSPORTS) for code in codes):
        raise ValueError(ERROR)
    if any(slot != 0 for slot in slots[used:]):
        raise ValueError(ERROR)
    return {
        "id": ident,
        "rp": _unpad(rp),
        "user": _unpad(user),
        "sign_count": count,
        "uv": bool(flags & 1),
        "backup": bool(flags & 2),
        "transports": [_name(code) for code in codes],
        "mode": mode,
    }


def enroll(seed, mode=DEFAULT_MODE, rp="shop.example", user="ann",
           transports=("internal",)):
    """Derive one stable credential descriptor from a 32 byte seed."""
    entry = _mode(mode)
    raw = bytes(seed)
    if len(raw) != 32:
        raise ValueError(ERROR)
    return {
        "id": _digest(b"wacond-id", raw)[: entry["id_len"]],
        "rp": rp,
        "user": user,
        "sign_count": 0,
        "uv": True,
        "transports": list(transports),
        "mode": mode,
    }


def rank_candidates(descriptors, rp, mode=DEFAULT_MODE):
    """Pick the credentials this relying party may offer, best first."""
    entry = _mode(mode)
    picked = [
        item
        for item in descriptors
        if str(item["rp"]) == str(rp) and len(bytes(item["id"])) == entry["id_len"]
    ]
    picked.sort(key=lambda item: (-int(item["sign_count"]), bytes(item["id"])))
    return [bytes(item["id"]) for item in picked]


def verify_assertion(descriptor, response, mode=DEFAULT_MODE, policy=DEFAULT_POLICY):
    """Run parse, bind, counter and policy against one assertion response."""
    entry = _mode(mode)
    if policy not in POLICIES:
        raise ValueError(ERROR)
    result = {
        "state": "rejected",
        "stage": "parse",
        "reason": "",
        "stages": [],
        "count": None,
        "uv": None,
        "id": None,
        "mode": mode,
        "policy": policy,
    }
    try:
        ident = bytes(response["id"])
        rp = str(response["rp"])
        count = int(response["count"])
        uv = bool(response["uv"])
    except (KeyError, TypeError, ValueError):
        return _fail(result, "parse", "malformed_response")
    if len(ident) != entry["id_len"] or not 0 <= count <= MAX_COUNT:
        return _fail(result, "parse", "malformed_response")
    if bytes(descriptor["id"]) != ident:
        return _fail(result, "bind", "credential_mismatch")
    if str(descriptor["rp"]) != rp:
        return _fail(result, "bind", "rp_mismatch")
    if count <= int(descriptor["sign_count"]):
        return _fail(result, "counter", "counter_replay")
    if policy == "require_uv" and not uv:
        return _fail(result, "policy", "uv_required")
    result["state"] = "verified"
    result["stage"] = "policy"
    result["stages"] = list(CORE_STAGES)
    result["count"] = count
    result["uv"] = uv
    result["id"] = ident
    return result


def run_ceremony(descriptors, response, mode=DEFAULT_MODE, policy=DEFAULT_POLICY):
    """Select a candidate, then reuse the core verdict and settle the count."""
    _mode(mode)
    if policy not in POLICIES:
        raise ValueError(ERROR)
    empty = {
        "state": "rejected",
        "stage": "select",
        "reason": "no_candidate",
        "stages": ["select"],
        "count": None,
        "uv": None,
        "id": None,
        "mode": mode,
        "policy": policy,
    }
    if not isinstance(response, dict):
        return empty
    ident = bytes(response.get("id", b""))
    rp = str(response.get("rp", ""))
    ranked = rank_candidates(descriptors, rp, mode)
    if ident not in ranked:
        return empty
    target = None
    for item in descriptors:
        if bytes(item["id"]) == ident:
            target = item
            break
    core = verify_assertion(target, response, mode, policy)
    verdict = dict(core)
    verdict["stages"] = ["select"] + list(core["stages"])
    verdict["policy"] = policy
    if core["state"] != "verified":
        return verdict
    verdict["state"] = "accepted"
    verdict["stage"] = "settle"
    verdict["stages"] = list(STAGE_ORDER)
    return verdict
