"""Public smoke tests for conditional UI credential selection."""

from __future__ import annotations

import pytest

from wacond import (
    CORE_STAGES,
    MAX_COUNT,
    TRANSPORTS,
    decode_descriptor,
    encode_descriptor,
    enroll,
    layout,
    rank_candidates,
    run_ceremony,
    verify_assertion,
)

SEED = bytes(range(32))


def raw_blob(ident, rp=b"shop.example", user=b"ann", count=5, flags=1, codes=(1,)):
    width = 3 if len(ident) == 32 else 2
    slots = list(codes) + [0] * (width - len(codes))
    return (
        ident
        + rp.ljust(16, b"\x00")
        + user.ljust(8, b"\x00")
        + count.to_bytes(4, "big")
        + bytes([flags, len(codes)])
        + bytes(slots)
    )


def test_layout_reports_the_bytes_each_mode_uses() -> None:
    conditional = layout()
    assert conditional["mode"] == "conditional"
    assert (conditional["id_len"], conditional["max_transports"]) == (32, 3)
    assert conditional["blob_len"] == 65
    immediate = layout("immediate")
    assert immediate["mode"] == "immediate"
    assert (immediate["id_len"], immediate["max_transports"]) == (16, 2)
    assert immediate["blob_len"] == 48
    with pytest.raises(ValueError):
        layout("autofill")


def test_encoding_is_canonical_and_decoding_enforces_it() -> None:
    descriptor = {
        "id": b"\x11" * 32,
        "rp": "shop.example",
        "user": "ann",
        "sign_count": 7,
        "uv": True,
        "transports": ["usb", "nfc", "ble"],
    }
    blob = encode_descriptor(descriptor)
    assert len(blob) == 65
    decoded = decode_descriptor(blob)
    assert decoded["transports"] == ["ble", "nfc", "usb"]
    assert decoded["uv"] is True
    assert decoded["backup"] is False
    assert encode_descriptor(decoded) == blob
    with pytest.raises(ValueError):
        decode_descriptor(raw_blob(b"\x11" * 32, codes=(3, 1, 2)))
    with pytest.raises(ValueError):
        decode_descriptor(raw_blob(b"\x11" * 32, codes=(2, 2, 0)))
    with pytest.raises(ValueError):
        encode_descriptor(dict(descriptor, transports=["ble", "nfc", "usb", "hybrid"]))


def test_ranking_filters_by_relying_party_and_orders_ties() -> None:
    base = {"user": "ann", "uv": True, "transports": ["internal"]}
    first = dict(base, id=b"\x01" * 32, rp="shop.example", sign_count=5)
    second = dict(base, id=b"\x02" * 32, rp="shop.example", sign_count=5)
    suffix = dict(base, id=b"\x03" * 32, rp="shop.example.evil", sign_count=9)
    narrow = dict(base, id=b"\x04" * 16, rp="shop.example", sign_count=9)
    expected = [b"\x01" * 32, b"\x02" * 32]
    assert rank_candidates([first, second, suffix, narrow], "shop.example") == expected
    assert rank_candidates([second, first, suffix, narrow], "shop.example") == expected


def test_counter_must_advance_and_a_refusal_stops_at_its_stage() -> None:
    descriptor = enroll(SEED)
    response = {"id": descriptor["id"], "rp": descriptor["rp"], "count": 1, "uv": True}
    good = verify_assertion(descriptor, response)
    assert good["state"] == "verified"
    assert good["stage"] == "policy"
    assert good["stages"] == list(CORE_STAGES)
    assert good["count"] == 1
    replay = verify_assertion(descriptor, dict(response, count=0))
    assert replay["state"] == "rejected"
    assert replay["stage"] == "counter"
    assert replay["reason"] == "counter_replay"
    assert replay["stages"] == ["parse", "bind", "counter"]
    assert replay["count"] is None


def test_policy_needs_user_verification_and_leaves_no_partial_state() -> None:
    descriptor = enroll(SEED, "immediate")
    response = {"id": descriptor["id"], "rp": descriptor["rp"], "count": 3, "uv": False}
    refused = verify_assertion(descriptor, response, "immediate")
    assert refused["state"] == "rejected"
    assert refused["stage"] == "policy"
    assert refused["reason"] == "uv_required"
    assert refused["count"] is None and refused["id"] is None and refused["uv"] is None
    assert refused["stages"] == ["parse", "bind", "counter", "policy"]
    allowed = verify_assertion(descriptor, response, "immediate", policy="allow_uv_false")
    assert allowed["state"] == "verified"
    assert allowed["count"] == 3
    assert allowed["uv"] is False
    with pytest.raises(ValueError):
        verify_assertion(descriptor, response, "immediate", policy="allow_any")
    ceremony = run_ceremony([descriptor], response, "immediate", policy="allow_uv_false")
    assert ceremony["state"] == "accepted"
    assert ceremony["stages"][0] == "select"
    assert TRANSPORTS[0] == "ble"