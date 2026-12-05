"""Public checks for SRTP style packet protection."""

from __future__ import annotations

import hashlib
import hmac

import pytest

from srtpshield import (
    DEFAULT_SUITE,
    STAGES,
    derive_keys,
    make_tag,
    open_session,
    parse_packet,
    profile,
    protect,
    replay_check,
    run_batch,
    unprotect,
)

MASTER = "00112233445566778899aabbccddeeff"
SALT = "0f0e0d0c0b0a0908070605040302"
SSRC = 0x0BADCAFE
SEQ = 7


def packet(seq=SEQ, ssrc=SSRC, payload=b"\x01\x02", csrc=(), ext=None, pad=0, pt=96, marker=False, ts=1000):
    first = 0x80 | (0x20 if pad else 0) | (0x10 if ext is not None else 0) | len(csrc)
    out = bytes([first, (0x80 if marker else 0) | pt])
    out += seq.to_bytes(2, "big") + ts.to_bytes(4, "big") + ssrc.to_bytes(4, "big")
    for item in csrc:
        out += item.to_bytes(4, "big")
    if ext is not None:
        profile_id, words = ext
        out += profile_id.to_bytes(2, "big") + words.to_bytes(2, "big") + b"\x00" * 4 * words
    body = payload
    if pad:
        body = body + b"\x00" * (pad - 1) + bytes([pad])
    return out + body


def session():
    return open_session(MASTER, SALT)


def test_packet_fields_and_header_limits():
    front = profile()
    assert front["suite"] == DEFAULT_SUITE
    assert front["tag_bytes"]["aes_ctr_hmac_sha1_80"] == 10
    assert front["tag_bytes"]["aes_ctr_hmac_sha1_32"] == 4
    assert front["window"] == 64 and front["stages"] == list(STAGES)

    raw = packet(seq=7, payload=b"\xaa\xbb\xcc", csrc=(0x11111111,), ext=(0xBEDE, 2), pad=3, marker=True, pt=111)
    parsed = parse_packet(raw)
    assert parsed["version"] == 2
    assert parsed["payload_type"] == 111 and parsed["marker"] is True
    assert parsed["seq"] == 7 and parsed["ssrc"] == SSRC and parsed["timestamp"] == 1000
    assert parsed["csrc"] == [0x11111111]
    assert parsed["ext_profile"] == 0xBEDE and parsed["ext_words"] == 2
    assert parsed["header_len"] == 12 + 4 + 4 + 8
    assert parsed["payload"] == "aabbcc" and parsed["padding"] == 3

    wrong_version = bytes([(raw[0] & 0x3F) | 0x40]) + raw[1:]
    zero_padding = bytearray(raw)
    zero_padding[-1] = 0
    with pytest.raises(ValueError):
        parse_packet(wrong_version)
    with pytest.raises(ValueError):
        parse_packet(bytes(zero_padding))
    with pytest.raises(ValueError):
        parse_packet(packet(ext=(0xBEDE, 2))[:-8])
    with pytest.raises(ValueError):
        parse_packet(raw[:11])


def test_key_expansion_uses_three_labels():
    seed = bytes.fromhex(MASTER) + bytes.fromhex(SALT) + SSRC.to_bytes(4, "big")
    keys = derive_keys(MASTER, SALT, SSRC)
    assert keys["enc"] == hashlib.sha256(seed + b"enc").hexdigest()[:32]
    assert keys["salt"] == hashlib.sha256(seed + b"slt").hexdigest()[:28]
    assert keys["auth"] == hashlib.sha256(seed + b"auth").hexdigest()[:40]
    assert len(keys["enc"]) == 32 and len(keys["salt"]) == 28 and len(keys["auth"]) == 40
    assert len({keys["enc"], keys["salt"], keys["auth"]}) == 3
    assert derive_keys(MASTER, SALT, SSRC) == keys
    assert derive_keys(MASTER, SALT, SSRC + 1)["enc"] != keys["enc"]

    for bad in ("00", MASTER.upper(), MASTER + "00", ""):
        with pytest.raises(ValueError):
            derive_keys(bad, SALT, SSRC)
    with pytest.raises(ValueError):
        derive_keys(MASTER, SALT, -1)
    with pytest.raises(ValueError):
        derive_keys(MASTER, SALT, SSRC, "aes_cbc")


def test_tag_covers_counter_and_whole_packet():
    keys = derive_keys(MASTER, SALT, SSRC)
    raw = packet()
    expected = hmac.new(
        bytes.fromhex(keys["auth"]), (0).to_bytes(4, "big") + raw, hashlib.sha256
    ).hexdigest()[:20]
    assert make_tag(keys, DEFAULT_SUITE, 0, raw) == expected
    assert len(make_tag(keys, "aes_ctr_hmac_sha1_32", 0, raw)) == 8
    assert make_tag(keys, DEFAULT_SUITE, 1, raw) != expected

    shifted = raw[:5] + bytes([raw[5] ^ 0xFF]) + raw[6:]
    assert make_tag(keys, DEFAULT_SUITE, 0, shifted) != expected
    other = derive_keys(MASTER, SALT, SSRC, "aes_ctr_hmac_sha1_80")
    assert other["auth"] == keys["auth"]

    with pytest.raises(ValueError):
        make_tag({"auth": "zz"}, DEFAULT_SUITE, 0, raw)
    with pytest.raises(ValueError):
        make_tag(keys, DEFAULT_SUITE, 2**32, raw)


def test_replay_window_boundaries_and_counter_rules():
    state = session()
    first = replay_check(state, SSRC, 100, 0)
    assert first["state"] == "ok" and first["window"] == "0:100:0000000000000001"
    state = first["out"]

    below = replay_check(state, SSRC, 99, 0)
    assert below["state"] == "ok" and below["window"] == "0:100:0000000000000003"
    state = below["out"]

    assert replay_check(state, SSRC, 99, 0)["reason"] == "replay"
    assert replay_check(state, SSRC, 100, 0)["reason"] == "replay"
    assert replay_check(state, SSRC, 36, 0)["reason"] == "stale"
    assert replay_check(state, SSRC, 37, 0)["state"] == "ok"
    assert replay_check(state, SSRC, 40, 2)["reason"] == "counter_skip"
    assert replay_check(state, SSRC, 35, 0)["state"] == "rejected"

    bumped = replay_check(state, SSRC, 3, 1)
    assert bumped["state"] == "ok" and bumped["window"] == "1:3:0000000000000001"
    assert replay_check(state, SSRC, 4, 1)["state"] == "ok"
    assert replay_check(state, SSRC, 5, 0)["reason"] == "stale"


def test_roundtrip_bad_tag_and_batch_rollback():
    state = session()
    sealed = protect(state, packet(seq=5, payload=b"\x10\x20"))
    assert sealed["state"] == "protected" and sealed["stages"] == list(STAGES[:4])
    assert sealed["payload"] == "1020"

    opened = unprotect(state, sealed["record"])
    assert opened["state"] == "accepted" and opened["stages"] == list(STAGES)
    assert opened["payload"] == "1020" and opened["window"] == "0:5:0000000000000001"
    assert opened["seq"] == 5 and opened["ssrc"] == SSRC

    body, _, tag = sealed["record"].partition(":")
    forged = body + ":" + ("0" * len(tag))
    denied = unprotect(state, forged)
    assert denied["state"] == "rejected" and denied["stage"] == "protect"
    assert denied["reason"] == "bad_tag" and denied["stages"] == list(STAGES[:3])
    assert denied["out"]["windows"] == {}

    second = protect(sealed["out"], packet(seq=6, payload=b"\x30"))
    batch = run_batch(state, [sealed["record"], second["record"], forged])
    assert batch["state"] == "rejected" and batch["stage"] == "protect"
    assert batch["accepted"] == () and batch["payloads"] == () and batch["windows"] == {}

    good = run_batch(state, [sealed["record"], second["record"]])
    assert good["state"] == "delivered" and good["stages"] == list(STAGES)
    assert good["accepted"] == ((SSRC, 5), (SSRC, 6))
    assert good["payloads"] == ("1020", "30")
    assert good["windows"][SSRC][1] == 6