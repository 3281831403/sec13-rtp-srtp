"""SRTP style protection: header parse, key derivation, replay window, tag.

A packet is a real RTP header plus payload: two fixed bytes, a big endian
sequence number, timestamp and synchronisation source, then the contributing
sources, an optional extension block and the payload, whose tail may carry
padding.  Session keys come from a master key, a salt and the synchronisation
source through one SHA-256 expansion per label; the encryption key, the salt and
the authentication key are three different slices of that expansion.  Every
synchronisation source owns a replay window that remembers the roll over
counter, the highest accepted sequence number and a sixty four bit map of the
numbers below it.  A record is a lower case hex packet, a colon and the tag, and
the tag covers the roll over counter and the whole packet including its header.
A batch is applied as a whole: one bad record leaves the window table exactly as
it arrived and reports no payload at all.
"""

from __future__ import annotations

import hashlib
import hmac

ERROR = "invalid srtp packet"
STAGES = ("parse", "keys", "replay", "protect", "report")
SUITES = ("aes_ctr_hmac_sha1_80", "aes_ctr_hmac_sha1_32")
DEFAULT_SUITE = "aes_ctr_hmac_sha1_80"
TAGS = {"aes_ctr_hmac_sha1_80": 10, "aes_ctr_hmac_sha1_32": 4}
MAX_PACKET = 1200
MAX_SEQ = 0xFFFF
MAX_ROC = 0xFFFFFFFF
MAX_SSRC = 0xFFFFFFFF
MAX_CSRCS = 15
WINDOW = 64
MASK = (1 << 64) - 1
MASTER_HEX = 32
SALT_HEX = 28
MAX_BATCH = 32
HEX_DIGITS = "0123456789abcdef"


def _bytes(value, low, high=MAX_PACKET):
    if not isinstance(value, (bytes, bytearray)):
        raise ValueError(ERROR)
    if not low <= len(value) <= high:
        raise ValueError(ERROR)
    return bytes(value)


def _hex(value, size):
    if not isinstance(value, str) or len(value) != size:
        raise ValueError(ERROR)
    if any(char not in HEX_DIGITS for char in value):
        raise ValueError(ERROR)
    return value


def _is_lower_hex(value):
    return (
        isinstance(value, str)
        and len(value) >= 2
        and len(value) % 2 == 0
        and all(char in HEX_DIGITS for char in value)
    )


def _int(value, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not 0 <= value <= high:
        raise ValueError(ERROR)
    return value


def _window_text(roc, highest, bits):
    return "%d:%d:%016x" % (roc, highest, bits & MASK)


def profile(suite=DEFAULT_SUITE):
    """Report the suites, their tag sizes and the packet budgets."""
    if suite not in SUITES:
        raise ValueError(ERROR)
    return {
        "suite": suite,
        "suites": list(SUITES),
        "tag_bytes": dict(TAGS),
        "max_packet": MAX_PACKET,
        "max_batch": MAX_BATCH,
        "window": WINDOW,
        "stages": list(STAGES),
    }


def open_session(master, salt, suite=DEFAULT_SUITE):
    """Build the state that owns the key material and the window table."""
    if suite not in SUITES:
        raise ValueError(ERROR)
    return {
        "state": "ready",
        "suite": suite,
        "master": _hex(master, MASTER_HEX),
        "salt": _hex(salt, SALT_HEX),
        "roc": 0,
        "windows": {},
    }


def parse_packet(raw):
    """Decode one RTP packet with its optional sources, extension and padding."""
    body = _bytes(raw, 12)
    first = body[0]
    if (first >> 6) != 2:
        raise ValueError(ERROR)
    padding = bool(first & 0x20)
    extension = bool(first & 0x10)
    csrc_count = first & 0x0F
    if csrc_count > MAX_CSRCS:
        raise ValueError(ERROR)
    marker = bool(body[1] & 0x80)
    payload_type = body[1] & 0x7F
    sequence = int.from_bytes(body[2:4], "big")
    stamp = int.from_bytes(body[4:8], "big")
    ssrc = int.from_bytes(body[8:12], "big")
    header = 12 + 4 * csrc_count
    if header > len(body):
        raise ValueError(ERROR)
    csrc = [int.from_bytes(body[12 + 4 * index:16 + 4 * index], "big") for index in range(csrc_count)]
    if extension:
        if header + 4 > len(body):
            raise ValueError(ERROR)
        ext_profile = int.from_bytes(body[header:header + 2], "big")
        ext_words = int.from_bytes(body[header + 2:header + 4], "big")
        header += 4 + 4 * ext_words
        if header > len(body):
            raise ValueError(ERROR)
    else:
        ext_profile = 0
        ext_words = 0
    tail = body[header:]
    padded = 0
    if padding:
        if not tail:
            raise ValueError(ERROR)
        padded = tail[-1]
        if padded < 1 or padded > len(tail):
            raise ValueError(ERROR)
        tail = tail[: len(tail) - padded]
    return {
        "version": 2,
        "padding": padded,
        "extension": extension,
        "csrc": csrc,
        "marker": marker,
        "payload_type": payload_type,
        "seq": sequence,
        "timestamp": stamp,
        "ssrc": ssrc,
        "header_len": header,
        "ext_profile": ext_profile,
        "ext_words": ext_words,
        "payload": tail.hex(),
    }


def _kdf(master, salt, ssrc, label):
    seed = bytes.fromhex(master) + bytes.fromhex(salt) + ssrc.to_bytes(4, "big") + label
    return hashlib.sha256(seed).hexdigest()


def derive_keys(master, salt, ssrc, suite=DEFAULT_SUITE):
    """Expand the master material into the three session keys of one stream."""
    if suite not in SUITES:
        raise ValueError(ERROR)
    master = _hex(master, MASTER_HEX)
    salt = _hex(salt, SALT_HEX)
    ssrc = _int(ssrc, MAX_SSRC)
    return {
        "suite": suite,
        "enc": _kdf(master, salt, ssrc, b"enc")[:32],
        "salt": _kdf(master, salt, ssrc, b"slt")[:28],
        "auth": _kdf(master, salt, ssrc, b"auth")[:40],
    }


def make_tag(keys, suite, roc, raw):
    """Authenticate the counter and the whole packet under the session key."""
    if not isinstance(keys, dict) or not isinstance(keys.get("auth"), str):
        raise ValueError(ERROR)
    if suite not in SUITES:
        raise ValueError(ERROR)
    roc = _int(roc, MAX_ROC)
    body = _bytes(raw, 12)
    auth_key = bytes.fromhex(keys["auth"])
    covered = roc.to_bytes(4, "big") + body
    digest = hmac.new(auth_key, covered, hashlib.sha256).hexdigest()
    return digest[:2 * TAGS[suite]]


def replay_check(state, ssrc, seq, roc):
    """Admit one counter pair against the window of its own stream."""
    if not isinstance(state, dict) or not isinstance(state.get("windows"), dict):
        return {"state": "rejected", "reason": "malformed_state", "out": {}, "window": ""}
    ssrc = _int(ssrc, MAX_SSRC)
    seq = _int(seq, MAX_SEQ)
    roc = _int(roc, MAX_ROC)
    windows = dict(state["windows"])
    if ssrc not in windows:
        current, highest, bits = roc, seq, 1
    else:
        current, highest, bits = windows[ssrc]
        if roc < current:
            return {"state": "rejected", "reason": "stale", "out": {}, "window": ""}
        if roc > current:
            if roc != current + 1:
                return {"state": "rejected", "reason": "counter_skip", "out": {}, "window": ""}
            current, highest, bits = roc, seq, 1
        elif seq > highest:
            bits = ((bits << (seq - highest)) | 1) & MASK
            highest = seq
        elif seq == highest:
            return {"state": "rejected", "reason": "replay", "out": {}, "window": ""}
        else:
            offset = highest - seq
            if offset >= WINDOW:
                return {"state": "rejected", "reason": "stale", "out": {}, "window": ""}
            mark = 1 << offset
            if bits & mark:
                return {"state": "rejected", "reason": "replay", "out": {}, "window": ""}
            bits |= mark
    windows[ssrc] = (current, highest, bits)
    out = dict(state)
    out["windows"] = windows
    return {"state": "ok", "reason": "", "out": out, "window": _window_text(current, highest, bits)}


def _refuse(stage, reason, state):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage)]),
        "record": "",
        "payload": "",
        "window": "",
        "out": dict(state) if isinstance(state, dict) else state,
    }


def protect(state, raw):
    """Parse, derive, admit and emit one sealed record."""
    if not isinstance(state, dict) or state.get("state") != "ready":
        return _refuse("parse", "malformed_state", state)
    try:
        packet = parse_packet(raw)
    except ValueError:
        return _refuse("parse", "malformed_packet", state)
    try:
        keys = derive_keys(state["master"], state["salt"], packet["ssrc"], state["suite"])
    except (KeyError, ValueError):
        return _refuse("keys", "malformed_key", state)
    verdict = replay_check(state, packet["ssrc"], packet["seq"], state["roc"])
    if verdict["state"] != "ok":
        return _refuse("replay", verdict["reason"], state)
    tag = make_tag(keys, state["suite"], state["roc"], bytes(raw))
    return {
        "state": "protected",
        "stage": "protect",
        "reason": "",
        "stages": list(STAGES[:4]),
        "record": bytes(raw).hex() + ":" + tag,
        "payload": packet["payload"],
        "window": verdict["window"],
        "out": verdict["out"],
    }


def unprotect(state, record):
    """Check the tag, then admit the counter, then hand back the payload."""
    if not isinstance(state, dict) or state.get("state") != "ready":
        return _refuse("parse", "malformed_state", state)
    if not isinstance(record, str) or record.count(":") != 1:
        return _refuse("parse", "malformed_record", state)
    body, _, tag = record.partition(":")
    if not _is_lower_hex(body):
        return _refuse("parse", "malformed_record", state)
    try:
        raw = bytes.fromhex(body)
        packet = parse_packet(raw)
    except ValueError:
        return _refuse("parse", "malformed_packet", state)
    try:
        keys = derive_keys(state["master"], state["salt"], packet["ssrc"], state["suite"])
    except (KeyError, ValueError):
        return _refuse("keys", "malformed_key", state)
    expected = make_tag(keys, state["suite"], state["roc"], raw)
    if len(tag) != len(expected) or any(char not in HEX_DIGITS for char in tag):
        return _refuse("protect", "bad_tag", state)
    if not hmac.compare_digest(tag, expected):
        return _refuse("protect", "bad_tag", state)
    verdict = replay_check(state, packet["ssrc"], packet["seq"], state["roc"])
    if verdict["state"] != "ok":
        return _refuse("replay", verdict["reason"], state)
    return {
        "state": "accepted",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "record": record,
        "payload": packet["payload"],
        "ssrc": packet["ssrc"],
        "seq": packet["seq"],
        "window": verdict["window"],
        "out": verdict["out"],
    }


def run_batch(state, records):
    """Walk every record of a batch and keep nothing when one of them fails."""
    if not isinstance(state, dict) or state.get("state") != "ready":
        return {
            "state": "rejected",
            "stage": "parse",
            "reason": "malformed_state",
            "stages": [],
            "accepted": (),
            "payloads": (),
            "windows": {},
        }
    if not isinstance(records, (list, tuple)) or not 1 <= len(records) <= MAX_BATCH:
        raise ValueError(ERROR)
    snapshot = {key: value for key, value in state["windows"].items()}
    work = state
    accepted = []
    payloads = []
    for record in records:
        verdict = unprotect(work, record)
        if verdict["state"] != "accepted":
            state["windows"] = {key: value for key, value in snapshot.items()}
            return {
                "state": "rejected",
                "stage": verdict["stage"],
                "reason": verdict["reason"],
                "stages": list(STAGES[: STAGES.index(verdict["stage"])]),
                "accepted": (),
                "payloads": (),
                "windows": {key: value for key, value in snapshot.items()},
            }
        work = verdict["out"]
        accepted.append((verdict["ssrc"], verdict["seq"]))
        payloads.append(verdict["payload"])
    final_windows = {key: value for key, value in work["windows"].items()}
    state["windows"] = final_windows
    return {
        "state": "delivered",
        "stage": "report",
        "reason": "",
        "stages": list(STAGES),
        "accepted": tuple(accepted),
        "payloads": tuple(payloads),
        "windows": final_windows,
    }
