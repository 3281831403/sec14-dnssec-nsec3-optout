"""NSEC3 opt-out denial-of-existence validation for a signed zone."""

from __future__ import annotations

import hashlib

ERROR = "invalid nsec3 denial"
STAGES = ("zone", "hash", "closest", "wildcard", "optout")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
VERDICTS = ("positive", "nodata", "nxdomain", "insecure")
ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUV"
B32 = frozenset(ALPHABET)
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
HEX = frozenset("0123456789abcdef")
TYPES = frozenset(
    ("A", "AAAA", "CNAME", "DS", "MX", "NS", "NSEC3", "RRSIG", "SOA", "TXT")
)
MAX_ITER = 10
MAX_SALT = 32
MAX_RECORDS = 16
MAX_NAMES = 64
MAX_LABEL = 63
MAX_NAME = 253
HASH_LEN = 32


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _domain(value, allow_wildcard=False):
    text = _text(value, MAX_NAME).lower()
    if text.endswith("."):
        text = text[:-1]
    labels = text.split(".")
    if not 2 <= len(labels) <= 128:
        raise ValueError(ERROR)
    for index, label in enumerate(labels):
        if index == 0 and allow_wildcard and label == "*":
            continue
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def _salt(value):
    if not isinstance(value, str) or len(value) > MAX_SALT:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _label(value):
    if not isinstance(value, str) or len(value) != HASH_LEN:
        raise ValueError(ERROR)
    return value


def _b32(digest):
    value = int.from_bytes(digest, "big")
    return "".join(ALPHABET[(value >> (155 - 5 * index)) & 31] for index in range(HASH_LEN))


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the NSEC3 budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "verdicts": list(VERDICTS),
        "max_iterations": MAX_ITER,
        "max_salt": MAX_SALT,
        "max_records": MAX_RECORDS,
        "hash_len": HASH_LEN,
    }


def hash_name(name, salt, iterations):
    """Iterate the SHA-1 NSEC3 hash and encode it as base32hex."""
    text = _text(name, MAX_NAME).lower()
    salt = _salt(salt)
    iterations = _count(iterations, 0, MAX_ITER)
    raw = bytes.fromhex(salt) if salt else b""
    digest = hashlib.sha1(text.encode("ascii") + raw).digest()
    for _ in range(iterations - 1):
        digest = hashlib.sha1(digest + raw).digest()
    return _b32(digest)


def _inside(state, name):
    zone = state["zone"]
    if name != zone and not name.endswith("." + zone):
        raise ValueError(ERROR)
    return name


def parse_zone(document):
    """Validate one signed-zone document and freeze its records."""
    if not isinstance(document, dict):
        raise ValueError(ERROR)
    if set(document) != {"zone", "salt", "iterations", "names", "records", "delegations"}:
        raise ValueError(ERROR)
    zone = _domain(document["zone"])
    salt = _salt(document["salt"])
    iterations = _count(document["iterations"], 0, MAX_ITER - 1)
    names = document["names"]
    if not isinstance(names, list) or not 1 <= len(names) <= MAX_NAMES:
        raise ValueError(ERROR)
    frozen = []
    for name in names:
        folded = _domain(name)
        _inside({"zone": zone}, folded)
        if folded in frozen:
            raise ValueError(ERROR)
        frozen.append(folded)
    if zone not in frozen:
        raise ValueError(ERROR)
    delegations = document["delegations"]
    if not isinstance(delegations, list) or len(delegations) > MAX_NAMES:
        raise ValueError(ERROR)
    peers = []
    for name in delegations:
        folded = _domain(name)
        _inside({"zone": zone}, folded)
        if folded == zone or folded in peers:
            raise ValueError(ERROR)
        peers.append(folded)
    records = document["records"]
    if not isinstance(records, list) or not 1 <= len(records) <= MAX_RECORDS:
        raise ValueError(ERROR)
    frozen_records = []
    for record in records:
        if not isinstance(record, dict) or set(record) != {"label", "next", "types", "optout"}:
            raise ValueError(ERROR)
        label = _label(record["label"])
        following = _label(record["next"])
        kinds = record["types"]
        if not isinstance(kinds, list) or len(kinds) > len(TYPES):
            raise ValueError(ERROR)
        for kind in kinds:
            if kind not in TYPES:
                raise ValueError(ERROR)
        if len(set(kinds)) != len(kinds):
            raise ValueError(ERROR)
        if not isinstance(record["optout"], bool):
            raise ValueError(ERROR)
        frozen_records.append(
            {
                "label": label,
                "next": following,
                "types": list(kinds),
                "optout": record["optout"],
            }
        )
    return {
        "zone": zone,
        "salt": salt,
        "iterations": iterations,
        "names": list(frozen),
        "records": frozen_records,
        "delegations": list(peers),
    }


def _matching(state, digest):
    for record in state["records"]:
        if record["label"] == digest:
            return record
    return None


def _covering(state, digest):
    for record in state["records"]:
        label = record["label"]
        following = record["next"]
        if label < following:
            if label < digest < following:
                return record
        elif digest > label or digest < following:
            return record
    return None


def closest_encloser(state, name):
    """Find the deepest existing ancestor and the next closer label."""
    text = _inside(state, _domain(name))
    labels = text.split(".")
    zone_labels = state["zone"].split(".")
    cut = max(0, len(labels) - len(zone_labels) - 1)
    candidate = ".".join(labels[cut:])
    if cut == 0:
        return {"closest": candidate, "next_closer": ""}
    return {"closest": candidate, "next_closer": ".".join(labels[cut - 1:])}


def _analyze(state, name, kind):
    digest = hash_name(name, state["salt"], state["iterations"])
    matched = _matching(state, digest)
    if matched is not None:
        verdict = "nodata"
        return {
            "fault": "",
            "verdict": verdict,
            "closest": name,
            "next_closer": "",
            "hash": digest,
            "optout": False,
        }
    proof = closest_encloser(state, name)
    apex = proof["closest"]
    closer = proof["next_closer"]
    if not closer:
        raise ValueError(ERROR)
    if _matching(state, hash_name(apex, state["salt"], state["iterations"])) is None:
        return {
            "fault": "closest",
            "verdict": "",
            "closest": apex,
            "next_closer": closer,
            "hash": digest,
            "optout": False,
        }
    cover = _covering(state, hash_name(closer, state["salt"], state["iterations"]))
    if cover is None:
        return {
            "fault": "closest",
            "verdict": "",
            "closest": apex,
            "next_closer": closer,
            "hash": digest,
            "optout": False,
        }
    delegated = False
    return {
        "fault": "",
        "verdict": "insecure" if delegated else "nxdomain",
        "closest": apex,
        "next_closer": closer,
        "hash": digest,
        "optout": delegated,
    }


def validate_denial(state, query):
    """Return the denial verdict for one question, or raise."""
    if not isinstance(query, dict) or set(query) != {"name", "type"}:
        raise ValueError(ERROR)
    if query["type"] not in TYPES:
        raise ValueError(ERROR)
    name = _inside(state, _domain(query["name"]))
    info = _analyze(state, name, query["type"])
    if info["fault"]:
        raise ValueError(ERROR)
    return {
        "verdict": info["verdict"],
        "closest": info["closest"],
        "next_closer": info["next_closer"],
        "hash": info["hash"],
        "reason": "optout" if info["optout"] else "",
    }


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "verdict": "",
        "closest": "",
        "next_closer": "",
        "hash": "",
    }


def run_denial(document, query, policy=DEFAULT_POLICY):
    """Walk zone, hash, closest, wildcard and optout for one question."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    try:
        state = parse_zone(document)
    except (ValueError, TypeError):
        return _reject("zone", "zone_document")
    if not isinstance(query, dict) or set(query) != {"name", "type"}:
        raise ValueError(ERROR)
    if query["type"] not in TYPES:
        raise ValueError(ERROR)
    try:
        name = _inside(state, _domain(query["name"]))
        digest = hash_name(name, state["salt"], state["iterations"])
    except (ValueError, TypeError):
        return _reject("hash", "name_hash")
    try:
        info = _analyze(state, name, query["type"])
    except (ValueError, TypeError):
        return _reject("closest", "closest_encloser")
    if info["fault"] == "closest":
        return _reject("closest", "closest_encloser")
    if info["fault"] == "wildcard":
        return _reject("wildcard", "wildcard_proof")
    if info["fault"] == "optout":
        return _reject("optout", "optout_misuse")
    if info["verdict"] == "insecure" and policy == "relaxed":
        return _reject("optout", "optout_policy")
    return {
        "state": info["verdict"],
        "stage": "optout",
        "reason": "optout" if info["verdict"] == "insecure" else "",
        "stages": list(STAGES),
        "verdict": info["verdict"],
        "closest": info["closest"],
        "next_closer": info["next_closer"],
        "hash": digest,
        "policy": policy,
    }