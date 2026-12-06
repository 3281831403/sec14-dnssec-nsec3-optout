"""NSEC3 opt-out denial-of-existence validation for a signed zone.

The module implements the five-stage pipeline described by the exercise
specification:

    zone -> hash -> closest -> wildcard -> optout

Every stage either advances the proof or produces a rolled-back rejection
envelope (see :func:`run_denial`).  All validation failures raise
:class:`ValueError` with :data:`ERROR`; the stage runner converts document and
proof failures into the structured rejection envelope.
"""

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
    # A salt is an even-length hex string; the empty string means no salt.
    if len(value) % 2 != 0:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _label(value):
    if not isinstance(value, str) or len(value) != HASH_LEN:
        raise ValueError(ERROR)
    # Labels are exactly 32 uppercase base32hex characters.
    if any(char not in B32 for char in value):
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
    """Iterate the NSEC3-style SHA-1 hash and encode it as base32hex.

    The name is folded to lower case first.  The first round hashes the name
    bytes followed by the decoded salt; each of the ``iterations`` further
    rounds hashes the previous digest followed by the salt.  The 160-bit
    digest is then split into 32 groups of five bits and encoded with the
    uppercase base32hex alphabet.
    """
    text = _text(name, MAX_NAME).lower()
    salt_text = _salt(salt)
    iterations = _count(iterations, 0, MAX_ITER)
    raw_salt = bytes.fromhex(salt_text) if salt_text else b""
    digest = hashlib.sha1(text.encode("ascii") + raw_salt).digest()
    for _ in range(iterations):
        digest = hashlib.sha1(digest + raw_salt).digest()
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
    iterations = _count(document["iterations"], 0, MAX_ITER)

    names = document["names"]
    if not isinstance(names, list) or not 1 <= len(names) <= MAX_NAMES:
        raise ValueError(ERROR)
    frozen_names = []
    for name in names:
        folded = _domain(name)
        _inside({"zone": zone}, folded)
        if folded in frozen_names:
            raise ValueError(ERROR)
        frozen_names.append(folded)
    if zone not in frozen_names:
        raise ValueError(ERROR)

    delegations = document["delegations"]
    if not isinstance(delegations, list) or len(delegations) > MAX_NAMES:
        raise ValueError(ERROR)
    frozen_delegations = []
    for name in delegations:
        folded = _domain(name)
        _inside({"zone": zone}, folded)
        if folded == zone or folded in frozen_delegations:
            raise ValueError(ERROR)
        frozen_delegations.append(folded)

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
        # Freeze a private copy so the caller's document can never be mutated.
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
        "names": list(frozen_names),
        "records": frozen_records,
        "delegations": list(frozen_delegations),
    }


def _matching(state, digest):
    for record in state["records"]:
        if record["label"] == digest:
            return record
    return None


def _interval_covers(label, following, digest):
    """Return whether ``digest`` lies in the record's coverage arc.

    Intervals are left-open and right-closed::

        label < digest <= following          (no wrap)

    When ``following <= label`` the arc wraps around the 32^32 ring::

        digest > label or digest <= following
    """
    if label < following:
        return label < digest <= following
    return digest > label or digest <= following


def _covering(state, digest):
    for record in state["records"]:
        if _interval_covers(record["label"], record["next"], digest):
            return record
    return None


def closest_encloser(state, name):
    """Find the deepest existing ancestor and the next closer label.

    The existing-name set (``state["names"]``) defines which ancestors exist.
    When ``name`` itself is an existing name the closest encloser is ``name``
    and there is no next closer (``next_closer == ""``).  Otherwise the next
    closer is the name one label below the closest encloser on the path toward
    ``name``.
    """
    text = _inside(state, _domain(name))
    if text in state["names"]:
        return {"closest": text, "next_closer": ""}

    ancestors = [
        existing
        for existing in state["names"]
        if text.endswith("." + existing)
    ]
    if not ancestors:
        # The zone apex is always in the existing-name set and is an ancestor
        # of every in-zone name, so this is unreachable for a parsed state.
        raise ValueError(ERROR)
    closest = max(ancestors, key=lambda existing: existing.count("."))

    prefix = text[: len(text) - len(closest) - 1]
    next_label = prefix.rsplit(".", 1)[-1]
    next_closer = next_label + "." + closest
    return {"closest": closest, "next_closer": next_closer}


def _info(fault, verdict, closest, next_closer, digest, optout=False):
    return {
        "fault": fault,
        "verdict": verdict,
        "closest": closest,
        "next_closer": next_closer,
        "hash": digest,
        "optout": optout,
    }


def _analyze(state, name, kind):
    digest = hash_name(name, state["salt"], state["iterations"])

    # Stage "hash" decision: an exact label hit is decisive.  The queried
    # type being present in the record bitmap means the name exists with that
    # type ("positive"); an exact hit without the type is NODATA.
    matched = _matching(state, digest)
    if matched is not None:
        verdict = "positive" if kind in matched["types"] else "nodata"
        return _info("", verdict, name, "", digest)

    # Stage "closest": locate the deepest existing ancestor and prove it with
    # a record carrying the same hash label, then cover the next closer.
    proof = closest_encloser(state, name)
    apex = proof["closest"]
    closer = proof["next_closer"]
    if not closer:
        # The queried name is itself in the existing set but no record proves
        # its hash, so no denial chain can be built.
        raise ValueError(ERROR)

    apex_digest = hash_name(apex, state["salt"], state["iterations"])
    if _matching(state, apex_digest) is None:
        return _info("closest", "", apex, closer, digest)

    closer_digest = hash_name(closer, state["salt"], state["iterations"])
    cover = _covering(state, closer_digest)
    if cover is None:
        return _info("closest", "", apex, closer, digest)

    # Stage "optout" has priority over the wildcard endorsement: an opt-out
    # cover is only legitimate for a delegation point.
    if cover["optout"]:
        if closer in state["delegations"]:
            # Signed side only partially delegates: the recursive side must
            # treat the answer as insecure and skip the wildcard proof.
            return _info("", "insecure", apex, closer, digest, optout=True)
        # Opt-out flag on a non-delegation name is a protocol violation.
        return _info("optout", "", apex, closer, digest)

    # Stage "wildcard": a plain negation needs a record covering the wildcard
    # name at the closest encloser ("*.<closest>").
    wildcard_digest = hash_name("*." + apex, state["salt"], state["iterations"])
    if _covering(state, wildcard_digest) is None:
        return _info("wildcard", "", apex, closer, digest)

    return _info("", "nxdomain", apex, closer, digest)


def validate_denial(state, query):
    """Return the denial verdict for one question, or raise on a broken proof."""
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
    """Walk zone, hash, closest, wildcard and optout for one question.

    A failure at any stage stops the pipeline and returns a rolled-back
    rejection envelope with the conclusion and names cleared.  Invalid policy
    or malformed query arguments are programming errors and raise ValueError.
    """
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

    # Strict policy refuses the opt-out "insecure" conclusion; relaxed accepts
    # it and reports it as the insecure state.
    if info["verdict"] == "insecure" and policy == "strict":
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
