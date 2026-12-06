"""Public smoke tests for the NSEC3 opt-out denial exercise."""

from __future__ import annotations

import pytest

from nsec3opt import (
    ALPHABET,
    POLICIES,
    STAGES,
    closest_encloser,
    hash_name,
    parse_zone,
    profile,
    run_denial,
    validate_denial,
)

SALT = "aabb"
ITER = 2
ZONE = "example.com"


def shift(digest, delta):
    value = 0
    for char in digest:
        value = value * 32 + ALPHABET.index(char)
    value = (value + delta) % (32 ** 32)
    chars = []
    for _ in range(32):
        chars.append(ALPHABET[value % 32])
        value //= 32
    return "".join(reversed(chars))


def hash_of(name, iterations=ITER, salt=SALT):
    return hash_name(name, salt, iterations)


def match(name, kinds=("NS",), optout=False):
    digest = hash_of(name)
    return {"label": digest, "next": shift(digest, 1), "types": list(kinds), "optout": optout}


def span(name, kinds=("A",), optout=False):
    digest = hash_of(name)
    return {
        "label": shift(digest, -1),
        "next": shift(digest, 1),
        "types": list(kinds),
        "optout": optout,
    }


def catch_all(kinds=("A",), optout=False):
    return {"label": "0" * 32, "next": "V" * 32, "types": list(kinds), "optout": optout}


def zone(records, names=None, delegations=(), iterations=ITER, salt=SALT):
    return {
        "zone": ZONE,
        "salt": salt,
        "iterations": iterations,
        "names": list(names if names is not None else [ZONE, "www." + ZONE]),
        "records": list(records),
        "delegations": list(delegations),
    }


def base_records():
    return [match("www." + ZONE), catch_all()]


def question(name, kind="A"):
    return {"name": name, "type": kind}


def test_zone_document_and_budget_bounds():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["policies"] == list(POLICIES)
    assert prof["max_iterations"] == 10 and prof["hash_len"] == 32
    state = parse_zone(zone(base_records(), iterations=10))
    assert state["zone"] == ZONE and state["iterations"] == 10
    assert parse_zone(zone(base_records(), salt=""))["salt"] == ""
    assert parse_zone(zone(base_records(), salt="aa" * 16))["salt"] == "aa" * 16
    with pytest.raises(ValueError):
        parse_zone(zone(base_records(), iterations=11))
    with pytest.raises(ValueError):
        parse_zone(zone(base_records(), salt="abc"))
    with pytest.raises(ValueError):
        parse_zone(zone(base_records(), salt="aa" * 17))
    with pytest.raises(ValueError):
        parse_zone(zone(base_records(), names=["www." + ZONE]))
    with pytest.raises(ValueError):
        parse_zone(zone(base_records(), names=[ZONE, "other.test"]))
    with pytest.raises(ValueError):
        parse_zone(zone(base_records(), delegations=[ZONE]))
    lowered = dict(base_records()[0], label=base_records()[0]["label"].lower())
    with pytest.raises(ValueError):
        parse_zone(zone([lowered, catch_all()]))
    with pytest.raises(ValueError):
        parse_zone(dict(zone(base_records()), extra=1))
    with pytest.raises(ValueError):
        profile("loose")


def test_hash_vectors_and_folding():
    assert hash_of("www.example.com") == "MQQQ26HFTE7M8RIVLFHSUDT58HN7U1I6"
    assert hash_of("WWW.Example.COM") == "MQQQ26HFTE7M8RIVLFHSUDT58HN7U1I6"
    assert hash_of("www.example.com", iterations=0) == "DQN0VABR9CHOV6UBTSACEGUGKKPE4EHA"
    assert hash_of("example.com", salt="") == "VS6CBF2GLQ5KSRTKG7Q3KQH8R4G9V6GC"
    digest = hash_of("www.example.com")
    assert len(digest) == 32 and all(char in ALPHABET for char in digest)
    with pytest.raises(ValueError):
        hash_name("www.example.com", SALT, 11)
    with pytest.raises(ValueError):
        hash_name("www.example.com", "zz", 2)


def test_closest_encloser_walks_every_label():
    state = parse_zone(zone(base_records(), names=[ZONE, "www." + ZONE, "deep.www." + ZONE]))
    assert closest_encloser(state, "a.b.deep.www.example.com") == {
        "closest": "deep.www.example.com",
        "next_closer": "b.deep.www.example.com",
    }
    assert closest_encloser(state, "a.b.c.www.example.com") == {
        "closest": "www.example.com",
        "next_closer": "c.www.example.com",
    }
    assert closest_encloser(state, "www.example.com") == {
        "closest": "www.example.com",
        "next_closer": "",
    }
    assert closest_encloser(state, ZONE)["closest"] == ZONE
    with pytest.raises(ValueError):
        closest_encloser(state, "a.b.other.test")


def test_denial_needs_closest_and_wildcard_proofs():
    state = parse_zone(zone(base_records()))
    info = validate_denial(state, question("a.b.www.example.com"))
    assert info["verdict"] == "nxdomain"
    assert info["closest"] == "www.example.com"
    assert info["next_closer"] == "b.www.example.com"
    assert validate_denial(state, question("www.example.com"))["verdict"] == "nodata"

    narrow = [match("www." + ZONE), span("b.www.example.com")]
    with pytest.raises(ValueError):
        validate_denial(parse_zone(zone(narrow)), question("a.b.www.example.com"))

    no_apex = [catch_all()]
    with pytest.raises(ValueError):
        validate_denial(parse_zone(zone(no_apex)), question("a.b.www.example.com"))

    with pytest.raises(ValueError):
        validate_denial(state, {"name": "a.b.www.example.com"})
    with pytest.raises(ValueError):
        validate_denial(state, {"name": "a.b.www.example.com", "type": "SPF"})
    with pytest.raises(ValueError):
        validate_denial(state, question("a.b.other.test"))


def test_denial_walks_five_stages_and_rolls_back():
    document = zone(base_records())
    out = run_denial(document, question("a.b.www.example.com"))
    assert out["state"] == "nxdomain" and out["stages"] == list(STAGES)
    assert out["stage"] == "optout" and out["closest"] == "www.example.com"
    assert out["hash"] == hash_of("a.b.www.example.com")

    broken = zone(base_records(), iterations=11)
    zone_fault = run_denial(broken, question("a.b.www.example.com"))
    assert zone_fault["stage"] == "zone" and zone_fault["stages"] == ["zone"]
    assert zone_fault["verdict"] == "" and zone_fault["closest"] == ""

    outside = run_denial(document, question("a.b.other.test"))
    assert outside["stage"] == "hash" and outside["stages"] == list(STAGES[:2])

    delegated = zone(
        [match("www." + ZONE), catch_all(optout=True)],
        delegations=["sub.www.example.com"],
    )
    strict = run_denial(delegated, question("sub.www.example.com"))
    assert strict["state"] == "rejected" and strict["stage"] == "optout"
    relaxed = run_denial(delegated, question("sub.www.example.com"), policy="relaxed")
    assert relaxed["state"] == "insecure" and relaxed["reason"] == "optout"
    with pytest.raises(ValueError):
        run_denial(document, question("a.b.www.example.com"), policy="loose")