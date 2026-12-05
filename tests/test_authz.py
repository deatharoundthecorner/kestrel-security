from kestrel.checks.authz.base import id_positions, mutate, similarity
from kestrel.checks.authz.jwt import decode, forge
from kestrel.checks.authz.tokens import entropy


def test_positions():
    assert id_positions("https://a.com/o/1001")
    assert id_positions("https://a.com/x?user_id=5")
    assert not id_positions("https://a.com/api/o")


def test_mutate():
    assert mutate("https://a.com/o/1001", "path", "1", 1).endswith("/1002")
    assert "id=8" in mutate("https://a.com/x?id=7", "query", "id", 1)


def test_similarity():
    assert similarity("ab", "ab") == 1.0
    assert similarity("ab", "") == 0.0


def test_entropy():
    assert entropy("aaaaaaaa") < entropy("a8f3k2m9")


def test_jwt():
    h, p = decode(forge({"sub": "1"}, secret="k"))
    assert p["sub"] == "1" and h["alg"] == "HS256"
    assert forge({}, alg="none").endswith(".")
