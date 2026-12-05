import pytest

from kestrel.scope import OutOfScope, Scope, normalize


def test_apex():
    with pytest.raises(OutOfScope):
        Scope(allow=["a.com"]).check("s.a.com")


def test_wildcard():
    s = Scope(allow=["*.a.com"])
    assert s.check("x.a.com") == "x.a.com"
    with pytest.raises(OutOfScope):
        s.check("a.com")
    with pytest.raises(OutOfScope):
        s.check("a.com.attacker.test")


def test_wildcard_root_is_only_a_passive_recon_seed():
    scope = Scope(allow=["*.a.com"])
    assert scope.roots() == []
    assert scope.recon_roots() == ["a.com"]
    assert scope.is_recon_seed("a.com")
    with pytest.raises(OutOfScope):
        scope.check("a.com")


def test_deny_rule_removes_exact_initial_root():
    scope = Scope(allow=["a.com", "b.com"], deny=["a.com"])
    assert scope.roots() == ["b.com"]


def test_deny():
    s = Scope(allow=["*.a.com"], deny=["b.a.com"])
    with pytest.raises(OutOfScope):
        s.check("b.a.com")


def test_normalize():
    assert normalize("https://A.a.com./p") == "a.a.com"
    assert Scope(allow=["a.com"]).check("https://a.com:8443/x") == "a.com"


def test_cidr():
    import ipaddress
    s = Scope(cidrs=[ipaddress.ip_network("203.0.113.0/24")])
    assert s.check("203.0.113.5")


def test_rejects_unsupported_and_malformed_urls():
    scope = Scope(allow=["a.com"])
    for target in ("ftp://a.com/file", "https://user@a.com", "https://a.com:99999"):
        with pytest.raises(OutOfScope):
            scope.check(target)


def test_private_addresses_require_explicit_cidr():
    scope = Scope(allow=["internal.example"])
    with pytest.raises(OutOfScope, match="non-public address"):
        scope.validate_addresses("internal.example", ["127.0.0.1"])

    authorized = Scope(
        allow=["internal.example"],
        cidrs=[__import__("ipaddress").ip_network("127.0.0.0/8")],
    )
    assert authorized.validate_addresses("internal.example", ["127.0.0.1"]) == ["127.0.0.1"]


def test_deny_cidr_applies_to_resolved_ip():
    import ipaddress

    scope = Scope(
        allow=["internal.example"],
        deny=["127.0.0.0/8"],
        cidrs=[ipaddress.ip_network("127.0.0.0/8")],
    )
    with pytest.raises(OutOfScope, match="denied"):
        scope.validate_addresses("internal.example", ["127.0.0.1"])
