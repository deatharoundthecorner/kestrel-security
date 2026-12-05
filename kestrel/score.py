from __future__ import annotations


def exploitability(f) -> float:
    g = f.get if isinstance(f, dict) else lambda k, d=None: getattr(f, k, d)
    s = 40.0 * (g("epss") or 0.0)
    s += 25.0 if g("in_kev") else 0.0
    s += 15.0 if g("internet_facing", True) else 0.0
    s += 10.0 if not g("auth_required", False) else 0.0
    s += 10.0 * (g("confidence") or 0.5)
    return round(min(s, 100.0), 1)
