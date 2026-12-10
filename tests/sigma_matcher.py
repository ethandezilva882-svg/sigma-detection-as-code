# Co-written by Ethan De Zilva and Claude
"""Small Sigma evaluator for unit tests. Raises on anything it does not support."""
import ipaddress
import re

DASHES = ("-", "/", "\u2013", "\u2014", "\u2015")
SUPPORTED = {"contains", "startswith", "endswith", "all", "cidr", "windash"}


def _match_one(actual, expected, mods):
    if "cidr" in mods:
        try:
            return ipaddress.ip_address(actual) in ipaddress.ip_network(expected)
        except ValueError:
            return False
    actual, expected = str(actual).lower(), str(expected).lower()
    if "*" in expected or "?" in expected:
        raise NotImplementedError("wildcards are not supported")
    variants = [expected]
    if "windash" in mods:
        variants = [re.sub(r"(^|\s)[-/]", lambda m: m.group(1) + d, expected) for d in DASHES]
    if "contains" in mods:
        return any(v in actual for v in variants)
    if "startswith" in mods:
        return actual.startswith(tuple(variants))
    if "endswith" in mods:
        return actual.endswith(tuple(variants))
    return actual in variants


def _match_block(block, event):
    results = []
    for key, expected in block.items():
        field, *mods = key.split("|")
        if set(mods) - SUPPORTED:
            raise NotImplementedError(f"unsupported modifier in {key}")
        values = expected if isinstance(expected, list) else [expected]
        actual = event.get(field)
        combine = all if "all" in mods else any
        results.append(actual is not None and combine(_match_one(actual, v, mods) for v in values))
    return all(results)


def matches(rule, event):
    detection = dict(rule["detection"])
    condition = detection.pop("condition")
    expression = []
    for token in re.findall(r"\(|\)|[^\s()]+", condition):
        if token in ("and", "or", "not", "(", ")"):
            expression.append(token)
        elif token in detection:
            expression.append(str(_match_block(detection[token], event)))
        else:
            raise NotImplementedError(f"unsupported condition token: {token}")
    return eval(" ".join(expression))
