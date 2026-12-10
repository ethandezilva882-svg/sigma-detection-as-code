# Co-written by Ethan De Zilva and Claude
import json
from collections import defaultdict
from datetime import datetime, timedelta

import yaml

from sigma_matcher import matches

BASE_RULE = "rules/credential_access/win_failed_logon_brute_force.yml"
CORRELATION_RULE = "rules/correlations/win_brute_force_event_count.yml"


def load_yaml(path):
    with open(path) as f:
        return yaml.safe_load(f)


def load_events(path):
    with open(path) as f:
        events = json.load(f)
    assert events, f"{path} is empty"
    return events


def triggers(events):
    base = load_yaml(BASE_RULE)
    corr = load_yaml(CORRELATION_RULE)["correlation"]
    assert corr["type"] == "event_count"
    assert corr["rules"] == [base["id"]], "correlation does not point at the base rule"

    timespan = timedelta(minutes=int(corr["timespan"].removesuffix("m")))
    buckets = defaultdict(list)
    for event in events:
        if matches(base, event):
            key = tuple(event.get(field) for field in corr["group-by"])
            buckets[key].append(datetime.fromisoformat(event["Timestamp"]))

    for times in buckets.values():
        times.sort()
        for i, start in enumerate(times):
            if sum(t - start <= timespan for t in times[i:]) >= corr["condition"]["gte"]:
                return True
    return False


def failed_logons(count, seconds_apart=10, ip="203.0.113.5"):
    start = datetime.fromisoformat("2026-12-10T10:00:00+00:00")
    return [
        {
            "EventID": 4625,
            "LogonType": 3,
            "IpAddress": ip,
            "TargetUserName": "admin",
            "Timestamp": (start + timedelta(seconds=i * seconds_apart)).isoformat(),
        }
        for i in range(count)
    ]


def test_attack_fixture_triggers():
    assert triggers(load_events("tests/fixtures/positive/brute_force_4625.json"))


def test_benign_fixture_stays_quiet():
    assert not triggers(load_events("tests/fixtures/negative/brute_force_benign.json"))


def test_threshold_is_ten():
    assert not triggers(failed_logons(9))
    assert triggers(failed_logons(10))


def test_slow_attempts_stay_quiet():
    assert not triggers(failed_logons(10, seconds_apart=40))


def test_sources_are_counted_separately():
    assert not triggers(failed_logons(5) + failed_logons(5, ip="198.51.100.7"))
