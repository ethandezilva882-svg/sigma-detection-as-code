import json
from collections import defaultdict
from datetime import datetime, timedelta
import yaml


def parse_ts(ts_str):
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def is_failed_logon_event(event):
    return event.get("EventID") == 4625 and event.get("LogonType") in (2, 3, 10)


def triggers_correlation(corr_rule, events):
    corr = corr_rule["correlation"]
    timespan = timedelta(minutes=int(str(corr["timespan"]).rstrip("m")))
    threshold = corr["condition"]["gte"]
    group_fields = corr["group-by"]

    buckets = defaultdict(list)
    for ev in events:
        if is_failed_logon_event(ev):
            key = tuple(ev.get(field) for field in group_fields)
            buckets[key].append(parse_ts(ev["Timestamp"]))

    for timestamps in buckets.values():
        timestamps.sort()
        for idx, start in enumerate(timestamps):
            window_count = sum(1 for ts in timestamps[idx:] if ts - start <= timespan)
            if window_count >= threshold:
                return True
    return False


def test_brute_force_correlation_fixtures():
    with open("rules/correlations/win_brute_force_event_count.yml") as f:
        corr_rule = yaml.safe_load(f)

    with open("tests/fixtures/positive/brute_force_4625.json") as f:
        pos_events = json.load(f)

    with open("tests/fixtures/negative/brute_force_benign.json") as f:
        neg_events = json.load(f)

    assert triggers_correlation(corr_rule, pos_events), "Expected brute-force correlation to trigger on 10+ failed logons within 5m!"
    assert not triggers_correlation(corr_rule, neg_events), "Expected no correlation alert on below-threshold benign events!"
