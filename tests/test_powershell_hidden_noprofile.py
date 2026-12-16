# Co-written by Ethan De Zilva and Claude
import json

import yaml

from sigma_matcher import matches


def load_events(path):
    with open(path) as f:
        events = json.load(f)
    assert events, f"{path} is empty"
    return events


def load_rule():
    with open("rules/execution/win_powershell_hidden_noprofile_noninteractive.yml") as f:
        return yaml.safe_load(f)


def test_attacks_trigger():
    rule = load_rule()
    for event in load_events("tests/fixtures/positive/powershell_hidden_noprofile.json"):
        assert matches(rule, event), f"missed attack: {event}"


def test_benign_stays_quiet():
    rule = load_rule()
    for event in load_events("tests/fixtures/negative/powershell_hidden_noprofile_benign.json"):
        assert not matches(rule, event), f"false positive: {event}"
