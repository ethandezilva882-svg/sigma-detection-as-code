# Co-written by Ethan De Zilva and Claude
"""Replay real Windows attack logs (public EVTX-ATTACK-SAMPLES) through the rules.

The samples are GPL licensed, so they are not stored in this repo. CI fetches a
pinned commit. Locally, clone them to ~/evtx-samples or set EVTX_SAMPLES.
Set EVTX_REQUIRED=1 to fail instead of skip when the samples are missing.
"""
import json
import os
from pathlib import Path

import pytest
import yaml
from evtx import PyEvtxParser

from sigma_matcher import matches

SAMPLES = Path(os.environ.get("EVTX_SAMPLES", Path.home() / "evtx-samples"))

# (rule, sample file, how many process starts the rule should flag)
CASES = [
    ("rules/credential_access/win_lsass_dump_procdump.yml",
     "Credential Access/sysmon_10_1_memdump_comsvcs_minidump.evtx", 1),
    ("rules/execution/win_powershell_hidden_noprofile_noninteractive.yml",
     "Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx", 2),
    ("rules/execution/win_suspicious_encoded_powershell.yml",
     "Credential Access/discovery_sysmon_1_iis_pwd_and_config_discovery_appcmd.evtx", 0),
    ("rules/execution/win_suspicious_encoded_powershell.yml",
     "Lateral Movement/LM_sysmon_psexec_smb_meterpreter.evtx", 0),
]


def process_starts(sample):
    """Yield the fields of every Sysmon process creation (Event ID 1) in a log."""
    for record in PyEvtxParser(str(sample)).records_json():
        event = json.loads(record["data"])["Event"]
        system = event["System"]
        if "Sysmon" in str(system["Channel"]) and str(system["EventID"]) == "1":
            yield event["EventData"]


@pytest.mark.parametrize("rule_path, sample_name, expected", CASES)
def test_replay(rule_path, sample_name, expected):
    sample = SAMPLES / sample_name
    if not sample.exists():
        message = f"sample not found: {sample}"
        if os.environ.get("EVTX_REQUIRED"):
            pytest.fail(message)
        pytest.skip(message)

    with open(rule_path) as f:
        rule = yaml.safe_load(f)

    starts = list(process_starts(sample))
    assert starts, f"no process creation events found in {sample_name}"
    hits = [event for event in starts if matches(rule, event)]
    assert len(hits) == expected, f"{rule_path} flagged {len(hits)} of {len(starts)} events"
