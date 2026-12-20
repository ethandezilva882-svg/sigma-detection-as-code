# Sigma Detection-as-Code

Windows detection rules written in Sigma, version controlled and checked by GitHub Actions on every pull request to `main`.

## Detections

| Rule | MITRE ATT&CK | What it catches |
|---|---|---|
| [Process memory dumping](rules/credential_access/win_lsass_dump_procdump.yml) | T1003.001 | Any comsvcs MiniDump, or procdump used against LSASS |
| [Failed logons](rules/credential_access/win_failed_logon_brute_force.yml) | T1110.001 | Single failed logon (base rule) |
| [Brute force](rules/correlations/win_brute_force_event_count.yml) | T1110.001 | 10 or more failures in 5 minutes for one source IP and account |
| [Encoded PowerShell](rules/execution/win_suspicious_encoded_powershell.yml) | T1059.001 | Encoded command run in a hidden window |
| [Hidden PowerShell](rules/execution/win_powershell_hidden_noprofile_noninteractive.yml) | T1059.001 | Hidden window with -nop and -noni together, a Meterpreter launch pattern |

## Pipeline

1. `sigma check` validates the rules
2. `scripts/compile_rules.py` converts them to Splunk and Elasticsearch (Lucene backend) queries
3. `pytest` runs the rules against sample events that should and should not alert

## Testing

An early version of the tests repeated the detection logic in Python, so a broken rule could still pass. The tests now read the rule files through a small matcher (`tests/sigma_matcher.py`). Each tested rule was broken on purpose to confirm the tests fail.

The rules are also replayed against public Windows attack logs ([EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES), pinned to one commit and fetched in CI, not stored here). The tests check exact hit counts, including cases where a rule correctly stays quiet.

## Run it locally

```bash
pip install -r requirements.txt
sigma check rules/
python scripts/compile_rules.py
pytest -v
```

## False positives

Rules use a `filter_` block where a known benign source exists, such as EDR tools in the dump rule. Where there is none, the rule lists its expected false positives in `falsepositives` instead of guessing a filter, because an untested filter can silently do nothing.

## Limitations

- Most test events are hand written; only a few public attack logs are replayed
- The matcher supports only the Sigma features these rules use
- The hidden PowerShell rule was checked only against attack samples, so its false positive rate on normal admin activity is unknown
- Compiled queries have not been run against a live Splunk or Elasticsearch
- The Splunk correlation query uses fixed 5 minute blocks, so a burst that crosses a block boundary can be missed

## Not done yet

- Deploying rules to a SIEM

---

Co-written by Ethan De Zilva and Claude
