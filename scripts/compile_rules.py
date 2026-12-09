#!/usr/bin/env python3
"""Compile every Sigma rule into backend queries under build/.

Each rule is converted on its own. A correlation rule is converted together
with the base rules it references (and nothing else), because passing a
correlation rule alongside unrelated rules makes the Lucene backend return a
list, which sigma-cli rejects.
"""
import subprocess
import sys
from pathlib import Path

import yaml

RULES_DIR = Path("rules")
BUILD_DIR = Path("build")

TARGETS = [
    # (backend, pipeline, output folder)
    ("splunk", "splunk_windows", "splunk"),
    ("lucene", "ecs_windows", "lucene"),
]


def load_rules():
    rules = {}
    for path in sorted(RULES_DIR.rglob("*.yml")):
        data = yaml.safe_load(path.read_text())
        if isinstance(data, dict):
            rules[path] = data
    return rules


def inputs_for(path, data, id_to_path):
    """Return the files sigma convert needs for this rule."""
    if "correlation" not in data:
        return [path]
    files = [path]
    for ref in data["correlation"].get("rules", []):
        if ref not in id_to_path:
            sys.exit(f"{path}: correlation references unknown rule id {ref}")
        files.append(id_to_path[ref])
    return files


def main():
    rules = load_rules()
    id_to_path = {d["id"]: p for p, d in rules.items() if "id" in d}
    failed = False

    for backend, pipeline, folder in TARGETS:
        out_dir = BUILD_DIR / folder
        out_dir.mkdir(parents=True, exist_ok=True)

        for path, data in rules.items():
            cmd = ["sigma", "convert", "-t", backend, "-p", pipeline]
            cmd += [str(p) for p in inputs_for(path, data, id_to_path)]
            result = subprocess.run(cmd, capture_output=True, text=True)

            if result.returncode != 0 or not result.stdout.strip():
                failed = True
                print(f"FAIL {backend}: {path}\n{result.stderr}", file=sys.stderr)
                continue

            (out_dir / f"{path.stem}.txt").write_text(result.stdout)
            print(f"ok   {backend}: {path}")

    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
