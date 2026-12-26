"""Published case-study artefacts must stay valid: YARA compiles, Sigma parses, ATT&CK layer passes, network IOCs defanged."""
import csv
import glob
import json
import os

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CASES = sorted(glob.glob(os.path.join(ROOT, "case-studies", "*", "")))


@pytest.mark.parametrize("case", CASES)
def test_yara_compiles(case):
    yara = pytest.importorskip("yara")
    for f in glob.glob(os.path.join(case, "detections", "*.yar")):
        yara.compile(filepath=f)


@pytest.mark.parametrize("case", CASES)
def test_sigma_parses(case):
    yaml = pytest.importorskip("yaml")
    for f in glob.glob(os.path.join(case, "detections", "*.yml")):
        d = yaml.safe_load(open(f, encoding="utf-8"))
        assert {"title", "logsource", "detection", "level"} <= set(d)


@pytest.mark.parametrize("case", CASES)
def test_attack_layer(case):
    import labtools_mcp
    r = labtools_mcp.attack_layer_check(json.dumps(json.load(open(os.path.join(case, "attack_layer.json")))))
    assert r["ok"], r["problems"]


@pytest.mark.parametrize("case", CASES)
def test_iocs_defanged_and_suspicious(case):
    for row in csv.DictReader(open(os.path.join(case, "iocs.csv"), encoding="utf-8")):
        assert row["status"] == "Suspicious"
        if row["type"].lower() in ("domain", "url", "endpoint"):
            assert "[.]" in row["value"] or "hxxp" in row["value"], row
