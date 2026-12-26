"""labtools MCP server helpers (called directly, no MCP transport)."""
import base64
import importlib
import json
import sys
import zlib

import pytest


@pytest.fixture(scope="module")
def L(tmp_path_factory):
    case = tmp_path_factory.mktemp("case")
    (case / "notes.txt").write_text(
        "C2 hxxp://evil[.]example/gate.php 8.8.4.4:443 10.0.0.5 update.microsoft.com "
        "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\\upd payload.exe"
    )
    sys.argv = ["labtools", "--case", str(case)]
    import labtools_mcp
    return importlib.reload(labtools_mcp)   # re-read --case even if another test imported the module first


def test_xor_chain(L):
    enc = bytes(c ^ 0x5A for c in b"http://c2.example/api")
    assert L.decode(enc.hex(), "hex", ["xor:5a"])["preview"] == "http://c2.example/api"


def test_b64_zlib_chain(L):
    blob = base64.b64encode(zlib.compress(b"secret config")).decode()
    assert L.decode(blob, "utf8", ["b64", "zlib"])["preview"] == "secret config"


def test_unknown_transform_is_error_not_exception(L):
    assert "error" in L.decode("00", "hex", ["nope"])


def test_xor_bruteforce_finds_key(L):
    enc = bytes(c ^ 0x5A for c in b"http://c2.example/api")
    best = L.xor_bruteforce(enc.hex(), "hex", "http", 1)[0]
    assert best["key"] == "0x5a" and best["crib_hit"]


def test_extract_iocs_from_case_file(L):
    r = L.extract_iocs(case_file="notes.txt")
    assert "evil.example" in r["domain"]
    assert "gate.php" not in r["domain"]
    assert any(v.startswith("8.8.4.4") for v in r["ipv4"])
    assert "10.0.0.5" in r["filtered_out"] and "update.microsoft.com" in r["filtered_out"]
    assert r["label"].startswith("Suspicious")


def test_extract_iocs_refuses_outside_case(L):
    assert "error" in L.extract_iocs(case_file="../../etc/passwd")


def test_defang(L):
    assert L.defang(["http://evil.example/gate.php", "1.2.3.4"]) == ["hxxp[://]evil[.]example/gate.php", "1[.]2[.]3[.]4"]


def test_yara_check(L):
    ok = L.yara_check('rule t { meta: a="b" strings: $a="evil" condition: uint16(0) == 0x5A4D and filesize < 1MB and $a }')
    assert ok["ok"] and ok["rules"] == ["t"] and not ok["warnings"]
    assert not L.yara_check("rule bad { condition: foo }")["ok"]


def test_attack_layer_check(L):
    layer = {"name": "x", "domain": "enterprise-attack",
             "techniques": [{"techniqueID": "T1547.001", "comment": "Run key"}, {"techniqueID": "T99"}]}
    r = L.attack_layer_check(json.dumps(layer))
    assert not r["ok"] and any("T99" in p for p in r["problems"])
