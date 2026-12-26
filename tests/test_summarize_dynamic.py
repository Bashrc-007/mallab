"""Telemetry summariser on synthetic Sysmon/Procmon/autoruns data."""
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "guest", "lab", "summarize_dynamic.py")
SAMPLE = r"C:\lab\work\sample\evil.exe"


def test_tree_injection_persistence_and_drops(tmp_path):
    dyn, binp, drop = tmp_path / "dyn", tmp_path / "bin", tmp_path / "drop"
    for d in (dyn, binp, drop):
        d.mkdir()
    dropped = drop / "evil2.exe"
    dropped.write_bytes(b"MZfakepayload")
    events = [
        {"EventID": 1, "ProcessGuid": "{A}", "ProcessId": 100, "Image": SAMPLE, "CommandLine": f'"{SAMPLE}"',
         "ParentProcessGuid": "{P}", "UtcTime": "t1", "IntegrityLevel": "High"},
        {"EventID": 1, "ProcessGuid": "{B}", "ProcessId": 101, "Image": r"C:\Windows\System32\cmd.exe",
         "CommandLine": "cmd /c whoami", "ParentProcessGuid": "{A}", "UtcTime": "t2"},
        {"EventID": 1, "ProcessGuid": "{X}", "ProcessId": 5, "Image": r"C:\Windows\explorer.exe",
         "CommandLine": "explorer", "ParentProcessGuid": "{Q}", "UtcTime": "t0"},
        {"EventID": 8, "SourceProcessGuid": "{A}", "TargetProcessGuid": "{X}", "SourceImage": SAMPLE,
         "TargetImage": r"C:\Windows\explorer.exe"},
        {"EventID": 3, "ProcessGuid": "{X}", "Image": "explorer.exe", "DestinationIp": "1.2.3.4",
         "DestinationPort": "443", "Protocol": "tcp"},
        {"EventID": 22, "ProcessGuid": "{A}", "Image": SAMPLE, "QueryName": "evil.example", "QueryResults": "1.2.3.4"},
        {"EventID": 11, "ProcessGuid": "{A}", "Image": SAMPLE, "TargetFilename": str(dropped)},
    ]
    (dyn / "sysmon.json").write_text(json.dumps(events))
    (dyn / "run_meta.json").write_text(json.dumps({"launch": {"pid": 100}}))
    (dyn / "procmon.csv").write_text(
        '"Time of Day","Process Name","PID","Operation","Path","Result","Detail"\n'
        f'"1","evil.exe","100","WriteFile","{dropped}","SUCCESS",""\n'
        '"1","svchost.exe","999","WriteFile","x","SUCCESS",""\n')
    base = '"Entry Location","Entry","Image Path","Launch String"\n"HKLM\\Run","a","a.exe","a.exe"\n'
    (tmp_path / "base.csv").write_text(base, encoding="utf-16")
    (dyn / "autoruns_after.csv").write_text(base + '"HKCU\\Run","evil","c:\\evil2.exe","c:\\evil2.exe"\n', encoding="utf-16")

    subprocess.run([sys.executable, SCRIPT, "--dyn", str(dyn), "--sample", SAMPLE, "--bin", str(binp),
                    "--autoruns-baseline", str(tmp_path / "base.csv")], check=True, capture_output=True)

    s = json.loads((dyn / "dynamic_summary.json").read_text())
    images = {n["image"] for n in s["process_tree"]}
    assert SAMPLE in images and r"C:\Windows\System32\cmd.exe" in images
    assert any(n["injected_into"] for n in s["process_tree"])            # explorer added via EID 8
    assert s["counts"]["network_connections"] == 1                        # injected target's traffic counted
    assert s["procmon"]["rows_tree"] == 1                                 # svchost row filtered out
    assert [p["Entry"] for p in s["persistence_new_autoruns"]] == ["evil"]
    assert s["counts"]["dropped_preserved"] == 1
    assert len(list((binp / "dropped").iterdir())) == 1
