# Outputs

## `report/report.md`

Executive summary · Verdict (`Malicious-behaviour-observed | Suspicious | Inconclusive | Likely-benign/PUA` +
confidence + top reasons) · Sample identity · Execution flow · Capabilities (Observed/Static/Inferred) · Persistence ·
Defence evasion · Credential access / discovery · C2 & network · Recovered configuration · MITRE ATT&CK table ·
Indicators (defanged, *Suspicious*) · Detection content · Recommended actions · Gaps & next steps · Pipeline notes.

## `report/iocs.json`

```json
{
  "case_id": "20261220-101500_sample",
  "sample": { "sha256": "", "sha1": "", "md5": "", "imphash": "", "file_name": "" },
  "indicators": [
    {
      "type": "domain",
      "value": "beacon.example.test",
      "defanged": "beacon[.]example[.]test",
      "status": "Suspicious",
      "confidence": "High",
      "source": "Observed",
      "evidence": "artifacts/dynamic/dynamic_summary.json#sysmon.dns_queries[0]",
      "context": "HTTP beacon host"
    }
  ]
}
```

`type` ∈ `sha256 domain ip url mutex pipe path registry useragent email wallet other`.
FakeNet-NG answers and lab addresses are excluded by rule.

## `report/attack_layer.json`

ATT&CK Navigator layer (`domain: enterprise-attack`, `versions.layer: 4.5`). Score `2` = observed at runtime,
`1` = static only. Every technique carries a `comment` citing the evidence. Validated by `labtools.attack_layer_check`.

## `report/detections/`

| File | Content | Validation |
|---|---|---|
| `yara_<sha8>.yar` | 1-3 rules with `meta` (author, date, sha256, description, scope file/memory) | Compiled on the host (`yara_check`), then run in the guest against the sample (must hit) and ~1,500 System32 files (must not hit) |
| `sigma_*.yml` | Behaviour rules for Sysmon/Windows logsources, `status: experimental` | Reviewed by the agent against the observed telemetry |
| `hunting_queries.md` | Splunk SPL versions of the Sigma logic with `<index>` / `<sourcetype>` placeholders | - |

## `plan/run_plan.json`

The stage-1 decision: launch method (`exe rundll32 regsvr32 powershell wscript mshta msiexec cmd`), DLL export,
arguments, detonation length, integrity level, expectations, and up to three debugger goals.

## `case.json`

Stage status, sha256, timings, Claude turns and cost per case.
