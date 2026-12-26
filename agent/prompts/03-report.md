# Stage 4 - Correlate and report

Case `{{CASE_ID}}`  |  sha256 `{{SAMPLE_SHA256}}`  |  date {{ANALYSIS_DATE}}
Case folder: `{{CASE_DIR}}`  |  Knowledge base: `{{KB_DIR}}`

You have no MCP access to the guest in this stage. Work from the evidence on disk:
`artifacts/static_findings.md`, `artifacts/static/*`, `plan/run_plan.json`, `artifacts/dynamic/*`
(start with `dynamic_summary.md`), `artifacts/debug_findings.md` + `artifacts/debug_iocs.json` + `artifacts/debug/*`
(if the debug stage ran), and `screenshots/*.png` (look at the first, a middle and the last one at least).

Correlate: every static hypothesis is either **confirmed at runtime**, **not observed** (say why that may be), or
**contradicted**. Runtime behaviour with no static explanation is a gap to call out.

## Output contract

1. `report/report.md` - follow this outline:
   - **Executive summary** (5-8 lines for a SOC lead: what it is, what it does, verdict + confidence, what to do now)
   - **Verdict**: `Malicious-behaviour-observed | Suspicious | Inconclusive | Likely-benign/PUA`, confidence, top 3 reasons
   - **Sample identity** (hashes, type, size, compiler/packer, signer, family/cluster *if* evidence supports it - say how)
   - **Execution flow** - numbered timeline from launch to steady state (process tree, injections, dropped files)
   - **Capabilities** - table: capability | evidence | Observed/Static/Inferred
   - **Persistence**, **Defence evasion / anti-analysis**, **Credential access / discovery**, **C2 & network**
     (requested hosts/URLs/ports, protocol, beacon pattern - remember FakeNet answered everything)
   - **Configuration recovered** (if any)
   - **MITRE ATT&CK** - table: tactic | technique ID + name | evidence (file#field or address)
   - **Indicators** - table (defanged), every row labelled *Suspicious* (pending TI/IR confirmation)
   - **Detection content** - list the files in `report/detections/` with one line each
   - **Recommended actions** - containment / hunting / blocking *requests* (blocks need TI/IR confirmation first)
   - **Gaps & next steps** - what the lab could not determine and how a human should proceed
   - **Pipeline notes** - tool failures/timeouts from the manifests and logs that affect confidence
2. `report/iocs.json`:
```json
{ "case_id": "{{CASE_ID}}", "sample": { "sha256": "", "sha1": "", "md5": "", "imphash": "", "file_name": "" },
  "indicators": [ { "type": "sha256|domain|ip|url|mutex|pipe|path|registry|useragent|email|wallet|other",
    "value": "raw value", "defanged": "safe form", "status": "Suspicious", "confidence": "High|Medium|Low",
    "source": "Observed|Static|Inferred", "evidence": "artifact#field or address", "context": "role, e.g. C2 beacon host" } ] }
```
   Use `mcp__labtools__extract_iocs` on the relevant artifacts as a cross-check and `mcp__labtools__defang` for the
   defanged forms. Exclude lab noise (FakeNet listener addresses, the guest IP, Windows/VMware/FLARE infrastructure).
3. `report/attack_layer.json` - ATT&CK Navigator layer: `"domain": "enterprise-attack"`, `"versions": {"layer": "4.5"}`,
   `"name": "{{CASE_ID}}"`, one entry per technique with `techniqueID`, `score` (2 = observed, 1 = static only) and a
   `comment` citing evidence. Validate with `mcp__labtools__attack_layer_check` (case_file) and fix problems.
4. `report/detections/` (only content you can justify from evidence):
   - `yara_<first8ofsha256>.yar` - 1-3 rules from distinctive strings/byte sequences (FLOSS decoded strings, config
     constants, code bytes Ghidra showed). Include `meta` (author "MalLab agent", date, sha256, description, scope:
     file|memory). Avoid library/compiler/runtime strings. Every file must pass `mcp__labtools__yara_check`.
   - `sigma_<behaviour>.yml` - 1-4 Sigma rules for the observed behaviour (Sysmon/Windows logsources), with
     `falsepositives` and `level`. Status `experimental`.
   - `hunting_queries.md` - Splunk SPL versions of the Sigma logic, with `<index>`/`<sourcetype>` placeholders.
5. Knowledge base:
   - Append 1-5 dated bullets to `{{KB_DIR}}/lessons.md` - only things that change how a future run should work
     (decoding recipes, evasion tricks and how to beat them, pipeline pitfalls, injection attempts seen).
   - If you attributed a family/cluster with at least Medium confidence, create or update
     `{{KB_DIR}}/families/<family-slug>.md` (traits, config format, decoder steps, YARA anchors, this sha256).

Quality bar: no claim without evidence; nothing called "malicious" on your own authority except the overall
verdict wording above; no padding. Final message: the executive summary.
