# Stage 5 - Fix YARA rules that failed validation

Case folder: `{{CASE_DIR}}`

The orchestrator tested `report/detections/*.yar` inside the guest. Results: `artifacts/yara/yara_validation.json`
(`compile_error`, `sample_hits` = matches against the sample and its archive siblings, `goodware_hits` = matches
against a slice of C:\Windows\System32 that must stay empty).

For each failing rule file:
- **compile_error** -> fix syntax; confirm with `mcp__labtools__yara_check`.
- **no sample hit** -> the strings probably came from an unpacked/decrypted layer or from memory. Either rebuild
  the rule from strings present in the file on disk (`artifacts/static/floss.json` static strings, `pe.json`
  sections/imports/resources), or keep it but set `meta: scope = "memory"` and say in the description that it is
  for memory scans / unpacked payloads only.
- **goodware hits** -> drop or tighten the offending strings, add PE/filesize/structure conditions.

Do not delete a rule silently - if one cannot be fixed, remove it and say why. Then update the
"Detection content" section of `report/report.md` with the validation status of every rule
(validated on sample: yes/no, goodware hits: n, scope). Final message: one line per rule with its status.
