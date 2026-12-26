# Stage 1 - Static analysis and detonation plan

Case folder: `{{CASE_DIR}}`  |  Knowledge base: `{{KB_DIR}}`
Sample: `{{SAMPLE_NAME}}`  sha256 `{{SAMPLE_SHA256}}`
Guest path (for reference only - you cannot touch it directly): `{{GUEST_SAMPLE_PATH}}`
Ghidra program name for MCP calls: `{{GHIDRA_BINARY}}`

The sample has NOT been executed yet. Your job: understand it statically, then decide how the lab should detonate it
and whether a debugger session is worth the cost.

## Steps

1. Read `{{KB_DIR}}/lessons.md` (and matching `families/*.md` once you suspect a family).
2. Read `artifacts/static/sample_info.json`, `pe.json`, `manifest.json` (which tools ran / timed out), then
   `capa.json` (capabilities + ATT&CK/MBC hints), `die.json` (compiler/packer), `sigcheck.csv`, `exif.json`,
   `yara_local.txt`. For `floss.json` use Grep for URLs, IPs, paths, registry keys, commands, user agents,
   crypto constants, mutex/pipe names - and read the `decoded_strings` / `stack_strings` sections.
   .NET samples: inspect `artifacts/static/dotnet_src/` (entry point, config classes, resources, `Assembly.Load`).
3. Ghidra (if the `mcp__ghidra__*` tools are available):
   - `list_project_binary_metadata` first; if analysis is still running, continue with other evidence and retry.
   - Decompile the entry point / `WinMain` / `DllMain` / each export the plan may call.
   - `list_xrefs` to the suspicious APIs found in `pe.json.suspicious_api_hits` and capa matches; decompile the callers.
   - Look for: decryption/decoding loops (XOR/RC4/AES key schedules, base64 tables), API hashing, config blobs
     (`read_bytes` around referenced data), C2 builders, anti-VM / anti-debug checks, sleep/delay logic,
     command-line argument parsing (does it need a specific argument or export to run?).
   - Rename the functions you understand (`rename_function`) and leave `set_comment` notes - later stages reuse them.
   - Use `mcp__labtools__decode` / `xor_bruteforce` to decode blobs you extract with `read_bytes`.
4. If the sample is not a PE (script, LNK, document, HTA, MSI ...): reason from the triage output and strings; the
   Ghidra tools may not apply. Decode obfuscated script layers with `mcp__labtools__decode`.

## Output contract (write exactly these two files)

### `artifacts/static_findings.md`
Sections: **Identity** (hashes, type, arch, compiler/packer, signature, timestamps - note if forged) ·
**Packing / obfuscation** · **Capabilities** (each with evidence: capa rule / function@address / string; mark Static) ·
**Key functions** (table: address, your name, what it does, evidence) · **Embedded configuration / candidate IOCs**
(all labelled *Suspicious*, defanged) · **Anti-analysis** · **Hypotheses for detonation** (what we expect to observe) ·
**Open questions**.

### `plan/run_plan.json` (valid JSON, this schema)
```json
{
  "run": {
    "method": "auto | exe | rundll32 | regsvr32 | powershell | wscript | mshta | msiexec | cmd",
    "export": "DLL export name or #ordinal, or null",
    "args": "command-line arguments the code expects, or empty string",
    "duration_sec": 180,
    "elevated": true,
    "rationale": "one or two sentences citing evidence"
  },
  "expectations": ["observable behaviours that would confirm each hypothesis"],
  "debug": {
    "needed": false,
    "goals": [
      { "goal": "e.g. recover decrypted C2 config", "how": "bp after fn_decrypt_config @0x401a20, read buffer in RCX", "success_criteria": "plaintext host/port list" }
    ],
    "breakpoints": ["kernel32.VirtualAlloc", "0x401a20"],
    "anti_debug_notes": "checks the debugger must expect/neutralise"
  }
}
```
Guidance: `duration_sec` 60-600 (longer only for long sleeps you could not patch around). Set `elevated` false only if
the code clearly behaves differently with admin rights and medium integrity is the realistic case. Ask for a debug
session (`needed: true`, max 3 goals) only when it buys something the detonation cannot: packed/encrypted payload,
encrypted config, anti-analysis that will likely make detonation silent, or a code path gated by a check.

Finish with a 5-line plain-text summary as your final message (no file references needed).
