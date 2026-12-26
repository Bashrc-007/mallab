# Stage 3 - Debugger session (x64dbg over MCP)

Case folder: `{{CASE_DIR}}`  |  Knowledge base: `{{KB_DIR}}`
Sample sha256 `{{SAMPLE_SHA256}}` at guest path `{{GUEST_SAMPLE_PATH}}`  |  Ghidra program: `{{GHIDRA_BINARY}}`
Why this stage runs: {{DEBUG_REASON}}

Plan from stage 1 (goals, breakpoints, anti-debug notes):
```json
{{DEBUG_PLAN}}
```

The VM was reverted to a clean snapshot; FakeNet-NG is answering all network traffic. Under the debugger the sample
REALLY executes inside the guest - that is the point - but keep it on a short leash.

## Before you start
- Read `artifacts/static_findings.md`, `plan/run_plan.json`, and if present `artifacts/dynamic/dynamic_summary.md`
  (the detonation already happened - focus on what it could NOT show).
- Read `{{KB_DIR}}/lessons.md` for debugger recipes that worked before.
- Look at the x64dbg tool list/schemas before the first call; tool names and arguments vary by version.
- ASLR is left on (realistic). Translate Ghidra addresses to runtime ones: `runtime = module_base + (ghidra_addr - image_base)`,
  with `image_base` from `artifacts/static/pe.json` and `module_base` from the debugger. Report both forms.

## Procedure
1. `load_executable` the guest path. DLLs: launch `C:\Windows\System32\rundll32.exe` with
   `"<dll path>",<export>` as arguments if the tool supports arguments; otherwise load the DLL directly.
2. Check for anti-debug (`detect_anti_debug` if available, plus the notes from stage 1). Neutralise only what blocks
   your goals and record exactly what you changed (address, original bytes/flag, new value).
3. Work each goal with breakpoints, not free running:
   - **Unpacking**: break on `VirtualAlloc`/`VirtualProtect`/`NtAllocateVirtualMemory` returns, watch the regions that
     receive an `MZ` header or become executable, note base+size. Stop at the transfer to the new code (OEP) and
     leave the process **paused** there - the orchestrator dumps it with pe-sieve afterwards.
   - **Config / strings decryption**: break at the end of the decryption routine Ghidra identified, `read_memory` the
     output buffer, decode with `mcp__labtools__decode` if needed.
   - **C2 / network**: break on `getaddrinfo`, `connect`, `WinHttpConnect`, `InternetConnectW`, `HttpSendRequest*`,
     `send` and capture arguments (`collect_bp_args` if available): hosts, ports, URIs, headers, beacon format.
   - **Gated code paths**: identify the check (VM/locale/mutex/args/time), record the decision point, flip it, observe.
4. Hard limits: max ~30 continue/step cycles per goal; never let the sample run unbroken for more than ~60 s; if
   the debugger loses the process, record that and move on.
5. End state: process **paused** (do not terminate it, do not detach unless the tool requires it).

## Output contract
- `artifacts/debug_findings.md`: per goal - outcome (achieved / partial / failed), exact addresses, register/memory
  values, recovered config, anti-debug encountered and how it was handled. Mark facts **Observed (debugger)**.
- `artifacts/debug_iocs.json`:
```json
{ "config": { }, "indicators": [ { "type": "domain|ip|url|mutex|path|registry|useragent|key|other", "value": "...",
  "evidence": "bp @0x... buffer @0x...", "status": "Suspicious" } ], "unpacked_regions": [ { "base": "0x...", "size": 0, "note": "" } ] }
```
Final message: 3-5 lines on what the debugger session established.
