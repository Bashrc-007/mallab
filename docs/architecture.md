# Architecture

## Components

| Component | Runs on | Role |
|---|---|---|
| `host/Invoke-LabCase.ps1` | Host (pwsh 7) | Five-stage state machine for one sample; reverts the VM before each stage and at the end |
| `host/LabVM.psm1` | Host | `vmrun` wrappers, LabRunner protocol, artifact export, Claude stage runner |
| `claude -p` | Host | Claude Code in headless mode; one invocation per stage with its own prompt, turn cap and MCP set |
| `agent/hooks/guard.py` | Host | PreToolUse hook: no shell, case/KB-only file access, read-only evidence |
| `agent/mcp/labtools_mcp.py` | Host (stdio MCP) | Decode chains, XOR brute force, IOC extraction, defang, YARA compile check, ATT&CK layer check |
| LabRunner scheduled task | Guest | Runs any lab script elevated in the interactive session; host triggers it via `schtasks /run` |
| `pyghidra-mcp` | Guest, `:8000` | Headless Ghidra over Streamable HTTP MCP |
| `x64dbg-mcp` | Guest, `:3000` | Drives x64dbg/x32dbg over Streamable HTTP MCP |
| Collectors | Guest | `Invoke-StaticTriage`, `Invoke-DynamicRun`, `Invoke-DebugCollect`, `Invoke-YaraValidate`, `summarize_dynamic.py` |

## Stage sequence

```mermaid
sequenceDiagram
    autonumber
    participant O as Orchestrator (host)
    participant V as Guest VM
    participant C as Claude Code (host)
    O->>V: revert clean-ready, copy sample.zip
    O->>V: LabRunner → Invoke-StaticTriage (capa, FLOSS, DIE, PE triage)
    V-->>O: static_text.zip
    O->>V: start pyghidra-mcp
    O->>C: stage 1 prompt (+ ghidra MCP)
    C->>V: decompile / xrefs / read_bytes
    C-->>O: static_findings.md, run_plan.json
    O->>V: revert, copy, job.json → Invoke-DynamicRun
    loop every N seconds
        O->>V: captureScreen
    end
    V-->>O: dynamic_text.zip + dynamic_binaries.7z (AES)
    alt plan asks for it, or detonation was silent
        O->>V: revert, start pyghidra-mcp + x64dbg-mcp
        O->>C: stage 3 prompt (+ ghidra, x64dbg MCP)
        C->>V: breakpoints, memory reads, anti-debug handling
        O->>V: Invoke-DebugCollect (pe-sieve dumps)
    end
    O->>C: stage 4 prompt (labtools only)
    C-->>O: report.md, iocs.json, attack_layer.json, detections/, kb updates
    O->>V: revert, copy rules → Invoke-YaraValidate
    O->>C: stage 5 (fix failing rules) if needed
    O->>V: final revert
```

## Design decisions

- **The agent runs on the host, never in the guest.** The guest has no internet and the agent needs it; the host is
  the trusted side. All guest access is host-initiated.
- **Deterministic collection, agentic interpretation.** Tools run the same way every time; the agent decides
  what to look at, how to detonate, and what it means.
- **Stage-per-invocation.** Each stage gets a fresh context, a narrow tool set and a written output contract, which
  keeps cost bounded and failures isolated.
- **Revert between stages.** Static analysis never shares a VM state with detonation; the debugger session starts
  from a clean snapshot.
- **Memory as files.** `kb/lessons.md` and `kb/families/*.md` are plain Markdown the agent reads first and appends last.
