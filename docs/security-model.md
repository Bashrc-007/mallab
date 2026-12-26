# Security model

MalLab assumes the sample is hostile **and** that the sample may try to manipulate the AI agent analysing it.

## Trust boundaries

```mermaid
flowchart LR
    subgraph T1["Trusted: host"]
      O[Orchestrator] --> A[Claude Code agent]
      A --> H[guard.py hook]
    end
    subgraph T2["Untrusted: guest VM"]
      S[Sample + everything it touches]
    end
    subgraph T3["Untrusted data on the host"]
      E[Text evidence: logs, strings, decompiled code]
      B[Encrypted binaries .7z]
    end
    O -- "vmrun guest ops" --> S
    A -- "MCP, host-initiated only" --> S
    S -- "text only, allow-listed extensions" --> E
    S -- "AES-256, never extracted" --> B
    E -- "read as data, never as instructions" --> A
```

## Controls

| Threat | Control | Where |
|---|---|---|
| Sample reaches the internet | Host-only NIC, no gateway; FakeNet-NG answers and logs all traffic | `Setup-Guest.ps1 -Phase Isolate`, `Invoke-DynamicRun.ps1` |
| Guest attacks the host | Host firewall drops every guest-initiated connection and all forwarding; guest firewall only exposes MCP ports to the host IP | `initialize-host-linux.sh` (nftables) / `Initialize-Host.ps1`, `Setup-Guest.ps1` |
| Clipboard / DnD / shared-folder leaks | VMX isolation settings | `--harden-vmx` / `-HardenVmx` |
| Malware lands on the host | Only `json csv tsv txt log md xml cs il` are expanded; binaries return as AES-256 7z with encrypted headers | `Export-Artifacts.ps1`, `LabVM.psm1` |
| Prompt injection from evidence | Agent has no Bash and no web (`--disallowedTools`), strict MCP config, guard hook confines reads/writes to the case and KB, tool evidence is read-only, CLAUDE.md rule #1 treats evidence as untrusted | `agent/` |
| Agent tampering with its own rules | Case `CLAUDE.md` and `artifacts/<stage>/` are write-protected by the hook | `agent/hooks/guard.py` |
| Runaway agent / cost | `--max-turns` per stage, optional `--max-budget-usd`, debug-stage step limits, all results logged | `config/lab.json`, `agent/prompts/02-debug.md` |
| Over-confident output | Observed/Static/Inferred tags; indicators labelled **Suspicious** until TI/IR confirms; YARA validated against goodware | `agent/CLAUDE.md`, stage 5 |

## Residual risks

- **VM detection.** VMware Tools must stay installed for `vmrun` guest operations, so VM-aware samples can notice the
  lab. The debug stage is where such checks are identified and flipped.
- **Hypervisor escape.** Keep VMware Workstation and the host patched; use a dedicated host.
- **Autologon password** is stored in clear text inside the guest. Acceptable only because the guest is disposable
  and reverted after every stage.
- **Snapshot staleness.** The `clean-ready` snapshot ages; rebuild it periodically (signatures, tool versions).
- **Third-party skills / MCP servers** run with the agent's permissions. Review and pin them.
