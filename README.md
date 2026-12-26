<p align="center">
  <img src="docs/assets/banner.svg" alt="MalLab - Agentic Malware Analysis Lab" width="100%">
</p>

<p align="center">
  <a href="https://github.com/Bashrc-007/mallab/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Bashrc-007/mallab/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-2ea44f">
  <img alt="Host" src="https://img.shields.io/badge/host-Linux%20%7C%20Windows%20%7C%20macOS%20(Intel)-informational">
  <img alt="Guest" src="https://img.shields.io/badge/guest-FLARE--VM%20on%20Windows%2010%2F11-8957e5">
  <img alt="Agent" src="https://img.shields.io/badge/agent-Claude%20Code%20(headless)-d97757">
  <img alt="MCP" src="https://img.shields.io/badge/MCP-Ghidra%20%7C%20x64dbg%20%7C%20labtools-blue">
</p>

<p align="center"><b>Drop a password-protected sample in a folder. Get an evidence-backed malware report,<br>
IOCs, an ATT&amp;CK layer and validated detections - with the sample never leaving an isolated VM.</b></p>

---

## Why MalLab

Manual triage of a new sample is a repeatable loop: static tools → disassembler → detonation → debugger → write-up.
MalLab turns that loop into a pipeline where an AI agent does the analyst's reasoning **inside hard guardrails**:

- **Evidence or it didn't happen.** Every claim cites an artifact field, a Ghidra address or a debugger value, and is
  tagged *Observed*, *Static* or *Inferred*.
- **Agent with no shell, no web.** Claude reaches tools only through MCP servers and a guard hook; sample content is
  treated as untrusted data (prompt-injection aware).
- **Only text comes home.** Telemetry returns as text; dumps, dropped files and pcaps return AES-256 encrypted.
- **Conservative labelling.** Indicators stay **Suspicious** until threat intelligence or incident response confirms them.
- **The lab learns.** A knowledge base (`kb/`) is read at every stage and extended after every case.

## Pipeline

```mermaid
flowchart LR
    A[("inbox/<br>sample.zip")] --> S1
    subgraph Guest["Isolated guest - Windows + FLARE-VM (host-only, FakeNet-NG)"]
      S1["1 Static<br>capa, FLOSS, DIE, PE triage<br>headless Ghidra"]
      S2["2 Dynamic<br>Procmon, Sysmon, FakeNet<br>pe-sieve, autoruns diff"]
      S3["3 Debug (auto)<br>x64dbg driven by the agent"]
      S5["5 YARA validation<br>sample + goodware"]
    end
    S1 -- run_plan.json --> S2 --> S3
    S3 --> S4["4 Report<br>report.md, iocs.json<br>ATT&CK layer, YARA, Sigma, SPL"]
    S2 --> S4
    S4 --> S5 --> R[("cases/ID/report")]
    K[("kb/ lessons<br>+ families")] <-.-> S4
```

Every stage starts from a **clean snapshot revert**; the VM is reverted again when the case ends.

## Architecture

```mermaid
flowchart TB
    subgraph Host["Host - Debian 12 or Windows 11"]
      O["Invoke-LabCase.ps1<br>(PowerShell 7 orchestrator)"]
      C["claude -p<br>Claude Code headless"]
      G["guard.py<br>PreToolUse hook"]
      L["labtools MCP (stdio)<br>decode / IOC / YARA check"]
      F["Firewall: drop all<br>guest-initiated traffic"]
      O --> C
      C --- G
      C --> L
    end
    subgraph VM["Guest VM - FLARE-VM, host-only network"]
      R["LabRunner task<br>(elevated, interactive)"]
      GH["pyghidra-mcp :8000"]
      XD["x64dbg-mcp :3000"]
      T["Static & dynamic collectors"]
    end
    O -- "vmrun: revert, copy, run, screenshot" --> R
    R --> T
    C -- "MCP over HTTP (host → guest only)" --> GH
    C -- "MCP over HTTP (host → guest only)" --> XD
    T -- "text evidence (.zip) + encrypted binaries (.7z)" --> O
```

More: [docs/architecture.md](docs/architecture.md) · [docs/security-model.md](docs/security-model.md)

## What a case produces

```text
cases/20261220-101500_sample/
├── report/
│   ├── report.md              executive summary, verdict, execution flow, capabilities, ATT&CK, IOCs, gaps
│   ├── iocs.json              every indicator: type, value, defanged, status=Suspicious, evidence, source
│   ├── attack_layer.json      ATT&CK Navigator layer (score 2 = observed, 1 = static)
│   └── detections/            yara_*.yar (validated in the guest), sigma_*.yml, hunting_queries.md (SPL)
├── artifacts/                 static, dynamic, debug and YARA evidence (text only)
├── plan/run_plan.json         the agent's detonation and debugger plan
├── screenshots/               guest screen during detonation
├── binaries/                  dumps, dropped files, pcaps - AES-256 7z, never extracted on the host
└── logs/                      every prompt, every raw agent result, MCP configs, orchestrator log
```

Output schemas: [docs/outputs.md](docs/outputs.md)

## Quick start

> Requirements: VMware Workstation 17.5+, a Windows 10/11 VM, 16 GB+ host RAM (32 GB recommended), a Claude account
> for Claude Code. Full guides: [Linux host](docs/setup-linux.md) · [Windows host](docs/setup-windows.md)

| Host | Setup script | Hypervisor |
|---|---|---|
| Linux (apt / dnf / zypper / pacman) | `./host/initialize-host-linux.sh --vmx <vmx>` | VMware Workstation Pro |
| Windows 10/11 | `pwsh -File host\Initialize-Host.ps1` | VMware Workstation Pro |
| macOS on Intel | `./host/initialize-host-macos.sh --vmx <vmx>` | VMware Fusion Pro (Apple Silicon not supported) |

**Linux host (example)**

```bash
git clone https://github.com/Bashrc-007/mallab.git ~/MalLab && cd ~/MalLab
./host/initialize-host-linux.sh --vmx ~/vmware/<vm>/<vm>.vmx   # pwsh, Claude Code, venv, nftables, config
claude                                                         # sign in once, then paste the bootstrap prompt
```

The bootstrap prompt ([docs/bootstrap-with-claude-code.md](docs/bootstrap-with-claude-code.md)) makes Claude Code
walk the runbook phase by phase: FLARE-VM install, guest stack, isolation, health check, canary validation, first
real sample. It stops at GATEs for the decisions that belong to you.

**Analyse a sample**

```bash
pwsh -File host/Invoke-LabCase.ps1 -Archive inbox/sample.zip     # one sample
pwsh -File host/Watch-Inbox.ps1                                  # or: hands-off drop folder
```

## Case study: njRAT 0.7d "Lime"

The first real sample through the lab: a .NET remote-access trojan
([full report](case-studies/njrat-0.7d-lime-08d404f0)).

| | |
|---|---|
| **Family** | njRAT / Bladabindi 0.7d, "Lime" source line (DIE signature, protocol constants, full 0.7d command set) |
| **Verdict** | Malicious-behaviour-observed · confidence High |
| **Observed at runtime** | 8 HTTP/HTTPS requests to `m.`, `www.m.`, `c2.m.`, `backdoor.m.juarabet99[.]co` in source-code order, then the C2 lookup |
| **From code** | keylogger (hook-less `GetAsyncKeyState` polling), screen capture, download-and-execute, in-memory plugins cached in `HKCU\Software\<id>`, self-deleting uninstaller, cleartext protocol on TCP/443 |
| **Anti-analysis** | None found (5-category sweep, code + telemetry) |
| **Output** | 19 ATT&CK v20.1 techniques (1 observed, 18 static) · 2 YARA · 3 Sigma · 3 Suricata · 21 IOCs · 3 hunt plays (Splunk + KQL) |
| **Honest gaps** | C2 handshake not captured (no lab gateway); YARA not yet validated in the guest; hunts not run on production data |

## Validate before you trust it

`tools/canary/` contains a **benign** C# program with known "malware-like" behaviour (Run-key persistence, mutex,
XOR-encoded C2 host, HTTP beacon to a `.test` domain, `whoami`, debugger check) and a ground-truth file with
hallucination traps. The pipeline is scored against it before any real malware is analysed.

```bash
pwsh -File tools/New-CanarySample.ps1
pwsh -File host/Invoke-LabCase.ps1 -Archive /tmp/mallab-canary/MalLabCanary.zip -DebugMode never
```

## Repository layout

| Path | Purpose |
|---|---|
| [`host/`](host) | Orchestrator, vmrun wrappers, Claude stage runner, health check, host setup (Linux + Windows) |
| [`guest/`](guest) | One-time guest setup and the stage collectors copied to `C:\lab\scripts` |
| [`agent/`](agent) | `CLAUDE.md` rules, stage prompts with output contracts, guard hook, labtools MCP server |
| [`kb/`](kb) | Cross-case memory: lessons learned and malware-family notes |
| [`tools/`](tools) | Canary sample builder and ground truth |
| [`case-studies/`](case-studies) | Public editions of real analyses (report, detections, IOCs, ATT&CK layer) |
| [`runbooks/`](runbooks) | Phase-by-phase build runbooks that Claude Code executes |
| [`docs/`](docs) | Setup, architecture, security model, outputs, troubleshooting |
| [`tests/`](tests) | pytest suite for the guard hook, labtools, PE triage and the telemetry summariser |
| [`scripts/`](scripts) | Maintainer helpers, e.g. `publish-github.sh` (interactive GitHub publish wizard) |

## Security and responsible use

MalLab runs live malware. Read [SECURITY.md](SECURITY.md) before using it, use a dedicated host, and keep
everything patched. Residual risks (VM detection via VMware Tools, hypervisor escapes) are documented in
[docs/security-model.md](docs/security-model.md).

## Roadmap

- [ ] radare2 and Frida MCP servers
- [ ] dnSpyEx MCP for interactive .NET debugging
- [ ] Linux ELF guest profile (REMnux)
- [ ] MISP / OpenCTI export of `iocs.json`
- [ ] HTML report renderer

## Credits

- [FLARE-VM](https://github.com/mandiant/flare-vm) (Mandiant), [pyghidra-mcp](https://github.com/clearbluejar/pyghidra-mcp),
  [x64dbg-mcp](https://www.npmjs.com/package/x64dbg-mcp), [FakeNet-NG](https://github.com/mandiant/flare-fakenet-ng),
  [pe-sieve](https://github.com/hasherezade/pe-sieve), [capa](https://github.com/mandiant/capa),
  [sysmon-modular](https://github.com/olafhartong/sysmon-modular), [Claude Code](https://docs.claude.com/en/docs/claude-code/overview)
- Lab layout inspired by [abdul0haleem/Malware-Analysis-Lab](https://github.com/abdul0haleem/Malware-Analysis-Lab)

## Author

**Ahmeda Rusdan (Meda)** - DFIR · Threat Hunting · Malware Analysis · Cyber Threat Intelligence
CEH Master · CHFI · CTIA · Bogor, Indonesia
[LinkedIn](https://www.linkedin.com/in/ahmeda-r) · [GitHub](https://github.com/Bashrc-007)

<sub>Licensed under the MIT License. Provided for authorised security research and education; no warranty.</sub>
