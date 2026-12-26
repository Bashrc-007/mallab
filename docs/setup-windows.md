# Setup - Windows 11 host

Prefer letting Claude Code do this: see [bootstrap-with-claude-code.md](bootstrap-with-claude-code.md) and
[`runbooks/BOOTSTRAP-WINDOWS.md`](../runbooks/BOOTSTRAP-WINDOWS.md). The manual steps below are what the runbook automates.

## Requirements

- **Host:** Windows 11, VMware Workstation 17.5+, 32 GB RAM recommended, PowerShell 7 (`pwsh`), Python 3.11+,
  7-Zip, Git for Windows, Claude Code installed and signed in (run `claude` once interactively).
- **Guest VM:** Windows 11 Pro (or Windows 10) x64, 4+ vCPU, 8-12 GB RAM, 100 GB+ disk.
- Use a dedicated analysis host, not a corporate-managed endpoint.

## 1. Host

```powershell
git clone https://github.com/Bashrc-007/mallab.git C:\MalLab
cd C:\MalLab
Copy-Item config\lab.example.json config\lab.json   # edit: VMX path, guest user/password, IPs
pwsh -File host\Initialize-Host.ps1                  # as Administrator
```

`Initialize-Host.ps1` installs `mcp` and `yara-python`, adds a Windows Firewall rule that **blocks all inbound
traffic from the analysis subnet**, checks prerequisites and, with `-HardenVmx` (VM powered off), disables
clipboard, drag-and-drop and shared folders.

## 2. Guest

1. **Create the VM** from a Windows 11 Pro ISO. Windows 11 wants a vTPM, and a vTPM in Workstation means VM encryption.
   - Simpler: at the first setup screen press `Shift+F10` → `regedit` → create `HKLM\SYSTEM\Setup\LabConfig` with
     DWORDs `BypassTPMCheck=1`, `BypassSecureBootCheck=1`, `BypassRAMCheck=1`. No encryption needed.
   - Or keep the vTPM and set `VMware.VmEncryptionPassword` in `config/lab.json` (`vmrun` then uses `-vp`).
2. Create a **local** admin account, e.g. `analyst` (recent builds: `Shift+F10` → `start ms-cxh:localonly`).
   Install VMware Tools. Snapshot **`baseline`**.
3. **Defender off:** in the GUI turn off Real-time protection, Cloud-delivered protection, Automatic sample submission,
   **Tamper Protection** and Dev Drive protection. Then Group Policy:
   *Microsoft Defender Antivirus → Real-time Protection → Turn off real-time protection = Enabled* and
   *Windows Update → Configure Automatic Updates = Disabled*.
4. **FLARE-VM** (NAT network, elevated PowerShell, about 1-3 hours with reboots):
   ```powershell
   (New-Object net.webclient).DownloadFile('https://raw.githubusercontent.com/mandiant/flare-vm/main/install.ps1',"$([Environment]::GetFolderPath('Desktop'))\install.ps1")
   cd ~\Desktop; Unblock-File .\install.ps1; Set-ExecutionPolicy Unrestricted -Force
   .\install.ps1 -password '<analyst password>' -noWait -noGui
   ```
   The default package set covers what MalLab uses: capa, FLOSS, Ghidra, x64dbg, pe-sieve, FakeNet-NG, Sysinternals,
   Wireshark, DIE, YARA, 7-Zip, Python. Snapshot **`flare-installed`**.
5. **MalLab guest stack, still online:** copy `guest\` into the VM (e.g. `C:\MalLab-guest`), elevated:
   ```powershell
   Set-ExecutionPolicy -Scope Process Bypass -Force
   C:\MalLab-guest\Setup-Guest.ps1 -Phase Online
   ```
   Installs `pyghidra-mcp`, `x64dbg-mcp` (Node.js), Sysmon with sysmon-modular, and `ilspycmd` if the .NET SDK exists.
6. **Isolate:** switch the VM NIC to **Host-only**, then:
   ```powershell
   C:\MalLab-guest\Setup-Guest.ps1 -Phase Isolate -User analyst -Password '<pw>' -GuestIP 192.168.56.20 -HostIP 192.168.56.1
   ```
   Static IP without gateway, guest firewall (only the host may reach the MCP ports), patched FakeNet config,
   PowerShell 4104 logging, no sleep/lock/updates, autologon, `LabRunner` / `LabSampleLimited` tasks, autoruns baseline.
7. Reboot, let it auto-logon, wait ~2 minutes, then take snapshot **`clean-ready` while the VM is running**
   (running snapshots revert in seconds).
8. Host: `pwsh -File host\Test-LabHealth.ps1` - every check must be `True`.

## 3. Tuning

- **Cost/speed:** `Claude.Model` per stage, `Claude.ModelReport` for the report; check `case.json → claude_cost_usd`.
- **Detonation length:** the agent proposes it; `Dynamic.MaxDurationSec` caps it.
- **Medium-integrity runs:** `Dynamic.RunElevated = false` or `"elevated": false` in the plan → `LabSampleLimited` task.
- **Your YARA rules:** place `index.yar` in `C:\lab\config\yara\` before taking `clean-ready`.
