<#
.SYNOPSIS
  One-time host preparation (run as Administrator in pwsh on the Windows host):
   - folder layout under LabRoot, config\lab.json from the example
   - checks for vmrun, 7-Zip, Python, Claude Code
   - Python deps for the labtools MCP server and guard hook
   - Windows Firewall: block ALL inbound traffic from the host-only subnet (guest can never initiate to host)
   - VMX isolation: disable clipboard / drag-and-drop between host and guest (VM must be powered off)
#>
param([string]$LabRoot = (Split-Path $PSScriptRoot -Parent), [switch]$HardenVmx)
$ErrorActionPreference = 'Stop'
function Step($m) { Write-Host "`n=== $m ===" -ForegroundColor Cyan }

Step 'Folders'
foreach ($d in 'inbox', 'cases', 'kb\families', 'config') { New-Item -ItemType Directory -Force -Path (Join-Path $LabRoot $d) | Out-Null }
$cfgPath = Join-Path $LabRoot 'config\lab.json'
if (-not (Test-Path $cfgPath)) {
    Copy-Item (Join-Path $LabRoot 'config\lab.example.json') $cfgPath
    Write-Warning "Created $cfgPath - edit it (VMX path, guest credentials, IPs) before continuing."
}
$cfg = Get-Content $cfgPath -Raw | ConvertFrom-Json

Step 'Prerequisites'
$checks = [ordered]@{
    'pwsh 7+'         = $PSVersionTable.PSVersion.Major -ge 7
    'vmrun'           = Test-Path $cfg.VMware.Vmrun
    'VMX file'        = Test-Path $cfg.VMware.Vmx
    '7-Zip (host)'    = Test-Path $cfg.Samples.HostSevenZip
    'python'          = [bool](Get-Command python -ErrorAction SilentlyContinue)
    'claude (Code)'   = [bool](Get-Command $cfg.Claude.Exe -ErrorAction SilentlyContinue)
}
$checks.GetEnumerator() | ForEach-Object { '{0,-16} {1}' -f $_.Key, $_.Value }
if (-not $checks['claude (Code)']) { Write-Warning 'Install Claude Code and sign in once interactively (run: claude) before automation.' }

Step 'Python packages for labtools MCP + guard hook'
& python -m pip install --upgrade mcp yara-python

Step 'Host firewall: block inbound from the analysis subnet'
Get-NetFirewallRule -DisplayName 'MalLab*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
New-NetFirewallRule -DisplayName 'MalLab block inbound from analysis VM subnet' -Direction Inbound -Action Block `
    -RemoteAddress $cfg.Network.HostOnlySubnet -Profile Any | Out-Null
Write-Host "Inbound from $($cfg.Network.HostOnlySubnet) blocked. Host->guest MCP connections still work (stateful replies)."

if ($HardenVmx) {
    Step 'VMX isolation settings'
    $state = & $cfg.VMware.Vmrun -T ws list
    if ($state -match [regex]::Escape($cfg.VMware.Vmx)) { throw 'Power off the VM before editing the .vmx' }
    $vmx = Get-Content $cfg.VMware.Vmx
    $want = [ordered]@{
        'isolation.tools.copy.disable'  = 'TRUE'
        'isolation.tools.paste.disable' = 'TRUE'
        'isolation.tools.dnd.disable'   = 'TRUE'
        'isolation.tools.setGUIOptions.enable' = 'FALSE'
        'sharedFolder.maxNum'           = '0'
    }
    $vmx = $vmx | Where-Object { $line = $_; -not ($want.Keys | Where-Object { $line -match "^\s*$([regex]::Escape($_))\s*=" }) }
    foreach ($k in $want.Keys) { $vmx += "$k = `"$($want[$k])`"" }
    Copy-Item $cfg.VMware.Vmx "$($cfg.VMware.Vmx).bak" -Force
    $vmx | Set-Content $cfg.VMware.Vmx -Encoding ascii
    Write-Host 'VMX hardened (backup: .vmx.bak). Guest operations via vmrun keep working.'
}

Write-Host "`nNext: build the guest (docs/setup-windows.md), then run host\Test-LabHealth.ps1" -ForegroundColor Green
