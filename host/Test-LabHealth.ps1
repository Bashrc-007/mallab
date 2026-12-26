<#
.SYNOPSIS
  End-to-end preflight without any malware: revert -> guest ready -> LabRunner works -> pyghidra-mcp on notepad.exe
  -> Claude Code reaches Ghidra over MCP -> x64dbg-mcp port -> revert. Run after building the guest and after updates.
#>
param([string]$ConfigPath, [switch]$SkipClaude)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabVM.psm1') -Force
$cfg = Get-LabConfig $ConfigPath
$tmp = Join-Path $cfg.LabRoot "cases\_health_$(Get-Date -Format yyyyMMdd-HHmmss)"
New-Item -ItemType Directory -Force -Path (Join-Path $tmp 'logs'), (Join-Path $tmp 'artifacts') | Out-Null
$results = [ordered]@{}
function Check($name, [scriptblock]$sb) {
    try { $v = & $sb; $results[$name] = if ($v -is [bool]) { $v } else { $true } }
    catch { $results[$name] = "FAIL: $($_.Exception.Message)" }
    Write-Lab ("{0,-34} {1}" -f $name, $results[$name]) $(if ($results[$name] -eq $true) { 'OK' } else { 'WARN' })
}

Check 'snapshot exists' { ((Invoke-Vmrun -Arguments @('listSnapshots', $cfg.VMware.Vmx)) -join "`n") -match [regex]::Escape($cfg.VMware.Snapshot) }
Check 'revert + guest ready' { Restore-LabVM; $true }
Check 'guest scripts present' { Test-GuestFile "$($cfg.Guest.LabDir)\scripts\Invoke-LabRunner.ps1" }
Check 'autoruns baseline present' { Test-GuestFile "$($cfg.Guest.LabDir)\config\autoruns_baseline.csv" }
Check 'fakenet.ini present' { Test-GuestFile "$($cfg.Guest.LabDir)\config\fakenet.ini" }
Check 'screenshot' { Save-GuestScreenshot (Join-Path $tmp 'health.png'); Test-Path (Join-Path $tmp 'health.png') }
Check 'LabRunner (elevated task)' {
    $r = Invoke-GuestRunner -Id 'health' -Script 'Export-Artifacts.ps1' -Params @{ Stage = 'static' } -TimeoutSec 120 -WorkDir (Join-Path $tmp 'logs')
    [bool]$r.ok
}
Check 'pyghidra-mcp on notepad.exe' {
    Invoke-GuestRunner -Id 'ghidra-health' -Script 'Start-GhidraMcp.ps1' -Params @{ Binary = 'C:\Windows\System32\notepad.exe'; Port = [int]$cfg.Network.GhidraMcpPort } -TimeoutSec 180 -WorkDir (Join-Path $tmp 'logs') | Out-Null
    Wait-TcpPort -HostName $cfg.Guest.IP -Port $cfg.Network.GhidraMcpPort -TimeoutSec $cfg.Timeouts.GhidraReadySec
}
if (-not $SkipClaude -and $results['pyghidra-mcp on notepad.exe'] -eq $true) {
    Check 'Claude -> Ghidra MCP' {
        $prompt = Join-Path $tmp 'logs\health-prompt.md'
        'Use the ghidra MCP tools to list the project binaries and the first 5 exports or imports of notepad.exe. Reply with one line: GHIDRA_OK <count>. Do not write files.' |
            Set-Content $prompt
        (Get-Content (Join-Path $cfg.LabRoot 'agent\CLAUDE.md') -Raw).Replace('{{KB_DIR}}', (Join-Path $cfg.LabRoot 'kb')) | Set-Content (Join-Path $tmp 'CLAUDE.md')
        $r = Invoke-ClaudeStage -Stage 'health' -CaseDir $tmp -PromptFile $prompt -MaxTurns 8 `
             -McpServers @{ ghidra = @{ type = 'http'; url = "http://$($cfg.Guest.IP):$($cfg.Network.GhidraMcpPort)/mcp" } }
        ([string]$r.result) -match 'GHIDRA_OK'
    }
}
Check 'x64dbg-mcp port' {
    Invoke-GuestRunner -Id 'x64-health' -Script 'Start-X64dbgMcp.ps1' -Params @{ Port = [int]$cfg.Network.X64dbgMcpPort } -TimeoutSec 120 -WorkDir (Join-Path $tmp 'logs') | Out-Null
    Wait-TcpPort -HostName $cfg.Guest.IP -Port $cfg.Network.X64dbgMcpPort -TimeoutSec $cfg.Timeouts.X64dbgReadySec
}
Check 'host firewall isolation rule' {
    # Guest-initiated traffic to the host must be blocked; verify the rule Initialize-Host.ps1 creates.
    if ($IsMacOS) {
        (Test-Path '/etc/pf.anchors/mallab') -and (Test-Path '/Library/LaunchDaemons/com.mallab.pf.plist')
    } elseif ($IsLinux) {
        (Test-Path '/etc/mallab/mallab.nft') -and ((& systemctl is-enabled mallab-nft 2>$null) -eq 'enabled')
    } else {
        [bool](Get-NetFirewallRule -DisplayName 'MalLab block inbound*' -ErrorAction SilentlyContinue)
    }
}
Check 'final revert' { Restore-LabVM; $true }

$fail = @($results.GetEnumerator() | Where-Object { $_.Value -ne $true })
if ($fail.Count) { Write-Lab "$($fail.Count) check(s) need attention - see docs/troubleshooting.md" 'WARN'; exit 1 }
Write-Lab 'Lab healthy' 'OK'
