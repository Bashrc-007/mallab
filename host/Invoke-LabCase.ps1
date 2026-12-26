<#
.SYNOPSIS
  Fully automated analysis of ONE sample archive (password-protected zip/7z) end-to-end.

  Stage 1  STATIC   revert -> copy archive -> FLARE static tools -> pyghidra-mcp -> Claude (Ghidra MCP) -> run_plan.json
  Stage 2  DYNAMIC  revert -> detonate per run_plan (FakeNet, Procmon, Sysmon, pe-sieve, autoruns diff) + host screenshots
  Stage 3  DEBUG    (auto) revert -> x64dbg-mcp + pyghidra-mcp -> Claude drives the debugger toward the plan's goals
  Stage 4  REPORT   Claude correlates everything -> report.md, iocs.json, ATT&CK layer, YARA/Sigma, kb lessons
  Stage 5  YARA     revert -> test rules on sample + goodware -> Claude fixes failing rules
  The VM is always reverted at the end. Only text evidence lands on the host; binaries come back AES-encrypted.

.EXAMPLE
  pwsh -File host\Invoke-LabCase.ps1 -Archive C:\MalLab\inbox\sample.zip
  pwsh -File host\Invoke-LabCase.ps1 -Archive .\x.7z -DebugMode always -CaseName "agenttesla-variant"
#>
param(
    [Parameter(Mandatory)][string]$Archive,
    [string]$CaseName,
    [string]$ConfigPath,
    [ValidateSet('config', 'auto', 'always', 'never')][string]$DebugMode = 'config',
    [switch]$SkipDynamic,
    [switch]$SkipYara
)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabVM.psm1') -Force
$cfg = Get-LabConfig $ConfigPath
$root = $cfg.LabRoot
$gl = $cfg.Guest.LabDir
$ip = $cfg.Guest.IP
$Archive = (Resolve-Path $Archive).Path

# ------------------------------------------------------------------ case folder
$base = if ($CaseName) { $CaseName } else { [IO.Path]::GetFileNameWithoutExtension($Archive) }
$base = ($base -replace '[^A-Za-z0-9_\-]', '_').Trim('_')
if ($base.Length -gt 40) { $base = $base.Substring(0, 40) }
$caseId = '{0}_{1}' -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $base
$case = Join-Path $root "cases\$caseId"
foreach ($d in 'artifacts', 'plan', 'report\detections', 'logs', 'binaries', 'screenshots') {
    New-Item -ItemType Directory -Force -Path (Join-Path $case $d) | Out-Null
}
(Get-Content (Join-Path $root 'agent\CLAUDE.md') -Raw).Replace('{{KB_DIR}}', (Join-Path $root 'kb')) |
    Set-Content (Join-Path $case 'CLAUDE.md') -Encoding utf8
Set-LabCaseLog (Join-Path $case 'logs\orchestrator.log')
$logs = Join-Path $case 'logs'
$archiveName = 'sample' + [IO.Path]::GetExtension($Archive).ToLower()
$guestArchive = "$gl\in\$archiveName"

$summary = [ordered]@{
    case_id = $caseId; archive = $Archive; started = (Get-Date).ToString('o'); finished = $null
    sha256 = $null; stages = [ordered]@{}; claude_cost_usd = 0.0; report = $null
}
function Save-Summary { $summary | ConvertTo-Json -Depth 6 | Set-Content (Join-Path $case 'case.json') -Encoding utf8 }
function Add-Cost($r) { if ($r -and $r.PSObject.Properties['total_cost_usd'] -and $r.total_cost_usd) { $summary.claude_cost_usd += [double]$r.total_cost_usd } }

function Initialize-GuestWithSample {
    param([switch]$ExtractOnly, [string]$Id = 'extract')
    Restore-LabVM
    Copy-ToGuest -HostPath $Archive -GuestPath $guestArchive
    if ($ExtractOnly) {
        Invoke-GuestRunner -Id $Id -Script 'Invoke-StaticTriage.ps1' -WorkDir $logs -TimeoutSec 600 `
            -Params @{ Archive = $guestArchive; Password = $cfg.Samples.ArchivePassword; ExtractOnly = $true } | Out-Null
    }
}

function Start-GuestGhidra {
    param([string]$Binary, [string]$Id = 'ghidra')
    Invoke-GuestRunner -Id $Id -Script 'Start-GhidraMcp.ps1' -WorkDir $logs -TimeoutSec 180 `
        -Params @{ Binary = $Binary; Port = [int]$cfg.Network.GhidraMcpPort } | Out-Null
    Write-Lab "Waiting for pyghidra-mcp (auto-analysis) on ${ip}:$($cfg.Network.GhidraMcpPort)"
    if (-not (Wait-TcpPort -HostName $ip -Port $cfg.Network.GhidraMcpPort -TimeoutSec $cfg.Timeouts.GhidraReadySec)) {
        throw 'pyghidra-mcp did not open its port (see artifacts after export: ghidra_mcp_stderr.txt)'
    }
    Write-Lab 'Ghidra MCP ready' 'OK'
    return @{ type = 'http'; url = "http://${ip}:$($cfg.Network.GhidraMcpPort)/mcp" }
}

$info = $null
$plan = $null
try {
    Write-Lab "Case $caseId :: $Archive" 'STAGE'

    # ================================================================ STAGE 1: STATIC
    if ($cfg.Stages.Static) {
        Write-Lab 'STAGE 1 - static triage' 'STAGE'
        Initialize-GuestWithSample
        $r = Invoke-GuestRunner -Id 'static' -Script 'Invoke-StaticTriage.ps1' -WorkDir $logs -TimeoutSec $cfg.Timeouts.StaticSec `
             -Params @{ Archive = $guestArchive; Password = $cfg.Samples.ArchivePassword }
        Export-GuestStage -Stage 'static' -CaseDir $case
        $infoPath = Join-Path $case 'artifacts\static\sample_info.json'
        if (-not (Test-Path $infoPath)) { throw 'sample_info.json missing - extraction failed (wrong archive password?)' }
        $info = Get-Content $infoPath -Raw | ConvertFrom-Json
        $summary.sha256 = $info.sha256
        Write-Lab "Sample $($info.original_name) sha256=$($info.sha256) $($info.magic) arch=$($info.arch)" 'OK'

        $mcp = @{}
        try { $mcp.ghidra = Start-GuestGhidra -Binary $info.guest_path }
        catch { Write-Lab "Ghidra MCP unavailable, static stage continues on tool output only: $_" 'WARN' }
        $res = Invoke-ClaudeStage -Stage 'static' -CaseDir $case -PromptFile (Join-Path $root 'agent\prompts\01-static.md') `
            -MaxTurns $cfg.Claude.MaxTurns.Static -McpServers $mcp -Vars @{
                SAMPLE_SHA256 = $info.sha256; SAMPLE_NAME = $info.original_name; GUEST_SAMPLE_PATH = $info.guest_path
                GHIDRA_BINARY = [IO.Path]::GetFileName($info.guest_path)
            }
        Add-Cost $res
        $summary.stages.static = @{ ok = -not $res.is_error; turns = $res.num_turns }
        Save-Summary
    }

    $planPath = Join-Path $case 'plan\run_plan.json'
    if (Test-Path $planPath) {
        try { $plan = Get-Content $planPath -Raw | ConvertFrom-Json } catch { Write-Lab "run_plan.json invalid: $_" 'WARN' }
    }
    if (-not $plan) {
        Write-Lab 'No usable run_plan.json - using defaults' 'WARN'
        $plan = [pscustomobject]@{
            run = [pscustomobject]@{ method = 'auto'; export = $null; args = ''; duration_sec = $cfg.Dynamic.DefaultDurationSec; elevated = $cfg.Dynamic.RunElevated }
            debug = [pscustomobject]@{ needed = $false; goals = @() }
        }
    }

    # ================================================================ STAGE 2: DYNAMIC
    if ($cfg.Stages.Dynamic -and -not $SkipDynamic -and $info) {
        Write-Lab 'STAGE 2 - detonation' 'STAGE'
        Initialize-GuestWithSample -ExtractOnly -Id 'extract-dyn'
        $dur = [int]($plan.run.duration_sec)
        if ($dur -le 0) { $dur = $cfg.Dynamic.DefaultDurationSec }
        $dur = [math]::Min($dur, $cfg.Dynamic.MaxDurationSec)
        $elev = if ($null -ne $plan.run.elevated) { [bool]$plan.run.elevated } else { [bool]$cfg.Dynamic.RunElevated }
        $job = [ordered]@{
            sample = $info.guest_path; method = $(if ($plan.run.method) { $plan.run.method } else { 'auto' })
            export = $plan.run.export; args = $plan.run.args; duration_sec = $dur; elevated = $elev
            fakenet = [bool]$cfg.Dynamic.FakeNet
        }
        $jobFile = Join-Path $logs 'job.json'
        $job | ConvertTo-Json | Set-Content $jobFile -Encoding utf8
        Copy-ToGuest -HostPath $jobFile -GuestPath "$gl\job.json"

        $shotDir = Join-Path $case 'screenshots'
        $script:shot = 0
        $tick = { $script:shot++; Save-GuestScreenshot -HostPng (Join-Path $shotDir ('dynamic_{0:D3}.png' -f $script:shot)) }
        Write-Lab "Detonating for $dur s (method=$($job.method), elevated=$elev, fakenet=$($job.fakenet))"
        $r = Invoke-GuestRunner -Id 'dynamic' -Script 'Invoke-DynamicRun.ps1' -WorkDir $logs `
             -TimeoutSec ($dur + $cfg.Timeouts.DynamicSlackSec + 900) -OnTick $tick -TickSec $cfg.Dynamic.ScreenshotEverySec
        Export-GuestStage -Stage 'dynamic' -CaseDir $case -IncludeBinaries
        $summary.stages.dynamic = @{ ok = [bool]$r.ok; duration_sec = $dur; screenshots = $script:shot }
        Save-Summary
    }

    # ================================================================ STAGE 3: DEBUG
    $mode = if ($DebugMode -ne 'config') { $DebugMode } else { [string]$cfg.Stages.Debug }
    $needDebug = $false
    $reason = ''
    if ($mode -eq 'always') { $needDebug = $true; $reason = 'forced' }
    elseif ($mode -eq 'auto') {
        if ($plan.debug -and $plan.debug.needed) { $needDebug = $true; $reason = 'static stage requested it' }
        $dynSum = Join-Path $case 'artifacts\dynamic\dynamic_summary.json'
        if (Test-Path $dynSum) {
            $ds = Get-Content $dynSum -Raw | ConvertFrom-Json
            $quiet = ($ds.counts.tree_processes -le 1) -and ($ds.counts.network_connections -eq 0) -and ($ds.counts.files_created -eq 0)
            if ($quiet) { $needDebug = $true; $reason += ' / detonation was nearly silent (possible anti-analysis)' }
        }
    }
    if ($needDebug -and $info -and $info.is_pe) {
        Write-Lab "STAGE 3 - debugger session ($reason)" 'STAGE'
        Initialize-GuestWithSample -ExtractOnly -Id 'extract-dbg'
        $mcp = @{}
        try { $mcp.ghidra = Start-GuestGhidra -Binary $info.guest_path -Id 'ghidra-dbg' }
        catch { Write-Lab "Ghidra MCP unavailable for debug stage: $_" 'WARN' }
        $p = @{ Port = [int]$cfg.Network.X64dbgMcpPort }
        if ($cfg.Dynamic.FakeNet) { $p.FakeNet = $true }
        Invoke-GuestRunner -Id 'x64dbg' -Script 'Start-X64dbgMcp.ps1' -WorkDir $logs -TimeoutSec 180 -Params $p | Out-Null
        if (-not (Wait-TcpPort -HostName $ip -Port $cfg.Network.X64dbgMcpPort -TimeoutSec $cfg.Timeouts.X64dbgReadySec)) {
            Write-Lab 'x64dbg-mcp port not reachable - skipping debug stage' 'WARN'
        } else {
            $goals = if ($plan.debug) { $plan.debug | ConvertTo-Json -Depth 6 } else { '{}' }
            $res = Invoke-ClaudeStage -Stage 'debug' -CaseDir $case -PromptFile (Join-Path $root 'agent\prompts\02-debug.md') `
                -MaxTurns $cfg.Claude.MaxTurns.Debug `
                -McpServers ($mcp + @{ x64dbg = @{ type = 'http'; url = "http://${ip}:$($cfg.Network.X64dbgMcpPort)/mcp" } }) `
                -Vars @{ SAMPLE_SHA256 = $info.sha256; GUEST_SAMPLE_PATH = $info.guest_path; DEBUG_PLAN = $goals; DEBUG_REASON = $reason
                         GHIDRA_BINARY = [IO.Path]::GetFileName($info.guest_path) }
            Add-Cost $res
            Invoke-GuestRunner -Id 'debugcollect' -Script 'Invoke-DebugCollect.ps1' -WorkDir $logs -TimeoutSec 900 | Out-Null
            Export-GuestStage -Stage 'debug' -CaseDir $case -IncludeBinaries
            $summary.stages.debug = @{ ok = -not $res.is_error; reason = $reason; turns = $res.num_turns }
        }
        Save-Summary
    } else {
        $summary.stages.debug = @{ skipped = $true; mode = $mode }
    }

    # ================================================================ STAGE 4: REPORT
    if ($cfg.Stages.Report) {
        Write-Lab 'STAGE 4 - report' 'STAGE'
        $res = Invoke-ClaudeStage -Stage 'report' -CaseDir $case -PromptFile (Join-Path $root 'agent\prompts\03-report.md') `
            -MaxTurns $cfg.Claude.MaxTurns.Report -Model $cfg.Claude.ModelReport `
            -Vars @{ SAMPLE_SHA256 = $(if ($info) { $info.sha256 } else { 'unknown' }); CASE_ID = $caseId
                     ANALYSIS_DATE = (Get-Date -Format 'yyyy-MM-dd') }
        Add-Cost $res
        $summary.stages.report = @{ ok = -not $res.is_error; turns = $res.num_turns }
        $summary.report = Join-Path $case 'report\report.md'
        Save-Summary
    }

    # ================================================================ STAGE 5: YARA VALIDATION
    $rules = @(Get-ChildItem (Join-Path $case 'report\detections') -Include '*.yar', '*.yara' -Recurse -File -ErrorAction SilentlyContinue)
    if ($cfg.Stages.YaraValidate -and -not $SkipYara -and $rules.Count -gt 0 -and $info) {
        Write-Lab "STAGE 5 - validating $($rules.Count) YARA rule file(s) in the guest" 'STAGE'
        Initialize-GuestWithSample -ExtractOnly -Id 'extract-yara'
        foreach ($rf in $rules) { Copy-ToGuest -HostPath $rf.FullName -GuestPath "$gl\in\$($rf.Name)" }
        Invoke-GuestRunner -Id 'yara' -Script 'Invoke-YaraValidate.ps1' -WorkDir $logs -TimeoutSec $cfg.Timeouts.YaraSec `
            -Params @{ RulesDir = "$gl\in" } | Out-Null
        Export-GuestStage -Stage 'yara' -CaseDir $case
        $vPath = Join-Path $case 'artifacts\yara\yara_validation.json'
        if (Test-Path $vPath) {
            $v = Get-Content $vPath -Raw | ConvertFrom-Json
            $bad = @($v.rules | Where-Object { $_.compile_error -or -not $_.sample_hits -or $_.goodware_hits })
            if ($bad.Count -gt 0) {
                Write-Lab "$($bad.Count) rule file(s) need fixing - YARA fix pass" 'WARN'
                $res = Invoke-ClaudeStage -Stage 'yarafix' -CaseDir $case -PromptFile (Join-Path $root 'agent\prompts\04-yara-fix.md') `
                    -MaxTurns $cfg.Claude.MaxTurns.YaraFix
                Add-Cost $res
            } else { Write-Lab 'All YARA rules hit the sample and no goodware' 'OK' }
            $summary.stages.yara = @{ files = $rules.Count; failing = $bad.Count }
        }
    }
}
catch {
    Write-Lab "CASE FAILED: $($_.Exception.Message)" 'ERROR'
    $summary.error = $_.Exception.Message
}
finally {
    try { Restore-LabVM; Write-Lab 'VM reverted to clean snapshot' 'OK' } catch { Write-Lab "Final revert failed: $_" 'ERROR' }
    $summary.finished = (Get-Date).ToString('o')
    Save-Summary
    Write-Lab ("Done. Claude cost this case: `${0:N2}. Report: {1}" -f $summary.claude_cost_usd, $summary.report) 'STAGE'
}
if ($summary.Contains('error')) { exit 1 }
exit 0
