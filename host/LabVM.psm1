# LabVM.psm1 - host-side helpers around VMware Workstation's vmrun + Claude Code headless.
# Requires PowerShell 7+ (pwsh) on the Windows host.

$script:Cfg = $null
$script:CaseLog = $null

function Get-LabConfig {
    param([string]$Path)
    if (-not $Path) { $Path = Join-Path (Split-Path $PSScriptRoot -Parent) 'config\lab.json' }
    if (-not (Test-Path $Path)) { throw "Config not found: $Path (copy config\lab.example.json to config\lab.json)" }
    $script:Cfg = Get-Content $Path -Raw | ConvertFrom-Json
    return $script:Cfg
}

function Write-Lab {
    param([string]$Message, [string]$Level = 'INFO')
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'HH:mm:ss'), $Level, $Message
    $color = @{ INFO = 'Gray'; OK = 'Green'; WARN = 'Yellow'; ERROR = 'Red'; STAGE = 'Cyan' }[$Level]
    Write-Host $line -ForegroundColor $color
    if ($script:CaseLog) { Add-Content -Path $script:CaseLog -Value $line -Encoding utf8 }
}

function Set-LabCaseLog { param([string]$Path) $script:CaseLog = $Path }

# ------------------------------------------------------------------ vmrun core
function Invoke-Vmrun {
    <# Run vmrun with -T ws (+ -vp for encrypted VMs) (+ guest credentials when -Guest). Returns stdout lines. #>
    param(
        [Parameter(Mandatory)][string[]]$Arguments,
        [switch]$Guest,
        [switch]$AllowFail
    )
    $c = $script:Cfg
    $hostType = if ($c.VMware.PSObject.Properties['HostType'] -and $c.VMware.HostType) { $c.VMware.HostType } else { 'ws' }  # ws | fusion
    $pre = @('-T', $hostType)
    if ($c.VMware.VmEncryptionPassword) { $pre += @('-vp', $c.VMware.VmEncryptionPassword) }
    if ($Guest) { $pre += @('-gu', $c.Guest.User, '-gp', $c.Guest.Password) }
    $out = & $c.VMware.Vmrun @pre @Arguments 2>&1
    $code = $LASTEXITCODE
    if ($code -ne 0 -and -not $AllowFail) {
        throw "vmrun $($Arguments[0]) failed (exit $code): $($out -join ' ')"
    }
    return , @($out | ForEach-Object { "$_" })
}

function Restore-LabVM {
    <# Revert to the clean snapshot and start it. A snapshot taken while running resumes in seconds. #>
    $c = $script:Cfg
    Write-Lab "Reverting to snapshot '$($c.VMware.Snapshot)'"
    Invoke-Vmrun -Arguments @('revertToSnapshot', $c.VMware.Vmx, $c.VMware.Snapshot) | Out-Null
    Invoke-Vmrun -Arguments @('start', $c.VMware.Vmx, $c.VMware.StartMode) -AllowFail | Out-Null
    Wait-LabGuestReady
}

function Wait-LabGuestReady {
    $c = $script:Cfg
    $deadline = (Get-Date).AddSeconds($c.Timeouts.ToolsReadySec)
    while ((Get-Date) -lt $deadline) {
        $state = (Invoke-Vmrun -Arguments @('checkToolsState', $c.VMware.Vmx) -AllowFail) -join ''
        if ($state -match 'running') {
            $procs = (Invoke-Vmrun -Arguments @('listProcessesInGuest', $c.VMware.Vmx) -Guest -AllowFail) -join "`n"
            if ($procs -match 'explorer\.exe') { Write-Lab 'Guest ready (Tools running, desktop up)' 'OK'; return }
        }
        Start-Sleep -Seconds 3
    }
    throw 'Guest did not become ready (VMware Tools / autologon). Check the VM console.'
}

function Stop-LabVM {
    param([switch]$Hard)
    $c = $script:Cfg
    Invoke-Vmrun -Arguments @('stop', $c.VMware.Vmx, $(if ($Hard) { 'hard' } else { 'soft' })) -AllowFail | Out-Null
}

function Copy-ToGuest {
    param([Parameter(Mandatory)][string]$HostPath, [Parameter(Mandatory)][string]$GuestPath)
    Invoke-Vmrun -Guest -Arguments @('CopyFileFromHostToGuest', $script:Cfg.VMware.Vmx, $HostPath, $GuestPath) | Out-Null
}

function Copy-FromGuest {
    param([Parameter(Mandatory)][string]$GuestPath, [Parameter(Mandatory)][string]$HostPath)
    Invoke-Vmrun -Guest -Arguments @('CopyFileFromGuestToHost', $script:Cfg.VMware.Vmx, $GuestPath, $HostPath) | Out-Null
}

function Test-GuestFile {
    param([Parameter(Mandatory)][string]$GuestPath)
    $o = Invoke-Vmrun -Guest -Arguments @('fileExistsInGuest', $script:Cfg.VMware.Vmx, $GuestPath) -AllowFail
    return (($o -join ' ') -match 'exists' -and ($o -join ' ') -notmatch 'does not exist')
}

function Wait-GuestFile {
    param([Parameter(Mandatory)][string]$GuestPath, [int]$TimeoutSec = 600, [scriptblock]$OnTick, [int]$TickSec = 10)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $next = Get-Date
    while ((Get-Date) -lt $deadline) {
        if (Test-GuestFile $GuestPath) { return $true }
        if ($OnTick -and (Get-Date) -ge $next) { & $OnTick; $next = (Get-Date).AddSeconds($TickSec) }
        Start-Sleep -Seconds 3
    }
    return $false
}

function Invoke-GuestProgram {
    param([Parameter(Mandatory)][string]$Program, [string]$ArgumentString = '', [switch]$NoWait, [switch]$Interactive)
    $a = @('runProgramInGuest', $script:Cfg.VMware.Vmx)
    if ($NoWait) { $a += '-noWait' }
    if ($Interactive) { $a += '-interactive' }
    $a += $Program
    if ($ArgumentString) { $a += $ArgumentString }
    Invoke-Vmrun -Guest -Arguments $a -AllowFail | Out-Null
}

function Save-GuestScreenshot {
    param([Parameter(Mandatory)][string]$HostPng)
    Invoke-Vmrun -Guest -Arguments @('captureScreen', $script:Cfg.VMware.Vmx, $HostPng) -AllowFail | Out-Null
}

# ------------------------------------------------------------------ LabRunner (elevated, interactive session)
function Invoke-GuestRunner {
    <#
      Writes runner.json, copies it into the guest, triggers the LabRunner scheduled task and waits for
      C:\lab\out\runner_<id>.done. Returns the parsed .done JSON.
    #>
    param(
        [Parameter(Mandatory)][string]$Id,
        [Parameter(Mandatory)][string]$Script,
        [hashtable]$Params = @{},
        [int]$TimeoutSec = 900,
        [string]$WorkDir,
        [switch]$NoWait,
        [scriptblock]$OnTick,
        [int]$TickSec = 10
    )
    $c = $script:Cfg
    $gl = $c.Guest.LabDir
    $tmp = Join-Path $WorkDir "runner_$Id.json"
    @{ id = $Id; script = $Script; params = $Params } | ConvertTo-Json -Depth 5 | Set-Content $tmp -Encoding utf8
    Copy-ToGuest -HostPath $tmp -GuestPath "$gl\runner.json"
    Invoke-GuestProgram -Program 'C:\Windows\System32\schtasks.exe' -ArgumentString '/run /tn LabRunner'
    if ($NoWait) { return $null }
    $doneGuest = "$gl\out\runner_$Id.done"
    if (-not (Wait-GuestFile -GuestPath $doneGuest -TimeoutSec $TimeoutSec -OnTick $OnTick -TickSec $TickSec)) {
        throw "Guest step '$Id' ($Script) timed out after $TimeoutSec s"
    }
    $local = Join-Path $WorkDir "runner_$Id.done.json"
    Copy-FromGuest -GuestPath $doneGuest -HostPath $local
    $r = Get-Content $local -Raw | ConvertFrom-Json
    if (-not $r.ok) { Write-Lab "Guest step '$Id' reported error: $($r.error)" 'WARN' }
    return $r
}

function Wait-RunnerIdle {
    <# LabRunner uses MultipleInstances=IgnoreNew; wait until a NoWait launcher has finished before reusing it. #>
    param([Parameter(Mandatory)][string]$Id, [int]$TimeoutSec = 120)
    Wait-GuestFile -GuestPath "$($script:Cfg.Guest.LabDir)\out\runner_$Id.done" -TimeoutSec $TimeoutSec | Out-Null
}

function Export-GuestStage {
    <# Package a stage in the guest and pull it to the case folder; text is expanded, binaries stay encrypted. #>
    param([Parameter(Mandatory)][string]$Stage, [Parameter(Mandatory)][string]$CaseDir, [switch]$IncludeBinaries)
    $c = $script:Cfg
    $gl = $c.Guest.LabDir
    $params = @{ Stage = $Stage; Password = $c.Samples.ArchivePassword }
    if ($IncludeBinaries) { $params.IncludeBinaries = $true }
    Invoke-GuestRunner -Id "export-$Stage" -Script 'Export-Artifacts.ps1' -Params $params -TimeoutSec 600 -WorkDir (Join-Path $CaseDir 'logs') | Out-Null

    $zipLocal = Join-Path $CaseDir "logs\${Stage}_text.zip"
    Copy-FromGuest -GuestPath "$gl\export\${Stage}_text.zip" -HostPath $zipLocal
    $dest = Join-Path $CaseDir "artifacts\$Stage"
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Expand-Archive -Path $zipLocal -DestinationPath $dest -Force
    # Defence in depth: keep only text evidence on the host
    $allowed = '.json', '.csv', '.tsv', '.txt', '.log', '.md', '.xml', '.cs', '.il'
    Get-ChildItem $dest -Recurse -File | Where-Object { $allowed -notcontains $_.Extension.ToLower() } | Remove-Item -Force

    if ($IncludeBinaries -and $c.Samples.PreserveBinaryArtifacts -and (Test-GuestFile "$gl\export\${Stage}_binaries.7z")) {
        Copy-FromGuest -GuestPath "$gl\export\${Stage}_binaries.7z" -HostPath (Join-Path $CaseDir "binaries\${Stage}_binaries.7z")
        Write-Lab "Preserved encrypted binaries: binaries\${Stage}_binaries.7z (password: archive password)" 'OK'
    }
}

function Wait-TcpPort {
    param([string]$HostName, [int]$Port, [int]$TimeoutSec = 600)
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    while ((Get-Date) -lt $deadline) {
        $tcp = [Net.Sockets.TcpClient]::new()
        try {
            $iar = $tcp.BeginConnect($HostName, $Port, $null, $null)
            if ($iar.AsyncWaitHandle.WaitOne(2000) -and $tcp.Connected) { return $true }
        } catch {} finally { $tcp.Dispose() }
        Start-Sleep -Seconds 5
    }
    return $false
}

# ------------------------------------------------------------------ Claude Code headless
function Invoke-ClaudeStage {
    <#
      Runs one headless Claude Code stage inside the case folder.
      - MCP servers come ONLY from the generated --mcp-config (--strict-mcp-config)
      - Bash / web tools are denied; the guard hook confines file access to the case folder + kb
      Returns the parsed JSON result (result, total_cost_usd, num_turns, is_error ...).
    #>
    param(
        [Parameter(Mandatory)][string]$Stage,
        [Parameter(Mandatory)][string]$CaseDir,
        [Parameter(Mandatory)][string]$PromptFile,
        [hashtable]$Vars = @{},
        [hashtable]$McpServers = @{},
        [int]$MaxTurns = 50,
        [string]$Model
    )
    $c = $script:Cfg
    $root = $c.LabRoot
    $logs = Join-Path $CaseDir 'logs'

    # MCP config: labtools (local stdio) + any guest HTTP servers for this stage
    $py = if ($c.PSObject.Properties['Host'] -and $c.Host.Python) { $c.Host.Python } else { 'python' }
    $servers = [ordered]@{
        labtools = [ordered]@{
            type = 'stdio'; command = $py
            args = @((Join-Path $root 'agent\mcp\labtools_mcp.py'), '--case', $CaseDir)
        }
    }
    foreach ($k in $McpServers.Keys) { $servers[$k] = $McpServers[$k] }
    $mcpFile = Join-Path $logs "mcp-$Stage.json"
    @{ mcpServers = $servers } | ConvertTo-Json -Depth 6 | Set-Content $mcpFile -Encoding utf8

    # Settings (permissions + guard hook) rendered per case
    $settingsFile = Join-Path $logs 'claude-settings.json'
    (Get-Content (Join-Path $root 'agent\settings.template.json') -Raw).Replace('{{LAB_ROOT}}', ($root -replace '\\', '/')).Replace('{{PYTHON}}', ($py -replace '\\', '/')) |
        Set-Content $settingsFile -Encoding utf8

    # Prompt with variables substituted
    $prompt = Get-Content $PromptFile -Raw
    $Vars['CASE_DIR'] = $CaseDir
    $Vars['KB_DIR'] = (Join-Path $root 'kb')
    foreach ($k in $Vars.Keys) { $prompt = $prompt.Replace("{{$k}}", [string]$Vars[$k]) }
    $prompt | Set-Content (Join-Path $logs "prompt-$Stage.md") -Encoding utf8

    $allowed = @('Read', 'Grep', 'Glob', 'Write', 'Edit', 'TodoWrite', 'mcp__labtools') + ($McpServers.Keys | ForEach-Object { "mcp__$_" })
    $claudeArgs = @(
        '-p', '--output-format', 'json',
        '--model', $(if ($Model) { $Model } else { $c.Claude.Model }),
        '--max-turns', "$MaxTurns",
        '--mcp-config', $mcpFile, '--strict-mcp-config',
        '--settings', $settingsFile,
        '--allowedTools', ($allowed -join ','),
        '--disallowedTools', 'Bash,WebFetch,WebSearch,NotebookEdit'
    )
    if ($c.Claude.MaxBudgetUsdPerStage -gt 0) { $claudeArgs += @('--max-budget-usd', "$($c.Claude.MaxBudgetUsdPerStage)") }

    $env:MALLAB_CASE_DIR = $CaseDir
    $env:MALLAB_KB_DIR = Join-Path $root 'kb'
    $env:MALLAB_AGENT_DIR = Join-Path $root 'agent'
    $OutputEncoding = [Text.UTF8Encoding]::new($false)
    [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)

    Write-Lab "Claude stage '$Stage' (max $MaxTurns turns, MCP: $(@($servers.Keys) -join ', '))" 'STAGE'
    $errFile = Join-Path $logs "claude-$Stage.stderr.txt"
    Push-Location $CaseDir
    try {
        $raw = $prompt | & $c.Claude.Exe @claudeArgs 2> $errFile
    } finally { Pop-Location }
    $rawText = ($raw -join "`n")
    $rawText | Set-Content (Join-Path $logs "claude-$Stage.json") -Encoding utf8
    try {
        $res = $rawText | ConvertFrom-Json
        Write-Lab ("Claude '{0}': turns={1} cost=`${2} error={3}" -f $Stage, $res.num_turns, $res.total_cost_usd, $res.is_error) $(if ($res.is_error) { 'WARN' } else { 'OK' })
        return $res
    } catch {
        Write-Lab "Claude stage '$Stage' returned non-JSON output; see logs\claude-$Stage.json" 'WARN'
        return [pscustomobject]@{ is_error = $true; result = $rawText; total_cost_usd = 0; num_turns = 0 }
    }
}

Export-ModuleMember -Function *
