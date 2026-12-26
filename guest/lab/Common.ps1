# Common helpers for guest-side lab scripts (dot-source this file).
# Runs inside the FLARE-VM guest only. Windows PowerShell 5.1 compatible.

$ErrorActionPreference = 'Continue'
$Global:LabDir     = 'C:\lab'
$Global:LabScripts = Join-Path $LabDir 'scripts'
$Global:LabOut     = Join-Path $LabDir 'out'
$Global:LabWork    = Join-Path $LabDir 'work'
$Global:LabBin     = Join-Path $LabDir 'bin'      # binary artifacts (dumps, dropped files) - exported encrypted only
$Global:LabConfig  = Join-Path $LabDir 'config'
$Global:LabExport  = Join-Path $LabDir 'export'

function Write-LabLog {
    param([string]$Message, [string]$Level = 'INFO', [string]$LogFile)
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-ddTHH:mm:ss.fff'), $Level, $Message
    Write-Host $line
    if ($LogFile) { Add-Content -Path $LogFile -Value $line -Encoding UTF8 }
}

function New-CleanDir {
    param([string]$Path)
    if (Test-Path $Path) { Remove-Item -Path $Path -Recurse -Force -ErrorAction SilentlyContinue }
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
}

$Global:__ToolCache = @{}
function Find-Tool {
    <# Locate a FLARE-VM tool by exe name: PATH -> chocolatey -> C:\Tools (recursive) #>
    param([string[]]$Names)
    $key = ($Names -join '|')
    if ($__ToolCache.ContainsKey($key)) { return $__ToolCache[$key] }
    foreach ($n in $Names) {
        $c = Get-Command $n -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($c -and $c.Source) { $__ToolCache[$key] = $c.Source; return $c.Source }
    }
    $roots = @('C:\Tools', 'C:\ProgramData\chocolatey\bin', 'C:\ProgramData\chocolatey\lib',
               'C:\Program Files', 'C:\Program Files (x86)')
    foreach ($r in $roots) {
        if (-not (Test-Path $r)) { continue }
        foreach ($n in $Names) {
            $hit = Get-ChildItem -Path $r -Filter $n -Recurse -File -ErrorAction SilentlyContinue -Depth 5 |
                   Select-Object -First 1
            if ($hit) { $__ToolCache[$key] = $hit.FullName; return $hit.FullName }
        }
    }
    $__ToolCache[$key] = $null
    return $null
}

function Invoke-ToolWithTimeout {
    <# Run a console tool, capture stdout/stderr to files, kill on timeout. Returns a status object. #>
    param(
        [Parameter(Mandatory)][string]$FilePath,
        [string]$ArgumentList = '',
        [Parameter(Mandatory)][string]$StdOut,
        [string]$StdErr,
        [int]$TimeoutSec = 600,
        [string]$WorkingDirectory = $LabWork
    )
    if (-not $StdErr) { $StdErr = "$StdOut.stderr.txt" }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $status = [ordered]@{ tool = $FilePath; args = $ArgumentList; exit_code = $null; timed_out = $false; seconds = 0; error = $null }
    try {
        if (-not (Test-Path $WorkingDirectory)) { New-Item -ItemType Directory -Force -Path $WorkingDirectory | Out-Null }
        $sp = @{ FilePath = $FilePath; NoNewWindow = $true; PassThru = $true; WorkingDirectory = $WorkingDirectory
                 RedirectStandardOutput = $StdOut; RedirectStandardError = $StdErr }
        if ($ArgumentList) { $sp.ArgumentList = $ArgumentList }   # empty ArgumentList is rejected by Start-Process
        $p = Start-Process @sp
        $null = $p.Handle   # cache handle so ExitCode is available later (PS 5.1 quirk)
        if (-not $p.WaitForExit($TimeoutSec * 1000)) {
            $status.timed_out = $true
            try { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue } catch {}
            Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id)" -ErrorAction SilentlyContinue |
                ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
        } else {
            $status.exit_code = $p.ExitCode
        }
    } catch {
        $status.error = $_.Exception.Message
    }
    $status.seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1)
    return [pscustomobject]$status
}

function Get-PythonExe {
    $py = Find-Tool @('python.exe', 'py.exe')
    if (-not $py) { throw 'Python not found in guest (FLARE-VM normally provides it).' }
    return $py
}

function Save-Json {
    param($Object, [string]$Path, [int]$Depth = 8)
    $Object | ConvertTo-Json -Depth $Depth | Set-Content -Path $Path -Encoding UTF8
}

function Read-Json {
    param([string]$Path)
    return (Get-Content -Path $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}

function Export-SysmonEvents {
    <# Export Sysmon (and PowerShell 4104) events since $Since to JSON with named fields. #>
    param([datetime]$Since, [string]$OutFile, [string]$LogName = 'Microsoft-Windows-Sysmon/Operational', [int[]]$Ids)
    $filter = @{ LogName = $LogName; StartTime = $Since }
    if ($Ids) { $filter.Id = $Ids }
    $rows = New-Object System.Collections.Generic.List[object]
    try {
        Get-WinEvent -FilterHashtable $filter -ErrorAction Stop | Sort-Object TimeCreated | ForEach-Object {
            $x = [xml]$_.ToXml()
            $d = [ordered]@{ EventID = $_.Id; TimeCreated = $_.TimeCreated.ToUniversalTime().ToString('o') }
            foreach ($n in $x.Event.EventData.Data) { $d[$n.Name] = $n.'#text' }
            $rows.Add([pscustomobject]$d)
        }
    } catch {
        if ($_.Exception.Message -notmatch 'No events were found') { Write-LabLog "Event export $LogName failed: $($_.Exception.Message)" 'WARN' }
    }
    Save-Json -Object $rows -Path $OutFile -Depth 4
    return $rows.Count
}

function Invoke-PeSieveOnProcesses {
    <# Scan processes created after $Since with pe-sieve; dumps go to $LabBin\pesieve #>
    param([datetime]$Since, [string]$ReportDir, [string[]]$ExcludeNames = @())
    $pesieve = Find-Tool @('pe-sieve64.exe', 'pe-sieve.exe')
    if (-not $pesieve) { Write-LabLog 'pe-sieve not found; skipping memory scan' 'WARN'; return @() }
    $dumpRoot = Join-Path $LabBin 'pesieve'
    New-Item -ItemType Directory -Force -Path $dumpRoot, $ReportDir | Out-Null
    $results = @()
    $procs = Get-CimInstance Win32_Process | Where-Object { $_.CreationDate -and $_.CreationDate -gt $Since -and ($ExcludeNames -notcontains $_.Name) }
    foreach ($p in $procs) {
        $dir = Join-Path $dumpRoot ("pid_{0}" -f $p.ProcessId)
        $rep = Join-Path $ReportDir ("pesieve_{0}_{1}.json" -f $p.ProcessId, $p.Name)
        # Args kept minimal for version compatibility; add /shellc /imp etc. if your pe-sieve supports them.
        $st = Invoke-ToolWithTimeout -FilePath $pesieve -ArgumentList "/pid $($p.ProcessId) /dir `"$dir`" /json /quiet" -StdOut $rep -TimeoutSec 120
        $results += [pscustomobject]@{ pid = $p.ProcessId; name = $p.Name; cmdline = $p.CommandLine; report = (Split-Path $rep -Leaf); exit = $st.exit_code; timed_out = $st.timed_out }
    }
    return $results
}
