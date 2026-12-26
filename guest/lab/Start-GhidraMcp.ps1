<#
.SYNOPSIS
  Guest-side: start pyghidra-mcp (headless Ghidra) on the sample over Streamable HTTP.
  The host connects to http://<GuestIP>:<Port>/mcp (guest firewall only allows the host-only host IP).
  Static analysis only - Ghidra never executes the sample.
#>
param(
    [Parameter(Mandatory)][string]$Binary,
    [int]$Port = 8000,
    [string]$BindHost = '0.0.0.0'
)
. (Join-Path $PSScriptRoot 'Common.ps1')

$log = Join-Path $LabOut 'ghidra_mcp.log'
if (-not $env:GHIDRA_INSTALL_DIR -or -not (Test-Path $env:GHIDRA_INSTALL_DIR)) {
    $g = Get-ChildItem -Path 'C:\Tools' -Directory -Recurse -Depth 2 -ErrorAction SilentlyContinue |
         Where-Object { $_.Name -like 'ghidra_*_PUBLIC' } | Sort-Object Name -Descending | Select-Object -First 1
    if (-not $g) { Write-LabLog 'Ghidra install not found; set GHIDRA_INSTALL_DIR' 'ERROR' -LogFile $log; exit 1 }
    $env:GHIDRA_INSTALL_DIR = $g.FullName
}

$exe = Find-Tool @('pyghidra-mcp.exe')
if (-not $exe) { Write-LabLog 'pyghidra-mcp not installed (pip install pyghidra-mcp)' 'ERROR' -LogFile $log; exit 1 }

$proj = Join-Path $LabDir 'ghidra'
New-CleanDir $proj

# --wait-for-analysis: block until auto-analysis finishes before serving. The host additionally waits for the
# port, and the static prompt tells Claude to check list_project_binary_metadata before decompiling.
$argLine = "-t streamable-http -o $BindHost -p $Port --project-path `"$proj`" --project-name case --wait-for-analysis `"$Binary`""
Write-LabLog "Starting: $exe $argLine (GHIDRA_INSTALL_DIR=$env:GHIDRA_INSTALL_DIR)" -LogFile $log
$p = Start-Process -FilePath $exe -ArgumentList $argLine -WindowStyle Hidden -PassThru `
     -RedirectStandardOutput (Join-Path $LabOut 'ghidra_mcp_stdout.txt') -RedirectStandardError (Join-Path $LabOut 'ghidra_mcp_stderr.txt')
Set-Content -Path (Join-Path $LabDir 'ghidra_mcp.pid') -Value $p.Id
Write-LabLog "pyghidra-mcp PID $($p.Id)" -LogFile $log
