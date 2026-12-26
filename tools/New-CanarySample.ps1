<#
.SYNOPSIS
  Build the benign MalLabCanary.exe on the host and pack it like a real sample (password-protected zip) into the inbox.
  Use it to validate the whole pipeline against known ground truth (tools\canary\expected.json) before real malware.
#>
param([string]$LabRoot = (Split-Path $PSScriptRoot -Parent), [string]$Password = 'infected', [switch]$ToInbox)
$ErrorActionPreference = 'Stop'
$src = Join-Path $PSScriptRoot 'canary\MalLabCanary.cs'
$out = Join-Path ([IO.Path]::GetTempPath()) 'mallab-canary'
New-Item -ItemType Directory -Force -Path $out | Out-Null
$exe = Join-Path $out 'MalLabCanary.exe'
if ($IsLinux -or $IsMacOS) {
    # Linux: mono-mcs / mono-devel / mono package; macOS: brew install mono   (produces a normal .NET Framework 4.x PE that runs on the Windows guest)
    if (-not (Get-Command mcs -ErrorAction SilentlyContinue)) { throw 'mcs not found: install mono (Debian/Ubuntu: mono-mcs, Fedora/openSUSE: mono-devel, Arch: mono, macOS: brew install mono)' }
    & mcs -nologo -target:winexe -optimize+ -r:System.dll "-out:$exe" $src
} else {
    $csc = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe'
    if (-not (Test-Path $csc)) { throw ".NET Framework 4.x compiler not found at $csc" }
    & $csc /nologo /target:winexe /optimize+ "/out:$exe" $src
}
if ($LASTEXITCODE -ne 0) { throw 'C# compile failed' }

$cfg = Get-Content (Join-Path $LabRoot 'config\lab.json') -Raw | ConvertFrom-Json
$zipDir = if ($ToInbox) { Join-Path $LabRoot 'inbox' } else { $out }
New-Item -ItemType Directory -Force -Path $zipDir | Out-Null
$zip = Join-Path $zipDir 'MalLabCanary.zip'
Remove-Item $zip -Force -ErrorAction SilentlyContinue
& $cfg.Samples.HostSevenZip a -tzip "-p$Password" -y $zip $exe | Out-Null
Remove-Item $exe -Force
Write-Host "Canary archive: $zip  (sha256 of exe is printed by the static stage)" -ForegroundColor Green
$zip
