<#
.SYNOPSIS
  Drop-folder automation. Any password-protected .zip / .7z placed in <LabRoot>\inbox is analysed end-to-end,
  one at a time (single VM). Finished archives move to inbox\done or inbox\failed.

.EXAMPLE
  pwsh -File C:\MalLab\host\Watch-Inbox.ps1
#>
param([string]$ConfigPath, [int]$PollSec = 10)
$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot 'LabVM.psm1') -Force
$cfg = Get-LabConfig $ConfigPath
$inbox = Join-Path $cfg.LabRoot 'inbox'
foreach ($d in '', 'processing', 'done', 'failed') { New-Item -ItemType Directory -Force -Path (Join-Path $inbox $d) | Out-Null }
Write-Lab "Watching $inbox (Ctrl+C to stop)" 'STAGE'

while ($true) {
    $next = Get-ChildItem $inbox -File | Where-Object {
        $_.Extension -in '.zip', '.7z' -and $_.LastWriteTime -lt (Get-Date).AddSeconds(-5)   # finished copying
    } | Sort-Object LastWriteTime | Select-Object -First 1

    if ($next) {
        $work = Join-Path $inbox "processing\$($next.Name)"
        Move-Item $next.FullName $work -Force
        Write-Lab "Picked up $($next.Name)" 'STAGE'
        $ok = $true
        try {
            & pwsh -NoProfile -File (Join-Path $PSScriptRoot 'Invoke-LabCase.ps1') -Archive $work -ConfigPath $(if ($ConfigPath) { $ConfigPath } else { Join-Path $cfg.LabRoot 'config\lab.json' })
            if ($LASTEXITCODE -ne 0) { $ok = $false }
        } catch { $ok = $false; Write-Lab "Case error: $_" 'ERROR' }
        $dest = Join-Path $inbox $(if ($ok) { 'done' } else { 'failed' })
        Move-Item $work (Join-Path $dest ("{0}_{1}" -f (Get-Date -Format 'yyyyMMdd-HHmmss'), $next.Name)) -Force
    }
    Start-Sleep -Seconds $PollSec
}
