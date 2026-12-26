<#
.SYNOPSIS
  Guest-side: extract the sample archive and run deterministic static tooling. Never executes the sample.
.OUTPUTS
  C:\lab\out\sample_info.json
  C:\lab\out\static\{pe.json, capa.json, floss.json, die.json, sigcheck.csv, exif.json, yara_local.txt, dotnet_src\*, manifest.json}
  C:\lab\out\STATIC_DONE   (marker polled by the host)
#>
param(
    [Parameter(Mandatory)][string]$Archive,
    [string]$Password = 'infected',
    [switch]$ExtractOnly
)
. (Join-Path $PSScriptRoot 'Common.ps1')

$log = Join-Path $LabOut 'static_triage.log'
$done = Join-Path $LabOut 'STATIC_DONE'
Remove-Item $done -Force -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $LabOut | Out-Null

try {
    # ---------- 1. Extract ----------
    New-CleanDir $LabWork
    $sevenZip = Find-Tool @('7z.exe')
    if (-not $sevenZip) { throw '7z.exe not found in guest' }
    $st = Invoke-ToolWithTimeout -FilePath $sevenZip -ArgumentList "x -y -p`"$Password`" -o`"$LabWork\sample`" `"$Archive`"" `
          -StdOut (Join-Path $LabOut '7z_extract.txt') -TimeoutSec 300
    Write-LabLog "7z exit=$($st.exit_code)" -LogFile $log

    $files = Get-ChildItem -Path "$LabWork\sample" -Recurse -File
    if (-not $files) { throw 'Archive extracted no files (wrong password?)' }

    # Primary sample: the only file, else the largest file starting with MZ, else the largest file.
    $primary = $null
    if ($files.Count -eq 1) { $primary = $files[0] }
    else {
        $pes = $files | Where-Object {
            try { $b = [IO.File]::ReadAllBytes($_.FullName)[0..1]; ($b[0] -eq 0x4D -and $b[1] -eq 0x5A) } catch { $false }
        }
        $primary = if ($pes) { $pes | Sort-Object Length -Descending | Select-Object -First 1 }
                   else { $files | Sort-Object Length -Descending | Select-Object -First 1 }
    }

    # ---------- 2. Hash/PE triage (always) ----------
    $staticDir = Join-Path $LabOut 'static'
    New-CleanDir $staticDir
    $py = Get-PythonExe
    $peJson = Join-Path $staticDir 'pe.json'
    $st = Invoke-ToolWithTimeout -FilePath $py -ArgumentList "`"$LabScripts\pe_triage.py`" `"$($primary.FullName)`" `"$peJson`"" `
          -StdOut (Join-Path $staticDir 'pe_triage_stdout.txt') -TimeoutSec 300
    $pe = Read-Json $peJson

    # Give the sample a run-friendly extension (DLL vs EXE) without touching the original name record
    $runPath = $primary.FullName
    if ($pe.pe) {
        $wantExt = if ($pe.pe.is_dll) { '.dll' } elseif ($pe.pe.is_driver) { '.sys' } else { '.exe' }
        if ([IO.Path]::GetExtension($runPath).ToLower() -ne $wantExt) {
            $newPath = Join-Path $primary.DirectoryName ($primary.BaseName + $wantExt)
            Copy-Item $primary.FullName $newPath -Force
            $runPath = $newPath
        }
    }

    $info = [ordered]@{
        original_name = $primary.Name
        guest_path    = $runPath
        sha256        = $pe.sha256
        md5           = $pe.md5
        size          = $pe.size
        magic         = $pe.magic
        is_pe         = [bool]$pe.pe
        arch          = if ($pe.pe) { $pe.pe.arch } else { $null }
        is_dll        = if ($pe.pe) { [bool]$pe.pe.is_dll } else { $false }
        is_dotnet     = if ($pe.pe) { [bool]$pe.pe.is_dotnet } else { $false }
        exports       = if ($pe.pe) { @($pe.pe.exports | Select-Object -First 50 | ForEach-Object { $_.name }) } else { @() }
        archive_files = @($files | ForEach-Object { [ordered]@{ path = $_.FullName.Replace("$LabWork\sample\", ''); size = $_.Length } })
    }
    Save-Json $info (Join-Path $LabOut 'sample_info.json')
    Write-LabLog "Primary sample: $runPath sha256=$($pe.sha256)" -LogFile $log

    if ($ExtractOnly) { return }

    # ---------- 3. FLARE-VM tools ----------
    $manifest = [ordered]@{}
    $target = "`"$runPath`""

    $capa = Find-Tool @('capa.exe')
    if ($capa -and $info.is_pe) {
        $manifest.capa = Invoke-ToolWithTimeout -FilePath $capa -ArgumentList "-j $target" -StdOut (Join-Path $staticDir 'capa.json') -TimeoutSec 900
    } else { $manifest.capa = 'skipped (not found or not PE)' }

    $floss = Find-Tool @('floss.exe')
    if ($floss) {
        # -j writes JSON to stdout. Large/packed samples can be slow; the timeout bounds it.
        $manifest.floss = Invoke-ToolWithTimeout -FilePath $floss -ArgumentList "-j $target" -StdOut (Join-Path $staticDir 'floss.json') -TimeoutSec 900
    } else { $manifest.floss = 'skipped (not found)' }

    $die = Find-Tool @('diec.exe')
    if ($die) {
        $manifest.die = Invoke-ToolWithTimeout -FilePath $die -ArgumentList "-j -d $target" -StdOut (Join-Path $staticDir 'die.json') -TimeoutSec 120
    } else { $manifest.die = 'skipped (diec.exe not found)' }

    $sig = Find-Tool @('sigcheck64.exe', 'sigcheck.exe')
    if ($sig) {
        $manifest.sigcheck = Invoke-ToolWithTimeout -FilePath $sig -ArgumentList "-accepteula -nobanner -a -h -c $target" -StdOut (Join-Path $staticDir 'sigcheck.csv') -TimeoutSec 120
    } else { $manifest.sigcheck = 'skipped (not found)' }

    $exif = Find-Tool @('exiftool.exe')
    if ($exif) {
        $manifest.exiftool = Invoke-ToolWithTimeout -FilePath $exif -ArgumentList "-j $target" -StdOut (Join-Path $staticDir 'exif.json') -TimeoutSec 120
    } else { $manifest.exiftool = 'skipped (not found)' }

    $yara = Find-Tool @('yara64.exe', 'yara.exe')
    $ruleIndex = Join-Path $LabConfig 'yara\index.yar'
    if ($yara -and (Test-Path $ruleIndex)) {
        $manifest.yara_local = Invoke-ToolWithTimeout -FilePath $yara -ArgumentList "-s -w `"$ruleIndex`" $target" -StdOut (Join-Path $staticDir 'yara_local.txt') -TimeoutSec 300
    } else { $manifest.yara_local = 'skipped (yara or C:\lab\config\yara\index.yar missing)' }

    if ($info.is_dotnet) {
        $ilspy = Find-Tool @('ilspycmd.exe')
        if ($ilspy) {
            $srcDir = Join-Path $staticDir 'dotnet_src'
            New-Item -ItemType Directory -Force -Path $srcDir | Out-Null
            $manifest.ilspycmd = Invoke-ToolWithTimeout -FilePath $ilspy -ArgumentList "-p -o `"$srcDir`" $target" -StdOut (Join-Path $staticDir 'ilspycmd.txt') -TimeoutSec 600
        } else { $manifest.ilspycmd = 'skipped (.NET sample but ilspycmd not installed)' }
    }

    Save-Json $manifest (Join-Path $staticDir 'manifest.json')
}
catch {
    Write-LabLog "STATIC ERROR: $($_.Exception.Message)" 'ERROR' -LogFile $log
    Set-Content -Path (Join-Path $LabOut 'static_error.txt') -Value $_.Exception.ToString()
}
finally {
    Set-Content -Path $done -Value (Get-Date -Format o)
}
