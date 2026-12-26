<#
.SYNOPSIS
  Guest-side: test the YARA rules Claude wrote against (a) the sample and archive siblings -> should match,
  and (b) a goodware sample from System32 -> should NOT match. Output: C:\lab\out\yara\yara_validation.json
#>
param(
    [Parameter(Mandatory)][string]$RulesDir,
    [int]$GoodwareLimit = 1500
)
. (Join-Path $PSScriptRoot 'Common.ps1')
$out = Join-Path $LabOut 'yara'
New-CleanDir $out
$yara = Find-Tool @('yara64.exe', 'yara.exe')
$result = [ordered]@{ yara = $yara; rules = @(); errors = @() }
if (-not $yara) { $result.errors += 'yara not found'; Save-Json $result (Join-Path $out 'yara_validation.json'); return }

$targets = Get-ChildItem -Path (Join-Path $LabWork 'sample') -Recurse -File
$goodList = Join-Path $out 'goodware_list.txt'
Get-ChildItem -Path 'C:\Windows\System32' -File -ErrorAction SilentlyContinue |
    Where-Object { $_.Extension -in '.exe', '.dll' } | Select-Object -First $GoodwareLimit |
    ForEach-Object { $_.FullName } | Set-Content -Path $goodList -Encoding ASCII

foreach ($rf in Get-ChildItem -Path $RulesDir -Include '*.yar', '*.yara' -Recurse -File) {
    $entry = [ordered]@{ file = $rf.Name; compile_error = $null; sample_hits = @(); goodware_hits = @() }
    foreach ($t in $targets) {
        $o = Join-Path $out "hit_$($rf.BaseName)_$($t.Name).txt"
        $st = Invoke-ToolWithTimeout -FilePath $yara -ArgumentList "-w `"$($rf.FullName)`" `"$($t.FullName)`"" -StdOut $o -TimeoutSec 120
        $err = Get-Content "$o.stderr.txt" -Raw -ErrorAction SilentlyContinue
        if ($err -and $err.Trim()) { $entry.compile_error = $err.Trim() }
        $hits = Get-Content $o -ErrorAction SilentlyContinue | Where-Object { $_ }
        if ($hits) { $entry.sample_hits += @($hits) }
    }
    if (-not $entry.compile_error) {
        $o = Join-Path $out "fp_$($rf.BaseName).txt"
        # --scan-list: target file is a list of paths (yara 4.x)
        Invoke-ToolWithTimeout -FilePath $yara -ArgumentList "-w --scan-list `"$($rf.FullName)`" `"$goodList`"" -StdOut $o -TimeoutSec 600 | Out-Null
        $entry.goodware_hits = @(Get-Content $o -ErrorAction SilentlyContinue | Where-Object { $_ } | Select-Object -First 50)
    }
    $result.rules += [pscustomobject]$entry
}
$result.goodware_files_scanned = (Get-Content $goodList).Count
Save-Json $result (Join-Path $out 'yara_validation.json')
