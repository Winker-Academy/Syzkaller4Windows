param(
    [Parameter(Mandatory = $true)][string]$CrashRoot,
    [string]$KDPath = 'C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\kd.exe',
    [string]$SymbolPath = 'srv*C:\Symbols*https://msdl.microsoft.com/download/symbols'
)

$ErrorActionPreference = 'Stop'
if (!(Test-Path -LiteralPath $CrashRoot -PathType Container)) {
    throw "Crash directory does not exist: $CrashRoot"
}
if (!(Test-Path -LiteralPath $KDPath -PathType Leaf)) {
    throw "kd.exe does not exist: $KDPath"
}

$marker = '=== Offline KD analysis ==='
Get-ChildItem -LiteralPath $CrashRoot -Recurse -File -Filter 'dump*.dmp' | ForEach-Object {
    $dump = $_
    if ($dump.Name -notmatch '^dump([0-9]+)\.dmp$') { return }
    $analysisPath = Join-Path $dump.DirectoryName ("analysis" + $Matches[1] + ".txt")
    $original = ''
    if (Test-Path -LiteralPath $analysisPath) {
        $original = [IO.File]::ReadAllText($analysisPath)
        $markerAt = $original.IndexOf($marker, [StringComparison]::Ordinal)
        if ($markerAt -ge 0) { $original = $original.Substring(0, $markerAt) }
    }

    $text = (& $KDPath -z $dump.FullName -y $SymbolPath -c '!analyze -v; .bugcheck; q' 2>&1 | Out-String)
    if ($text -match 'TRAP_FRAME:\s+([0-9a-fA-F`]+)') {
        $text += (& $KDPath -z $dump.FullName -y $SymbolPath -c ('.trap ' + $Matches[1] + '; r; kv; u @rip L8; q') 2>&1 | Out-String)
    } elseif ($text -match 'CONTEXT:\s+([0-9a-fA-F`]+)') {
        $text += (& $KDPath -z $dump.FullName -y $SymbolPath -c ('.cxr ' + $Matches[1] + '; r; kv; u @rip L8; q') 2>&1 | Out-String)
    }

    [IO.File]::WriteAllText($analysisPath, $original + $marker + "`r`n" + $text,
        [Text.UTF8Encoding]::new($false))
    Write-Output "Analyzed $($dump.FullName) -> $analysisPath"
}
