param(
    [string]$Sdk = 'C:/msys64/ucrt64',
    [string]$ResultsDir = (Join-Path $PSScriptRoot '../build/test-results'),
    [switch]$Coverage
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$source = Join-Path $root 'source/3FA'
$results = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ResultsDir)
$build = Join-Path $root ('build/functional-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $build, $results | Out-Null
$exe = Join-Path $build 'adapter.exe'
$bin = Join-Path $Sdk 'bin'
$gxx = Join-Path $bin 'g++.exe'
$objdump = Join-Path $bin 'objdump.exe'
$flags = @('-std=c++17', '-Wall', '-Wextra', '-fstack-protector-strong', '-D_FORTIFY_SOURCE=2',
    '-DPIKOV_BLOCK_BOUNDARIES', "-I$Sdk/include/qt6", "-I$Sdk/include/qt6/QtCore",
    "-I$source/src", "-I$source/algorithms/Kuznechik/include/constants", "-I$source/algorithms/Stribog")
if ($Coverage) { $flags += @('-O1','--coverage') } else { $flags += '-O2' }
$files = @(
    (Join-Path $root 'tests/adapter_test.cpp')
    (Join-Path $source 'src/kuznechikencryption.cpp')
    (Join-Path $source 'algorithms/Kuznechik/src/constants/kuznechik_constants.cpp')
    (Join-Path $source 'algorithms/Kuznechik/src/constants/kuznechik_constants_data.cpp')
    (Join-Path $source 'algorithms/Stribog/striboghash.cpp')
    (Join-Path $source 'algorithms/Stribog/standard/stribog.cpp')
)

$savedPath = $env:PATH
try {
    $env:PATH = $bin + [IO.Path]::PathSeparator + $savedPath
    & $gxx @flags @files -lQt6Core -o $exe
    if ($LASTEXITCODE -ne 0) { throw 'The functional test build failed.' }
    $compilerVersion = & $gxx -dumpfullversion
    $stack = & $objdump -t $exe | Select-String '\b__stack_chk_(guard|fail)\b' | ForEach-Object Line
    $fortify = '#include <string.h>' | & $gxx -std=c++17 -O2 -D_FORTIFY_SOURCE=2 -dM -E -x c++ - |
        Select-String '^#define (_FORTIFY_SOURCE|__MINGW_FORTIFY_LEVEL) ' | ForEach-Object Line
    if (-not ($stack -match '__stack_chk_guard') -or -not ($stack -match '__stack_chk_fail') -or
        '#define __MINGW_FORTIFY_LEVEL 2' -notin $fortify) {
        throw 'Expected stack protection or FORTIFY evidence is missing.'
    }
    @("GCC $compilerVersion", 'Flags: -fstack-protector-strong -D_FORTIFY_SOURCE=2', $stack, $fortify) |
        Set-Content -LiteralPath (Join-Path $results 'build-protection.log') -Encoding utf8

    $testLog = Join-Path $results 'functional.log'
    & $exe *> $testLog
    $status = $LASTEXITCODE
    Get-Content -LiteralPath $testLog -Tail 1
    if ($Coverage -and $status -eq 0) {
        Push-Location $build
        try {
            $gcov = Join-Path $bin 'gcov.exe'
            $output = & $gcov -b adapter-kuznechikencryption.gcno adapter-kuznechik_constants.gcno adapter-stribog.gcno adapter-striboghash.gcno
            if ($LASTEXITCODE -ne 0) { throw 'GCOV failed.' }
            $pattern = "(?m)^File '[^'\r\n]*[\\/](kuznechikencryption|kuznechik_constants|stribog|striboghash)\.cpp'\r?\n(?:[^\r\n]+\r?\n){4}"
            $summaries = [regex]::Matches(($output -join "`n") + "`n", $pattern)
            if ($summaries.Count -ne 4) { throw 'Expected four source files in the GCOV summary.' }
            @("GCOV $compilerVersion", ($summaries.Value -join "`n").Replace($root.Replace('\','/') + '/', '')) |
                Set-Content -LiteralPath (Join-Path $results 'coverage.log') -Encoding utf8
        } finally {
            Pop-Location
        }
    }
    exit $status
} finally {
    $env:PATH = $savedPath
}
