param(
    [string]$Sdk = 'C:/msys64/ucrt64',
    [string]$Llvm = 'C:/Program Files/LLVM/bin',
    [string]$NtlInclude,
    [string]$ResultsDir = (Join-Path $PSScriptRoot '../build/sast')
)

$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$source = Join-Path $root 'source/3FA'
$results = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ResultsDir)
$tidy = Join-Path $Llvm 'clang-tidy.exe'
$query = Join-Path $Llvm 'clang-query.exe'
if (-not $NtlInclude) { $NtlInclude = Join-Path $Sdk 'include' }
if (-not (Test-Path -LiteralPath (Join-Path $NtlInclude 'NTL/ZZ.h') -PathType Leaf)) {
    throw 'Set -NtlInclude to the directory containing NTL/ZZ.h.'
}
$NtlInclude = (Resolve-Path -LiteralPath $NtlInclude).Path
New-Item -ItemType Directory -Force -Path $results | Out-Null
$profile = '-*,clang-analyzer-*,bugprone-narrowing-conversions,cppcoreguidelines-pro-bounds-constant-array-index'
$units = @(
    'src/kuznechikencryption.cpp'
    'algorithms/Kuznechik/src/constants/kuznechik_constants.cpp'
    'algorithms/Kuznechik/src/constants/kuznechik_constants_data.cpp'
    'algorithms/Stribog/striboghash.cpp'
    'algorithms/Stribog/standard/stribog.cpp'
    'algorithms/RSA-32768/RSACrypto.cpp'
    'algorithms/RSA-32768/RSAKeyManager.cpp'
    'algorithms/RSA-32768/PrimeFileManager.cpp'
)
$files = @($units | ForEach-Object { Join-Path $source $_ })
$compile = @('-std=c++17', '--target=x86_64-w64-windows-gnu', "--sysroot=$Sdk",
    '-isystem', "$Sdk/include/qt6", '-isystem', "$Sdk/include/qt6/QtCore",
    '-isystem', $NtlInclude, "-I$source/src", "-I$source/algorithms/Kuznechik/include/constants",
    "-I$source/algorithms/Stribog", "-I$source/algorithms/Stribog/standard", '-DOPENSSL_FOUND')
@(
    (& $tidy --version)
    (& $query --version)
    ('Translation units: ' + ($units -join ', '))
    "Checks: $profile"
    "Compiler settings: $($compile -join ' ')"
    'Config: {}'
) | Set-Content -LiteralPath (Join-Path $results 'profile.txt') -Encoding utf8

$log = Join-Path $results 'clang-tidy.log'
$yaml = Join-Path $results 'clang-tidy.yaml'
$hex = Join-Path $results 'clang-query.log'
& $tidy --config='{}' "--checks=$profile" "--export-fixes=$yaml" @files -- @compile *> $log
if ($LASTEXITCODE -ne 0) { throw "Clang-Tidy failed. See '$log'." }
& $query "-f=$PSScriptRoot/hex-validation.query" $files[0] -- @compile *> $hex
if ($LASTEXITCODE -ne 0) { throw "Clang-Query failed. See '$hex'." }

$folderPattern = [regex]::Escape($root).Replace('\\', '[\\/]')
$ntlPattern = [regex]::Escape($NtlInclude)
foreach ($file in @($log, $yaml, $hex, (Join-Path $results 'profile.txt'))) {
    $content = Get-Content -LiteralPath $file -Encoding utf8 -Raw
    $content = $content -replace "$folderPattern[\\/]", '' -replace $folderPattern, '.'
    $content = $content -replace $ntlPattern, '<NTL_INCLUDE>'
    Set-Content -LiteralPath $file -Value $content -Encoding utf8 -NoNewline
}
$count = @(Select-String -LiteralPath $log -Pattern ': warning:').Count
Write-Output "Clang-Tidy: $count warnings."
Get-Content -LiteralPath $hex -Tail 1
