param(
    [ValidateSet("all", "dll", "injector")]
    [string]$Target = "all",
    [string]$OutDir = ""
)

$ErrorActionPreference = "Stop"

# Prefer g++ from PATH, else the WinLibs package installed via winget.
$gpp = (Get-Command g++ -ErrorAction SilentlyContinue).Source
if (-not $gpp) {
    $gpp = "C:\Users\lypt1x\AppData\Local\Microsoft\WinGet\Packages\BrechtSanders.WinLibs.POSIX.UCRT_Microsoft.Winget.Source_8wekyb3d8bbwe\mingw64\bin\g++.exe"
}
if (-not (Test-Path $gpp)) { throw "g++ not found: $gpp" }
$env:Path = "$(Split-Path $gpp);$env:Path"

$root = Split-Path $PSScriptRoot -Parent
$src = Join-Path $root "cpp"
if (-not $OutDir) { $OutDir = Join-Path $root "build" }
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$common = @("-m64", "-O2", "-static-libgcc", "-static-libstdc++")

if ($Target -eq "all" -or $Target -eq "dll") {
    & $gpp @common -shared -o (Join-Path $OutDir "Module.dll") (Join-Path $src "testdll.cpp") -luser32
    if ($LASTEXITCODE -ne 0) { throw "Module.dll build failed ($LASTEXITCODE)" }
}

if ($Target -eq "all" -or $Target -eq "injector") {
    & $gpp @common -municode -o (Join-Path $OutDir "inject_test.exe") (Join-Path $src "inject_test.cpp")
    if ($LASTEXITCODE -ne 0) { throw "inject_test.exe build failed ($LASTEXITCODE)" }
}

Get-ChildItem $OutDir | Select-Object Name, Length

