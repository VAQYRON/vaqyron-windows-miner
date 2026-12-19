param(
    [switch]$BuildTestHarness
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ws = Split-Path -Parent $MyInvocation.MyCommand.Path
$srcDir = Join-Path $ws 'src'
$buildDir = Join-Path $ws 'build'
New-Item -ItemType Directory -Force -Path $buildDir | Out-Null

$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    throw "vswhere.exe not found at $vswhere"
}
$vsPath = (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath).Trim()
if ([string]::IsNullOrWhiteSpace($vsPath)) {
    throw "Visual Studio C++ x64 Build Tools not found"
}
$vcvars = Join-Path $vsPath 'VC\Auxiliary\Build\vcvars64.bat'
if (-not (Test-Path $vcvars)) {
    throw "vcvars64.bat not found at $vcvars"
}

$cpp = Join-Path $srcDir 'vaqyron_setup.cpp'
$rc  = Join-Path $srcDir 'vaqyron_setup.rc'
$res = Join-Path $buildDir 'vaqyron_setup.res'
$exe = Join-Path $buildDir 'VAQYRON-Setup.exe'
$obj = Join-Path $buildDir 'vaqyron_setup.obj'

# Production build: ZERO test overrides compiled in; /utf-8 ensures clean Unicode string literals
$cmd = "`"$vcvars`" >nul && rc /nologo /fo `"$res`" `"$rc`" && cl /nologo /utf-8 /std:c++17 /EHsc /O2 /MT /W4 /DUNICODE /D_UNICODE /GS /guard:cf /Fo`"$obj`" `"$cpp`" /link /SUBSYSTEM:WINDOWS /MACHINE:X64 /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF `"$res`" /OUT:`"$exe`""
cmd.exe /c $cmd
if ($LASTEXITCODE -ne 0) {
    throw "MSVC production build failed with exit code $LASTEXITCODE"
}

$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash
$size = (Get-Item -LiteralPath $exe).Length
Write-Output "BUILD_SUCCESS=PASS"
Write-Output "EXE_PATH=$exe"
Write-Output "EXE_SIZE=$size"
Write-Output "EXE_SHA256=$hash"

if ($BuildTestHarness) {
    $thDir = Join-Path $buildDir 'test-harness'
    New-Item -ItemType Directory -Force -Path $thDir | Out-Null
    $thExe = Join-Path $thDir 'VAQYRON-Setup-TestHarness.exe'
    $thObj = Join-Path $thDir 'vaqyron_setup_th.obj'
    $thCmd = "`"$vcvars`" >nul && cl /nologo /utf-8 /std:c++17 /EHsc /O2 /MT /W4 /DUNICODE /D_UNICODE /DVAQYRON_TEST_HARNESS_BUILD /GS /guard:cf /Fo`"$thObj`" `"$cpp`" /link /SUBSYSTEM:WINDOWS /MACHINE:X64 /DYNAMICBASE /NXCOMPAT /HIGHENTROPYVA /GUARD:CF `"$res`" /OUT:`"$thExe`""
    cmd.exe /c $thCmd
    if ($LASTEXITCODE -ne 0) {
        throw "MSVC test-harness build failed with exit code $LASTEXITCODE"
    }
    $thHash = (Get-FileHash -LiteralPath $thExe -Algorithm SHA256).Hash
    Write-Output "TEST_HARNESS_EXE=$thExe"
    Write-Output "TEST_HARNESS_SHA256=$thHash"
}
