<#
.SYNOPSIS
  Verified Option A installation wrapper for VAQYRON Public Windows x64 TESTNET Miner (MSI).
.DESCRIPTION
  Cryptographically authenticates public-key.b64 against the pinned VAQYRON release key,
  verifies SHA256SUMS.txt via SHA256SUMS.txt.sig using native Windows CNG ECDSA-P256-SHA256,
  enforces exact coverage of all mandatory release artifacts (rejecting duplicates, extras,
  reparse points, and unsafe paths), and cryptographically verifies provision/upgrade and
  rollback authorizations BEFORE invoking msiexec.exe (including for -Uninstall).
  MAINNET DISABLED. Never distributes or accepts private keys or machine-specific secrets.
#>
[CmdletBinding()]
param(
    [string]$BundleDir = '',
    [string]$LogPath = "$env:TEMP\vaqyron-public-testnet-msi.log",
    [switch]$VerifyOnly,
    [switch]$Upgrade,
    [switch]$Uninstall
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:EXPECTED_NETWORK = 'testnet'
$script:EXPECTED_ARCH = 'windows-x64'
$script:EXPECTED_PURPOSE = 'vaqyron-public-miner-release'
$script:DURABLE_RELEASE_PURPOSE = 'vaqyron-public-testnet-durable-release'
$script:DURABLE_ALLOWED_OPS = @('provision', 'upgrade', 'rollback')
$script:PINNED_RELEASE_KEY_SHA256 = '4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded'
$script:EXPECTED_INSTALL_ID = 'hybrid-53d0b231c785fd63e4086c69b8be8b50'
$script:EXPECTED_CANONICAL_TARGET = 'C:\ProgramData\VAQYRON\testnet\state'
$script:MAX_AUTH_LIFETIME_SECONDS = 86400

function Get-LowerSha256Bytes([byte[]]$Data) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return (($sha.ComputeHash($Data) | ForEach-Object { $_.ToString('x2') }) -join '')
    } finally {
        $sha.Dispose()
    }
}

function Get-LowerSha256File([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Assert-RegularFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Missing regular file: $Path"
    }
    $item = Get-Item -Force -LiteralPath $Path
    if ([bool]($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Reparse point rejected: $Path"
    }
    return $item
}

function Assert-ElevatedX64 {
    if (-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess) {
        throw 'VAQYRON Public TESTNET Miner requires 64-bit Windows and 64-bit PowerShell.'
    }
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Administrator elevation (UAC) is required to install or uninstall VAQYRON.'
    }
}

function Assert-NoForbiddenSecretsInBundle([string]$Dir) {
    $forbidden = @('*.key', '*.pem', '*.pfx', '*.p12', '*.credentials', 'wallet.dat', '*private*')
    foreach ($pat in $forbidden) {
        $hits = @(Get-ChildItem -LiteralPath $Dir -Filter $pat -Recurse -File -ErrorAction SilentlyContinue)
        if ($hits.Count -gt 0) {
            throw "Forbidden secret/key artifact detected in release bundle: $($hits[0].Name)"
        }
    }
}

function Import-PinnedReleaseKey([string]$PublicKeyB64Path) {
    $null = Assert-RegularFile $PublicKeyB64Path
    $rawText = [IO.File]::ReadAllText($PublicKeyB64Path, [Text.Encoding]::ASCII).Trim()
    if ([string]::IsNullOrWhiteSpace($rawText) -or $rawText.StartsWith('{')) {
        throw "public-key.b64 must contain raw base64 ECS1 public key blob (not JSON): $PublicKeyB64Path"
    }
    try {
        $blob = [Convert]::FromBase64String($rawText)
    } catch {
        throw "Invalid base64 in public-key.b64: $($_.Exception.Message)"
    }
    if ($blob.Length -ne 72) {
        throw "Invalid P-256 ECS1 public key blob length: expected 72, got $($blob.Length)"
    }
    $headerHex = (($blob[0..7] | ForEach-Object { $_.ToString('x2') }) -join '')
    if ($headerHex -cne '4543533120000000') {
        throw "Invalid P-256 ECS1 public key header: $headerHex"
    }
    $keyId = Get-LowerSha256Bytes $blob
    if ($keyId -cne $script:PINNED_RELEASE_KEY_SHA256) {
        throw "Substituted public key rejected: got $keyId, expected $($script:PINNED_RELEASE_KEY_SHA256)"
    }
    $cngKey = [System.Security.Cryptography.CngKey]::Import($blob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($cngKey)
    $ecdsa.HashAlgorithm = [System.Security.Cryptography.CngAlgorithm]::Sha256
    return $ecdsa
}

function Assert-PinnedSignature(
    [System.Security.Cryptography.ECDsaCng]$Verifier,
    [string]$PayloadPath,
    [string]$SigPath,
    [string]$Label
) {
    $null = Assert-RegularFile $PayloadPath
    $sigItem = Assert-RegularFile $SigPath
    if ($sigItem.Length -ne 64) {
        throw "Invalid 64-byte P-256 signature length for ${Label}: got $($sigItem.Length)"
    }
    $payloadBytes = [IO.File]::ReadAllBytes($PayloadPath)
    $sigBytes = [IO.File]::ReadAllBytes($SigPath)
    if ($payloadBytes.Length -eq 0 -or $payloadBytes.Length -gt 65536) {
        throw "Invalid payload size for ${Label}: $($payloadBytes.Length)"
    }
    if (-not $Verifier.VerifyData($payloadBytes, $sigBytes)) {
        throw "Cryptographic ECDSA-P256-SHA256 signature verification FAILED for $Label"
    }
}

function Assert-AuthenticatedBundleManifest(
    [string]$Dir,
    [System.Security.Cryptography.ECDsaCng]$Verifier,
    [string[]]$MandatoryFiles
) {
    $sumsPath = Join-Path $Dir 'SHA256SUMS.txt'
    $sumsSig  = Join-Path $Dir 'SHA256SUMS.txt.sig'
    Assert-PinnedSignature -Verifier $Verifier -PayloadPath $sumsPath -SigPath $sumsSig -Label 'SHA256SUMS.txt'

    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    $expected = @{}
    foreach ($line in (Get-Content -LiteralPath $sumsPath -Encoding ASCII)) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        if ($line -cnotmatch '^([0-9a-f]{64})  (.+)$') {
            throw "Malformed SHA256SUMS.txt line: $line"
        }
        $expectedHash = $Matches[1]
        $rel = $Matches[2]
        if ($rel.StartsWith('/') -or $rel.Contains('\') -or $rel -match '^[A-Za-z]:') {
            throw "Unsafe relative path in SHA256SUMS.txt: $rel"
        }
        foreach ($seg in ($rel -split '/')) {
            if ($seg -eq '' -or $seg -eq '.' -or $seg -eq '..') {
                throw "Unsafe path traversal segment in SHA256SUMS.txt: $rel"
            }
        }
        if (-not $seen.Add($rel)) {
            throw "Duplicate entry in SHA256SUMS.txt rejected: $rel"
        }
        $expected[$rel] = $expectedHash
    }

    # Require exact coverage of all mandatory files
    foreach ($req in $MandatoryFiles) {
        if (-not $expected.ContainsKey($req)) {
            throw "Mandatory bundle artifact missing from SHA256SUMS.txt: $req"
        }
    }

    # Reject any unlisted or unexpected files in bundle directory (except SHA256SUMS.txt and SHA256SUMS.txt.sig)
    $rootPrefix = $Dir.TrimEnd('\') + '\'
    $actualFiles = @{}
    foreach ($it in (Get-ChildItem -LiteralPath $Dir -Recurse -Force)) {
        if ([bool]($it.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
            throw "Reparse point rejected in bundle: $($it.FullName)"
        }
        if ($it.PSIsContainer) { continue }
        $rel = $it.FullName.Substring($rootPrefix.Length).Replace('\', '/')
        if ($rel -ceq 'SHA256SUMS.txt' -or $rel -ceq 'SHA256SUMS.txt.sig') { continue }
        if (-not $expected.ContainsKey($rel)) {
            throw "Unlisted file in bundle directory rejected: $rel"
        }
        $actualFiles[$rel] = Get-LowerSha256File $it.FullName
    }

    foreach ($rel in $expected.Keys) {
        if (-not $actualFiles.ContainsKey($rel)) {
            throw "Missing file listed in SHA256SUMS.txt: $rel"
        }
        if ($actualFiles[$rel] -cne $expected[$rel]) {
            throw "SHA-256 mismatch for ${rel}: expected $($expected[$rel]), got $($actualFiles[$rel])"
        }
    }
    return $expected.Count
}

function Assert-ReleaseAuthorizationDoc(
    [System.Security.Cryptography.ECDsaCng]$Verifier,
    [string]$JsonPath,
    [string]$SigPath,
    [string]$ExpectedOp,
    [string]$ExpectedInvSha,
    [string]$ExpectedTxId = '',
    [switch]$AllowExpiredForUninstall
) {
    Assert-PinnedSignature -Verifier $Verifier -PayloadPath $JsonPath -SigPath $SigPath -Label "$ExpectedOp.json"

    $doc = Get-Content -LiteralPath $JsonPath -Raw -Encoding ASCII | ConvertFrom-Json
    $schemaVersion = [int]$doc.schema_version
    if ($schemaVersion -eq 4) {
        if ($doc.purpose -cne $script:DURABLE_RELEASE_PURPOSE) { throw "$ExpectedOp durable purpose mismatch" }
        if ($ExpectedOp -notin $script:DURABLE_ALLOWED_OPS) { throw "$ExpectedOp is not permitted for durable public TESTNET release authorization" }
    } elseif ($schemaVersion -eq 3) {
        if ($doc.purpose -cne $script:EXPECTED_PURPOSE) { throw "$ExpectedOp purpose mismatch" }
    } else {
        throw "$ExpectedOp schema_version must be 3 (operational) or 4 (durable public TESTNET release)"
    }
    if ($doc.network -cne $script:EXPECTED_NETWORK) { throw "$ExpectedOp network must be testnet (MAINNET DISABLED)" }
    if ($doc.architecture -cne $script:EXPECTED_ARCH) { throw "$ExpectedOp architecture must be windows-x64" }
    if ($doc.operation -cne $ExpectedOp) { throw "Expected operation '$ExpectedOp', got '$($doc.operation)'" }
    if ($doc.key_id -cne $script:PINNED_RELEASE_KEY_SHA256) { throw "$ExpectedOp release key_id mismatch" }
    if ($doc.installation_id -cne $script:EXPECTED_INSTALL_ID) { throw "$ExpectedOp installation_id mismatch" }
    if ($doc.canonical_target -cne $script:EXPECTED_CANONICAL_TARGET) { throw "$ExpectedOp canonical_target mismatch" }
    if ($doc.release_inventory_sha256 -cne $ExpectedInvSha) { throw "$ExpectedOp release_inventory_sha256 mismatch" }
    if ($ExpectedTxId -and ($doc.transaction_id -cne $ExpectedTxId)) { throw "$ExpectedOp transaction_id mismatch" }

    $issuedAt = [long]$doc.issued_at
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
    if ($schemaVersion -eq 4) {
        if ($null -ne $doc.expires_at) { throw "$ExpectedOp durable authorization must have expires_at = null" }
        if ($issuedAt -le 0) { throw "$ExpectedOp durable authorization issued_at must be positive" }
        if (-not $AllowExpiredForUninstall -and $issuedAt -gt $now) {
            throw "$ExpectedOp authorization issued_at is in the future"
        }
    } else {
        $expiresAt = [long]$doc.expires_at
        if ($expiresAt -le $issuedAt -or ($expiresAt - $issuedAt) -gt $script:MAX_AUTH_LIFETIME_SECONDS) {
            throw "$ExpectedOp authorization lifetime out of 24-hour bounds"
        }
        if (-not $AllowExpiredForUninstall) {
            if ($issuedAt -gt $now) { throw "$ExpectedOp authorization issued_at is in the future" }
            if ($expiresAt -le $now) {
                throw "$ExpectedOp authorization expired at UTC $([DateTimeOffset]::FromUnixTimeSeconds($expiresAt).ToString('o'))"
            }
        }
    }
    return $doc
}

if ([string]::IsNullOrWhiteSpace($BundleDir)) { $BundleDir = Split-Path -Parent $MyInvocation.MyCommand.Path }
$resolvedDir = (Resolve-Path -LiteralPath $BundleDir).Path
Assert-NoForbiddenSecretsInBundle $resolvedDir

$msiCandidates = @(Get-ChildItem -LiteralPath $resolvedDir -Filter 'VAQYRON-Public-Testnet-x64-*.msi' -File)
if ($msiCandidates.Count -ne 1) {
    throw "Expected exactly 1 VAQYRON-Public-Testnet-x64-*.msi in $resolvedDir, found $($msiCandidates.Count)"
}
$msiPath = $msiCandidates[0].FullName
$msiName = $msiCandidates[0].Name

$opName   = if ($Upgrade) { 'upgrade' } else { 'provision' }
$invPath  = Join-Path $resolvedDir 'release-inventory.txt'
$manPath  = Join-Path $resolvedDir 'runtime-manifest.json'
$pubPath  = Join-Path $resolvedDir 'public-key.b64'
$authJson = Join-Path $resolvedDir "$opName.json"
$authSig  = Join-Path $resolvedDir "$opName.bin"
$rbJson   = Join-Path $resolvedDir 'rollback.json'
$rbSig    = Join-Path $resolvedDir 'rollback.bin'

$mandatoryFiles = @(
    $msiName,
    'Install-VaqyronTestnet.ps1',
    'public-key.b64',
    'release-inventory.txt',
    'runtime-manifest.json',
    "$opName.json",
    "$opName.bin",
    'rollback.json',
    'rollback.bin'
)

$verifier = Import-PinnedReleaseKey $pubPath
try {
    $verifiedFiles = Assert-AuthenticatedBundleManifest -Dir $resolvedDir -Verifier $verifier -MandatoryFiles $mandatoryFiles
    $invSha = Get-LowerSha256File $invPath
    $manSha = Get-LowerSha256File $manPath

    $authDoc = Assert-ReleaseAuthorizationDoc -Verifier $verifier -JsonPath $authJson -SigPath $authSig -ExpectedOp $opName -ExpectedInvSha $invSha -AllowExpiredForUninstall:$Uninstall
    $rbDoc   = Assert-ReleaseAuthorizationDoc -Verifier $verifier -JsonPath $rbJson -SigPath $rbSig -ExpectedOp 'rollback' -ExpectedInvSha $invSha -ExpectedTxId $authDoc.transaction_id -AllowExpiredForUninstall:$Uninstall
    if ([int]$authDoc.schema_version -ne [int]$rbDoc.schema_version -or $authDoc.purpose -cne $rbDoc.purpose) {
        throw "Paired $opName and rollback authorizations must share the same schema_version and purpose"
    }
} finally {
    $verifier.Dispose()
}

$releaseAuthId = [string]$authDoc.transaction_id
$isDurable = ([int]$authDoc.schema_version -eq 4)
if ($isDurable) {
    # Separate reusable signed public release authorization from unique per-attempt transaction ID.
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $attemptBytes = New-Object byte[] 16
        do {
            $rng.GetBytes($attemptBytes)
            $txId = (($attemptBytes | ForEach-Object { $_.ToString('x2') }) -join '')
        } while ($txId -ceq $releaseAuthId)
    } finally {
        $rng.Dispose()
    }
} else {
    $txId = $releaseAuthId
}
$authMode = if ($isDurable) { 'durable' } else { 'operational' }
$ttlLabel = if ($isDurable) { 'durable' } else { "$([long]$authDoc.expires_at - [DateTimeOffset]::UtcNow.ToUnixTimeSeconds())s" }

Write-Output "BUNDLE_CRYPTO_VERIFIED=PASS files=$verifiedFiles op=$opName msi=$msiName"
Write-Output "TX_ID=$txId RELEASE_AUTH_ID=$releaseAuthId INV_SHA256=$invSha MANIFEST_SHA256=$manSha AUTH_MODE=$authMode AUTH_TTL_REMAINING=$ttlLabel"

if ($VerifyOnly) {
    Write-Output 'VAQYRON_PUBLIC_TESTNET_VERIFY_ONLY=PASS'
    exit 0
}

Assert-ElevatedX64

function Get-UninstallMsiArguments([string]$MsiPath, [string]$UninstallLogPath) {
    return @('/x', "`"$MsiPath`"", '/qn', '/norestart', '/l*v', "`"$UninstallLogPath`"")
}

function Assert-UninstallExitCode([int]$ExitCode, [string]$UninstallLogPath) {
    if ($ExitCode -ne 0 -and $ExitCode -ne 3010) {
        throw "Uninstall failed with exit code $ExitCode. Log: $UninstallLogPath"
    }
}

if ($Uninstall) {
    $msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
    $uArgs = Get-UninstallMsiArguments -MsiPath $msiPath -UninstallLogPath $LogPath
    $proc = Start-Process -FilePath $msiexec -ArgumentList $uArgs -Wait -PassThru
    Assert-UninstallExitCode -ExitCode $proc.ExitCode -UninstallLogPath $LogPath
    Write-Output "VAQYRON_PUBLIC_TESTNET_UNINSTALL=PASS msi=$msiName exit_code=$($proc.ExitCode) log=$LogPath"
    exit 0
}

if ($env:ProgramFiles -ine 'C:\Program Files' -or $env:ProgramData -ine 'C:\ProgramData') {
    throw "Standard C:\Program Files and C:\ProgramData roots are required for TESTNET public release."
}

# Installed per machine. The operator is the installing local account, never SYSTEM.
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($sid -notmatch '^S-1-5-21-\d+-\d+-\d+-\d+$' -or
    -not (Get-LocalUser -SID $sid -ErrorAction Stop).Enabled) {
    throw 'Use the intended enabled local operator account for setup.'
}
$operatorKey = 'HKLM:\SOFTWARE\VAQYRON\Testnet'
$existing = Get-ItemPropertyValue -LiteralPath $operatorKey -Name GuiOperatorSids -ErrorAction SilentlyContinue
if ($null -ne $existing -and (@($existing).Count -ne 1 -or @($existing)[0] -ne $sid)) {
    throw 'Setup will not replace an existing GUI operator.'
}
$desktop = Join-Path $env:ProgramFiles 'dotnet\shared\Microsoft.WindowsDesktop.App'
if (-not (Get-ChildItem -LiteralPath $desktop -Directory | Where-Object {
    $_.Name -match '^8\.0\.\d+$' -and (Test-Path (Join-Path $_.FullName 'System.Windows.Forms.dll'))
})) { throw 'Install Microsoft .NET 8 Desktop Runtime x64 first.' }
$wv = Get-ItemPropertyValue -LiteralPath 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\EdgeUpdate\Clients\{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}' -Name pv
if ([version]$wv -lt [version]'109.0') { throw 'Install machine-wide WebView2 Evergreen 109 or newer.' }

if (-not $Upgrade) {
    $msiTypeName = 'VaqyronMsiRelatedProductProbe'
    if (-not ([System.Management.Automation.PSTypeName]$msiTypeName).Type) {
        Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
using System.Text;
public static class $msiTypeName {
    [DllImport("msi.dll", CharSet = CharSet.Unicode)]
    public static extern uint MsiEnumRelatedProducts(string lpUpgradeCode, uint dwReserved, uint iProductIndex, StringBuilder lpProductBuf);
}
"@
    }
    $prodBuf = New-Object System.Text.StringBuilder 39
    $msiProbeRc = [VaqyronMsiRelatedProductProbe]::MsiEnumRelatedProducts('{4C7F26E1-1766-4B71-AE5B-6DE776C1AFB7}', 0, 0, $prodBuf)
    if ($msiProbeRc -eq 0) {
        throw "Active VAQYRON TESTNET installation detected ($($prodBuf.ToString())); use -Upgrade or -Uninstall first."
    } elseif ($msiProbeRc -ne 259) {
        throw "Unable to verify existing MSI installation state (code=$msiProbeRc)."
    }
}

$msiexec = Join-Path $env:SystemRoot 'System32\msiexec.exe'
$msiArgs = @(
    '/i', "`"$msiPath`"",
    'VAQYRON_GUI_READY=1',
    "VAQYRON_INSTALLATION_ID=`"$($script:EXPECTED_INSTALL_ID)`"",
    "VAQYRON_TRANSACTION_ID=`"$txId`"",
    "VAQYRON_PAYLOAD_SHA256=`"$invSha`"",
    "VAQYRON_MANIFEST_SHA256=`"$manSha`"",
    "VAQYRON_AUTHORIZATION_FILE=`"$authJson`"",
    "VAQYRON_PUBLIC_KEY_FILE=`"$pubPath`"",
    "VAQYRON_SIGNATURE_FILE=`"$authSig`"",
    "VAQYRON_RELEASE_INVENTORY_FILE=`"$invPath`"",
    "VAQYRON_ROLLBACK_AUTHORIZATION_FILE=`"$rbJson`"",
    "VAQYRON_ROLLBACK_SIGNATURE_FILE=`"$rbSig`"",
    "VAQYRON_ROLLBACK_RELEASE_INVENTORY_FILE=`"$invPath`"",
    '/l*v', "`"$LogPath`""
)

$proc = Start-Process -FilePath $msiexec -ArgumentList $msiArgs -Wait -PassThru
if ($proc.ExitCode -ne 0) {
    throw "Windows Installer exited with code $($proc.ExitCode). Inspect log: $LogPath"
}

Write-Output "VAQYRON_PUBLIC_TESTNET_INSTALL=PASS op=$opName tx=$txId log=$LogPath"
exit 0
