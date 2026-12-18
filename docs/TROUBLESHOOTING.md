# VAQYRON Public Windows TESTNET Miner — Troubleshooting Guide

> **TESTNET ONLY — MAINNET IS DISABLED.**

## 1. Prerequisite Errors During Setup

- **"Install Microsoft .NET 8 Desktop Runtime x64 first."**
  - Install **Microsoft .NET Desktop Runtime 8.0.x (Windows x64)** (not the SDK-only or x86 build) from https://dotnet.microsoft.com/en-us/download/dotnet/8.0, then re-run `Install-VaqyronTestnet.ps1`.
- **"Install machine-wide WebView2 Evergreen 109 or newer."**
  - Install the **Microsoft Edge WebView2 Evergreen Standalone Installer (x64)** from https://developer.microsoft.com/en-us/microsoft-edge/webview2/.
- **"64-bit Windows PowerShell required" / "Administrator elevation (UAC) is required"**
  - Right-click **Windows PowerShell** (not PowerShell x86) and choose **Run as administrator** under your normal enabled local user account.

## 2. Windows SmartScreen / Defender Warnings

- **Windows SmartScreen / Defender warnings**: Because this Public TESTNET Beta is **not Authenticode-signed** with a commercial code-signing certificate yet, Windows SmartScreen or Defender may show an *Unknown publisher* prompt or alert on local CPU mining binaries. **Do not disable Windows Defender, SmartScreen, or system security protections.** Before proceeding through any standard prompt, verify:
  1. The ZIP SHA-256 hash matches `SHA256SUMS.txt`.
  2. `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-VaqyronTestnet.ps1 -VerifyOnly` (or `-Upgrade -VerifyOnly`) outputs `BUNDLE_CRYPTO_VERIFIED=PASS` and `VAQYRON_PUBLIC_TESTNET_VERIFY_ONLY=PASS`.

## 3. Installer Bundle Integrity Errors

- **"Unexpected extra file" / "Missing file" during verification**:
  - Always extract the ZIP into a **fresh empty directory**. Do not place logs, other ZIPs, or extra files inside the extracted bundle folder.
- **"Active VAQYRON TESTNET installation detected; use -Upgrade or -Uninstall first."**:
  - You ran the clean-install (`1.1.25`) bundle while VAQYRON is already installed. Either upgrade using `VAQYRON-Public-Testnet-x64-1.1.26-upgrade.zip` with `-Upgrade`, or uninstall first with `-Uninstall`.
- **"Setup will not replace an existing GUI operator."**:
  - Run upgrades under the same local Windows user account that originally installed VAQYRON.

## 4. First-Start Sync & Mining

- **Mining does not start immediately on a brand-new install**:
  - Click **Start Mining** once and allow the TESTNET node (`VAQYRON-Testnet-Core`) to finish Initial Block Download (IBD). Progress is shown live in the dashboard; mining starts automatically once synced and wallet readiness is verified.
- **Laptop on battery power**:
  - Battery protection may pause or throttle mining when unplugged. Connect AC power or review your power settings in the dashboard.

## 5. Collecting Safe Logs for Bug Reports

- Installer logs are written by default to `%TEMP%\vaqyron-public-testnet-msi.log`.
- **Never** share private keys, exported WIF keys, `wallet.dat`, or RPC credential files when reporting an issue.
