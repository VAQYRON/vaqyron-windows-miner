# VAQYRON Public Windows TESTNET Miner — Installation Guide (`v1.1.25`)

> **TESTNET ONLY — MAINNET IS DISABLED.**

## 1. Install Prerequisites

Before running the VAQYRON installer, ensure both of the following runtimes are installed on your 64-bit Windows PC:

1. **Microsoft .NET 8 Desktop Runtime (x64)** (`8.0.x`)
   - Download from Microsoft: https://dotnet.microsoft.com/en-us/download/dotnet/8.0 (select **.NET Desktop Runtime 8.0.x — Windows x64**).
2. **Microsoft Edge WebView2 Evergreen Runtime (`109.0+`, machine-wide)**
   - Pre-installed on most Windows 11 systems. If missing or outdated, download the Evergreen Standalone Installer (x64) from Microsoft: https://developer.microsoft.com/en-us/microsoft-edge/webview2/

## 2. Download & Verify the Release Package

1. Download `VAQYRON-Public-Testnet-x64-1.1.25-install.zip` and `SHA256SUMS.txt`.
2. Verify the ZIP SHA-256 hash in PowerShell:

```powershell
Get-FileHash .\VAQYRON-Public-Testnet-x64-1.1.25-install.zip -Algorithm SHA256
```

Expected SHA-256:
```text
604cf52c97d115dd806967e5b23d36b48e918acdd4b84169618625415b1032b7
```

3. Extract the ZIP into a dedicated empty folder (for example, `C:\Temp\vaqyron-1.1.25`). **Do not add or remove any files in the extracted folder** — the installer enforces exact 11-file bundle integrity.

4. Verify the VAQYRON ECDSA P-256 release signature offline (no elevation required):

```powershell
cd C:\Temp\vaqyron-1.1.25
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-VaqyronTestnet.ps1 -VerifyOnly
```

Confirm the output includes:
- `BUNDLE_CRYPTO_VERIFIED=PASS files=9 op=provision msi=VAQYRON-Public-Testnet-x64-1.1.25.msi`
- `AUTH_MODE=durable`
- `VAQYRON_PUBLIC_TESTNET_VERIFY_ONLY=PASS`

## 3. Clean Install (or Post-Uninstall Reinstall)

Open **Windows PowerShell (64-bit) as Administrator** under your normal enabled local Windows user account (not `SYSTEM`), then run:

```powershell
cd C:\Temp\vaqyron-1.1.25
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-VaqyronTestnet.ps1
```

Notes:
- Because the MSI is not Authenticode-signed yet, Windows SmartScreen or UAC may show an *Unknown publisher* prompt.
- If you previously uninstalled VAQYRON TESTNET, `1.1.25` automatically detects the uninstalled predecessor, preserves your existing TESTNET wallet and credentials, and completes the reinstall cleanly.
- If an active installation is already present, `Install-VaqyronTestnet.ps1` will refuse to overwrite it and instruct you to use the `-Upgrade` package or `-Uninstall` first.

## 4. First Launch & Mining

1. Launch **VAQYRON TESTNET Miner** from the Desktop shortcut or Start Menu.
2. Click **Start Mining** once.
3. On a fresh installation, the dashboard will automatically synchronize the TESTNET blockchain (Initial Block Download), initialize your local self-custody wallet, verify wallet readiness, and begin mining automatically — no restart or extra UAC prompt is required.

## 5. Uninstalling (Wallet Preserved)

To uninstall while preserving your wallet and TESTNET data under `C:\ProgramData\VAQYRON`, open **Windows PowerShell (64-bit) as Administrator** and run the command matching the bundle you have installed:

- **Uninstalling `v1.1.25`** (from the extracted `VAQYRON-Public-Testnet-x64-1.1.25-install` folder, which contains `provision.json`):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-VaqyronTestnet.ps1 -Uninstall
```

- **Uninstalling `v1.1.26`** (from the extracted `VAQYRON-Public-Testnet-x64-1.1.26-upgrade` folder, which contains `upgrade.json`):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-VaqyronTestnet.ps1 -Upgrade -Uninstall
```

> **Note**: `Install-VaqyronTestnet.ps1` verifies the bundle's cryptographic authorization before invoking `msiexec.exe /x`, so `-Upgrade` is required when uninstalling from the `1.1.26` upgrade bundle. Do not disable Windows security protections; always verify `SHA256SUMS.txt` and run `-VerifyOnly` first.
