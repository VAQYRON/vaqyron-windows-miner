# VAQYRON Public Windows TESTNET Miner — Upgrade Guide (`v1.1.26`)

> **TESTNET ONLY — MAINNET IS DISABLED.**

Use `VAQYRON-Public-Testnet-x64-1.1.26-upgrade.zip` to perform an in-place upgrade over an existing VAQYRON Public TESTNET Miner installation.

### Tested Upgrade Compatibility
- **Physical hardware verified**: `1.1.25` → `1.1.26` (following `1.1.21` → `1.1.22` → uninstall → reinstall `1.1.25`).
- **Automated offline tests verified**: clean install → consecutive upgrades → uninstall → durable reinstall → upgrade.
- Earlier pre-Beta versions are not live-tested for direct upgrade to `1.1.26`; back up your wallet before upgrading.

## Mandatory Pre-Upgrade Step: Encrypted Wallet Backup

Before upgrading, create an **encrypted offline backup** of your wallet:
1. Export or back up your wallet while the node is stopped, or use the dashboard's authenticated backup/export flow, and store the encrypted backup on separate offline media (do **not** store backups inside the extracted installer folder).
2. Note that **production backup restoration has not yet been live-verified** in this Beta release.

## What Is Preserved & Payout Address Disclosure

- Local TESTNET wallet (`wallet.dat`) and existing balances/keys
- Synchronized TESTNET blockchain data
- Service credentials and historical maintenance journals
- **Payout address disclosure**: After upgrading or reinstalling, inspect the **Wallet / Overview** tab to confirm your active mining payout address. Generating a new receiving address in the Wallet tab creates a distinct receiving address without altering your payout address; refresh your encrypted wallet backup whenever you rotate or generate new addresses/keys.

## Upgrade Steps

1. **Stop mining and close the dashboard** (recommended for a clean, fast upgrade).
2. Download `VAQYRON-Public-Testnet-x64-1.1.26-upgrade.zip` and verify its SHA-256 hash:

```powershell
Get-FileHash .\VAQYRON-Public-Testnet-x64-1.1.26-upgrade.zip -Algorithm SHA256
```

Expected SHA-256:
```text
7d9305ab81cbdfda27a68d3d5926e4bbe1758b9dafb9569ca9417f2dad7dc8e2
```

3. Extract the ZIP into a new empty folder (for example, `C:\Temp\vaqyron-1.1.26`). Do not add or remove files inside the extracted directory.
4. Verify the VAQYRON ECDSA P-256 release signature:

```powershell
cd C:\Temp\vaqyron-1.1.26
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-VaqyronTestnet.ps1 -Upgrade -VerifyOnly
```

Confirm the output includes:
- `BUNDLE_CRYPTO_VERIFIED=PASS files=9 op=upgrade msi=VAQYRON-Public-Testnet-x64-1.1.26.msi`
- `AUTH_MODE=durable`
- `VAQYRON_PUBLIC_TESTNET_VERIFY_ONLY=PASS`

5. Open **Windows PowerShell (64-bit) as Administrator** under the same local Windows user account that owns the existing installation, and run:

```powershell
cd C:\Temp\vaqyron-1.1.26
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Install-VaqyronTestnet.ps1 -Upgrade
```

6. After the upgrade finishes, launch **VAQYRON TESTNET Miner** from the Desktop or Start Menu and verify your wallet balance, payout address, and mining status.
