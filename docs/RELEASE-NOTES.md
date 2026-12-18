# VAQYRON Public Windows TESTNET Miner Beta — Release Notes (`v1.1.25` / `v1.1.26`)

**Release Date**: December 18, 2026  
**Network**: VAQYRON TESTNET (`tVQRN`) — **MAINNET DISABLED**  
**Packages**:
- Clean install / reinstall: `VAQYRON-Public-Testnet-x64-1.1.25-install.zip` (`VAQYRON-Public-Testnet-x64-1.1.25.msi`, ProductCode `{780F5A64-0A47-4F96-A36F-2EBDAE8D1695}`)
- In-place upgrade: `VAQYRON-Public-Testnet-x64-1.1.26-upgrade.zip` (`VAQYRON-Public-Testnet-x64-1.1.26.msi`, ProductCode `{C2D5C058-3E04-4375-86FC-3170973A829D}`)
- Shared UpgradeCode: `{4C7F26E1-1766-4B71-AE5B-6DE776C1AFB7}`

## Highlights & Resolved Issues

- **Durable Public TESTNET Release Authorization (`schema_version=4`)**: Public TESTNET bundles no longer expire after 24 hours, while preserving ECDSA P-256 signature verification, exact 253-file payload inventory binding, and per-attempt transaction IDs.
- **Legitimate Post-Uninstall Reinstall Support**: Reinstalling with the durable public installer after uninstalling preserves the local wallet, credentials, and historical journals while rejecting overwrites or downgrades of active installations.
- **Native History & Retained-Key Reuse Fixes (GUI-09H)**: Resolved native history creation authorization (`ProtectedJournalBackend.create_history_record`), maintenance predecessor operation matching, lower-level config staging scope, authenticated backup-lock reuse, and retained local CNG key reuse during durable reinstall.
- **First-Start Auto-Sync & One-Click Mining**: Clicking **Start Mining** automatically synchronizes the TESTNET chain, handles bounded/reconciled wallet initialization during IBD, and transitions into mining without restarting or extra UAC prompts.
- **Native VAQYRON Wallet & Dashboard**: Supports native TESTNET private key export (`56515451` / WIF prefix `44`), authoritative transaction confirmation tracking, separate live CPU/RAM telemetry for System, Miner, Core, and GUI/WebView2, and VAQYRON branding with adaptive DPI typography.

## Physical Hardware Acceptance Verified

The following scenarios were independently verified on a physical Windows x64 laptop using the signed `1.1.25` and `1.1.26` bundles:
- Post-uninstall reinstall with `1.1.25` (over prior `1.1.21` → `1.1.22` → uninstall state) and in-place upgrade `1.1.25` → `1.1.26`
- Installed payload integrity: **253 / 253** files verified for both `1.1.25` and `1.1.26`
- Existing wallet preserved intact across reinstall and upgrade
- Genuine TESTNET mining and VAQYRON Explorer payout confirmation at **blocks 6775 and 6780**
- Graceful shutdown during active operation
- Durable schema-v4 release authorization verification

## Explicit Security Disclosures & Known / Deferred Limitations

1. **Unsigned Authenticode status**: The MSI installers, executables, and PowerShell wrapper are **not** signed with a commercial Windows Authenticode certificate in this Beta. Windows SmartScreen / Defender may display an *Unknown publisher* warning. Do **not** disable Windows security protections; always verify `SHA256SUMS.txt` and run `Install-VaqyronTestnet.ps1 -VerifyOnly` (or `-Upgrade -VerifyOnly`).
2. **Windows security policy compatibility**: Strict WDAC / AppLocker environments that block unsigned Authenticode binaries or unsigned PowerShell scripts are not supported in this Beta. Antivirus products may alert on local CPU mining executables.
3. **TESTNET only**: MAINNET is strictly disabled at build, installer, and runtime levels.
4. **Encrypted wallet backup & payout address disclosure**: Users should maintain an encrypted offline wallet backup before upgrading and confirm their active payout address in the dashboard after upgrading or reinstalling.
5. **Unverified live-failure paths (explicit disclosure)**: While offline automated regression tests cover pre-initialization rollback and maintenance rollback, **GUI-09H intentional-failure rollback on physical hardware and production backup restoration have NOT been live-verified** in this Beta release.
6. **Initial sync time**: On a brand-new installation, the first **Start Mining** click must finish downloading the TESTNET blockchain before hashing starts.
