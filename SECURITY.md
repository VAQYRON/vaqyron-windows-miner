# Security Policy — VAQYRON Public TESTNET Beta

## Network Scope

- This release is **TESTNET ONLY**. **MAINNET is disabled** at build, installer, and runtime levels.
- `tVQRN` has no monetary value.

## Cryptographic Release Verification

Official VAQYRON Public TESTNET Beta release ZIPs contain 11 signed artifacts verified via native Windows CNG ECDSA P-256 (`SHA256SUMS.txt` + `SHA256SUMS.txt.sig` + `public-key.b64`, pinned Key ID `4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded`).
Always verify the package SHA-256 and run `Install-VaqyronTestnet.ps1 -VerifyOnly` (or `-Upgrade -VerifyOnly`) before installation.

## Known Beta Security Disclosures

1. **Unsigned Windows Authenticode**: MSI packages, executables, and PowerShell scripts in this Beta do **not** carry a commercial Authenticode certificate. Do **not** disable Windows Defender, SmartScreen, or OS security protections.
2. **WDAC / AppLocker Compatibility**: Strict WDAC or AppLocker policies blocking unsigned Authenticode binaries or scripts are not supported in this Beta.
3. **Unverified Live Failure Paths**: Offline automated tests cover rollback paths, but GUI-09H intentional-failure rollback on physical hardware and production wallet backup restoration have **not** been live-verified.
4. **Self-Custody Wallet**: Wallet keys remain local under `C:\ProgramData\VAQYRON\testnet\wallet`. Maintain an encrypted offline backup before upgrading. Never share `wallet.dat`, exported private keys, or RPC credential files.

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected security vulnerabilities (especially consensus, wallet custody, privilege escalation, or service-isolation bugs).

Report vulnerabilities privately to the VAQYRON maintainers via GitHub Security Advisories (Private Vulnerability Reporting) on the official VAQYRON repository, including:
- Affected component and version (`v1.1.25` / `v1.1.26`)
- Minimal reproduction steps
- Expected vs. observed behavior (sanitized; never include private keys or credentials)
