# VAQYRON — Public Windows x64 TESTNET Miner Beta (`v1.1.33` / `v1.1.34`)

> **TESTNET ONLY — MAINNET IS DISABLED.**
> Coins mined or transferred on VAQYRON TESTNET (`tVQRN`) are test tokens with no monetary value.

This repository contains the sanitized public source code corresponding to the verified **GUI-09O** VAQYRON Public Windows x64 TESTNET Miner Beta release (`1.1.33` clean install / reinstall and `1.1.34` in-place upgrade).

## Repository Structure

| Directory | Contents |
|---|---|
| `core/` | VAQYRON Core C++ blockchain source (derived from Bitcoin Core, MIT), consensus parameters, genesis configuration, ASERT difficulty, and vendored `yespower` PoW (`core/src/crypto/yespower/`, BSD-2-Clause) |
| `native-miner/` | Native C++ Yespower mining worker, block assembler, and Python C-ABI bridge (`vaqyron_mining_worker.dll`, `vaqyron_yespower_bridge.dll`) |
| `windows-miner/` | Windows Python miner runtime, CoreOwner/Miner service isolation, authenticated named-pipe broker, self-custody wallet RPC, and MSI provisioning/recovery engine |
| `windows-gui/` | Native .NET 8 WebView2 desktop host (`dashboard-host/`), `StartTestnet.cs` launcher (`launcher/`), responsive branded HTML/CSS/JS dashboard, VAQYRON icon (`vaqyron.ico`), and local Cascadia Mono font (`web/`) |
| `setup-launcher/` | Native Win32 C++ one-click TESTNET setup launcher (`VAQYRON-Setup.exe`) with cryptographic bundle verification and MAINNET-disabled enforcement |
| `installer/` | WiX v4 MSI definition (`operational_msi.wxs`), verified PowerShell installer wrapper (`Install-VaqyronTestnet.ps1`), MSI table reader (`msi_read.py`), standalone unsigned MSI builder (`build_unsigned_msi.py`), CI payload stager (`stage_ci_payload.py`), and pinned public ECDSA P-256 verification key (`public-key.b64`) |
| `tests/` | Standalone test runner (`run_standalone_tests.py`) and 8 automated regression suites covering GUI-09O targeted hardening, GUI-09N broker reliability, durable schema-v4 authorization, reinstall/upgrade/rollback, native history authorization, and native Yespower parity (`test_native_parity.py`) |
| `docs/` | TESTNET documentation, binary provenance report, install/upgrade/troubleshooting guides, release notes, and GitHub publishing guide |
| `licenses/` | Full upstream and third-party license texts (`COPYING`, `THIRD_PARTY_NOTICES.txt`, `PYTHON-LICENSE.txt`, `OFL-Cascadia-Code.txt`) |

## Quick Links

- **Build Instructions**: [BUILD.md](BUILD.md)
- **Security Policy & Disclosures**: [SECURITY.md](SECURITY.md)
- **Contributing**: [CONTRIBUTING.md](CONTRIBUTING.md)
- **TESTNET Parameters & Operation**: [docs/TESTNET.md](docs/TESTNET.md)
- **Binary Provenance & Reproducibility**: [docs/PROVENANCE.md](docs/PROVENANCE.md)
- **Install & Upgrade Guides**: [docs/INSTALL-GUIDE.md](docs/INSTALL-GUIDE.md) | [docs/UPGRADE-GUIDE.md](docs/UPGRADE-GUIDE.md)
- **Release Notes**: [docs/RELEASE-NOTES.md](docs/RELEASE-NOTES.md)

## Release Verification Key

All official VAQYRON Public TESTNET Beta bundles are signed with the pinned ECDSA P-256 release verification key included at `installer/public-key.b64`:
- **Key ID (SHA-256)**: `4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded`

## License & Attribution

VAQYRON Core and the Windows Miner/GUI/Installer source are distributed under the MIT License ([LICENSE](LICENSE)), incorporating upstream open-source components under their respective licenses as documented in [THIRD_PARTY_NOTICES.txt](THIRD_PARTY_NOTICES.txt) and `licenses/`.
