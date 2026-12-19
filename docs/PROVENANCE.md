# Binary Provenance & Reproducibility Report (`GUI-09O` — `v1.1.33` / `v1.1.34`)

This document traces every executable and DLL associated with the **GUI-09O** (`gui09o-660d28650231`) unsigned MSI candidates `VAQYRON-Public-Testnet-x64-1.1.33.msi` (`d3f4e0499601de84b250e66d0aa3c1ac5c110ee73898690005d2364c6ef0a371`, ProductCode `{6B4675A3-E2D1-4BFA-B1EE-11C0B22A2E40}`) and `VAQYRON-Public-Testnet-x64-1.1.34.msi` (`d16f6fd7732b1be9e34f25a81152d1d654c017e452a49342b4c412d97d8d8a5f`, ProductCode `{8699CF02-5C5A-4110-BC15-CBC3659A4355}`) back to its source tree in this repository, and explicitly discloses CI qualification status and reproducibility limitations.

> **TESTNET ONLY — MAINNET IS DISABLED.**

## 1. CI Qualification Status

- **Prior `GUI-09H` CI Baseline (Completed)**: GitHub Actions Windows x64 CI run `50508163617` (`v1.1.25` / `v1.1.26`) passed on `windows-2022`, with independent verification confirming 251/251 MSI payload integrity for both MSIs.
- **Current `GUI-09O` Candidate (`v1.1.33` / `v1.1.34` — Pending CI Qualification)**: Local verification passed 8/8 standalone Python 3.14.7 regression suites, `.NET 8` Dashboard publish, and `stage_ci_payload.py` WiX schema validation (253 files). GitHub Actions `windows-2022` CI qualification for `GUI-09O` (`1.1.33` / `1.1.34`) is **pending** push and manual `workflow_dispatch` execution.

## 2. VAQYRON-Authored Binaries & Exact Source Mapping

| Binary | Size (bytes) | PE TimeDateStamp (UTC) | SHA-256 (`GUI-09O`) | Source Location in This Repo | Observed Provenance & Qualification Status |
|---|---|---|---|---|---|
| `core-bin/bitcoind.exe` | 8,629,248 | `1794533404` (`2026-11-13T01:30:04Z`) | `784df8491e3952c1cf22da53b51f12235e3c8155ff6dde7138edf219dc77d06d` | `core/` | Unchanged from GUI-09H. Clean source build passed in GUI-09H CI run `50508163617`; GUI-09O CI run pending; bit-for-bit binary identity unverified. |
| `miner-bin/vaqyron_mining_worker.dll` | 162,304 | `1794575166` (`2026-11-13T13:06:06Z`) | `a2f3be5624ae64d040d8553f44e47d817b1c20e7e7eb006881b0416e75329b7c` | `native-miner/` | Unchanged from GUI-09H. Clean source build + 5/5 CTest (including native parity) passed in GUI-09H CI run `50508163617`; GUI-09O CI run pending; bit-for-bit identity unverified. |
| `miner-bin/vaqyron_yespower_bridge.dll` | 73,216 | `1793477733` (`2026-10-31T20:15:33Z`) | `73a06601f8d80cf0e95fb76eaebab37e4dd0a7bd65c67a3ea530eb161c1d6202` | `native-miner/` (`yespower_bridge.cpp`, `yespower_adapter.cpp`) + `core/src/crypto/yespower/` | Unchanged from GUI-09H. Clean source build passed in GUI-09H CI run `50508163617`; GUI-09O CI run pending; bit-for-bit identity unverified. |
| `gui/VaqyronDashboard.exe` | 316,928 | `1792671744` (`2026-10-22T12:22:24Z`) | `36dc7a5e8dc90f1ec28cf68509948e9aa367abb1c96d74a73d0c626736bda905` | `windows-gui/dashboard-host/` | Rebuilt for GUI-09O (`FileVersion 1.1.32.0`, embedded `vaqyron.ico`). Local .NET 8 publish verified (316,928 B); GUI-09O CI run pending; bit-for-bit identity unverified. |
| `gui/VaqyronDashboard.dll` | 181,760 | `4251881574` (deterministic .NET hash-based stamp) | `666748524ae30d549a7def3a7de170653d3a65360a4c1aff1ff82306e6bbd0e6` | `windows-gui/dashboard-host/` | Rebuilt for GUI-09O (`FileVersion 1.1.32.0`, window & tray icon extraction). Local .NET 8 publish verified (181,760 B); GUI-09O CI run pending; bit-for-bit identity unverified. |
| `gui/StartTestnet.exe` | 8,192 | `1797538870` (`2026-12-17T20:21:10Z`) | `e46fe2eb91f4f58826d21300b150ec588fe1acbb20f5d6c2cc38d6e9a4b2abd3` | `windows-gui/launcher/StartTestnet.cs` | Unchanged from GUI-09H. Clean C# build passed in GUI-09H CI run `50508163617`; GUI-09O CI run pending; bit-for-bit identity unverified. |
| `VAQYRON-Setup.exe` (bundle launcher) | 560,128 | `1797660751` (`2026-12-19T06:12:31Z`) | `fabe880fb51349df201b6c8bbf7aaf0521a7ad478bc7d384981d2709c0c97cb7` | `setup-launcher/` (`vaqyron_setup.cpp`, `vaqyron_setup.rc`, `vaqyron_setup.manifest`, `vaqyron.ico`) | Native Win32 C++ one-click TESTNET bundle launcher (`build_setup.ps1`). Full source included; not yet built in MSI-only CI workflow; bit-for-bit identity unverified. |
| `miner-python/src/**` (135 files), `gui/dashboard_live.html`, `gui/src/**`, `gui/assets/**`, `gui/installation-id.txt`, `Install-VaqyronTestnet.ps1`, `operational_msi.wxs` | — | — | Matches GUI-09O `release-inventory.txt` (`9990c2b8053ff361f778fb1fb5c64a6e6d78caaa44aa05c379f4d451291112ec`) | `windows-miner/src/`, `windows-gui/web/`, `installer/` | **Exact byte-for-byte match verified** against the GUI-09O workspace source tree. |

### Payload Count Reconciliation (`253` CI-Staged vs `254` Workspace Inventory)

Exact relative-path diff between GUI-09O `release-inventory.txt` (`254` files) and `installer/stage_ci_payload.py` (`253` files):
- **Only in GUI-09O workspace inventory (`-2` files)**: `miner-python/tests/__init__.py` and `miner-python/tests/test_m26g18c15d_payload_migration.py` (legacy test files intentionally excluded from runtime MSI staging in `stage_ci_payload.py`).
- **Only in public CI staged tree (`+1` file)**: `licenses/OFL-Cascadia-Code.txt` (retained in `licenses/` for SIL OFL 1.1 attribution of `gui/assets/fonts/CascadiaMono.ttf`).
- **Net delta**: `254 - 2 + 1 = 253` files.

## 3. Third-Party Redistributed Runtime Binaries (Not Authored by VAQYRON)

The MSI bundles standard third-party Windows runtime binaries whose source is maintained upstream (licenses documented in `THIRD_PARTY_NOTICES.txt` and `licenses/`):
- **Embedded CPython 3.14.7 x64 runtime** (`VAQYRON/python/`, `VAQYRON/gui/python/`) — PSF License 2.0 (`licenses/PYTHON-LICENSE.txt`), pinned SHA-256 `d297e5ff019966817ad8502465176139f2d3d840fa4ed84b13bed399a6ab1f15`
- **libevent** (`event_core.dll`, `event_extra.dll`) — BSD-3-Clause (built via vcpkg, pinned baseline `b02e341c927f16d991edbd915d8ea43eac52096c`)
- **SQLite** (`sqlite3.dll`) — Public Domain (built via vcpkg)
- **Microsoft Visual C++ Redistributable DLLs** (`vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`, `msvcp140_atomic_wait.dll`) — Microsoft Visual Studio Runtime Redistribution terms
- **Microsoft Edge WebView2 SDK assemblies** (`Microsoft.Web.WebView2.Core.dll`, `Microsoft.Web.WebView2.WinForms.dll`, `Microsoft.Web.WebView2.Wpf.dll`, `WebView2Loader.dll`) — Microsoft WebView2 SDK License (pinned NuGet `1.0.2903.40`)
- **Cascadia Mono font** (`CascadiaMono.ttf`) — SIL Open Font License 1.1 (`licenses/OFL-Cascadia-Code.txt`)

## 4. Reproducibility & Packaging Limitations

1. **Bit-for-bit C++/C# reproducibility is unverified**: Full source is provided for every VAQYRON-authored binary and CI builds all MSI payload binaries cleanly from source on GitHub-hosted `windows-2022` runners, but bit-for-bit PE hash identity against locally built release binaries is not guaranteed.
2. **Release signing keys are private**: `installer/build_unsigned_msi.py` and `.github/workflows/windows-ci-build.yml` build unsigned MSI candidates only; official VAQYRON release signatures (`SHA256SUMS.txt.sig`, `provision.bin`, `upgrade.bin`, `rollback.bin`) are produced offline by the VAQYRON release authority and verified against `installer/public-key.b64` (`4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded`).
