# Binary Provenance & Reproducibility Report (`GUI-09H` — `v1.1.25` / `v1.1.26`)

This document traces every executable and DLL shipped inside `VAQYRON-Public-Testnet-x64-1.1.25.msi` (`44be974b95e46ced256bd6308d1dd6272aaca07113705801ebc4b5b9671f3aae`) and `VAQYRON-Public-Testnet-x64-1.1.26.msi` (`72596cbcd58557876416a82a1843ca34212fd6fee3f51a9696b94f14e773548a`) back to its source tree in this repository, and explicitly discloses reproducibility limitations.

## 1. VAQYRON-Authored Binaries & Exact Source Mapping

| Shipped Binary (inside MSI `VAQYRON/`) | Size (bytes) | PE TimeDateStamp (UTC) | Shipped SHA-256 | Source Location in This Repo | Observed Provenance & Reproducibility Status |
|---|---|---|---|---|---|
| `core-bin/bitcoind.exe` | 8,629,248 | `1794533404` (`2026-11-13T01:30:04Z`) | `784df8491e3952c1cf22da53b51f12235e3c8155ff6dde7138edf219dc77d06d` | `core/` (`vaqyron-core` HEAD `8fb19ec` + working-tree changes) | **Bit-for-bit rebuild unverified.** An older pre-existing local build in `vaqyron-core/build` (`609dd116...`, 8,586,752 bytes, PE timestamp `1791534908`) is 42,496 bytes smaller and predates the working-tree edits included in `core/`. No fresh rebuild comparison was executed during this packaging pass. |
| `miner-bin/vaqyron_mining_worker.dll` | 162,304 | `1794575166` (`2026-11-13T13:06:06Z`) | `a2f3be5624ae64d040d8553f44e47d817b1c20e7e7eb006881b0416e75329b7c` | `native-miner/` | **Bit-for-bit rebuild unverified.** Full C++/CMake source included; no local DLL build artifact was present to compare. |
| `miner-bin/vaqyron_yespower_bridge.dll` | 73,216 | `1793477733` (`2026-10-31T20:15:33Z`) | `73a06601f8d80cf0e95fb76eaebab37e4dd0a7bd65c67a3ea530eb161c1d6202` | `native-miner/` (`yespower_bridge.cpp`, `yespower_adapter.cpp`) + `core/src/crypto/yespower/` | **Bit-for-bit rebuild unverified.** Full C++ source included; no local DLL build artifact was present to compare. |
| `gui/VaqyronDashboard.exe` | 152,064 | `1792671744` (`2026-10-22T12:22:24Z`) | `d33523e665bb0dfefeb8d75369ae4f1951e5a26a55bb2a2d5e07604025fba078` | `windows-gui/dashboard-host/` | **Bit-for-bit rebuild unverified.** Full C# .NET 8 source included. |
| `gui/VaqyronDashboard.dll` | 16,384 | `2254650903` (deterministic .NET hash-based stamp) | `88adf587d7d92b4068c9895a5fe559c801b1d3ea36fc40bcf003fcb835554953` | `windows-gui/dashboard-host/` | **Bit-for-bit rebuild unverified.** Full C# .NET 8 source included. |
| `gui/StartTestnet.exe` | 8,192 | — | `e46fe2eb91f4f58826d21300b150ec588fe1acbb20f5d6c2cc38d6e9a4b2abd3` | `windows-gui/launcher/StartTestnet.cs` | **Bit-for-bit rebuild unverified.** Full C# source included. |
| `miner-python/src/**` (135 files), `gui/dashboard_live.html`, `gui/src/**`, `gui/assets/**`, `Install-VaqyronTestnet.ps1` | — | — | Matches `release-inventory.txt` (`bd5027a6...`) | `windows-miner/src/`, `windows-gui/web/`, `installer/` | **Exact byte-for-byte match verified** against the shipped `1.1.25` / `1.1.26` MSI payload. |

## 2. Third-Party Redistributed Runtime Binaries (Not Authored by VAQYRON)

The MSI bundles standard third-party Windows runtime binaries whose source is maintained upstream (licenses documented in `THIRD_PARTY_NOTICES.txt` and `licenses/`):
- **Embedded CPython 3.12 x64 runtime** (`VAQYRON/python/`) — PSF License 2.0 (`licenses/PYTHON-LICENSE.txt`)
- **libevent** (`event_core.dll`, `event_extra.dll`) — BSD-3-Clause (built via vcpkg)
- **SQLite** (`sqlite3.dll`) — Public Domain (built via vcpkg)
- **Microsoft Visual C++ Redistributable DLLs** (`vcruntime140.dll`, `vcruntime140_1.dll`, `msvcp140.dll`, `msvcp140_atomic_wait.dll`) — Microsoft Visual Studio Runtime Redistribution terms
- **Microsoft Edge WebView2 SDK assemblies** (`Microsoft.Web.WebView2.Core.dll`, `Microsoft.Web.WebView2.WinForms.dll`, `Microsoft.Web.WebView2.Wpf.dll`, `WebView2Loader.dll`) — Microsoft WebView2 SDK License
- **Cascadia Mono font** (`CascadiaMono.ttf`) — SIL Open Font License 1.1 (`licenses/OFL-Cascadia-Code.txt`)

## 3. Reproducibility & Packaging Limitations

1. **Bit-for-bit C++/C# reproducibility is unverified**: Full source is provided for every VAQYRON-authored binary, but no clean-room rebuild-and-diff verification against the shipped PE hashes (`bitcoind.exe`, `vaqyron_mining_worker.dll`, `vaqyron_yespower_bridge.dll`, `VaqyronDashboard.exe`, `VaqyronDashboard.dll`, `StartTestnet.exe`) has been performed.
2. **Release signing keys are private**: `installer/build_unsigned_msi.py` is standalone and builds unsigned MSI candidates; official VAQYRON release signatures (`SHA256SUMS.txt.sig`, `provision.bin`, `upgrade.bin`, `rollback.bin`) are produced offline by the VAQYRON release authority and verified against `installer/public-key.b64` (`4d81d0ba080a7f32b45f291a7033632c4a56f1ee4004eafc5a523c66cd0e0ded`).
