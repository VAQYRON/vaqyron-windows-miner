# Building VAQYRON from Source (Windows x64 TESTNET Beta)

> **TESTNET ONLY — MAINNET IS DISABLED.**

## Prerequisites

- **OS**: Windows 10 or Windows 11 (64-bit x64)
- **C++ Toolchain**: Visual Studio 2022 (Desktop development with C++, MSVC x64) + CMake 3.24+ + vcpkg (for `core/` dependencies: `libevent`, `sqlite3`, `boost`, etc.)
- **.NET SDK**: .NET 8.0 SDK (x64) for `windows-gui/dashboard-host/` and `windows-gui/launcher/`
- **Python**: Python 3.14.7 (64-bit x64; `windows-miner/` requires Python 3.13+ for `ntpath.isreserved`, and `_REQUIRED_PAYLOADS` expects embedded `python314.dll`)
- **WiX Toolset**: WiX v4 (`wix.exe`, pinned to `4.0.6` in CI) for unsigned MSI packaging (`installer/operational_msi.wxs`)

## 1. Build VAQYRON Core (`core/`)

```powershell
cmake -S core -B core/build -G "Visual Studio 17 2022" -A x64 `
  -DCMAKE_TOOLCHAIN_FILE="$env:VCPKG_ROOT\scripts\buildsystems\vcpkg.cmake" `
  -DVCPKG_TARGET_TRIPLET="x64-windows" `
  -DVCPKG_MANIFEST_NO_DEFAULT_FEATURES=ON -DVCPKG_MANIFEST_FEATURES="wallet" `
  -DENABLE_WALLET=ON -DBUILD_GUI=OFF -DBUILD_TESTS=OFF
cmake --build core/build --config Release --target bitcoind bitcoin_yespower
```

Output binaries: `core/build/bin/Release/bitcoind.exe` and `core/build/lib/Release/bitcoin_yespower.lib`.

## 2. Build Native Yespower Mining Worker (`native-miner/`)

```powershell
cmake -S native-miner -B native-miner/build -G "Visual Studio 17 2022" -A x64 `
  -DVAQYRON_CORE_ROOT="$PWD\core" `
  -DVAQYRON_BUILD_BLOCK_ASSEMBLER_SELF_TEST=ON `
  -DCMAKE_PREFIX_PATH="$PWD\core\build\vcpkg_installed\x64-windows"
cmake --build native-miner/build --config Release
ctest --test-dir native-miner/build -C Release --output-on-failure
```

Output DLLs: `native-miner/build/bridge-bin/vaqyron_mining_worker.dll` and `bin/step3181/vaqyron_yespower_bridge.dll`.

## 3. Build Windows Dashboard Host (`windows-gui/dashboard-host/`)

```powershell
cd windows-gui\dashboard-host
dotnet publish VaqyronDashboard.csproj -c Release -r win-x64 --self-contained false
```

## 4. Build Testnet Launcher (`windows-gui/launcher/StartTestnet.cs`)

Compile `StartTestnet.cs` using the Windows .NET C# compiler (`csc.exe` or a minimal `.csproj` targeting `net8.0-windows` / `winexe`).

## 5. Package Unsigned MSI Candidates (Standalone)

Once you have staged a `VAQYRON/` runtime tree containing the compiled binaries, `windows-miner/src/`, `windows-gui/web/`, embedded CPython x64, and `licenses/`, build unsigned clean-install and upgrade MSI candidates using WiX v4:

```powershell
python -I -B installer\build_unsigned_msi.py --payload-dir <PATH_TO_STAGED_VAQYRON> --out-dir .\out-msi
```

`installer/build_unsigned_msi.py` is fully standalone (no private workspace dependencies). Official release signatures are produced offline by the VAQYRON release authority and verified against `installer/public-key.b64`.

## 6. Run Standalone Automated Regression Tests (`tests/`)

Run directly from the root of this repository (Windows 64-bit, Python 3.13+ required for `ntpath.isreserved`; CI pins Python 3.14.7):

```powershell
python -I -B tests\run_standalone_tests.py
```

This executes all 8 standalone suites directly against `windows-miner/src/` and `installer/Install-VaqyronTestnet.ps1`:
- `tests/test_gui09o_targeted_hardening.py`
- `tests/test_gui09n_broker_reliability.py`
- `tests/test_gui09h_native_history_auth.py`
- `tests/test_gui09g_reinstall_and_rollback.py`
- `tests/test_gui09e_durable_release_authorization.py`
- `tests/test_gui09e_lifecycle_compat.py`
- `tests/test_gui09b_maintenance_recovery.py`
- `tests/test_gui09b_custom_action_rollback.py`

> **Note**: `tests/test_gui09f_blockers.py` additionally exercises a native `bitcoind.exe` process in Part D and requires a compiled `bitcoind.exe` staged at `VAQYRON/core-bin/bitcoind.exe`.

## 7. Reproducibility Notice

Bit-for-bit binary reproducibility of the compiled C++ and C# binaries (`bitcoind.exe`, `vaqyron_mining_worker.dll`, `vaqyron_yespower_bridge.dll`, `VaqyronDashboard.exe`, `VaqyronDashboard.dll`, `StartTestnet.exe`, `VAQYRON-Setup.exe`) has **not** been verified in this release. See [docs/PROVENANCE.md](docs/PROVENANCE.md) for measured PE metadata and exact hashes of the GUI-09O (`1.1.33` / `1.1.34`) binaries.
